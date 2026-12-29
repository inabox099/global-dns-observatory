"""Response-apex discovery worker.

Consumes ``observatory.response_observation``. For each queued response it infers at most one
evidenced apex and, when that apex is in scope, admits it without review: the candidate becomes
``admitted`` and the zone is inventoried in Explorer (``gdo_explorer.discovered_zone``) and in the
core observatory (a ``discovery:response_apex`` inventory entry in the "Discovered zones" group,
whose timer schedules a daily trace). It never sends DNS queries itself; operator rejections and
withdrawals are respected.
"""

import hashlib
import logging
import os
import re
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import psycopg
from psycopg.conninfo import make_conninfo
from psycopg.types.json import Jsonb

from global_dns_observatory.discovery.response_apex import RULE_ID, RULE_VERSION, MalformedObservation, infer
from global_dns_observatory.discovery.scope import scope_rejection
from global_dns_observatory.storage.postgres.database import Row, connect, get_name, required

log = logging.getLogger(__name__)
READY_FILE = Path("/tmp/gdo-ready")
IDLE_SECONDS = 1.0
REPORT_SECONDS = 60.0
CLEANUP_SECONDS = 3600.0
RETENTION = timedelta(days=7)
MAX_ATTEMPTS = 5
ACTOR = f"{RULE_ID}:{RULE_VERSION}"
SOURCE = "discovery:response_apex"
GROUP = "Discovered zones"
OPEN_STATES = ("pending_review", "deferred")
BACKLOG_BATCH = 100
EXPLORER_NAME = re.compile(r"^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+$")


@dataclass
class Counts:
    values: dict[str, int] = field(default_factory=dict)

    def add(self, outcome: str, count: int = 1) -> None:
        self.values[outcome] = self.values.get(outcome, 0) + count


def dsn() -> str:
    return os.environ.get("POSTGRES_DSN") or make_conninfo(
        host=os.environ.get("POSTGRES_HOST", "postgres"), dbname="observatory",
        user=os.environ.get("POSTGRES_USER", "observatory_runtime"), password=os.environ["POSTGRES_PASSWORD"],
    )


def _finish(conn: psycopg.Connection[Row], item: Row, outcome: str, apex: str | None = None,
            error: str | None = None) -> str:
    conn.execute("UPDATE observatory.response_observation SET processed_at=now(),outcome=%s,apex=%s,last_error=%s "
                 "WHERE observation_id=%s", (outcome, apex, error, item["observation_id"]))
    return outcome


def inventory(conn: psycopg.Connection[Row], name_id, apex: str) -> None:
    """Inventory an admitted apex in Explorer and the core observatory; idempotent."""
    if len(apex) <= 254 and EXPLORER_NAME.fullmatch(apex):
        conn.execute("INSERT INTO gdo_explorer.discovered_zone(zone) VALUES(%s) ON CONFLICT DO NOTHING", (apex,))
    # Shared with the recurring feeder; operator inventory and configuration edits are exclusive.
    conn.execute("SELECT pg_advisory_xact_lock_shared(830002)")
    if conn.execute("SELECT 1 FROM observatory.manual_entry WHERE name_id=%s AND withdrawn_revision_id IS NULL",
                    (name_id,)).fetchone():
        return
    source = conn.execute("SELECT source_id,enabled FROM observatory.inventory_source WHERE reference=%s",
                          (SOURCE,)).fetchone()
    if source is None or not source["enabled"]:
        return
    if conn.execute("SELECT 1 FROM observatory.manual_entry WHERE source_id=%s AND name_id=%s",
                    (source["source_id"], name_id)).fetchone():
        return  # Withdrawn by an operator.
    revision = uuid4()
    conn.execute(
        "INSERT INTO observatory.source_revision(revision_id,source_id,digest,actor,normalized_entries) "
        "VALUES(%s,%s,%s,%s,%s)", (revision, source["source_id"], hashlib.sha256(apex.encode()).hexdigest(), ACTOR,
                                   Jsonb([{"zone": apex}])))
    conn.execute("INSERT INTO observatory.manual_entry(source_id,name_id,added_revision_id,discovery_overrides) "
                 "VALUES(%s,%s,%s,%s)", (source["source_id"], name_id, revision, Jsonb({"follow_references": False})))
    group = conn.execute("SELECT id,defaults FROM gdo_admin.zone_group WHERE name=%s", (GROUP,)).fetchone()
    added = conn.execute("INSERT INTO gdo_admin.member(name_id,group_id) VALUES(%s,%s) ON CONFLICT DO NOTHING "
                         "RETURNING name_id", (name_id, group["id"] if group else None)).fetchone()
    minutes = group["defaults"].get("dns_trace") if group else None
    if added and minutes:
        conn.execute("INSERT INTO gdo_admin.timer(name_id,probe_type,interval_minutes,next_due_at) "
                     "VALUES(%s,'dns_trace',%s,now()) ON CONFLICT DO NOTHING", (name_id, int(minutes)))


def _admit(conn: psycopg.Connection[Row], candidate_id, policy_version: int, reason: str, path: dict) -> None:
    conn.execute("UPDATE observatory.zone_candidate SET state='admitted',updated_at=now() WHERE candidate_id=%s",
                 (candidate_id,))
    conn.execute(
        "INSERT INTO observatory.admission_decision(decision_id,candidate_id,decision,actor,reason,"
        "policy_version,eligibility_path) VALUES(%s,%s,'admit',%s,%s,%s,%s)",
        (uuid4(), candidate_id, ACTOR, reason, policy_version, Jsonb(path)))


def _policy(conn: psycopg.Connection[Row]) -> Row:
    policy = conn.execute("SELECT policy_version,scope_filters FROM observatory.discovery_policy WHERE active"
                          ).fetchone()
    if policy is None:
        raise RuntimeError("No active discovery policy")
    return policy


def decide(conn: psycopg.Connection[Row], item: Row) -> str:
    """Process one locked observation in the caller's transaction; returns its outcome."""
    try:
        claim = infer(item["observation"])
    except MalformedObservation as exc:
        return _finish(conn, item, "malformed", error=str(exc)[:200])
    if claim is None:
        return _finish(conn, item, "no_claim")
    policy = _policy(conn)
    reason = scope_rejection(claim.apex, policy["scope_filters"])
    if reason:
        return _finish(conn, item, "rejected", claim.apex, reason)
    # get_name locks the apex's name row, so concurrent workers and ingestion serialize on it.
    name_id = get_name(conn, claim.apex)
    candidate = conn.execute("SELECT candidate_id,state,outcome FROM observatory.zone_candidate WHERE name_id=%s",
                             (name_id,)).fetchone()
    path = {"rule": RULE_ID, "rule_version": RULE_VERSION, "basis": claim.basis, "source_mode": item["source_mode"]}
    reason_text = f"Zone apex evidenced by a DNS response ({claim.basis})"
    outcome = "duplicate"
    if candidate is None:
        candidate = required(conn.execute(
            "INSERT INTO observatory.zone_candidate(candidate_id,name_id,state) VALUES(%s,%s,'admitted') "
            "RETURNING candidate_id,state,outcome", (uuid4(), name_id)).fetchone())
        conn.execute(
            "INSERT INTO observatory.admission_decision(decision_id,candidate_id,decision,actor,reason,"
            "policy_version,eligibility_path) VALUES(%s,%s,'admit',%s,%s,%s,%s)",
            (uuid4(), candidate["candidate_id"], ACTOR, reason_text, policy["policy_version"], Jsonb(path)))
        outcome = "added"
    elif candidate["state"] in OPEN_STATES:
        _admit(conn, candidate["candidate_id"], policy["policy_version"], reason_text, path)
        outcome = "admitted"
    if candidate["state"] != "rejected" and candidate["outcome"] not in ("nonexistent", "not_a_zone_cut"):
        inventory(conn, name_id, claim.apex)
    conn.execute(
        "INSERT INTO observatory.candidate_observation(candidate_id,rule_version,source_mode,basis,first_source_key,"
        "first_subject,first_seen_at,last_seen_at) VALUES(%s,%s,%s,%s,%s,%s,%s,%s) "
        "ON CONFLICT (candidate_id,rule_version,source_mode,basis) DO UPDATE SET "
        "sightings=candidate_observation.sightings+1,"
        "first_seen_at=least(candidate_observation.first_seen_at,excluded.first_seen_at),"
        "last_seen_at=greatest(candidate_observation.last_seen_at,excluded.last_seen_at)",
        (candidate["candidate_id"], RULE_VERSION, item["source_mode"], claim.basis, item["source_key"], claim.subject,
         item["observed_at"], item["observed_at"]))
    return _finish(conn, item, outcome, claim.apex)


def process_one(conn: psycopg.Connection[Row]) -> str | None:
    """Claim, process and commit the next due observation; None when nothing is due."""
    with conn.transaction():
        item = conn.execute(
            "SELECT observation_id,source_key,source_mode,observed_at,observation,attempts "
            "FROM observatory.response_observation WHERE processed_at IS NULL AND next_attempt_at<=now() "
            "ORDER BY next_attempt_at,observation_id FOR UPDATE SKIP LOCKED LIMIT 1").fetchone()
        if item is None:
            return None
        try:
            with conn.transaction():
                return decide(conn, item)
        except (psycopg.errors.DataError, psycopg.errors.IntegrityError, psycopg.errors.SerializationFailure,
                psycopg.errors.DeadlockDetected,
                psycopg.errors.QueryCanceled, RuntimeError) as exc:
            # The savepoint is rolled back; the claimed row stays locked and records the failure.
            attempts = item["attempts"] + 1
            error = f"{type(exc).__name__}: {exc}"[:200]
            log.warning("Discovery observation %s failed (attempt %s)", item["observation_id"], attempts)
            if attempts >= MAX_ATTEMPTS:
                conn.execute("UPDATE observatory.response_observation SET attempts=%s,processed_at=now(),"
                             "outcome='failed',last_error=%s WHERE observation_id=%s",
                             (attempts, error, item["observation_id"]))
                return "failed"
            conn.execute("UPDATE observatory.response_observation SET attempts=%s,last_error=%s,"
                         "next_attempt_at=now()+%s WHERE observation_id=%s",
                         (attempts, error, timedelta(seconds=30 * 2 ** attempts), item["observation_id"]))
            return "retry"


def admit_backlog(conn: psycopg.Connection[Row], batch: int = BACKLOG_BATCH) -> int:
    """Admit candidates this rule left for review before admission became automatic."""
    with conn.transaction():
        policy = _policy(conn)
        rows = conn.execute(
            "SELECT c.candidate_id,c.name_id,n.canonical_name FROM observatory.zone_candidate c "
            "JOIN observatory.dns_name n USING(name_id) WHERE c.state IN ('pending_review','deferred') "
            "AND EXISTS (SELECT 1 FROM observatory.admission_decision d WHERE d.candidate_id=c.candidate_id "
            "AND d.actor=%s) ORDER BY c.created_at,c.candidate_id LIMIT %s FOR UPDATE OF c SKIP LOCKED",
            (ACTOR, batch)).fetchall()
        for row in rows:
            _admit(conn, row["candidate_id"], policy["policy_version"], "Automatic admission of a reviewed-queue apex",
                   {"rule": RULE_ID, "rule_version": RULE_VERSION, "backlog": True})
            inventory(conn, row["name_id"], row["canonical_name"])
        return len(rows)


def cleanup(conn: psycopg.Connection[Row], retention: timedelta = RETENTION) -> int:
    """Delete processed observations past retention; candidate provenance is kept."""
    with conn.transaction():
        return conn.execute("DELETE FROM observatory.response_observation WHERE processed_at < now()-%s",
                            (retention,)).rowcount


def report(conn: psycopg.Connection[Row], counts: Counts) -> None:
    with conn.transaction():
        row = conn.execute("SELECT count(*) AS pending,min(created_at) AS oldest FROM observatory.response_observation "
                           "WHERE processed_at IS NULL").fetchone()
    age = (datetime.now(UTC) - row["oldest"]).total_seconds() if row and row["oldest"] else 0
    log.info("Response discovery: %s pending, oldest %.0fs; processed %s",
             row["pending"] if row else 0, age, counts.values)
    counts.values.clear()


def run(conninfo: str, *, ready: Path = READY_FILE, stop=lambda: False) -> None:
    counts = Counts()
    reported = cleaned = 0.0
    backlog = True
    with connect(conninfo) as conn:
        conn.autocommit = True  # Every unit of work runs in its own explicit transaction.
        while not stop():
            ready.touch()
            if backlog:
                admitted = admit_backlog(conn)
                backlog = admitted > 0
                if admitted:
                    counts.add("backlog_admitted", admitted)
            clock = time.monotonic()
            if clock - cleaned >= CLEANUP_SECONDS:
                log.info("Removed %s processed response observations", cleanup(conn))
                cleaned = clock
            if clock - reported >= REPORT_SECONDS:
                report(conn, counts)
                reported = clock
            outcome = process_one(conn)
            if outcome is None:
                time.sleep(IDLE_SECONDS)
            else:
                counts.add(outcome)


def main() -> int:
    logging.basicConfig(level=logging.INFO)
    log.info("Response discovery started: automatic admission")
    run(dsn())
    return 0
