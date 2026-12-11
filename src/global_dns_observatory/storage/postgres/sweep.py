import hashlib
import json
import logging
from collections.abc import Callable
from uuid import UUID, uuid4

import psycopg

from global_dns_observatory.storage.postgres.database import OUTSTANDING_LIMIT, Row, connect, register_entries, required
from global_dns_observatory.sweep.targets import sweep_zone
from global_dns_observatory.sweep.tld_list import TldList, fetch_tld_list

SWEEP_SOURCE = "iana-tld-sweep"
SWEEP_PROBES = ("dns_trace", "rdap_enrich")
LIVE_STATES = ("queued", "dispatched", "running")
OPEN_SWEEP_STATES = ("pending", "active", "paused")
FEED_LOCK = 830004  # shared with submit(): both enforce the outstanding-task limit
SCHEDULE_LOCK = 830003
TLD_LIST_LOCK = 830005
MAX_REFRESH_ATTEMPTS = 5
REFRESH_LEASE_SECONDS = 120  # a claimed fetch that never reports back (a crash) is retried after this
REFRESH_BACKOFF_SECONDS = 60  # doubles after every failed attempt


def store_tld_list(dsn: str, tld_list: TldList) -> tuple[int, bool]:
    """Store a validated IANA list version; returns (version_id, newly_stored)."""
    with connect(dsn) as conn:
        conn.execute("SELECT pg_advisory_xact_lock(%s)", (TLD_LIST_LOCK,))
        found = conn.execute(
            "SELECT version_id FROM observatory.tld_list_version WHERE sha256=%s", (tld_list.sha256,),
        ).fetchone()
        if found:
            return found["version_id"], False
        latest = required(conn.execute(
            "SELECT coalesce(max(iana_version),0) AS version FROM observatory.tld_list_version"
        ).fetchone())["version"]
        if tld_list.version <= latest:
            raise ValueError(
                f"IANA list version {tld_list.version} is not newer than stored version {latest}; refusing to apply"
            )
        version_id = required(conn.execute(
            "INSERT INTO observatory.tld_list_version(source_url,iana_version,iana_updated_at,sha256,entry_count) "
            "VALUES(%s,%s,%s,%s,%s) RETURNING version_id",
            (tld_list.source_url, tld_list.version, tld_list.last_updated, tld_list.sha256, len(tld_list.tlds)),
        ).fetchone())["version_id"]
        with conn.cursor() as cursor:
            cursor.executemany(
                "INSERT INTO observatory.tld_list_entry(version_id,ordinal,tld) VALUES(%s,%s,%s)",
                [(version_id, ordinal, tld) for ordinal, tld in enumerate(tld_list.tlds, 1)],
            )
        return version_id, True


def latest_tld_list(dsn: str) -> Row | None:
    with connect(dsn) as conn:
        return conn.execute(
            "SELECT version_id,iana_version,iana_updated_at,sha256,entry_count,fetched_at,source_url "
            "FROM observatory.tld_list_version ORDER BY iana_version DESC LIMIT 1"
        ).fetchone()


def check_options(trace_allowance: int, window_size: int) -> None:
    if not 8 <= trace_allowance <= 128:
        raise ValueError("Sweep trace allowance must be between 8 and 128 attempts")
    if not 1 <= window_size <= 16:
        raise ValueError("Sweep window must be between 1 and 16 outstanding tasks")


def require_no_open_sweep(conn: psycopg.Connection[Row]) -> None:
    if conn.execute("SELECT 1 FROM observatory.sweep WHERE state = ANY(%s)", (list(OPEN_SWEEP_STATES),)).fetchone():
        raise ValueError("A sweep is already active, pending or paused; cancel it before starting another")


def stored_version(conn: psycopg.Connection[Row], version_id: int | None) -> Row:
    version = conn.execute(
        "SELECT version_id,sha256 FROM observatory.tld_list_version "
        + ("WHERE version_id=%s" if version_id is not None else "ORDER BY iana_version DESC LIMIT 1"),
        (version_id,) if version_id is not None else (),
    ).fetchone()
    if version is None:
        raise ValueError("No stored TLD list; run `observatory tld-list refresh` or let the scheduler fetch it")
    return version


def register_zones(dsn: str, version_id: int) -> None:
    """Register every configured sweep-label.<tld>. from a stored list.

    This costs a few round trips per zone, so it runs in its own transaction and never under the feed lock
    that guards dispatch. It is idempotent by digest, so a retry or a cancelled sweep leaves nothing inconsistent.
    """
    with connect(dsn) as conn:
        version = stored_version(conn, version_id)
        tlds = conn.execute(
            "SELECT tld FROM observatory.tld_list_entry WHERE version_id=%s ORDER BY ordinal", (version_id,),
        ).fetchall()
        entries = [{"zone": sweep_zone(row["tld"]), "expected_ns": None, "tags": [SWEEP_SOURCE]} for row in tlds]
        digest = hashlib.sha256(json.dumps(
            {"list": version["sha256"].strip(), "entries": entries}, sort_keys=True).encode()).hexdigest()
        register_entries(conn, SWEEP_SOURCE, "dataset", entries, digest, "sweep")


def queue_items(conn: psycopg.Connection[Row], sweep_id: UUID, version_id: int) -> None:
    """Queue both checks of every TLD for the scheduler to feed into the task queue."""
    tlds = conn.execute(
        "SELECT ordinal,tld FROM observatory.tld_list_entry WHERE version_id=%s ORDER BY ordinal", (version_id,),
    ).fetchall()
    items = [(sweep_id, index * len(SWEEP_PROBES) + offset + 1, row["tld"], sweep_zone(row["tld"]), probe_type)
             for index, row in enumerate(tlds) for offset, probe_type in enumerate(SWEEP_PROBES)]
    with conn.cursor() as cursor:
        cursor.executemany(
            "INSERT INTO observatory.sweep_item(sweep_id,ordinal,tld,zone,probe_type) VALUES(%s,%s,%s,%s,%s)", items,
        )


def start_sweep(dsn: str, *, list_version_id: int | None = None, trace_allowance: int = 64,
                window_size: int = 4) -> UUID:
    """Start a sweep now from an already stored list (the latest unless a version is chosen)."""
    check_options(trace_allowance, window_size)
    with connect(dsn) as conn:
        require_no_open_sweep(conn)  # fail fast; re-checked under the lock below
        version_id = stored_version(conn, list_version_id)["version_id"]
    register_zones(dsn, version_id)
    with connect(dsn) as conn:
        conn.execute("SELECT pg_advisory_xact_lock(%s)", (FEED_LOCK,))
        require_no_open_sweep(conn)
        sweep_id = uuid4()
        conn.execute(
            "INSERT INTO observatory.sweep(sweep_id,list_version_id,trace_allowance,window_size) VALUES(%s,%s,%s,%s)",
            (sweep_id, version_id, trace_allowance, window_size),
        )
        queue_items(conn, sweep_id, version_id)
        return sweep_id


def request_sweep(dsn: str, *, trace_allowance: int = 64, window_size: int = 4) -> UUID:
    """Create the task the scheduler executes: fetch the latest IANA list, store it, then run the sweep."""
    check_options(trace_allowance, window_size)
    with connect(dsn) as conn:
        conn.execute("SELECT pg_advisory_xact_lock(%s)", (FEED_LOCK,))
        require_no_open_sweep(conn)
        sweep_id = uuid4()
        conn.execute(
            "INSERT INTO observatory.sweep(sweep_id,state,list_source,trace_allowance,window_size,next_refresh_at) "
            "VALUES(%s,'pending','latest',%s,%s,now())", (sweep_id, trace_allowance, window_size),
        )
        return sweep_id


def claim_pending_sweep(dsn: str) -> UUID | None:
    """Lease the pending sweep that is due for a list fetch; gives up on one that has used every attempt."""
    with connect(dsn) as conn:
        sweep = conn.execute(
            "SELECT sweep_id,refresh_attempts FROM observatory.sweep WHERE state='pending' AND next_refresh_at<=now() "
            "FOR UPDATE SKIP LOCKED"
        ).fetchone()
        if sweep is None:
            return None
        if sweep["refresh_attempts"] >= MAX_REFRESH_ATTEMPTS:
            fail_pending(conn, sweep["sweep_id"], "the scheduler stopped before the list was stored")
            return None
        conn.execute(
            "UPDATE observatory.sweep SET refresh_attempts=refresh_attempts+1,"
            "next_refresh_at=now()+make_interval(secs=>%s),updated_at=now() WHERE sweep_id=%s",
            (REFRESH_LEASE_SECONDS, sweep["sweep_id"]),
        )
        return sweep["sweep_id"]


def fail_pending(conn: psycopg.Connection[Row], sweep_id: UUID, reason: str) -> None:
    conn.execute(
        "UPDATE observatory.sweep SET state='failed',ended_at=now(),next_refresh_at=NULL,updated_at=now(),"
        "last_error=coalesce(last_error,%s) WHERE sweep_id=%s", (reason[:500], sweep_id),
    )


def record_refresh_failure(dsn: str, sweep_id: UUID, error: str) -> None:
    with connect(dsn) as conn:
        sweep = conn.execute(
            "SELECT refresh_attempts FROM observatory.sweep WHERE sweep_id=%s AND state='pending' FOR UPDATE",
            (sweep_id,),
        ).fetchone()
        if sweep is None:
            return  # cancelled while the fetch was running
        attempts = sweep["refresh_attempts"]
        conn.execute("UPDATE observatory.sweep SET last_error=%s WHERE sweep_id=%s", (error[:500], sweep_id))
        if attempts >= MAX_REFRESH_ATTEMPTS:
            fail_pending(conn, sweep_id, error)
        else:
            conn.execute(
                "UPDATE observatory.sweep SET next_refresh_at=now()+make_interval(secs=>%s),updated_at=now() "
                "WHERE sweep_id=%s", (REFRESH_BACKOFF_SECONDS * 2 ** (attempts - 1), sweep_id),
            )


def activate_sweep(dsn: str, sweep_id: UUID, version_id: int) -> bool:
    """Bind a pending sweep to its stored list, register the zones and let the scheduler feed it."""
    if not sweep_is_pending(dsn, sweep_id):
        return False  # cancelled while the fetch was running
    register_zones(dsn, version_id)
    with connect(dsn) as conn:
        conn.execute("SELECT pg_advisory_xact_lock(%s)", (FEED_LOCK,))
        if not conn.execute(
            "SELECT 1 FROM observatory.sweep WHERE sweep_id=%s AND state='pending' FOR UPDATE", (sweep_id,),
        ).fetchone():
            return False  # cancelled while the zones were being registered
        queue_items(conn, sweep_id, version_id)
        conn.execute(
            "UPDATE observatory.sweep SET state='active',list_version_id=%s,last_error=NULL,next_refresh_at=NULL,"
            "updated_at=now() WHERE sweep_id=%s", (version_id, sweep_id),
        )
        return True


def sweep_is_pending(dsn: str, sweep_id: UUID) -> bool:
    with connect(dsn) as conn:
        return conn.execute(
            "SELECT 1 FROM observatory.sweep WHERE sweep_id=%s AND state='pending'", (sweep_id,),
        ).fetchone() is not None


def refresh_pending_sweep(dsn: str, fetch: Callable[[], TldList] = fetch_tld_list) -> UUID | None:
    """Scheduler step for a requested sweep: fetch the latest IANA list, store it in PostgreSQL, start the sweep.

    Fetch, validation and storage failures are recorded on the sweep and retried with backoff; the sweep
    fails once every attempt is used, and never falls back to an older stored list.
    """
    sweep_id = claim_pending_sweep(dsn)
    if sweep_id is None:
        return None
    try:
        version_id, _ = store_tld_list(dsn, fetch())
        activate_sweep(dsn, sweep_id, version_id)
    except ValueError as exc:
        logging.warning("TLD list refresh for sweep %s failed: %s", sweep_id, exc)
        record_refresh_failure(dsn, sweep_id, str(exc))
    return sweep_id


def request_key(sweep_id: UUID, probe_type: str, zone: str) -> str:
    return f"sweep:{sweep_id}:{probe_type}:{zone}"


def feed_sweeps(dsn: str) -> int:
    """Create the next few tasks of the active sweep; returns how many were created."""
    with connect(dsn) as conn:
        conn.execute("SELECT pg_advisory_xact_lock(%s)", (FEED_LOCK,))
        sweep = conn.execute("SELECT * FROM observatory.sweep WHERE state='active' FOR UPDATE").fetchone()
        if sweep is None:
            return 0
        sweep_id = sweep["sweep_id"]
        outstanding = required(conn.execute(
            "SELECT count(*) AS n FROM observatory.sweep_item i JOIN observatory.probe_task t USING(task_id) "
            "WHERE i.sweep_id=%s AND t.state IN ('queued','dispatched','running')", (sweep_id,),
        ).fetchone())["n"]
        total = required(conn.execute(
            "SELECT count(*) AS n FROM observatory.probe_task WHERE state IN ('queued','dispatched','running')"
        ).fetchone())["n"]
        room = min(sweep["window_size"] - outstanding, OUTSTANDING_LIMIT - total)
        pending = conn.execute(
            "SELECT zone,probe_type FROM observatory.sweep_item WHERE sweep_id=%s AND task_id IS NULL "
            "ORDER BY ordinal LIMIT %s", (sweep_id, max(room, 0)),
        ).fetchall()
        for item in pending:
            key = request_key(sweep_id, item["probe_type"], item["zone"])
            task = conn.execute(
                "INSERT INTO observatory.probe_task(task_id,request_key,target,probe_type) VALUES(%s,%s,%s,%s) "
                "ON CONFLICT(request_key) DO NOTHING RETURNING task_id",
                (uuid4(), key, item["zone"], item["probe_type"]),
            ).fetchone() or required(conn.execute(
                "SELECT task_id FROM observatory.probe_task WHERE request_key=%s", (key,)).fetchone())
            conn.execute(
                "UPDATE observatory.sweep_item SET task_id=%s WHERE sweep_id=%s AND zone=%s AND probe_type=%s",
                (task["task_id"], sweep_id, item["zone"], item["probe_type"]),
            )
        if not pending and outstanding == 0:
            conn.execute(
                "UPDATE observatory.sweep SET state='complete',ended_at=now(),updated_at=now() "
                "WHERE sweep_id=%s AND NOT EXISTS (SELECT 1 FROM observatory.sweep_item "
                "WHERE sweep_id=%s AND task_id IS NULL)", (sweep_id, sweep_id),
            )
        return len(pending)


TRANSITIONS: dict[str, tuple[tuple[str, ...], str]] = {
    "pause": (("active",), "paused"),
    "resume": (("paused",), "active"),
    "cancel": (OPEN_SWEEP_STATES, "cancelled"),
}


def set_sweep_state(dsn: str, action: str) -> UUID:
    if action not in TRANSITIONS:
        raise ValueError(f"Unknown sweep action: {action}")
    from_states, to_state = TRANSITIONS[action]
    with connect(dsn) as conn:
        conn.execute("SELECT pg_advisory_xact_lock(%s)", (FEED_LOCK,))
        conn.execute("SELECT pg_advisory_xact_lock(%s)", (SCHEDULE_LOCK,))
        sweep = conn.execute(
            "SELECT sweep_id FROM observatory.sweep WHERE state = ANY(%s) FOR UPDATE", (list(from_states),),
        ).fetchone()
        if sweep is None:
            raise ValueError(f"No sweep is {'/'.join(from_states)}; nothing to {action}")
        conn.execute(
            "UPDATE observatory.sweep SET state=%s,updated_at=now(),"
            "ended_at=CASE WHEN %s='cancelled' THEN now() ELSE ended_at END WHERE sweep_id=%s",
            (to_state, to_state, sweep["sweep_id"]),
        )
        if to_state == "cancelled":
            # Dispatched and running tasks finish normally; only work that has not started is withdrawn.
            conn.execute(
                "UPDATE observatory.probe_task SET state='failed',error='sweep_cancelled',updated_at=now() "
                "WHERE state='queued' AND task_id IN (SELECT task_id FROM observatory.sweep_item WHERE sweep_id=%s)",
                (sweep["sweep_id"],),
            )
        return sweep["sweep_id"]


def latest_sweep_id(conn: psycopg.Connection[Row], sweep_id: UUID | None) -> UUID | None:
    if sweep_id is not None:
        return sweep_id
    row = conn.execute("SELECT sweep_id FROM observatory.sweep ORDER BY created_at DESC LIMIT 1").fetchone()
    return row["sweep_id"] if row else None


def sweep_status(dsn: str, sweep_id: UUID | None = None) -> dict:
    with connect(dsn) as conn:
        chosen = latest_sweep_id(conn, sweep_id)
        if chosen is None:
            raise ValueError("No sweep has been started")
        sweep = conn.execute(
            "SELECT s.sweep_id::text AS sweep_id,s.state,s.list_source,s.trace_allowance,s.window_size,s.created_at,"
            "s.ended_at,s.refresh_attempts,s.next_refresh_at,s.last_error,v.iana_version,v.entry_count "
            "FROM observatory.sweep s LEFT JOIN observatory.tld_list_version v ON v.version_id=s.list_version_id "
            "WHERE s.sweep_id=%s", (chosen,),
        ).fetchone()
        if sweep is None:
            raise ValueError(f"Unknown sweep: {chosen}")
        key = str(chosen)
        progress: dict[str, dict[str, int]] = {}
        for row in conn.execute(
            "SELECT probe_type,item_state,items FROM observatory.sweep_progress WHERE sweep_id=%s", (key,),
        ):
            progress.setdefault(row["probe_type"], {})[row["item_state"]] = row["items"]
        outcomes = {row["outcome"]: row["zones"] for row in conn.execute(
            "SELECT outcome,count(*) AS zones FROM observatory.sweep_zone WHERE sweep_id=%s GROUP BY outcome", (key,))}
        rdap = {row["verdict"]: row["zones"] for row in conn.execute(
            "SELECT coalesce(rdap_verdict,rdap_state) AS verdict,count(*) AS zones FROM observatory.sweep_zone "
            "WHERE sweep_id=%s GROUP BY 1", (key,))}
        budget = required(conn.execute(
            "SELECT coalesce(sum(allowance),0)::bigint AS charged FROM observatory.probe_execution "
            "WHERE reserved_at >= date_trunc('day',now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'"
        ).fetchone())["charged"]
        return {"sweep": sweep, "progress": progress, "outcomes": outcomes, "rdap": rdap, "attempts_charged_today": budget}


def sweep_report(dsn: str, sweep_id: UUID | None = None) -> dict:
    status = sweep_status(dsn, sweep_id)
    with connect(dsn) as conn:
        zones = conn.execute(
            "SELECT zone,outcome,rdap_verdict,registrar_name,registrar_iana_id,nameserver_count,trace_reason "
            "FROM observatory.sweep_zone WHERE sweep_id=%s AND (outcome IN ('zone','not_a_zone_cut') "
            "OR rdap_verdict='found') ORDER BY ordinal", (status["sweep"]["sweep_id"],),
        ).fetchall()
    return {**status, "zones": zones}
