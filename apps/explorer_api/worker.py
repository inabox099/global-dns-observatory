import logging
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from psycopg.types.json import Jsonb

from . import store
from .collector import collect, collect_registration
from .health import SCORER_VERSION, zone_facts

log = logging.getLogger(__name__)

LOCK = 830015
SLOTS = int(os.environ.get("EXPLORER_WORKER_SLOTS", "8"))
LOOKUP_SLOTS = int(os.environ.get("EXPLORER_LOOKUP_SLOTS", "4"))
POLL = 5.0
HOUSEKEEPING = 3600.0
MAINTENANCE = 60.0
MANAGED_INTERVAL = float(os.environ.get("GDO_EXPLORER_MANAGED_INTERVAL", "24"))
MANAGED_BATCH = int(os.environ.get("GDO_EXPLORER_MANAGED_BATCH", "50"))


def locked(conn) -> bool:
    row = conn.execute("SELECT pg_try_advisory_lock(%s) AS acquired", (LOCK,)).fetchone()
    return bool(row and row["acquired"])


def housekeep(conn, recover: bool) -> None:
    if recover:
        # Only the lock holder runs jobs, so anything still running was abandoned by a crashed holder.
        conn.execute("UPDATE gdo_explorer.job SET state='failed',updated_at=now() WHERE state='running'")
    conn.execute("DELETE FROM gdo_explorer.member WHERE run_id IN (SELECT id FROM gdo_explorer.job "
                 "WHERE state IN ('complete','partial') AND updated_at < now()-interval '30 days')")
    conn.execute("UPDATE gdo_explorer.job SET state='expired',payload=NULL WHERE state IN ('complete','partial') "
                 "AND kind<>'lookup' AND updated_at < now()-interval '30 days'")
    conn.execute("DELETE FROM gdo_explorer.job WHERE state IN ('expired','failed') AND kind<>'lookup' "
                 "AND updated_at < now()-interval '60 days'")
    conn.commit()
    expired = conn.execute("SELECT id FROM gdo_explorer.job WHERE kind='lookup' AND state IN "
                           "('complete','partial','failed') AND updated_at < now()-interval '30 days'").fetchall()
    conn.commit()
    for row in expired:
        # One transaction per lookup: a large result cascades to many rows.
        with conn.transaction():
            conn.execute("SET LOCAL statement_timeout='10min'")
            conn.execute("DELETE FROM gdo_explorer.job WHERE id=%s", (row["id"],))


def claim(conn):
    row = conn.execute("UPDATE gdo_explorer.job SET state='running',updated_at=now() WHERE id="
                       "(SELECT id FROM gdo_explorer.job WHERE state='queued' AND kind<>'lookup' "
                       "ORDER BY priority DESC,created_at FOR UPDATE SKIP LOCKED LIMIT 1) "
                       "RETURNING id,kind,name").fetchone()
    conn.commit()
    return row


def claim_lookup(conn):
    row = conn.execute("UPDATE gdo_explorer.job SET state='running',updated_at=now() WHERE id="
                       "(SELECT id FROM gdo_explorer.job WHERE state='queued' AND kind='lookup' "
                       "ORDER BY created_at FOR UPDATE SKIP LOCKED LIMIT 1) "
                       "RETURNING id,kind,name,payload").fetchone()
    conn.commit()
    return row


def process_lookup(row) -> None:
    from .lookup import execute
    try:
        execute(row["id"], row["payload"]["request"], store.connection)
    except Exception:
        log.exception("Lookup failed for job %s", row["id"])
        with store.connection() as conn:
            conn.execute("UPDATE gdo_explorer.job SET state='failed',updated_at=now(),"
                         "payload=jsonb_set(payload,'{summary}','{\"reason\":\"failed\"}') WHERE id=%s", (row["id"],))


def process(row) -> None:
    if row["kind"] == "lookup":
        process_lookup(row)
        return
    with store.connection() as conn:
        try:
            payload = (collect_registration(row["name"]) if row["kind"] == "rdap"
                       else collect(row["kind"], row["name"]))
        except Exception:
            # One bad observation must not strand a queue item or expose a traceback over the public API.
            log.exception("Discovery failed for job %s", row["id"])
            conn.execute("UPDATE gdo_explorer.job SET state='failed',updated_at=now() WHERE id=%s", (row["id"],))
            return
        result = payload["result"]
        if row["kind"] != "rdap":
            members = {(row["kind"], row["name"])}
            for record in result["records"]:
                members.add(("zone", record["zone"]))
                if record["role"] in ("parent_ns", "child_ns"):
                    members.add(("nameserver", record["value"]))
            with conn.cursor() as cur:
                cur.executemany("INSERT INTO gdo_explorer.member(kind,name,run_id) VALUES (%s,%s,%s)",
                                [(k, n, row["id"]) for k, n in sorted(members)])
        conn.execute("UPDATE gdo_explorer.job SET state=%s,payload=%s,updated_at=now() WHERE id=%s",
                     (result["completeness"], Jsonb(payload), row["id"]))
    if row["kind"] == "zone":
        try:
            score(row["id"], row["name"])
        except Exception:
            # The observation is already published; a missing score is filled in by the next backfill.
            log.exception("Scoring failed for job %s", row["id"])


def score(run_id, name: str) -> bool:
    """Cache the zone health score and table facts of one stored zone run."""
    from .main import detail
    data = detail("zone", name, run_id)
    health = data.get("health")
    if not health:
        return False
    summary = dict(health["score"], headline=health["headline"], severity=health["severity"], bogus=health["bogus"])
    with store.connection() as conn:
        conn.execute(
            "INSERT INTO gdo_explorer.run_health(run_id,zone,observed_at,state,scorer_version,score,grade,level,"
            "summary,facts) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT (run_id) DO UPDATE SET "
            "observed_at=excluded.observed_at,state=excluded.state,scorer_version=excluded.scorer_version,"
            "score=excluded.score,grade=excluded.grade,level=excluded.level,summary=excluded.summary,"
            "facts=excluded.facts,computed_at=now()",
            (run_id, name, data["snapshot"]["observed_at"], data["snapshot"]["completeness"], SCORER_VERSION,
             summary["score"], summary["grade"], summary["level"], Jsonb(summary), Jsonb(zone_facts(data))))
    return True


def backfill(limit: int = 200) -> int:
    """Score stored zone runs that have no score from the current scorer version."""
    with store.connection() as conn:
        rows = conn.execute(
            "SELECT j.id,j.name FROM gdo_explorer.jobs j WHERE j.kind='zone' AND j.state IN ('complete','partial') "
            "AND NOT EXISTS (SELECT FROM gdo_explorer.run_health h WHERE h.run_id=j.id AND h.scorer_version=%s) "
            "ORDER BY j.updated_at DESC LIMIT %s", (SCORER_VERSION, limit)).fetchall()
    done = 0
    for row in rows:
        try:
            done += score(row["id"], row["name"])
        except Exception:
            log.exception("Backfill scoring failed for run %s", row["id"])
    return done


def schedule() -> int:
    with store.connection() as conn:
        row = conn.execute("SELECT gdo_explorer.schedule_managed(make_interval(secs => %s),%s) AS added",
                           (MANAGED_INTERVAL * 3600, MANAGED_BATCH)).fetchone()
        return row["added"] if row else 0


def maintain(stop: threading.Event) -> None:
    while True:
        for task in (backfill, schedule):
            try:
                task()
            except Exception:
                log.exception("Explorer maintenance task %s failed", task.__name__)
        if stop.wait(MAINTENANCE):
            return


def work_one() -> bool:
    # The session lock makes one process the queue owner; a crash releases it for the next owner.
    with store.connection() as conn:
        if not locked(conn):
            return False
        housekeep(conn, recover=True)
        row = claim(conn) or claim_lookup(conn)
        if not row:
            return False
        process(row)
        return True


def run(row, slots: threading.BoundedSemaphore) -> None:
    try:
        process(row)
    except Exception:
        log.exception("Publishing failed for job %s", row["id"])
        try:
            with store.connection() as conn:
                conn.execute("UPDATE gdo_explorer.job SET state='failed',updated_at=now() WHERE id=%s", (row["id"],))
        except Exception:
            log.exception("Could not retire job %s", row["id"])
    finally:
        slots.release()


def lane(claimer, slots_count: int, wake: threading.Event, stop: threading.Event, prefix: str) -> None:
    """Claim and run one kind of job; discovery and lookups have separate slots so neither starves the other."""
    slots = threading.BoundedSemaphore(slots_count)
    with store.connection() as conn, ThreadPoolExecutor(slots_count, thread_name_prefix=prefix) as pool:
        conn.autocommit = True
        while not stop.is_set():
            slots.acquire()
            while True:
                wake.clear()
                try:
                    row = claimer(conn)
                except Exception:
                    log.exception("Claim failed in the %s lane", prefix)
                    row = None
                if row is not None or stop.is_set():
                    break
                wake.wait(POLL)
            if row is None:
                slots.release()
                return
            pool.submit(run, row, slots)


def serve(stop: threading.Event | None = None) -> None:
    stop = stop or threading.Event()
    with store.connection() as conn:
        conn.autocommit = True
        while not locked(conn):
            if stop.wait(POLL):
                return
        housekeep(conn, recover=True)
        swept = time.monotonic()
        conn.execute("LISTEN gdo_explorer_job")
        threading.Thread(target=maintain, args=(stop,), name="maintenance", daemon=True).start()
        wakes = [threading.Event(), threading.Event()]
        lanes = [threading.Thread(target=lane, args=(claimer, slots, wake, stop, prefix), name=prefix)
                 for (claimer, slots, prefix), wake in zip(
                     ((claim, SLOTS, "discovery"), (claim_lookup, LOOKUP_SLOTS, "lookup")), wakes)]
        for thread in lanes:
            thread.start()
        try:
            while not stop.is_set():
                for _ in conn.notifies(timeout=POLL, stop_after=1):
                    for wake in wakes:
                        wake.set()
                if time.monotonic() - swept > HOUSEKEEPING:
                    housekeep(conn, recover=False)
                    swept = time.monotonic()
        finally:
            stop.set()
            for wake in wakes:
                wake.set()
            for thread in lanes:
                thread.join()


if __name__ == "__main__":
    import sys
    logging.basicConfig(level=logging.INFO)
    if sys.argv[1:] == ["--backfill"]:
        print(f"Scored {backfill(limit=100_000)} zone run(s)")
    else:
        serve()
