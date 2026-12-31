import logging
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from psycopg.types.json import Jsonb

from global_dns_observatory.probes.dns_trace.referral_cache import configure
from global_dns_observatory.probes.pacing import pacer

from . import discovery_queue, store
from .collector import collect, collect_registration
from .health import SCORER_VERSION, zone_facts

log = logging.getLogger(__name__)

# One queue owner per lane, so lookups run in their own process and never wait behind discovery.
LOCKS = {"discovery": 830015, "lookup": 830016}
LANES = tuple(LOCKS)
SLOTS = int(os.environ.get("EXPLORER_WORKER_SLOTS", "16"))
LOOKUP_SLOTS = int(os.environ.get("EXPLORER_LOOKUP_SLOTS", "4"))
POLL = 5.0
HOUSEKEEPING = 3600.0
MAINTENANCE = 60.0
MANAGED_INTERVAL = float(os.environ.get("GDO_EXPLORER_MANAGED_INTERVAL", "24"))
MANAGED_BATCH = int(os.environ.get("GDO_EXPLORER_MANAGED_BATCH", "50"))
DISCOVERED_INTERVAL = float(os.environ.get("GDO_EXPLORER_DISCOVERED_INTERVAL", "24"))
# Queue window for discovered-zone traces; every due zone is still traced as the window drains.
DISCOVERED_WINDOW = int(os.environ.get("GDO_EXPLORER_DISCOVERED_WINDOW", "200"))


def locked(conn, lanes: tuple[str, ...] = LANES) -> bool:
    """Take every lane's queue lock; a lane already held elsewhere leaves this process waiting."""
    held = []
    for lane_name in lanes:
        row = conn.execute("SELECT pg_try_advisory_lock(%s) AS acquired", (LOCKS[lane_name],)).fetchone()
        if not (row and row["acquired"]):
            for key in held:
                conn.execute("SELECT pg_advisory_unlock(%s)", (key,))
            return False
        held.append(LOCKS[lane_name])
    return True


def housekeep(conn, recover: bool, lanes: tuple[str, ...] = LANES) -> None:
    if recover:
        # Only a lane's lock holder runs its jobs, so anything still running was abandoned by a crashed holder.
        if "discovery" in lanes:
            conn.execute("UPDATE gdo_explorer.job SET state='failed',updated_at=now() "
                         "WHERE state='running' AND kind<>'lookup'")
        if "lookup" in lanes:
            conn.execute("UPDATE gdo_explorer.job SET state='failed',updated_at=now() "
                         "WHERE state='running' AND kind='lookup'")
    if "discovery" in lanes:
        conn.execute("DELETE FROM gdo_explorer.member WHERE run_id IN (SELECT id FROM gdo_explorer.job "
                     "WHERE state IN ('complete','partial') AND updated_at < now()-interval '30 days')")
        conn.execute("UPDATE gdo_explorer.job SET state='expired',payload=NULL WHERE state IN ('complete','partial') "
                     "AND kind<>'lookup' AND updated_at < now()-interval '30 days'")
        conn.execute("DELETE FROM gdo_explorer.job WHERE state IN ('expired','failed') AND kind<>'lookup' "
                     "AND updated_at < now()-interval '60 days'")
    conn.commit()
    if "lookup" not in lanes:
        return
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
                       "RETURNING id,kind,name,requester='lookup-auto' AS lookup_auto").fetchone()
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
        discovered = payload.pop("_discovery", [])
        result = payload["result"]
        if row.get("lookup_auto") and not any(
                record["role"] == "child_ns" and record["zone"] == row["name"] and record["owner"] == row["name"]
                for record in result["records"]):
            conn.execute("UPDATE gdo_explorer.job SET state='failed',updated_at=now() WHERE id=%s", (row["id"],))
            log.info("Lookup-triggered discovery could not verify apex for job %s: %s", row["id"], result["reason"])
            discovery_queue.enqueue(conn, row["id"], discovered)
            return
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
        discovery_queue.enqueue(conn, row["id"], discovered)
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
        managed = row["added"] if row else 0
        conn.commit()
        row = conn.execute("SELECT gdo_explorer.schedule_discovered(make_interval(secs => %s),%s) AS added",
                           (DISCOVERED_INTERVAL * 3600, DISCOVERED_WINDOW)).fetchone()
        return managed + (row["added"] if row else 0)


def trace_settings() -> None:
    """Apply the operator's referral cache lifetime and query rates to this process's traces and lookups."""
    with store.connection() as conn:
        row = conn.execute("SELECT * FROM gdo_explorer.trace_settings").fetchone() or {}
    configure(row.get("referral_cache_seconds", 0))
    for lane in LANES:
        pacer(lane).configure(row.get(f"{lane}_total_qps", 0), row.get(f"{lane}_server_qps", 0))


def maintain(stop: threading.Event, lanes: tuple[str, ...] = LANES) -> None:
    tasks = (trace_settings, backfill, schedule) if "discovery" in lanes else (trace_settings,)
    while True:
        for task in tasks:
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


def serve(stop: threading.Event | None = None, lanes: tuple[str, ...] = LANES) -> None:
    stop = stop or threading.Event()
    with store.connection() as conn:
        conn.autocommit = True
        while not locked(conn, lanes):
            if stop.wait(POLL):
                return
        housekeep(conn, recover=True, lanes=lanes)
        swept = time.monotonic()
        try:
            trace_settings()
        except Exception:
            log.exception("Could not read trace settings; referral caching stays off until the next refresh")
        conn.execute("LISTEN gdo_explorer_job")
        threading.Thread(target=maintain, args=(stop, lanes), name="maintenance", daemon=True).start()
        configured = {"discovery": (claim, SLOTS), "lookup": (claim_lookup, LOOKUP_SLOTS)}
        wakes = [threading.Event() for _ in lanes]
        threads = [threading.Thread(target=lane, args=(*configured[prefix], wake, stop, prefix), name=prefix)
                   for prefix, wake in zip(lanes, wakes)]
        for thread in threads:
            thread.start()
        try:
            while not stop.is_set():
                for _ in conn.notifies(timeout=POLL, stop_after=1):
                    for wake in wakes:
                        wake.set()
                if time.monotonic() - swept > HOUSEKEEPING:
                    housekeep(conn, recover=False, lanes=lanes)
                    swept = time.monotonic()
        finally:
            stop.set()
            for wake in wakes:
                wake.set()
            for thread in threads:
                thread.join()


if __name__ == "__main__":
    import argparse
    logging.basicConfig(level=logging.INFO)
    parser = argparse.ArgumentParser(description="Explorer queue worker")
    parser.add_argument("--backfill", action="store_true", help="score stored runs and exit")
    parser.add_argument("--lane", choices=LANES, action="append",
                        help="run only this lane (repeatable); default: every lane in one process")
    args = parser.parse_args()
    if args.backfill:
        print(f"Scored {backfill(limit=100_000)} zone run(s)")
    else:
        serve(lanes=tuple(dict.fromkeys(args.lane)) if args.lane else LANES)
