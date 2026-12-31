import base64
import hashlib
import ipaddress
import json
import re
from collections import defaultdict
from collections.abc import Callable
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import dns.flags
import dns.message
import dns.rcode
import dns.rdatatype
import psycopg
from psycopg import sql
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from global_dns_observatory.contracts.models import (
    Attempt, DNSContentResult, Event, Inventory, ProbeResult, RateLimitResult, RDAPResult, Record, RecursionResult,
    Task, TraceResult,
    TransferResult, canonical, now,
)
from global_dns_observatory.contracts.policy import PolicyScope, ProbeType
from global_dns_observatory.discovery.response_apex import attempt_observations
from global_dns_observatory.probes.policy_config import check_endpoint
from global_dns_observatory.probes.recursion_evidence import check_out_of_zone
from global_dns_observatory.probes.registry import MAX_PROTOCOL_ENDPOINTS
from global_dns_observatory.sweep.targets import is_allowed_target


Row = dict[str, Any]

DEFAULT_ALLOWANCE = 128
RDAP_ALLOWANCE = 12
RATE_LIMIT_ALLOWANCE = 4096
# A running trace is expired only when its worker restarts or stops heartbeating for this long.
WORKER_LOST_SECONDS = 60


def reservation(probe_type: str, trace_allowance: int | None = None) -> int | None:
    """Attempts reserved when a task is dispatched; None means uncapped (DNS traces by default).

    Reservations are provisional: `finish_result` lowers them to the attempts actually used.
    """
    if probe_type == "ns_rate_limit":
        return RATE_LIMIT_ALLOWANCE
    if probe_type == "rdap_enrich":
        return RDAP_ALLOWANCE
    if probe_type == "dns_trace":
        return trace_allowance
    return DEFAULT_ALLOWANCE


def attempts_used(result: ProbeResult) -> int | None:
    """Attempts proven by a reconciled result, or None when the result cannot prove a count."""
    if isinstance(result, RateLimitResult):
        if result.verdict == "not_run":
            return 0
        sends = (result.evidence or {}).get("sends")
        return len(sends) if isinstance(sends, list) else None
    return result.attempt_count


def connect(dsn: str) -> psycopg.Connection[Row]:
    return psycopg.Connection[Row].connect(dsn, row_factory=dict_row)


def required(row: Row | None) -> Row:
    if row is None:
        raise RuntimeError("Required database row is missing")
    return row


def migrate(dsn: str, directory: Path) -> None:
    with connect(dsn) as conn:
        conn.execute("SELECT pg_advisory_xact_lock(830001)")
        conn.execute("CREATE TABLE IF NOT EXISTS public.gdo_migrations (name text PRIMARY KEY, digest text NOT NULL)")
        for path in sorted(directory.glob("*.sql")):
            text = path.read_text()
            digest = hashlib.sha256(text.encode()).hexdigest()
            found = conn.execute("SELECT digest FROM public.gdo_migrations WHERE name=%s", (path.name,)).fetchone()
            if found:
                if found["digest"] != digest:
                    raise ValueError(f"Applied migration changed: {path.name}")
                continue
            exists = required(conn.execute("SELECT to_regclass('observatory.inventory_source') AS name").fetchone())["name"]
            if path.name.startswith("0001") and exists:
                # Compare the baseline's actual column/constraint definitions, not just table names.
                conn.execute("SAVEPOINT baseline")
                conn.execute("SET LOCAL search_path=pg_catalog,public")
                baseline = re.sub(r"(?m)^(BEGIN|COMMIT);", "", text).replace("observatory.", "gdo_expected.")
                baseline = baseline.replace("SCHEMA IF NOT EXISTS observatory", "SCHEMA IF NOT EXISTS gdo_expected")
                baseline = baseline.replace("ON SCHEMA observatory", "ON SCHEMA gdo_expected")
                conn.execute(baseline.encode())
                def shape(schema: str) -> list:
                    columns = conn.execute(
                        "SELECT table_name,column_name,udt_name,is_nullable,column_default "
                        "FROM information_schema.columns WHERE table_schema=%s ORDER BY table_name,ordinal_position",
                        (schema,),
                    ).fetchall()
                    constraints = conn.execute(
                        "SELECT c.relname, pg_get_constraintdef(k.oid) AS definition FROM pg_constraint k "
                        "JOIN pg_class c ON c.oid=k.conrelid JOIN pg_namespace n ON n.oid=c.relnamespace "
                        "WHERE n.nspname=%s ORDER BY c.relname,pg_get_constraintdef(k.oid)", (schema,),
                    ).fetchall()
                    return json.loads(json.dumps([columns, constraints]).replace(schema + ".", "SCHEMA."))
                if shape("observatory") != shape("gdo_expected"):
                    raise ValueError("Existing database does not match migration 0001; refusing adoption")
                conn.execute("ROLLBACK TO SAVEPOINT baseline")
            else:
                conn.execute(re.sub(r"(?m)^(BEGIN|COMMIT);", "", text).encode())
            conn.execute("INSERT INTO public.gdo_migrations VALUES (%s,%s)", (path.name, digest))


def apply_inventory(dsn: str, data: dict, primary_target: str) -> UUID:
    inventory = Inventory.model_validate(data)
    data = inventory.model_dump(mode="json")
    entries = data["entries"]
    names: set[str] = set()
    normalized = []
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) - {"zone", "expected_ns", "tags", "discovery", "refresh_profile"}:
            raise ValueError("Invalid inventory entry")
        name = canonical(entry["zone"])
        if not is_allowed_target(name, primary_target) or name in names:
            raise ValueError(f"Duplicate or disallowed target: {name}")
        names.add(name)
        normalized.append({**entry, "zone": name})
    digest = hashlib.sha256(json.dumps({**data, "entries": normalized}, sort_keys=True).encode()).hexdigest()
    with connect(dsn) as conn:
        return register_entries(conn, data["source"], "manual", normalized, digest, "cli")


def register_entries(
    conn: psycopg.Connection[Row], reference: str, kind: str, normalized: list[dict], digest: str, actor: str,
) -> UUID:
    """Make `normalized` the complete active entry set of one inventory source, idempotently by digest."""
    conn.execute("SELECT pg_advisory_xact_lock(830002)")
    source = required(conn.execute(
        "INSERT INTO observatory.inventory_source(source_id,kind,reference) VALUES(%s,%s,%s) "
        "ON CONFLICT(reference) DO UPDATE SET enabled=true RETURNING source_id",
        (uuid4(), kind, reference),
    ).fetchone())["source_id"]
    head = conn.execute("SELECT * FROM observatory.source_head WHERE source_id=%s", (source,)).fetchone()
    if head and head["digest"] == digest:
        return head["revision_id"]
    revision = uuid4()
    conn.execute(
        "INSERT INTO observatory.source_revision(revision_id,source_id,digest,actor,normalized_entries) "
        "VALUES(%s,%s,%s,%s,%s)", (revision, source, digest, actor, Jsonb(normalized)),
    )
    conn.execute("UPDATE observatory.manual_entry SET withdrawn_revision_id=%s WHERE source_id=%s", (revision, source))
    for entry in normalized:
        name_id = get_name(conn, entry["zone"])
        conn.execute(
            "INSERT INTO observatory.zone_candidate(candidate_id,name_id) VALUES(%s,%s) ON CONFLICT(name_id) DO NOTHING",
            (uuid4(), name_id),
        )
        conn.execute(
            "INSERT INTO observatory.manual_entry(source_id,name_id,added_revision_id,expected_ns,tags,discovery_overrides) "
            "VALUES(%s,%s,%s,%s,%s,%s) ON CONFLICT(source_id,name_id) DO UPDATE SET "
            "added_revision_id=excluded.added_revision_id,withdrawn_revision_id=NULL,expected_ns=excluded.expected_ns,"
            "tags=excluded.tags,discovery_overrides=excluded.discovery_overrides",
            (source, name_id, revision, Jsonb(entry["expected_ns"]) if entry.get("expected_ns") is not None else None,
             Jsonb(entry.get("tags", [])), Jsonb({"follow_references": False})),
        )
    conn.execute(
        "INSERT INTO observatory.source_head VALUES(%s,%s,%s) ON CONFLICT(source_id) DO UPDATE "
        "SET revision_id=excluded.revision_id,digest=excluded.digest", (source, revision, digest),
    )
    conn.execute(
        "UPDATE observatory.zone z SET tracking_state='unsupported',unsupported_since=coalesce(unsupported_since,now()) "
        "WHERE inventory_role='manual' AND NOT EXISTS (SELECT 1 FROM observatory.manual_entry m "
        "WHERE m.name_id=z.name_id AND m.withdrawn_revision_id IS NULL)"
    )
    conn.execute(
        "UPDATE observatory.zone z SET tracking_state='tracked',unsupported_since=NULL "
        "WHERE inventory_role='manual' AND EXISTS (SELECT 1 FROM observatory.manual_entry m "
        "WHERE m.name_id=z.name_id AND m.withdrawn_revision_id IS NULL)"
    )
    # A withdrawn source may still have another active claim on the same name.
    # Only a final withdrawal clears membership, bindings and inherited timers.
    conn.execute(
        "DELETE FROM gdo_admin.member g WHERE NOT EXISTS (SELECT 1 FROM observatory.manual_entry m "
        "WHERE m.name_id=g.name_id AND m.withdrawn_revision_id IS NULL)"
    )
    return revision


def get_name(conn: psycopg.Connection[Row], name: str) -> UUID:
    return required(conn.execute(
        "INSERT INTO observatory.dns_name(name_id,canonical_name) VALUES(%s,%s) "
        "ON CONFLICT(canonical_name) DO UPDATE SET canonical_name=excluded.canonical_name RETURNING name_id",
        (uuid4(), canonical(name)),
    ).fetchone())["name_id"]


def task_scope(row: Row) -> PolicyScope | None:
    if row["probe_type"] in {"dns_trace", "rdap_enrich"}:
        return None
    return PolicyScope.model_validate({
        "probe_type": row["probe_type"], "endpoint": row["endpoint"],
        "parameters": row.get("probe_options") or {},
    })


def submit(
    dsn: str,
    target: str,
    key: str,
    *,
    policy_scope: PolicyScope | None = None,
    probe_type: ProbeType = "dns_trace",
) -> UUID:
    with connect(dsn) as conn:
        return submit_in_transaction(conn, target, key, probe_type, policy_scope)


def submit_in_transaction(conn: psycopg.Connection[Row], target: str, key: str, probe_type: ProbeType,
                          policy_scope: PolicyScope | None, *, recurring: bool = False) -> UUID:
    conn.execute("SELECT pg_advisory_xact_lock(830004)")
    if not key or len(key) > 255:
        raise ValueError("Request key must contain 1 to 255 characters")
    if not conn.execute(
        "SELECT 1 FROM observatory.manual_entry m JOIN observatory.dns_name n USING(name_id) "
        "WHERE n.canonical_name=%s AND m.withdrawn_revision_id IS NULL", (target,),
    ).fetchone():
        raise ValueError("Apply the manual inventory before submitting a run")
    existing = conn.execute(
        "SELECT task_id,target,probe_type,endpoint,probe_options,recurring FROM observatory.probe_task WHERE request_key=%s",
        (key,),
    ).fetchone()
    kind = policy_scope.probe_type if policy_scope else probe_type
    if existing:
        if (existing["target"], existing["probe_type"], task_scope(existing), existing["recurring"]) != (
            target, kind, policy_scope, recurring,
        ):
            raise ValueError("Idempotency key already belongs to another target or probe scope")
        return existing["task_id"]
    task_id = uuid4()
    conn.execute(
        "INSERT INTO observatory.probe_task(task_id,request_key,target,probe_type,endpoint,probe_options,recurring) "
        "VALUES(%s,%s,%s,%s,%s,%s,%s)",
        (task_id, key, target, kind, policy_scope.endpoint if policy_scope else None,
         Jsonb(policy_scope.parameters if policy_scope else {}), recurring),
    )
    return task_id


def published_endpoints(conn: psycopg.Connection[Row], target: str) -> list[Row]:
    """Public addresses of the target's own NS hosts (glue or resolved) from the latest trace evidence."""
    rows = conn.execute(
        "SELECT a.value AS endpoint,array_agg(DISTINCT a.owner ORDER BY a.owner) AS hosts "
        "FROM observatory.ns_glue_current a WHERE a.target=%(t)s AND a.role IN ('glue','resolved') "
        "AND a.rrtype IN ('A','AAAA') AND a.owner IN (SELECT value FROM observatory.ns_glue_current "
        "WHERE target=%(t)s AND zone=%(t)s AND role IN ('parent_ns','child_ns')) GROUP BY a.value",
        {"t": target},
    ).fetchall()
    found: dict[str, list[str]] = {}
    for row in rows:
        try:
            endpoint = PolicyScope(probe_type="zone_transfer", endpoint=row["endpoint"]).endpoint
            check_endpoint(endpoint)
        except ValueError:
            continue
        found[endpoint] = sorted(set(found.get(endpoint, [])) | set(row["hosts"]))
    ordered = sorted(found.items(), key=lambda item: (ipaddress.ip_address(item[0]).version, ipaddress.ip_address(item[0])))
    return [{"endpoint": ip, "hosts": hosts} for ip, hosts in ordered[:MAX_PROTOCOL_ENDPOINTS]]


def status(dsn: str, task_id: UUID) -> dict:
    with connect(dsn) as conn:
        row = conn.execute("SELECT * FROM observatory.run_status WHERE run_id=%s", (str(task_id),)).fetchone()
        if not row:
            raise ValueError(f"Unknown run: {task_id}")
        return row


def heartbeat(dsn: str, startup: UUID, sent_at: datetime, execution_id: UUID | None = None) -> None:
    if sent_at.tzinfo is None or not -5 <= (now() - sent_at).total_seconds() <= 15:
        raise ValueError("Stale or invalid worker heartbeat")
    with connect(dsn) as conn:
        conn.execute(
            "INSERT INTO observatory.worker_state(startup_id,heartbeat_at) VALUES(%s,%s) ON CONFLICT(startup_id) "
            "DO UPDATE SET heartbeat_at=excluded.heartbeat_at "
            "WHERE observatory.worker_state.heartbeat_at<=excluded.heartbeat_at", (startup, sent_at),
        )
        conn.execute("DELETE FROM observatory.worker_state WHERE heartbeat_at<now()-interval '1 day'")
        if execution_id is not None:
            # Workers share one task queue, so the execution belongs to whichever worker started it.
            row = conn.execute(
                "UPDATE observatory.probe_execution SET state='running',worker_startup=%s WHERE execution_id=%s "
                "AND state='dispatched' AND expires_at>now() RETURNING task_id",
                (startup, execution_id),
            ).fetchone()
            if row:
                conn.execute("UPDATE observatory.probe_task SET state='running',updated_at=now() "
                             "WHERE task_id=%s AND execution_id=%s", (row["task_id"], execution_id))


def schedule(dsn: str, concurrency: int = 1) -> None:
    """Expire overdue executions, then grant queued tasks until each live worker has `concurrency` executions."""
    with connect(dsn) as conn:
        conn.execute("SELECT pg_advisory_xact_lock(830003)")
        workers = [row["startup_id"] for row in conn.execute(
            "SELECT startup_id FROM observatory.worker_state WHERE heartbeat_at>now()-interval '15 seconds'").fetchall()]
        # Grants expire if not started in time. A running trace has no deadline and expires only when
        # its worker is gone; other running probes keep their grant deadline.
        expired = conn.execute(
            "UPDATE observatory.probe_execution e SET state='expired' FROM observatory.probe_task t "
            "WHERE t.task_id=e.task_id AND e.state IN ('dispatched','running') AND CASE "
            "WHEN e.state='running' AND t.probe_type='dns_trace' THEN NOT EXISTS ("
            "SELECT 1 FROM observatory.worker_state w WHERE w.startup_id=e.worker_startup "
            "AND w.heartbeat_at>now()-make_interval(secs => %s)) "
            "ELSE e.expires_at<now() END RETURNING e.task_id", (WORKER_LOST_SECONDS,),
        ).fetchall()
        for item in expired:
            conn.execute(
                "UPDATE observatory.probe_task SET state=CASE WHEN dispatch_count<2 THEN 'queued' ELSE 'expired' END,"
                "error='execution_deadline',updated_at=now() WHERE task_id=%s AND state IN ('dispatched','running')", (item["task_id"],),
            )
        if not workers:
            return
        live = required(conn.execute(
            "SELECT count(*) AS n FROM observatory.probe_task WHERE state IN ('dispatched','running')"
        ).fetchone())["n"]
        capacity = concurrency * len(workers)
        if live >= capacity:
            return
        load = dict.fromkeys(workers, 0)
        for row in conn.execute("SELECT worker_startup,count(*) AS n FROM observatory.probe_execution "
                                "WHERE state IN ('dispatched','running') AND worker_startup=ANY(%s) "
                                "GROUP BY worker_startup", (workers,)).fetchall():
            load[row["worker_startup"]] = row["n"]
        tasks = conn.execute(
            "SELECT t.*,s.trace_allowance FROM observatory.probe_task t "
            "LEFT JOIN observatory.sweep_item i ON i.task_id=t.task_id "
            "LEFT JOIN observatory.sweep s ON s.sweep_id=i.sweep_id "
            "WHERE t.state='queued' AND (s.sweep_id IS NULL OR s.state='active') "
            "ORDER BY (s.sweep_id IS NOT NULL OR t.recurring),t.created_at LIMIT %s FOR UPDATE OF t",
            (capacity - live,),
        ).fetchall()
        current = now()
        settings = required(conn.execute(
            "SELECT referral_cache_seconds,core_total_qps,core_server_qps FROM gdo_admin.settings").fetchone())
        cache_seconds = settings["referral_cache_seconds"]
        # Core query rates are shared by all live workers; each grant carries its worker's share.
        rate_total, rate_server = (settings[k] / len(workers) for k in ("core_total_qps", "core_server_qps"))
        for task in tasks:
            # Addressed to the least-loaded worker for accounting; any live worker consuming the queue may run it.
            worker = min(load, key=lambda startup: load[startup])
            load[worker] += 1
            grant = Task(
                task_id=task["task_id"], execution_id=uuid4(), worker_startup=worker,
                target=task["target"],
                expires_at=current + timedelta(seconds=300 if task["probe_type"] == "ns_rate_limit" else 120),
                probe_type=task["probe_type"], policy_scope=task_scope(task),
                max_attempts=reservation(task["probe_type"], task["trace_allowance"]),
                referral_cache_seconds=cache_seconds if task["probe_type"] == "dns_trace" else None,
                query_rate_total=rate_total, query_rate_server=rate_server,
            )
            conn.execute(
                "INSERT INTO observatory.probe_execution(execution_id,task_id,worker_startup,expires_at,allowance) "
                "VALUES(%s,%s,%s,%s,%s)", (grant.execution_id, grant.task_id, grant.worker_startup, grant.expires_at, grant.max_attempts),
            )
            conn.execute("INSERT INTO observatory.dispatch_outbox VALUES(%s,%s,NULL)", (grant.execution_id, Jsonb(grant.model_dump(mode="json", exclude_none=True))))
            conn.execute(
                "UPDATE observatory.probe_task SET state='dispatched',execution_id=%s,dispatch_count=dispatch_count+1,"
                "error=NULL,updated_at=now() WHERE task_id=%s", (grant.execution_id, grant.task_id),
            )


def ingest(dsn: str, event: Event) -> None:
    with connect(dsn) as conn:
        ingest_event(conn, event)


def ingest_event(conn: psycopg.Connection[Row], event: Event) -> None:
    """Store one result-bus event in the caller's transaction; completes the execution once its manifest is whole."""
    execution = conn.execute(
        "SELECT * FROM observatory.probe_execution WHERE execution_id=%s FOR UPDATE", (event.execution_id,),
    ).fetchone()
    if not execution or execution["task_id"] != event.task_id:
        raise ValueError("Unknown or mismatched task/execution")
    task = required(conn.execute("SELECT * FROM observatory.probe_task WHERE task_id=%s FOR UPDATE", (event.task_id,)).fetchone())
    if task["target"] != event.target or task_scope(task) != event.policy_scope:
        raise ValueError("Event scope does not match dispatched task")
    if event.result is not None and (
        (isinstance(event.result, TraceResult) and task["probe_type"] != "dns_trace")
        or (not isinstance(event.result, TraceResult) and event.result.probe_type != task["probe_type"])
    ):
        raise ValueError("Event result type does not match dispatched task")
    if event.policy_scope and event.attempt and event.attempt.port != 53:
        raise ValueError("Policy attempt port does not match dispatched scope")
    if not conn.execute("SELECT 1 FROM observatory.probe_site WHERE site_id=%s", (event.site_id,)).fetchone():
        raise ValueError("Unknown observation site")
    old = conn.execute("SELECT digest FROM observatory.received_event WHERE event_id=%s", (event.event_id,)).fetchone()
    if old:
        if old["digest"] != event.digest():
            raise ValueError("Conflicting content for existing event ID")
        return
    if execution["state"] == "finished":
        raise ValueError("New evidence after a completed manifest")
    conn.execute(
        "INSERT INTO observatory.received_event(event_id,execution_id,digest,kind,payload) VALUES(%s,%s,%s,%s,%s)",
        (event.event_id, event.execution_id, event.digest(), event.kind, Jsonb(event.model_dump(mode="json"))),
    )
    conn.execute("INSERT INTO observatory.history_outbox(event_id) VALUES(%s)", (event.event_id,))
    # Payloads are loaded only once the manifest and all its members are stored.
    index = conn.execute("SELECT event_id,kind,digest FROM observatory.received_event WHERE execution_id=%s",
                         (event.execution_id,)).fetchall()
    finished = [r for r in index if r["kind"] == "finished"]
    if not finished or execution["state"] == "finished":
        return
    if len(finished) != 1:
        raise ValueError("Multiple terminal manifests for execution")
    if str(finished[0]["event_id"]) == str(event.event_id):
        manifest = event.manifest
    else:
        manifest = Event.model_validate(required(conn.execute(
            "SELECT payload FROM observatory.received_event WHERE event_id=%s", (finished[0]["event_id"],),
        ).fetchone())["payload"]).manifest
    assert manifest is not None
    digests = {str(r["event_id"]): r["digest"] for r in index}
    if any(key not in digests for key in manifest.members):
        return
    if any(digests[key] != value for key, value in manifest.members.items()):
        raise ValueError("Manifest digest mismatch")
    rows = conn.execute("SELECT * FROM observatory.received_event WHERE execution_id=%s", (event.execution_id,)).fetchall()
    by_id = {str(r["event_id"]): r for r in rows}
    result_row = by_id.get(str(manifest.result_event_id))
    if not result_row or str(manifest.result_event_id) not in manifest.members:
        raise ValueError("Manifest result missing from declared membership")
    result = Event.model_validate(result_row["payload"]).result
    if result is None or result.target != event.target or sum(r["kind"] == "result" for r in rows) != 1:
        raise ValueError("Invalid probe result")
    attempts = [r for r in rows if r["kind"] == "attempt"]
    if (not isinstance(result, RDAPResult) and result.attempt_count != len(attempts)) or (
            execution["allowance"] is not None and result.attempt_count > execution["allowance"]):
        raise ValueError("Manifest attempt count/allowance mismatch")
    if set(manifest.members) != {str(r["event_id"]) for r in rows if r["kind"] != "finished"}:
        raise ValueError("Manifest has undeclared evidence")
    measurements = {}
    for row in attempts:
        attempt = Event.model_validate(row["payload"]).attempt
        assert attempt is not None
        if attempt.measurement_id in measurements:
            raise ValueError("Duplicate measurement ID in execution")
        measurements[attempt.measurement_id] = attempt
    if not isinstance(result, TraceResult):
        validate_policy_result(result, measurements)
        queue_response_observations(conn, measurements)
        finish_result(conn, task, event, result)
        return
    for record in result.records:
        attempt = measurements.get(record.measurement_id)
        if (not attempt or attempt.outcome != "response" or attempt.endpoint != record.endpoint
                or attempt.finished_at != record.observed_at):
            raise ValueError("Record does not reference its responding measurement")
        if record.role in {"child_ns", "soa", "resolved"} and not (attempt.flags or 0) & 1024:
            raise ValueError("Authoritative evidence requires the AA flag")
    if result.finished_at < result.started_at:
        raise ValueError("Result finished before it started")
    for key in result.scope_complete:
        scope = json.loads(key)
        if not isinstance(scope, list) or len(scope) != 4:
            raise ValueError("Invalid complete evidence scope")
        role, zone, parent, endpoint = scope
        if role not in {"parent_ns", "child_ns", "glue", "resolved", "soa"}:
            raise ValueError("Invalid scope role")
        if (not isinstance(zone, str) or canonical(zone) != zone or
                (parent is not None and (not isinstance(parent, str) or canonical(parent) != parent))):
            raise ValueError("Noncanonical scope names")
        if role == "resolved" and parent is None:
            raise ValueError("Resolved scope requires its answering zone")
        if not any(a.endpoint == endpoint and a.outcome == "response" for a in measurements.values()):
            raise ValueError("Complete scope has no responding measurement")
        supported = any(r.scope() == key for r in result.records)
        empty_glue = role == "glue" and any(
            r.role == "parent_ns" and r.zone == zone and r.parent_zone == parent and r.endpoint == endpoint
            for r in result.records
        )
        # A conclusive NODATA/NXDOMAIN address answer is complete evidence that the host has no such address.
        empty_resolved = role == "resolved" and any(
            a.endpoint == endpoint and a.outcome == "response" and a.qname == zone and a.qtype in {"A", "AAAA"}
            and (a.flags or 0) & 1024 and a.rcode in {0, 3}
            for a in measurements.values()
        )
        if not supported and not empty_glue and not empty_resolved:
            raise ValueError("Complete scope has no supporting record set or referral")
    ns_hosts = {r.value for r in result.records if r.rrtype == "NS"}
    resolved_hosts = {r.owner for r in result.records if r.role == "resolved"}
    for host, outcome in result.address_outcomes.items():
        if host not in ns_hosts:
            raise ValueError("Address outcome for a host that is not an observed nameserver")
        if (outcome == "resolved") != (host in resolved_hosts):
            raise ValueError("Address outcome contradicts resolved records")
    store_graph(conn, event, result, measurements)
    if task["execution_id"] == event.execution_id:
        reconcile(conn, event, result)
    queue_response_observations(conn, measurements)
    finish_result(conn, task, event, result)


def queue_response_observations(conn: psycopg.Connection[Row], measurements: dict[UUID, Attempt]) -> None:
    """Queue the validated responses of a finished execution that evidence a zone apex."""
    rows = [(f"core:{attempt.measurement_id}", attempt.finished_at, Jsonb(observation))
            for attempt, observation in attempt_observations(measurements.values())]
    if rows:
        with conn.cursor() as cur:
            cur.executemany(
                "INSERT INTO observatory.response_observation(source_key,source_mode,observed_at,observation) "
                "VALUES(%s,'core',%s,%s) ON CONFLICT (source_key) DO NOTHING", rows,
            )


def validate_policy_result(
    result: TransferResult | RecursionResult | RateLimitResult | DNSContentResult | RDAPResult,
    measurements: dict[UUID, Attempt],
) -> None:
    if isinstance(result, RDAPResult):
        if measurements or result.attempt_count != len(result.observations):
            raise ValueError("RDAP observations are embedded in the result")
        if (result.completeness == "complete") != (result.verdict in {"found", "not_found"}):
            raise ValueError("RDAP completeness contradicts the verdict")
        return
    if isinstance(result, RateLimitResult):
        if measurements:
            raise ValueError("Rate-limit evidence is embedded in the result; attempt events are not used")
        if result.verdict == "not_run":
            if result.completeness != "partial":
                raise ValueError("Unexecuted rate-limit result must be partial")
            return
        if result.completeness != ("complete" if result.verdict != "inconclusive" else "partial"):
            raise ValueError("Rate-limit completeness contradicts the verdict")
        evidence = result.evidence
        if evidence is not None and len(evidence.get("sends", [])) > 4096:
            raise ValueError("Rate-limit sends exceed the experiment budget")
        return  # model validation already re-evaluated the embedded evidence
    if isinstance(result, DNSContentResult):
        if result.verdict == "not_run":
            if measurements or result.completeness != "partial":
                raise ValueError("Unexecuted DNS content result cannot include measurements")
            return
        if set(result.measurement_ids) != set(measurements):
            raise ValueError("DNS content measurement references do not match manifest")
        ordered = [measurements[m] for m in result.measurement_ids]
        if len(ordered) != len(result.query_names) or any(
            attempt.qname != qname or attempt.qtype != qtype
            for attempt, qname, qtype in zip(ordered, result.query_names, result.query_types)
        ):
            raise ValueError("DNS content queries differ from measurement evidence")
        complete_outcome = all(
            attempt.outcome == "response" and attempt.rcode in {dns.rcode.NOERROR, dns.rcode.NXDOMAIN}
            for attempt in ordered
        )
        complete_outcome = complete_outcome and result.verdict in {"records_found", "nxdomain", "no_data"}
        if (result.completeness == "complete") != complete_outcome:
            raise ValueError("DNS content completeness contradicts query outcomes")
        for rrset in result.rrsets:
            attempt = measurements.get(rrset.measurement_id)
            if not attempt or attempt.outcome != "response" or not attempt.response_wire:
                raise ValueError("DNS RRset does not reference a response measurement")
            response = dns.message.from_wire(base64.b64decode(attempt.response_wire))
            matching = next((
                item for item in response.answer
                if str(item.name.canonicalize()) == rrset.owner
                and dns.rdatatype.to_text(item.rdtype) == rrset.rrtype
                and item.ttl == rrset.ttl
            ), None)
            if matching is None or [item.to_text() for item in matching] != rrset.rdata:
                raise ValueError("DNS RRset does not match captured response wire")
            if rrset.txt_chunks is not None and [
                [base64.b64encode(part).decode("ascii") for part in item.strings]
                for item in matching
            ] != rrset.txt_chunks:
                raise ValueError("TXT chunks do not match captured response wire")
        if result.verdict == "records_found" and not result.rrsets:
            raise ValueError("records_found requires observed RRsets")
        if result.verdict in {"no_data", "nxdomain"} and result.rrsets:
            raise ValueError("Negative DNS content verdict cannot include answer RRsets")
        return
    if set(result.measurement_ids) != set(measurements):
        raise ValueError("Policy result measurement references do not match manifest")
    ordered = [measurements[m] for m in result.measurement_ids]
    if isinstance(result, RecursionResult) and result.method == "out_of_zone":
        check_out_of_zone(result, ordered)
        return
    last = ordered[-1] if ordered else None
    conclusive_rcodes = {
        "transfer_allowed": dns.rcode.NOERROR, "refused": dns.rcode.REFUSED,
        "not_authoritative": dns.rcode.NOTAUTH, "recursion_observed": dns.rcode.NOERROR,
        "recursion_refused": dns.rcode.REFUSED,
    }
    expected_rcode = conclusive_rcodes.get(result.verdict)
    if (result.completeness == "complete") != (expected_rcode is not None):
        raise ValueError("Policy completeness contradicts the verdict")
    if expected_rcode is not None and (last is None or last.outcome != "response" or last.rcode != expected_rcode
                                       or (last.flags or 0) & dns.flags.TC):
        raise ValueError("Conclusive policy verdict requires matching response evidence")
    if result.verdict == "not_run" and last is not None:
        raise ValueError("Unexecuted policy result cannot include network attempts")
    if isinstance(result, TransferResult):
        if len(ordered) > 1:
            raise ValueError("AXFR cannot have multiple attempts")
        if last:
            summary = last.axfr_summary
            if summary is None or any(getattr(result, key) != value for key, value in summary.model_dump().items()):
                raise ValueError("AXFR summary does not match attempt evidence")
        if result.verdict == "transfer_allowed" and (
            last is None or not (last.flags or 0) & dns.flags.AA or not result.transfer_started
            or result.serial is None or result.records_received < 2
        ):
            raise ValueError("Completed AXFR requires authoritative transfer evidence")
        return
    if result.verdict == "recursion_observed" and (
        last is None or (last.flags or 0) & dns.flags.AA or not last.response_wire
        or result.qname is None or result.observation_ref != result.qname.split(".", 1)[0]
    ):
        raise ValueError("Observed recursion requires a corroborated, non-authoritative answer")
    if any(attempt.qname != result.qname for attempt in ordered):
        raise ValueError("Recursion result query differs from measurement evidence")
    if ordered and (ordered[0].transport != "udp" or ordered[0].parent_measurement_id is not None):
        raise ValueError("Recursion must begin with a UDP attempt")
    if len(ordered) == 2 and (ordered[1].transport != "tcp" or not (ordered[0].flags or 0) & dns.flags.TC
                              or ordered[1].parent_measurement_id != ordered[0].measurement_id):
        raise ValueError("Recursion TCP attempt requires a truncated UDP parent")


def finish_result(conn: psycopg.Connection[Row], task: Row, event: Event, result: ProbeResult) -> None:
    if task["execution_id"] == event.execution_id:
        conn.execute(
            "UPDATE observatory.probe_task SET state=%s,result=%s,error=NULL,updated_at=now() WHERE task_id=%s",
            (result.completeness, Jsonb(result.model_dump(mode="json")), event.task_id),
        )
    used = attempts_used(result)
    conn.execute(
        "UPDATE observatory.probe_execution SET state='finished',"
        "allowance=CASE WHEN %s::integer IS NULL THEN allowance ELSE least(allowance,greatest(1,%s::integer)) END "
        "WHERE execution_id=%s",
        (used, used, event.execution_id),
    )


def reconcile(conn: psycopg.Connection[Row], event: Event, result: TraceResult) -> None:
    groups: dict[str, list[Record]] = defaultdict(list)
    for record in result.records:
        groups[record.scope()].append(record)
    for key in set(groups) | set(result.scope_complete):
        conn.execute("INSERT INTO observatory.evidence_scope(target,scope_key) VALUES(%s,%s) ON CONFLICT DO NOTHING", (event.target, key))
        scope = required(conn.execute("SELECT * FROM observatory.evidence_scope WHERE target=%s AND scope_key=%s FOR UPDATE", (event.target, key)).fetchone())
        if scope["latest_complete"] and scope["latest_complete"] > result.finished_at:
            continue
        if key in result.scope_complete:
            conn.execute("DELETE FROM observatory.current_record WHERE target=%s AND scope_key=%s", (event.target, key))
            conn.execute(
                "UPDATE observatory.evidence_scope SET latest_complete=%s WHERE target=%s AND scope_key=%s",
                (result.finished_at, event.target, key),
            )
        for record in groups[key]:
            conn.execute(
                "INSERT INTO observatory.current_record VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) "
                "ON CONFLICT(target,scope_key,owner,rrtype,value) DO UPDATE SET observed_at=excluded.observed_at,"
                "task_id=excluded.task_id,execution_id=excluded.execution_id,result_id=excluded.result_id,payload=excluded.payload "
                "WHERE observatory.current_record.observed_at <= excluded.observed_at",
                (event.target, key, record.owner, record.rrtype, record.value, record.observed_at,
                 event.task_id, event.execution_id, result.result_id, Jsonb(record.model_dump(mode="json"))),
            )


def store_graph(conn: psycopg.Connection[Row], event: Event, result: TraceResult,
                measurements: dict[UUID, Attempt]) -> None:
    source = required(conn.execute(
        "INSERT INTO observatory.inventory_source(source_id,kind,reference) VALUES(%s,'operator','dns_trace:1') "
        "ON CONFLICT(reference) DO UPDATE SET enabled=true RETURNING source_id", (uuid4(),),
    ).fetchone())["source_id"]

    def zone_id(name: str) -> UUID:
        manual = name == event.target
        return required(conn.execute(
            "INSERT INTO observatory.zone(zone_id,name_id,inventory_role,tracking_state,unsupported_since) "
            "VALUES(%s,%s,%s,%s,%s) ON CONFLICT(name_id) DO UPDATE SET last_seen_at=now() RETURNING zone_id",
            (uuid4(), get_name(conn, name), "manual" if manual else "dependency",
             "tracked" if manual else "unsupported", None if manual else now()),
        ).fetchone())["zone_id"]

    for record in result.records:
        if record.role == "additional":
            continue
        zone = zone_id(record.zone)
        parent = zone_id(record.parent_zone) if record.parent_zone else None
        if parent:
            conn.execute("UPDATE observatory.zone SET parent_zone_id=%s WHERE zone_id=%s", (parent, zone))
        evidence = uuid4()
        key = record.scope()
        conn.execute(
            "INSERT INTO observatory.discovery_evidence(evidence_id,source_id,subject_name_id,result_id,"
            "observed_at,scope,completeness,payload) VALUES(%s,%s,%s,%s,%s,%s,%s,%s)",
            (evidence, source, get_name(conn, record.owner), result.result_id, record.observed_at,
             Jsonb({"key": key, "site_id": str(event.site_id), "execution_id": str(event.execution_id)}),
             "complete" if key in result.scope_complete else "partial", Jsonb(record.model_dump(mode="json"))),
        )
        if record.role in {"parent_ns", "child_ns", "glue", "resolved"}:
            host = record.value if record.rrtype == "NS" else record.owner
            ns = required(conn.execute(
                "INSERT INTO observatory.nameserver_host(ns_host_id,name_id) VALUES(%s,%s) "
                "ON CONFLICT(name_id) DO UPDATE SET last_seen_at=now() RETURNING ns_host_id",
                (uuid4(), get_name(conn, host)),
            ).fetchone())["ns_host_id"]
            if record.rrtype == "NS":
                origin = "parent" if record.role == "parent_ns" else "child"
                conn.execute(
                    "INSERT INTO observatory.zone_delegation(zone_id,ns_host_id,origin) VALUES(%s,%s,%s) "
                    "ON CONFLICT(zone_id,ns_host_id,origin) DO UPDATE SET last_seen_at=now()", (zone, ns, origin),
                )
                conn.execute("INSERT INTO observatory.zone_delegation_evidence VALUES(%s,%s,%s,%s,%s)",
                             (evidence, zone, ns, origin, record.ttl))
            else:
                server = required(conn.execute(
                    "INSERT INTO observatory.dns_server(server_id,address) VALUES(%s,%s) "
                    "ON CONFLICT(address) DO UPDATE SET last_seen_at=now() RETURNING server_id",
                    (uuid4(), record.value),
                ).fetchone())["server_id"]
                conn.execute("INSERT INTO observatory.ns_host_address_evidence VALUES(%s,%s,%s,%s,%s,%s,%s)",
                             (evidence, ns, server, record.role, parent, zone, record.ttl))
        if record.role == "child_ns" or (record.role == "soa" and record.owner == record.zone):
            server = required(conn.execute(
                "INSERT INTO observatory.dns_server(server_id,address,role) VALUES(%s,%s,'authoritative') "
                "ON CONFLICT(address) DO UPDATE SET role='authoritative',last_seen_at=now() RETURNING server_id",
                (uuid4(), record.endpoint),
            ).fetchone())["server_id"]
            conn.execute("INSERT INTO observatory.authority_evidence VALUES(%s,%s,%s,%s,%s)",
                         (evidence, zone, server, record.measurement_id, event.site_id))
    store_nameserver_state(conn, event, result, measurements, zone_id)
    established = any(r.zone == event.target and r.role in {"parent_ns", "child_ns", "soa"} for r in result.records)
    # An authoritative NXDOMAIN for the target's own NS query is conclusive evidence that the name does not exist.
    nonexistent = not established and any(
        a.outcome == "response" and a.qname == event.target and a.qtype == "NS"
        and a.rcode == dns.rcode.NXDOMAIN and (a.flags or 0) & dns.flags.AA
        for a in measurements.values()
    )
    conn.execute(
        "UPDATE observatory.zone_candidate c SET last_attempt_result_id=%s,last_attempt_status=%s,"
        "state=CASE WHEN %s THEN 'decided' ELSE state END,"
        "outcome=CASE WHEN %s THEN 'zone' WHEN %s THEN 'nonexistent' ELSE coalesce(outcome,'undetermined') END,"
        "zone_id=coalesce((SELECT z.zone_id FROM observatory.zone z WHERE z.name_id=c.name_id),c.zone_id),"
        "updated_at=now() FROM observatory.dns_name n WHERE c.name_id=n.name_id AND n.canonical_name=%s",
        (result.result_id, "conclusive" if established or nonexistent else "inconclusive",
         established or nonexistent, established, nonexistent, event.target),
    )


def nsid_text(nsid: str | None) -> str | None:
    raw = bytes.fromhex(nsid or "")
    return raw.decode("ascii") if raw and all(32 <= b < 127 for b in raw) else None


def check_outcome(attempt: Attempt, has_soa: bool) -> str:
    flags = attempt.flags or 0
    if attempt.outcome != "response":
        return attempt.outcome
    if flags & 512:
        return "truncated"
    if attempt.rcode:
        return "rcode_error"
    if not flags & 1024:
        return "not_authoritative"
    return "ok" if has_soa else "no_soa"


def store_nameserver_state(conn: psycopg.Connection[Row], event: Event, result: TraceResult,
                           measurements: dict[UUID, Attempt], zone_id: Callable[[str], UUID]) -> None:
    def server_id(address: str) -> UUID:
        return required(conn.execute(
            "INSERT INTO observatory.dns_server(server_id,address) VALUES(%s,%s) "
            "ON CONFLICT(address) DO UPDATE SET last_seen_at=now() RETURNING server_id", (uuid4(), address),
        ).fetchone())["server_id"]

    for host, outcome in result.address_outcomes.items():
        ns = required(conn.execute(
            "INSERT INTO observatory.nameserver_host(ns_host_id,name_id) VALUES(%s,%s) "
            "ON CONFLICT(name_id) DO UPDATE SET last_seen_at=now() RETURNING ns_host_id",
            (uuid4(), get_name(conn, host)),
        ).fetchone())["ns_host_id"]
        conn.execute(
            "INSERT INTO observatory.ns_host_resolution AS r VALUES(%s,%s,%s,%s,%s,%s) "
            "ON CONFLICT(ns_host_id,site_id) DO UPDATE SET outcome=excluded.outcome,observed_at=excluded.observed_at,"
            "task_id=excluded.task_id,result_id=excluded.result_id WHERE r.observed_at<=excluded.observed_at "
            "AND (excluded.outcome NOT LIKE 'skipped:%%' OR r.outcome LIKE 'skipped:%%')",
            (ns, event.site_id, outcome, result.finished_at, event.task_id, result.result_id),
        )

    touched = set()
    for attempt in measurements.values():
        if attempt.outcome != "response" or not attempt.nsid:
            continue
        server = server_id(attempt.endpoint)
        touched.add(server)
        conn.execute(
            "INSERT INTO observatory.server_instance_observation AS o VALUES(%s,%s,%s,%s,%s,%s,%s,1) "
            "ON CONFLICT(server_id,site_id,nsid_hex) DO UPDATE SET "
            "first_seen_at=least(o.first_seen_at,excluded.first_seen_at),"
            "last_seen_at=greatest(o.last_seen_at,excluded.last_seen_at),"
            "last_measurement_id=CASE WHEN excluded.last_seen_at>=o.last_seen_at "
            "THEN excluded.last_measurement_id ELSE o.last_measurement_id END,observations=o.observations+1",
            (server, event.site_id, attempt.nsid, nsid_text(attempt.nsid),
             attempt.finished_at, attempt.finished_at, attempt.measurement_id),
        )
    if touched:
        # Differing instance sets across sites confirm anycast; several instances from one site only suggest it
        # (a load-balanced cluster behind one address looks the same).
        conn.execute(
            "UPDATE observatory.dns_server s SET anycast_status=e.status,anycast_basis=e.basis,anycast_updated_at=now() "
            "FROM (SELECT server_id,"
            "CASE WHEN count(DISTINCT instances)>1 THEN 'confirmed' ELSE 'suspected' END AS status,"
            "CASE WHEN count(DISTINCT instances)>1 THEN 'nsid_differs_across_sites' "
            "ELSE 'multiple_nsid_single_site' END AS basis "
            "FROM (SELECT server_id,site_id,string_agg(nsid_hex,',' ORDER BY nsid_hex) AS instances,count(*) AS n "
            "FROM observatory.server_instance_observation WHERE server_id=ANY(%s) GROUP BY server_id,site_id) per_site "
            "GROUP BY server_id HAVING count(DISTINCT instances)>1 OR max(n)>1) e "
            "WHERE s.server_id=e.server_id AND (s.anycast_status='unknown' "
            "OR (s.anycast_status='suspected' AND e.status='confirmed'))",
            (list(touched),),
        )

    checks: dict[str, Attempt] = {}
    for attempt in measurements.values():
        if (attempt.qname == event.target and attempt.qtype == "SOA"
                and (attempt.branch == "child-soa" or attempt.branch.startswith("server-check:"))):
            # A TCP retry after truncation supersedes the UDP attempt to the same address.
            if attempt.endpoint not in checks or attempt.finished_at >= checks[attempt.endpoint].finished_at:
                checks[attempt.endpoint] = attempt
    for endpoint, attempt in checks.items():
        soa = [r for r in result.records if r.measurement_id == attempt.measurement_id
               and r.role == "soa" and r.owner == event.target]
        serial = int(soa[0].value.split()[2]) if soa else None
        conn.execute(
            "INSERT INTO observatory.zone_server_check AS c VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) "
            "ON CONFLICT(zone_id,server_id,site_id) DO UPDATE SET measurement_id=excluded.measurement_id,"
            "task_id=excluded.task_id,observed_at=excluded.observed_at,outcome=excluded.outcome,rcode=excluded.rcode,"
            "authoritative=excluded.authoritative,soa_serial=excluded.soa_serial,nsid_hex=excluded.nsid_hex,"
            "nsid_text=excluded.nsid_text,duration_ms=excluded.duration_ms,transport=excluded.transport "
            "WHERE c.observed_at<=excluded.observed_at",
            (zone_id(event.target), server_id(endpoint), event.site_id, attempt.measurement_id, event.task_id,
             attempt.finished_at, check_outcome(attempt, bool(soa)), attempt.rcode,
             None if attempt.flags is None else bool(attempt.flags & 1024), serial, attempt.nsid or None,
             nsid_text(attempt.nsid), attempt.duration_ms, attempt.transport),
        )


def provision_runtime(dsn: str, password: str) -> None:
    with connect(dsn) as conn:
        if not conn.execute("SELECT 1 FROM pg_roles WHERE rolname='observatory_runtime'").fetchone():
            conn.execute("CREATE ROLE observatory_runtime LOGIN")
        conn.execute(sql.SQL("ALTER ROLE observatory_runtime PASSWORD {}").format(sql.Literal(password)))
        conn.execute("GRANT USAGE ON SCHEMA observatory TO observatory_runtime")
        conn.execute("GRANT SELECT,INSERT,UPDATE,DELETE ON ALL TABLES IN SCHEMA observatory TO observatory_runtime")
        conn.execute("GRANT USAGE ON ALL SEQUENCES IN SCHEMA observatory TO observatory_runtime")
        conn.execute("GRANT USAGE ON SCHEMA gdo_admin TO observatory_runtime")
        conn.execute("GRANT SELECT ON gdo_admin.settings,gdo_admin.timer,gdo_admin.member TO observatory_runtime")
        conn.execute("GRANT UPDATE (next_due_at,last_task_id) ON gdo_admin.timer TO observatory_runtime")
        conn.execute("GRANT DELETE ON gdo_admin.member TO observatory_runtime")
        # Response discovery inventories admitted apexes in the core schedule and in Explorer.
        conn.execute("GRANT SELECT ON gdo_admin.zone_group TO observatory_runtime")
        conn.execute("GRANT INSERT ON gdo_admin.member,gdo_admin.timer TO observatory_runtime")
        conn.execute("GRANT USAGE ON SCHEMA gdo_explorer TO observatory_runtime")
        conn.execute("GRANT SELECT,INSERT ON gdo_explorer.discovered_zone TO observatory_runtime")


def provision_explorer(dsn: str, api_password: str, worker_password: str) -> None:
    with connect(dsn) as conn:
        for role, password in (("gdo_explorer_api", api_password), ("gdo_explorer_worker", worker_password)):
            if not conn.execute("SELECT 1 FROM pg_roles WHERE rolname=%s", (role,)).fetchone():
                conn.execute(sql.SQL("CREATE ROLE {} LOGIN").format(sql.Identifier(role)))
            conn.execute(sql.SQL("ALTER ROLE {} PASSWORD {}").format(sql.Identifier(role), sql.Literal(password)))
            conn.execute(sql.SQL("GRANT USAGE ON SCHEMA gdo_explorer TO {}").format(sql.Identifier(role)))
        conn.execute("GRANT SELECT ON gdo_explorer.jobs,gdo_explorer.runs,gdo_explorer.members,"
                     "gdo_explorer.legacy_samples,gdo_explorer.rdap_runs TO gdo_explorer_api")
        conn.execute("GRANT SELECT ON gdo_explorer.analytics_evidence,gdo_explorer.analytics_aaaa TO gdo_explorer_api")
        conn.execute("GRANT SELECT ON gdo_explorer.api_limits,gdo_explorer.api_identity,gdo_explorer.api_key_owner "
                     "TO gdo_explorer_api")
        conn.execute("GRANT EXECUTE ON FUNCTION gdo_explorer.submit(text,text,text) TO gdo_explorer_api")
        conn.execute("GRANT SELECT,UPDATE,DELETE ON gdo_explorer.job TO gdo_explorer_worker")
        conn.execute("GRANT SELECT,INSERT,DELETE ON gdo_explorer.member TO gdo_explorer_worker")
        # Accounts and managed zones are authorized by the API; the worker only caches scores and schedules.
        conn.execute("GRANT SELECT,INSERT,UPDATE,DELETE ON gdo_explorer.app_user,gdo_explorer.user_session,"
                     "gdo_explorer.organization,gdo_explorer.membership,gdo_explorer.invitation,"
                     "gdo_explorer.ns_group,gdo_explorer.ns_group_server,gdo_explorer.managed_zone,"
                     "gdo_explorer.zone_import TO gdo_explorer_api")
        conn.execute("GRANT SELECT ON gdo_explorer.run_health TO gdo_explorer_api")
        conn.execute("GRANT SELECT,INSERT,UPDATE,DELETE ON gdo_explorer.run_health TO gdo_explorer_worker")
        conn.execute("GRANT SELECT ON gdo_explorer.runs,gdo_explorer.members,gdo_explorer.legacy_samples,"
                     "gdo_explorer.rdap_runs,gdo_explorer.jobs TO gdo_explorer_worker")
        for role in ("gdo_explorer_api", "gdo_explorer_worker"):
            conn.execute(sql.SQL("GRANT EXECUTE ON FUNCTION gdo_explorer.schedule_managed(interval,integer) TO {}")
                         .format(sql.Identifier(role)))
        conn.execute("GRANT EXECUTE ON FUNCTION gdo_explorer.schedule_discovered(interval,integer) TO gdo_explorer_worker")
        conn.execute("GRANT EXECUTE ON FUNCTION gdo_explorer.enqueue_managed(uuid,text[],interval) TO gdo_explorer_api")
        # DNS lookups: the API admits, reads and cancels; only the worker sends queries and stores results.
        conn.execute("GRANT EXECUTE ON FUNCTION gdo_explorer.submit_lookup(jsonb,text,text),"
                     "gdo_explorer.cancel_lookup(uuid,text) TO gdo_explorer_api")
        conn.execute("GRANT SELECT ON gdo_explorer.lookups,gdo_explorer.lookup_query,gdo_explorer.lookup_record,"
                     "gdo_explorer.resolvers TO gdo_explorer_api")
        conn.execute("GRANT SELECT,INSERT,DELETE ON gdo_explorer.lookup_query,gdo_explorer.lookup_record "
                     "TO gdo_explorer_worker")
        conn.execute("GRANT SELECT ON gdo_explorer.lookups,gdo_explorer.resolvers,gdo_explorer.trace_settings "
                     "TO gdo_explorer_worker")
        conn.execute("GRANT EXECUTE ON FUNCTION gdo_explorer.enqueue_discovery(jsonb) TO gdo_explorer_worker")
        conn.execute("GRANT EXECUTE ON FUNCTION gdo_explorer.enqueue_lookup_zones(uuid) TO gdo_explorer_worker")


def provision_admin(dsn: str, password: str) -> None:
    with connect(dsn) as conn:
        if not conn.execute("SELECT 1 FROM pg_roles WHERE rolname='observatory_admin'").fetchone():
            conn.execute("CREATE ROLE observatory_admin LOGIN")
        conn.execute(sql.SQL("ALTER ROLE observatory_admin PASSWORD {}").format(sql.Literal(password)))
        conn.execute("GRANT USAGE ON SCHEMA observatory,gdo_admin TO observatory_admin")
        conn.execute("GRANT SELECT,INSERT,UPDATE,DELETE ON ALL TABLES IN SCHEMA gdo_admin TO observatory_admin")
        conn.execute("GRANT SELECT,INSERT,UPDATE ON observatory.inventory_source,observatory.source_head,"
                     "observatory.manual_entry,observatory.dns_name TO observatory_admin")
        conn.execute("GRANT SELECT,INSERT ON observatory.source_revision,observatory.zone_candidate TO observatory_admin")
        conn.execute("GRANT SELECT ON observatory.zone TO observatory_admin")
        # Protocol checks may only target the zone's published nameserver addresses.
        conn.execute("GRANT SELECT ON observatory.ns_glue_current TO observatory_admin")
        conn.execute("GRANT UPDATE (tracking_state,unsupported_since) ON observatory.zone TO observatory_admin")
        conn.execute(
            "GRANT SELECT (task_id,request_key,target,state,probe_type,endpoint,probe_options,recurring) "
            "ON observatory.probe_task TO observatory_admin"
        )
        conn.execute(
            "GRANT INSERT (task_id,request_key,target,probe_type,endpoint,probe_options,recurring) "
            "ON observatory.probe_task TO observatory_admin"
        )
