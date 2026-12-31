"""Admin configuration and explicit queue submissions; probes execute only on workers."""
import hashlib
import ipaddress
import json
import re
import secrets
from contextlib import contextmanager
from typing import get_args
from uuid import UUID, uuid4

from psycopg import Connection
from psycopg.types.json import Jsonb

from global_dns_observatory.contracts.models import InventoryEntry, canonical
from global_dns_observatory.contracts.policy import InitialProbeType, PolicyScope
from global_dns_observatory.contracts.recurrence import can_recur, catalog, interval_minutes
from global_dns_observatory.discovery.scope import public_unicast
from global_dns_observatory.probes.policy_config import (
    PolicyDenied, load_policy_config, policy_config_path, read_policy_state,
)
from global_dns_observatory.probes.rate_limit.collector import plan_budget, plan_seconds
from global_dns_observatory.probes.registry import definition, is_protocol_probe
from global_dns_observatory.storage.postgres.database import (
    Row, connect, published_endpoints, register_entries, required, submit_in_transaction,
)
from global_dns_observatory.sweep.targets import PRIMARY_TARGET, is_allowed_target


class NotFound(ValueError):
    pass


class Conflict(ValueError):
    pass


NO_PUBLISHED = "No nameserver addresses are known for this zone yet. Run dns_trace first."


POLICY_UNAVAILABLE = {
    "not_configured": "No policy file is configured for the admin service",
    "missing": "The configured policy file does not exist",
    "invalid": "The policy file is invalid; all policy checks are denied",
}
ACTIVE = """FROM observatory.manual_entry e JOIN observatory.dns_name n USING(name_id)
 JOIN observatory.inventory_source s USING(source_id) WHERE e.withdrawn_revision_id IS NULL"""


def _zone(zone: str) -> str:
    zone = canonical(zone)
    if not is_allowed_target(zone, PRIMARY_TARGET):
        raise ValueError("Inventory targets must be well-formed DNS names other than the root")
    return zone


def _name_id(c: Connection[Row], zone: str) -> UUID:
    row = c.execute("SELECT n.name_id " + ACTIVE + " AND n.canonical_name=%s LIMIT 1", (_zone(zone),)).fetchone()
    if not row:
        raise NotFound("Zone is not in the active inventory")
    return row["name_id"]


@contextmanager
def _write(dsn: str, revision: int, action: str):
    with connect(dsn) as c:
        c.execute("SELECT pg_advisory_xact_lock(830002)")
        r = c.execute("UPDATE gdo_admin.settings SET revision=revision+1 WHERE revision=%s RETURNING revision",
                      (revision,)).fetchone()
        if not r:
            raise Conflict("Configuration changed. Reload before editing.")
        c.execute("INSERT INTO gdo_admin.change_log(revision,action) VALUES(%s,%s)", (r["revision"], action))
        yield c


def config(dsn: str, search: str = "", offset: int = 0, limit: int = 50) -> dict:
    with connect(dsn) as c:
        c.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        settings = required(c.execute(
            "SELECT revision,paused,referral_cache_seconds FROM gdo_admin.settings").fetchone())
        sources = c.execute("SELECT s.reference AS source,s.kind,h.revision_id AS head FROM observatory.inventory_source s "
                            "LEFT JOIN observatory.source_head h USING(source_id) WHERE s.kind IN ('manual','dataset') "
                            "ORDER BY s.reference").fetchall()
        if not any(s["source"] == "admin" for s in sources):
            sources.append({"source": "admin", "kind": "manual", "head": None})
        groups = c.execute("SELECT g.id,g.name,g.defaults,count(m.name_id) AS members FROM gdo_admin.zone_group g "
                           "LEFT JOIN gdo_admin.member m ON g.id=m.group_id GROUP BY g.id ORDER BY g.name").fetchall()
        filt = ACTIVE + " AND strpos(n.canonical_name,lower(%s))>0"
        zones = c.execute("WITH z AS (SELECT n.name_id,n.canonical_name AS zone,array_agg(s.reference ORDER BY s.reference) AS sources "
                          + filt + " GROUP BY n.name_id) SELECT zone,sources,m.group_id FROM z LEFT JOIN gdo_admin.member m "
                          "USING(name_id) ORDER BY zone LIMIT %s OFFSET %s", (search, limit, offset)).fetchall()
        total = required(c.execute("SELECT count(DISTINCT n.name_id) AS n " + filt, (search,)).fetchone())["n"]
        return {**settings, "sources": sources, "groups": groups, "zones": zones, "total": total, "probes": catalog()}


def zone_detail(dsn: str, zone: str) -> dict:
    with connect(dsn) as c:
        c.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        nid = _name_id(c, zone)
        entries = c.execute(
            "SELECT s.reference AS source,s.kind,h.revision_id AS head,jsonb_build_object('zone',n.canonical_name,"
            "'tags',e.tags,'expected_ns',e.expected_ns) AS entry FROM observatory.manual_entry e "
            "JOIN observatory.dns_name n USING(name_id) JOIN observatory.inventory_source s USING(source_id) "
            "JOIN observatory.source_head h USING(source_id) WHERE e.name_id=%s AND e.withdrawn_revision_id IS NULL "
            "ORDER BY s.reference", (nid,)).fetchall()
        member = c.execute("SELECT m.group_id,g.defaults FROM gdo_admin.member m LEFT JOIN gdo_admin.zone_group g "
                           "ON g.id=m.group_id WHERE name_id=%s", (nid,)).fetchone() or {}
        rules = {r["probe_type"]: r for r in c.execute("SELECT * FROM gdo_admin.zone_rule WHERE name_id=%s", (nid,))}
        timers = {r["probe_type"]: r for r in c.execute("SELECT * FROM gdo_admin.timer WHERE name_id=%s", (nid,))}
        state = read_policy_state(policy_config_path())
        policy = state.config
        unavailable = POLICY_UNAVAILABLE.get(state.status)
        scopes_by_probe: dict[str, list[dict]] = {}
        blocked_by_probe: dict[str, str] = {}
        if policy:
            for name, kind, ip, params in sorted(policy.authorized):
                if name != _zone(zone):
                    continue
                try:
                    scope = PolicyScope(probe_type=kind, endpoint=ip, parameters=dict(params))
                    policy.authorize(name, scope)
                except PolicyDenied as exc:
                    blocked_by_probe.setdefault(kind, str(exc))
                    continue
                scopes_by_probe.setdefault(kind, []).append(
                    {"endpoint": ip, "parameters": dict(params)}
                )
        schedules = []
        published = published_endpoints(c, _zone(zone))
        published_ips = {p["endpoint"] for p in published}
        for item in catalog():
            probe = item["probe_type"]
            rule = rules.get(probe, {})
            timer = timers.get(probe, {})
            choices = scopes_by_probe.get(probe, [])
            blocked = None
            if not item["recurring"]:
                blocked = "Manual only"
            elif item["protocol"]:
                choices = [{"endpoint": p["endpoint"], "parameters": {}, "hosts": p["hosts"]} for p in published]
                bound = (rule.get("scope") or {}).get("endpoint")
                if not published:
                    blocked = NO_PUBLISHED
                elif bound and bound not in published_ips:
                    blocked = "The selected address is no longer published for this zone; it is skipped until it returns"
            elif timer and item["requires_endpoint"] and rule.get("scope") not in choices:
                blocked = unavailable or "Select an authorized scope"
            schedules.append({"probe_type": probe, "mode": rule.get("mode", "inherit"), "scope": rule.get("scope"),
                              "interval_minutes": rule.get("interval_minutes"), "effective_minutes": timer.get("interval_minutes"),
                              "next_due_at": timer.get("next_due_at"), "choices": choices, "blocked": blocked})
        initial_probes = []
        has_manual_inventory = any(entry["kind"] == "manual" for entry in entries)
        for probe in get_args(InitialProbeType):
            choices = scopes_by_probe.get(probe, [])
            blocked = None
            if not has_manual_inventory:
                blocked = "Add this zone to a manual inventory before submitting a task"
            elif not choices:
                blocked = unavailable or blocked_by_probe.get(
                    probe, "No exact policy authorization for this zone and probe")
            rate_limit = None
            if probe == "ns_rate_limit" and choices and policy and policy.rate_limit_plan:
                plan = policy.rate_limit_plan.plan_for(choices[0]["endpoint"], _zone(zone))
                rate_limit = {"max_sends": plan_budget(plan), "max_seconds": plan_seconds(plan)}
            initial_probes.append({"probe_type": probe, "choices": choices, "blocked": blocked,
                                   "rate_limit": rate_limit})
        revision = required(c.execute("SELECT revision FROM gdo_admin.settings").fetchone())["revision"]
        return {"zone": _zone(zone), "revision": revision, "group_id": member.get("group_id"),
                "entries": entries, "schedules": schedules, "initial_probes": initial_probes,
                "policy_status": state.status}


def submit_initial_probe(dsn: str, zone: str, revision: int, probe: InitialProbeType, scope: PolicyScope) -> UUID:
    target = _zone(zone)
    if probe not in get_args(InitialProbeType) or scope.probe_type != probe:
        raise ValueError("Unsupported initial-discovery probe or mismatched scope")
    load_policy_config(policy_config_path()).authorize(target, scope)
    key = f"initial:{hashlib.sha256(target.encode()).hexdigest()}:{probe}"
    with connect(dsn) as c:
        c.execute("SELECT pg_advisory_xact_lock_shared(830002)")
        current = required(c.execute("SELECT revision FROM gdo_admin.settings").fetchone())["revision"]
        if current != revision:
            raise Conflict("Configuration changed. Reload before submitting an initial check.")
        return submit_in_transaction(c, target, key, scope.probe_type, scope)


def run_now(dsn: str, zone: str, probe: str, scope: dict | None) -> dict:
    """Queue one check now; a protocol check without an address covers every published nameserver."""
    target = _zone(zone)
    if not can_recur(probe):
        raise ValueError("Run now is available only for routine DNS and registrar checks")
    spec = definition(probe)
    protocol = is_protocol_probe(probe)
    bound = None
    if protocol:
        if scope is not None:
            bound = PolicyScope.model_validate({**scope, "probe_type": probe})
    elif spec.requires_endpoint:
        if scope is None:
            raise ValueError("Select an authorized scope for this check")
        bound = PolicyScope.model_validate({**scope, "probe_type": probe})
        load_policy_config(policy_config_path()).authorize(target, bound)
    elif scope is not None:
        raise ValueError("This check does not accept an endpoint")
    with connect(dsn) as c:
        c.execute("SELECT pg_advisory_xact_lock_shared(830002)")
        if not c.execute("SELECT 1 " + ACTIVE + " AND n.canonical_name=%s AND s.kind='manual' LIMIT 1",
                         (target,)).fetchone():
            raise NotFound("Run now requires an active manual inventory entry")
        scopes: list[PolicyScope | None] = [bound]
        if protocol:
            scopes = list(_protocol_scopes(c, target, probe, bound))
        # Serialize the live-task lookup and insertion with other queue admissions.
        c.execute("SELECT pg_advisory_xact_lock(830004)")
        task_ids: list[UUID] = []
        queued = 0
        for item in scopes:
            active = c.execute(
                "SELECT task_id FROM observatory.probe_task WHERE target=%s AND probe_type=%s "
                "AND endpoint IS NOT DISTINCT FROM %s AND probe_options=%s "
                "AND starts_with(request_key,'run-now:') AND state IN ('queued','dispatched','running') LIMIT 1",
                (target, probe, item.endpoint if item else None, Jsonb(item.parameters if item else {})),
            ).fetchone()
            if active:
                task_ids.append(active["task_id"])
                continue
            task_ids.append(submit_in_transaction(c, target, f"run-now:{uuid4()}", spec.probe_type, item))
            queued += 1
        return {"task_id": task_ids[0], "already_active": queued == 0, "task_ids": task_ids,
                "queued": queued, "active": len(task_ids) - queued}


def _protocol_scopes(c: Connection[Row], target: str, probe: str, bound: PolicyScope | None) -> list[PolicyScope]:
    published = [row["endpoint"] for row in published_endpoints(c, target)]
    if not published:
        raise ValueError(NO_PUBLISHED)
    if bound is not None:
        if bound.endpoint not in published:
            raise ValueError(f"{bound.endpoint} is not a published nameserver address of {target}")
        return [bound]
    return [PolicyScope.model_validate({"probe_type": probe, "endpoint": ip}) for ip in published]


@contextmanager
def _edit_source(dsn: str, source: str, head: UUID | None):
    with connect(dsn) as c:
        c.execute("SELECT pg_advisory_xact_lock(830002)")
        row = c.execute("SELECT s.kind,h.revision_id,r.normalized_entries FROM observatory.inventory_source s "
                        "LEFT JOIN observatory.source_head h USING(source_id) LEFT JOIN observatory.source_revision r "
                        "ON r.revision_id=h.revision_id WHERE s.reference=%s", (source,)).fetchone()
        if (row and row["kind"] != "manual") or (not row and source != "admin"):
            raise ValueError("Only existing manual sources and the admin inventory are editable")
        if (row and row["revision_id"]) != head:
            raise Conflict("Inventory source changed. Reload before editing.")
        original = (row or {}).get("normalized_entries") or []
        entries = {e["zone"]: e for e in original}
        yield entries
        normalized = list(entries.values())
        if normalized == original:
            return
        digest = hashlib.sha256(json.dumps(
            {"previous_head": str(head) if head else None, "entries": normalized}, sort_keys=True,
        ).encode()).hexdigest()
        register_entries(c, source, "manual", normalized, digest, "admin")


def edit_entry(dsn: str, source: str, head: UUID | None, zone: str, entry: InventoryEntry | None) -> None:
    target = _zone(zone)
    with _edit_source(dsn, source, head) as entries:
        if entry is None:
            if target not in entries:
                raise NotFound("No active entry in this source")
            del entries[target]
        else:
            entries[target] = entry.model_dump(mode="json")


def import_entries(dsn: str, source: str, head: UUID | None, incoming: list[InventoryEntry]) -> dict[str, int]:
    with _edit_source(dsn, source, head) as entries:
        added = 0
        for entry in incoming:
            target = _zone(entry.zone)
            if target not in entries:
                entries[target] = entry.model_dump(mode="json")
                added += 1
    return {"added": added, "skipped": len(incoming) - added}


def _rebuild(c: Connection[Row], ids: list[UUID]) -> None:
    """Reconcile just the affected memberships; preserve unchanged due dates."""
    if not ids:
        return
    c.execute("""
        WITH desired AS MATERIALIZED (
          SELECT m.name_id,p AS probe_type,CASE coalesce(r.mode,'inherit')
              WHEN 'interval' THEN r.interval_minutes WHEN 'inherit' THEN (g.defaults->>p)::int END AS minutes,
              r.scope->>'endpoint' AS endpoint,coalesce(r.scope->'parameters','{}') AS params
          FROM gdo_admin.member m CROSS JOIN unnest(%s::text[]) p
          LEFT JOIN gdo_admin.zone_group g ON g.id=m.group_id
          LEFT JOIN gdo_admin.zone_rule r ON r.name_id=m.name_id AND r.probe_type=p
          WHERE m.name_id=ANY(%s)
        ), removed AS (
          DELETE FROM gdo_admin.timer t USING desired d WHERE (t.name_id,t.probe_type)=(d.name_id,d.probe_type)
          AND d.minutes IS NULL
        )
        INSERT INTO gdo_admin.timer AS t(name_id,probe_type,interval_minutes,next_due_at,endpoint,parameters)
        SELECT name_id,probe_type,minutes,now()+make_interval(mins=>minutes),endpoint,params FROM desired WHERE minutes IS NOT NULL
        ON CONFLICT(name_id,probe_type) DO UPDATE SET interval_minutes=excluded.interval_minutes,
            next_due_at=excluded.next_due_at,endpoint=excluded.endpoint,parameters=excluded.parameters
        WHERE (t.interval_minutes,t.endpoint,t.parameters) IS DISTINCT FROM
              (excluded.interval_minutes,excluded.endpoint,excluded.parameters)
    """, ([p["probe_type"] for p in catalog() if p["recurring"]], ids))


def _group_name(c: Connection[Row], name: str, group: UUID | None) -> str:
    name = name.strip()
    if not 1 <= len(name) <= 100:
        raise ValueError("Group name must contain 1 to 100 characters")
    if c.execute("SELECT 1 FROM gdo_admin.zone_group WHERE name=%s AND id IS DISTINCT FROM %s",
                 (name, group)).fetchone():
        raise Conflict("A group already has that name")
    return name


def create_group(dsn: str, revision: int, name: str) -> None:
    with _write(dsn, revision, "create group") as c:
        c.execute("INSERT INTO gdo_admin.zone_group(id,name) VALUES(%s,%s)", (uuid4(), _group_name(c, name, None)))


def edit_group(dsn: str, group: UUID, revision: int, name: str | None, defaults: dict[str, int]) -> None:
    with _write(dsn, revision, f"edit group {group}") as c:
        if any(not can_recur(k) for k in defaults):
            raise ValueError("Only recurring probes may have defaults")
        validated = {k: interval_minutes(v) for k, v in defaults.items()}
        members = [r["name_id"] for r in c.execute("SELECT name_id FROM gdo_admin.member WHERE group_id=%s", (group,))]
        if name is None:
            changed = c.execute("DELETE FROM gdo_admin.zone_group WHERE id=%s", (group,))
        else:
            changed = c.execute("UPDATE gdo_admin.zone_group SET name=%s,defaults=%s WHERE id=%s",
                                (_group_name(c, name, group), Jsonb(validated), group))
        if not changed.rowcount:
            raise NotFound("No such group")
        _rebuild(c, members)


def preview_group(dsn: str, group: UUID, name: str, defaults: dict[str, int]) -> dict:
    if any(not can_recur(k) for k in defaults):
        raise ValueError("Only recurring probes may have defaults")
    proposed = {k: interval_minutes(v) for k, v in defaults.items()}
    with connect(dsn) as c:
        old = c.execute("SELECT defaults FROM gdo_admin.zone_group WHERE id=%s", (group,)).fetchone()
        if not old:
            raise NotFound("No such group")
        name = _group_name(c, name, group)
        members = c.execute(
            "SELECT n.canonical_name AS zone,m.name_id,r.probe_type,r.mode,r.interval_minutes "
            "FROM gdo_admin.member m JOIN observatory.dns_name n USING(name_id) "
            "LEFT JOIN gdo_admin.zone_rule r USING(name_id) WHERE m.group_id=%s ORDER BY n.canonical_name",
            (group,),
        ).fetchall()
        rules = {}
        for member in members:
            rule = rules.setdefault(member["name_id"], {"zone": member["zone"], "probes": {}})
            if member["probe_type"]:
                rule["probes"][member["probe_type"]] = member
        zones = []
        for item in rules.values():
            changes = []
            for probe in (p["probe_type"] for p in catalog() if p["recurring"]):
                entry = item["probes"].get(probe)
                previous = entry["interval_minutes"] if entry and entry["mode"] == "interval" else (
                    old["defaults"].get(probe) if not entry or entry["mode"] == "inherit" else None
                )
                updated = entry["interval_minutes"] if entry and entry["mode"] == "interval" else (
                    proposed.get(probe) if not entry or entry["mode"] == "inherit" else None
                )
                if previous != updated:
                    changes.append({"probe_type": probe, "from_minutes": previous, "to_minutes": updated})
            if changes:
                zones.append({"zone": item["zone"], "changes": changes})
        return {"group": group, "name": name, "affected": len(zones), "zones": zones[:20],
                "truncated": len(zones) > 20}


def set_group(dsn: str, zone: str, revision: int, group: UUID | None) -> None:
    with _write(dsn, revision, f"set group for {zone}") as c:
        nid = _name_id(c, zone)
        if group and not c.execute("SELECT 1 FROM gdo_admin.zone_group WHERE id=%s", (group,)).fetchone():
            raise NotFound("No such group")
        c.execute("INSERT INTO gdo_admin.member VALUES(%s,%s) ON CONFLICT(name_id) DO UPDATE SET group_id=excluded.group_id",
                  (nid, group))
        _rebuild(c, [nid])


def preview_membership(dsn: str, zone: str, revision: int, group: UUID | None) -> dict:
    target = _zone(zone)
    with connect(dsn) as c:
        c.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        current = required(c.execute("SELECT revision FROM gdo_admin.settings").fetchone())["revision"]
        if current != revision:
            raise Conflict("Configuration changed. Reload before previewing.")
        nid = _name_id(c, target)
        member = c.execute(
            "SELECT m.group_id,g.defaults FROM gdo_admin.member m LEFT JOIN gdo_admin.zone_group g ON g.id=m.group_id "
            "WHERE m.name_id=%s", (nid,),
        ).fetchone()
        if group is not None:
            proposed = c.execute("SELECT defaults,name FROM gdo_admin.zone_group WHERE id=%s", (group,)).fetchone()
            if not proposed:
                raise NotFound("No such group")
            new_defaults, name = proposed["defaults"], proposed["name"]
        else:
            new_defaults, name = {}, None
        old_defaults = member["defaults"] if member and member["defaults"] else {}
        rules = {r["probe_type"]: r for r in c.execute("SELECT * FROM gdo_admin.zone_rule WHERE name_id=%s", (nid,))}
        changes = []
        for probe in (p["probe_type"] for p in catalog() if p["recurring"]):
            rule = rules.get(probe)
            if rule and rule["mode"] == "off":
                continue
            previous = rule["interval_minutes"] if rule and rule["mode"] == "interval" else old_defaults.get(probe)
            updated = rule["interval_minutes"] if rule and rule["mode"] == "interval" else new_defaults.get(probe)
            if previous != updated:
                changes.append({"probe_type": probe, "from_minutes": previous, "to_minutes": updated})
        return {"zone": target, "group_id": group, "group_name": name, "changes": changes}


def set_schedule(dsn: str, zone: str, probe: str, revision: int, mode: str, minutes: int | None, scope: dict | None) -> None:
    if not can_recur(probe) or mode not in {"off", "inherit", "interval"}:
        raise ValueError("Unsupported recurring probe or schedule mode")
    if mode == "interval":
        minutes = interval_minutes(minutes)
    elif minutes is not None:
        raise ValueError("Only an interval override accepts minutes")
    if scope is not None:
        if not definition(probe).requires_endpoint or mode == "off":
            raise ValueError("This schedule does not accept a policy scope")
        bound = PolicyScope.model_validate({**scope, "probe_type": probe})
        if not is_protocol_probe(probe):
            load_policy_config(policy_config_path()).authorize(_zone(zone), bound)
        scope = {"endpoint": bound.endpoint, "parameters": bound.parameters}
    with _write(dsn, revision, f"{zone} {probe} {mode}") as c:
        nid = _name_id(c, zone)
        if is_protocol_probe(probe) and scope is not None and scope["endpoint"] not in {
                p["endpoint"] for p in published_endpoints(c, _zone(zone))}:
            raise ValueError(f"{scope['endpoint']} is not a published nameserver address of {_zone(zone)}")
        c.execute("INSERT INTO gdo_admin.member(name_id) VALUES(%s) ON CONFLICT DO NOTHING", (nid,))
        c.execute("INSERT INTO gdo_admin.zone_rule VALUES(%s,%s,%s,%s,%s) ON CONFLICT(name_id,probe_type) "
                  "DO UPDATE SET mode=excluded.mode,interval_minutes=excluded.interval_minutes,scope=excluded.scope",
                  (nid, probe, mode, minutes, Jsonb(scope) if scope is not None else None))
        _rebuild(c, [nid])


def set_paused(dsn: str, revision: int, paused: bool) -> None:
    with _write(dsn, revision, "pause recurrence" if paused else "resume recurrence") as c:
        changed = c.execute("UPDATE gdo_admin.settings SET paused=%s WHERE paused<>%s", (paused, paused)).rowcount
        if changed and not paused:
            c.execute("UPDATE gdo_admin.timer SET next_due_at=now()+make_interval(mins=>interval_minutes) "
                      "WHERE next_due_at<=now()")


def set_referral_cache(dsn: str, revision: int, seconds: int) -> None:
    with _write(dsn, revision, f"referral cache {seconds}s") as c:
        c.execute("UPDATE gdo_admin.settings SET referral_cache_seconds=%s", (seconds,))


def policy_impact(dsn: str, removed: list[dict]) -> dict:
    """Count recurring timers and live tasks bound to authorizations a policy edit removes."""
    removed = [r for r in removed if not is_protocol_probe(r["probe_type"])]
    if not removed:
        return {"schedules": 0, "live_tasks": 0}
    scopes = Jsonb([{"zone": r["zone"], "probe_type": r["probe_type"], "endpoint": r["endpoint"],
                     "parameters": r.get("parameters") or {}} for r in removed])
    removed_cte = ("WITH r AS (SELECT * FROM jsonb_to_recordset(%s) "
                   "AS x(zone text, probe_type text, endpoint text, parameters jsonb)) ")
    with connect(dsn) as c:
        c.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        schedules = required(c.execute(
            removed_cte + "SELECT count(*) AS n FROM gdo_admin.timer t JOIN observatory.dns_name n USING(name_id) "
            "JOIN r ON r.zone=n.canonical_name AND r.probe_type=t.probe_type AND r.endpoint=t.endpoint "
            "AND r.parameters=t.parameters", (scopes,)).fetchone())["n"]
        live = required(c.execute(
            removed_cte + "SELECT count(*) AS n FROM observatory.probe_task p JOIN r ON r.zone=p.target "
            "AND r.probe_type=p.probe_type AND r.endpoint=p.endpoint AND r.parameters=p.probe_options "
            "WHERE p.state IN ('queued','dispatched','running')", (scopes,)).fetchone())["n"]
        return {"schedules": schedules, "live_tasks": live}


RESOLVER_ID = re.compile(r"[a-z0-9][a-z0-9-]{0,31}")


def _resolver_address(value: str) -> str:
    """A unicast host address (private ranges allowed); the Explorer worker sends lookups to it on port 53."""
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError as exc:
        raise ValueError(f"{value!r} is not an IP address") from exc
    if not public_unicast(str(address)):
        raise ValueError(f"{address} is not a unicast address")
    return address.compressed


def _resolver(label: str, addresses: list[str]) -> tuple[str, list[str]]:
    label = label.strip()
    if not 1 <= len(label) <= 80:
        raise ValueError("Resolver label must be 1-80 characters")
    unique = list(dict.fromkeys(_resolver_address(a) for a in addresses))
    if not 1 <= len(unique) <= 16:
        raise ValueError("A resolver needs 1-16 addresses")
    return label, unique


def resolvers(dsn: str) -> dict:
    with connect(dsn) as c:
        c.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        revision = required(c.execute("SELECT revision FROM gdo_admin.settings").fetchone())["revision"]
        rows = c.execute("SELECT id,label,host(a) AS address,enabled,position,updated_at FROM gdo_admin.public_resolver "
                         "CROSS JOIN LATERAL unnest(addresses) WITH ORDINALITY AS u(a,n) ORDER BY position,id,n").fetchall()
    listed: dict[str, dict] = {}
    for r in rows:
        entry = listed.setdefault(r["id"], {k: r[k] for k in ("id", "label", "enabled", "position", "updated_at")}
                                  | {"addresses": []})
        entry["addresses"].append(r["address"])
    return {"revision": revision, "resolvers": list(listed.values())}


def save_resolver(dsn: str, revision: int, resolver_id: str, label: str, addresses: list[str], enabled: bool,
                  position: int, *, create: bool) -> None:
    if not RESOLVER_ID.fullmatch(resolver_id):
        raise ValueError("Resolver id must be 1-32 lowercase letters, digits or hyphens")
    label, unique = _resolver(label, addresses)
    with _write(dsn, revision, f"{'add' if create else 'edit'} resolver {resolver_id}") as c:
        values = (label, unique, enabled, position, resolver_id)
        if create:
            if c.execute("SELECT 1 FROM gdo_admin.public_resolver WHERE id=%s", (resolver_id,)).fetchone():
                raise Conflict("A resolver already has that id")
            c.execute("INSERT INTO gdo_admin.public_resolver(label,addresses,enabled,position,id) "
                      "VALUES(%s,%s::inet[],%s,%s,%s)", values)
        elif not c.execute("UPDATE gdo_admin.public_resolver SET label=%s,addresses=%s::inet[],enabled=%s,"
                           "position=%s,updated_at=now() WHERE id=%s", values).rowcount:
            raise NotFound("No such resolver")


def delete_resolver(dsn: str, revision: int, resolver_id: str) -> None:
    with _write(dsn, revision, f"delete resolver {resolver_id}") as c:
        if not c.execute("DELETE FROM gdo_admin.public_resolver WHERE id=%s", (resolver_id,)).rowcount:
            raise NotFound("No such resolver")


QUERY_RATE_CATEGORIES = ("core", "discovery", "lookup")
API_KEY_PREFIX = "gdo_"


def rate_limits(dsn: str) -> dict:
    with connect(dsn) as c:
        c.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        s = required(c.execute("SELECT * FROM gdo_admin.settings").fetchone())
        groups = c.execute("SELECT g.id,g.name,g.user_rpm,g.group_rpm,count(l.user_id) AS users FROM gdo_admin.api_group g "
                           "LEFT JOIN gdo_admin.api_user_limit l ON l.group_id=g.id GROUP BY g.id ORDER BY lower(g.name)").fetchall()
    return {"revision": s["revision"],
            "queries": {k: {"total_qps": s[f"{k}_total_qps"], "server_qps": s[f"{k}_server_qps"]} for k in QUERY_RATE_CATEGORIES},
            "api": {"anonymous_rpm": s["api_anonymous_rpm"], "user_rpm": s["api_user_rpm"]}, "groups": groups}


def set_query_rates(dsn: str, revision: int, rates: dict[str, dict[str, float]]) -> None:
    columns = [f"{k}_{kind}" for k in QUERY_RATE_CATEGORIES for kind in ("total_qps", "server_qps")]
    values = [float(rates[k][kind]) for k in QUERY_RATE_CATEGORIES for kind in ("total_qps", "server_qps")]
    summary = ", ".join(f"{k} {rates[k]['total_qps']:g}/{rates[k]['server_qps']:g}" for k in QUERY_RATE_CATEGORIES)
    with _write(dsn, revision, f"query rates {summary}") as c:
        c.execute("UPDATE gdo_admin.settings SET " + ",".join(f"{col}=%s" for col in columns), values)


def set_api_limits(dsn: str, revision: int, anonymous_rpm: int, user_rpm: int) -> None:
    with _write(dsn, revision, f"api limits anonymous {anonymous_rpm}/min, user {user_rpm}/min") as c:
        c.execute("UPDATE gdo_admin.settings SET api_anonymous_rpm=%s,api_user_rpm=%s", (anonymous_rpm, user_rpm))


def save_api_group(dsn: str, revision: int, group_id: UUID | None, name: str, user_rpm: int | None,
                   group_rpm: int) -> None:
    name = name.strip()
    if not name:
        raise ValueError("Group name must not be empty")
    with _write(dsn, revision, f"{'edit' if group_id else 'add'} api group {name}") as c:
        clash = c.execute("SELECT id FROM gdo_admin.api_group WHERE lower(name)=lower(%s)", (name,)).fetchone()
        if clash and clash["id"] != group_id:
            raise Conflict("A group already has that name")
        if group_id is None:
            c.execute("INSERT INTO gdo_admin.api_group(name,user_rpm,group_rpm) VALUES(%s,%s,%s)", (name, user_rpm, group_rpm))
        elif not c.execute("UPDATE gdo_admin.api_group SET name=%s,user_rpm=%s,group_rpm=%s WHERE id=%s",
                           (name, user_rpm, group_rpm, group_id)).rowcount:
            raise NotFound("No such group")


def delete_api_group(dsn: str, revision: int, group_id: UUID) -> None:
    with _write(dsn, revision, f"delete api group {group_id}") as c:
        if not c.execute("DELETE FROM gdo_admin.api_group WHERE id=%s", (group_id,)).rowcount:
            raise NotFound("No such group")


def api_users(dsn: str, search: str = "", offset: int = 0, limit: int = 50) -> dict:
    with connect(dsn) as c:
        c.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        s = required(c.execute("SELECT revision,api_user_rpm FROM gdo_admin.settings").fetchone())
        where = "WHERE strpos(a.email,lower(%s))>0"
        users = c.execute(
            "SELECT a.id,a.email,a.created_at,a.last_login_at,l.group_id,l.user_rpm,"
            "COALESCE(l.user_rpm,g.user_rpm,%s) AS effective_rpm FROM gdo_admin.explorer_account a "
            "LEFT JOIN gdo_admin.api_user_limit l ON l.user_id=a.id LEFT JOIN gdo_admin.api_group g ON g.id=l.group_id "
            + where + " ORDER BY a.email LIMIT %s OFFSET %s", (s["api_user_rpm"], search, limit, offset)).fetchall()
        total = required(c.execute("SELECT count(*) AS n FROM gdo_admin.explorer_account a " + where, (search,)).fetchone())["n"]
        keys = c.execute("SELECT id,user_id,label,prefix,created_at,revoked_at FROM gdo_admin.api_key "
                         "WHERE user_id=ANY(%s) ORDER BY created_at", ([u["id"] for u in users],)).fetchall()
    for user in users:
        user["keys"] = [k for k in keys if k["user_id"] == user["id"]]
    return {"revision": s["revision"], "users": users, "total": total}


def set_user_limit(dsn: str, revision: int, user_id: UUID, group_id: UUID | None, user_rpm: int | None) -> None:
    with _write(dsn, revision, f"api limit for user {user_id}") as c:
        if not c.execute("SELECT 1 FROM gdo_admin.explorer_account WHERE id=%s", (user_id,)).fetchone():
            raise NotFound("No such Explorer account")
        if group_id and not c.execute("SELECT 1 FROM gdo_admin.api_group WHERE id=%s", (group_id,)).fetchone():
            raise NotFound("No such group")
        if group_id is None and user_rpm is None:
            c.execute("DELETE FROM gdo_admin.api_user_limit WHERE user_id=%s", (user_id,))
        else:
            c.execute("INSERT INTO gdo_admin.api_user_limit VALUES(%s,%s,%s) ON CONFLICT(user_id) "
                      "DO UPDATE SET group_id=excluded.group_id,user_rpm=excluded.user_rpm", (user_id, group_id, user_rpm))


def create_api_key(dsn: str, revision: int, user_id: UUID, label: str) -> dict:
    """Returns the key once; only its SHA-256 is stored."""
    label = label.strip()
    if not label:
        raise ValueError("Key label must not be empty")
    key = API_KEY_PREFIX + secrets.token_urlsafe(32)
    with _write(dsn, revision, f"create api key for user {user_id}") as c:
        if not c.execute("SELECT 1 FROM gdo_admin.explorer_account WHERE id=%s", (user_id,)).fetchone():
            raise NotFound("No such Explorer account")
        row = required(c.execute(
            "INSERT INTO gdo_admin.api_key(user_id,label,prefix,key_hash) VALUES(%s,%s,%s,%s) RETURNING id",
            (user_id, label, key[:12], hashlib.sha256(key.encode()).digest())).fetchone())
    return {"id": row["id"], "key": key}


def revoke_api_key(dsn: str, revision: int, key_id: UUID) -> None:
    with _write(dsn, revision, f"revoke api key {key_id}") as c:
        if not c.execute("UPDATE gdo_admin.api_key SET revoked_at=now() WHERE id=%s AND revoked_at IS NULL",
                         (key_id,)).rowcount:
            raise NotFound("No such active key")
