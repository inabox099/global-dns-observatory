"""Admit recurring work through the existing queue, never directly to workers."""
from datetime import datetime, timedelta

from global_dns_observatory.contracts.models import now
from global_dns_observatory.contracts.policy import PolicyScope
from global_dns_observatory.contracts.recurrence import can_recur
from global_dns_observatory.probes.policy_config import PolicyDenied, load_policy_config, policy_config_path
from global_dns_observatory.probes.registry import definition, is_protocol_probe
from global_dns_observatory.storage.postgres import database as db
from global_dns_observatory.sweep.targets import PRIMARY_TARGET, is_allowed_target


def feed_recurring(dsn: str, at: datetime | None = None) -> None:
    stamp = at or now()
    with db.connect(dsn) as c:
        # Serialize with inventory/config changes before taking the shared admission lock.
        c.execute("SELECT pg_advisory_xact_lock_shared(830002)")
        if db.required(c.execute("SELECT paused FROM gdo_admin.settings").fetchone())["paused"]:
            return
        rows = c.execute("SELECT t.*,n.canonical_name AS zone FROM gdo_admin.timer t "
                         "JOIN observatory.dns_name n USING(name_id) WHERE next_due_at<=%s "
                         "ORDER BY next_due_at,name_id,probe_type LIMIT 8 FOR UPDATE OF t SKIP LOCKED", (stamp,)).fetchall()
        if not rows:
            return
        c.execute("SELECT pg_advisory_xact_lock(830004)")
        live = "state IN ('queued','dispatched','running')"
        counts = db.required(c.execute("SELECT count(*) AS total,count(*) FILTER (WHERE recurring) AS recurring "
                                       "FROM observatory.probe_task WHERE " + live).fetchone())
        for r in rows:
            kind, target, due = r["probe_type"], r["zone"], r["next_due_at"]
            period = timedelta(minutes=r["interval_minutes"])
            next_due = due + (1 + (stamp-due)//period)*period
            c.execute("UPDATE gdo_admin.timer SET next_due_at=%s WHERE name_id=%s AND probe_type=%s",
                      (next_due, r["name_id"], kind))
            if (stamp-due > timedelta(seconds=10) or not can_recur(kind) or not is_allowed_target(target, PRIMARY_TARGET)
                    or counts["total"] >= db.OUTSTANDING_LIMIT - 1 or counts["recurring"] >= 4):
                continue
            if not c.execute("SELECT 1 FROM observatory.manual_entry WHERE name_id=%s AND withdrawn_revision_id IS NULL",
                             (r["name_id"],)).fetchone():
                continue
            key = f"recurring:{r['name_id']}:{kind}:{due.timestamp()}"
            if is_protocol_probe(kind):
                # One task per published nameserver address, or the selected one while it stays published.
                published = [p["endpoint"] for p in db.published_endpoints(c, target)]
                chosen = published if r["endpoint"] is None else [r["endpoint"]] if r["endpoint"] in published else []
                scopes: list[PolicyScope | None] = [
                    PolicyScope.model_validate({"probe_type": kind, "endpoint": ip}) for ip in chosen
                    if not c.execute("SELECT 1 FROM observatory.probe_task WHERE target=%s AND probe_type=%s "
                                     "AND endpoint=%s AND " + live, (target, kind, ip)).fetchone()
                ]
                keys = [f"{key}:{scope.endpoint}" for scope in scopes if scope]
            else:
                if c.execute("SELECT 1 FROM observatory.probe_task WHERE target=%s AND probe_type=%s AND " + live,
                             (target, kind)).fetchone():
                    continue
                scope = None
                if definition(kind).requires_endpoint:
                    if not r["endpoint"]:
                        continue
                    scope = PolicyScope.model_validate({"probe_type": kind, "endpoint": r["endpoint"], "parameters": r["parameters"]})
                    try:
                        load_policy_config(policy_config_path()).authorize(target, scope)
                    except PolicyDenied:
                        continue
                scopes, keys = [scope], [key]
            if not scopes or counts["total"] + len(scopes) > db.OUTSTANDING_LIMIT - 1:
                continue
            for scope, request_key in zip(scopes, keys):
                task = db.submit_in_transaction(c, target, request_key, kind, scope, recurring=True)
                c.execute("UPDATE gdo_admin.timer SET last_task_id=%s WHERE name_id=%s AND probe_type=%s",
                          (task, r["name_id"], kind))
                counts["recurring"] += 1
                counts["total"] += 1
