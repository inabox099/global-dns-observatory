import asyncio
import base64
import hashlib
import json
import os
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from unittest import mock
from uuid import uuid4

import dns.message
import dns.rcode
import psycopg
from psycopg import sql
from psycopg.conninfo import make_conninfo

from apps.scheduler import main as scheduler
from global_dns_observatory.contracts.models import (
    AXFRSummary, Attempt, Event, Manifest, RDAPHttpObservation, RDAPResult, Record, RecursionResult, Task,
    TraceResult, TransferResult, now, resolved_scope, scope_key,
)
from global_dns_observatory.contracts.policy import PolicyScope
from global_dns_observatory.probes.dns_trace.trace import Trace
from global_dns_observatory.probes.recursion_evidence import out_of_zone_names
from global_dns_observatory.settings import Settings
from global_dns_observatory.storage.postgres import database as db
from global_dns_observatory.storage.postgres import sweep as sweep_db
from global_dns_observatory.storage.clickhouse import history
from global_dns_observatory.sweep.targets import PRIMARY_TARGET, SWEEP_LABEL, sweep_zone
from global_dns_observatory.sweep.tld_list import TLD_LIST_URL, TldList
from global_dns_observatory.transport.rabbitmq.broker import open_channel, publish
from tests.fixtures.dns.scripted import ROOT, ScriptAdapter, delegation_world

AAA, BBB, CCC = (sweep_zone(tld) for tld in ("aaa", "bbb", "ccc"))
SWEEP_NAMES = SWEEP_LABEL + ".%"
REGISTRARS_PANEL = f"Registrars of existing {SWEEP_LABEL}.<tld> zones"


class FakeExchange:
    def __init__(self):
        self.published = []

    async def publish(self, message, routing_key, mandatory, timeout):
        self.published.append((routing_key, message.body))


class FakeChannel:
    """Stands in for the RabbitMQ channel so the scheduler's real publish path runs without a broker."""

    def __init__(self):
        self.default_exchange = FakeExchange()

    @property
    def granted(self) -> list[Task]:
        return [Task.model_validate_json(body) for queue, body in self.default_exchange.published
                if queue == "gdo.tasks"]


@unittest.skipUnless(os.environ.get("GDO_TEST_POSTGRES_DSN"), "Set GDO_TEST_POSTGRES_DSN for disposable database tests")
class PipelineTests(unittest.TestCase):
    def setUp(self):
        self.admin = os.environ["GDO_TEST_POSTGRES_DSN"]
        self.name = "gdo_test_" + uuid4().hex
        with psycopg.connect(self.admin, autocommit=True) as conn:
            conn.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(self.name)))
        self.dsn = make_conninfo(self.admin, dbname=self.name)
        self.directory = Path("deploy/postgres/migrations")
        with db.connect(self.dsn) as conn:
            conn.execute("CREATE SCHEMA observatory AUTHORIZATION observatory")
            conn.execute("GRANT USAGE ON SCHEMA observatory TO grafana_ro")
            conn.execute("ALTER DEFAULT PRIVILEGES FOR ROLE observatory IN SCHEMA observatory "
                         "GRANT SELECT ON TABLES TO grafana_ro")
        db.migrate(self.dsn, self.directory)
        self.tasks = []

    def tearDown(self):
        try:
            if os.environ.get("GDO_TEST_HISTORY") and self.tasks:
                with history.client(Settings.load()) as ch:
                    ch.command("ALTER TABLE trace_events DELETE WHERE task_id IN {ids:Array(UUID)} SETTINGS mutations_sync=1",
                               parameters={"ids": [str(task) for task in self.tasks]})
        finally:
            with psycopg.connect(self.admin, autocommit=True) as conn:
                conn.execute(sql.SQL("DROP DATABASE {}").format(sql.Identifier(self.name)))

    def inventory(self, entries=None):
        return db.apply_inventory(self.dsn, {"version": 1, "source": "test", "entries":
            entries if entries is not None else [{"zone": "fixture."}]}, "fixture.")

    def grant(self, policy_scope=None):
        self.inventory()
        task_id = db.submit(self.dsn, "fixture.", str(uuid4()), **({"policy_scope": policy_scope} if policy_scope else {}))
        self.tasks.append(task_id)
        startup = uuid4()
        db.heartbeat(self.dsn, startup, now())
        db.schedule(self.dsn)
        with db.connect(self.dsn) as conn:
            row = db.required(conn.execute("SELECT payload FROM observatory.dispatch_outbox "
                                          "WHERE payload->>'task_id'=%s", (str(task_id),)).fetchone())
        return Task.model_validate(row["payload"])

    def events(self, task, *, value="ns.fixture.", age=0, complete=True):
        stamp = now() + timedelta(seconds=age)
        attempt = Attempt(branch="main", qname="fixture.", qtype="NS", endpoint="192.0.2.1",
                          port=53, transport="udp", started_at=stamp, finished_at=stamp,
                          duration_ms=1, outcome="response", flags=1024, rcode=0, request_wire="")
        record = Record(measurement_id=attempt.measurement_id, zone="fixture.", parent_zone=".",
                        owner="fixture.", rrtype="NS", value=value, role="parent_ns", ttl=300,
                        endpoint=attempt.endpoint, observed_at=stamp)
        result = TraceResult(target=task.target, completeness="complete" if complete else "partial",
                             reason="fixture", records=[record], attempt_count=1,
                             scope_complete=[scope_key("parent_ns", "fixture.", ".", attempt.endpoint)] if complete else [],
                             started_at=stamp, finished_at=stamp)
        events = [Event.for_task(task, kind="attempt", attempt=attempt), Event.for_task(task, kind="result", result=result)]
        events.append(Event.for_task(task, kind="finished", manifest=Manifest(
            members={str(e.event_id): e.digest() for e in events}, result_event_id=events[1].event_id,
        )))
        return events

    def ingest_trace(self, limit=128, nsids=None):
        task = self.grant()
        adapter = ScriptAdapter(delegation_world, limit)
        result = Trace(adapter, [ROOT], ["v4"]).run(task.target)
        for attempt in adapter.attempts:
            attempt.nsid = (nsids or {}).get((attempt.endpoint, attempt.qname))
        events = [Event.for_task(task, kind="attempt", attempt=a) for a in adapter.attempts]
        events.append(Event.for_task(task, kind="result", result=result))
        events.append(Event.for_task(task, kind="finished", manifest=Manifest(
            members={str(e.event_id): e.digest() for e in events}, result_event_id=events[-1].event_id,
        )))
        for event in events:
            db.ingest(self.dsn, event)
        self.assertEqual(db.status(self.dsn, task.task_id)["state"], "complete")
        return result

    def test_policy_idempotency_scope(self):
        self.inventory()
        scope = PolicyScope(probe_type="zone_transfer", endpoint="2606:4700:0:0:0:0:0:1111")
        run = db.submit(self.dsn, "fixture.", "test-key", policy_scope=scope)
        self.assertEqual(run, db.submit(self.dsn, "fixture.", "test-key", policy_scope=PolicyScope(
            probe_type="zone_transfer", endpoint="2606:4700::1111")))
        for conflict in (None, PolicyScope(probe_type="resolver_behavior", endpoint="2606:4700::1111"),
                         PolicyScope(probe_type="zone_transfer", endpoint="1.1.1.1")):
            with self.assertRaises(ValueError):
                db.submit(self.dsn, "fixture.", "test-key", policy_scope=conflict)

    def policy_events(self, task, *, wrong_reference=False):
        stamp = now()
        scope = task.policy_scope
        is_axfr = scope.probe_type == "zone_transfer"
        summary = AXFRSummary(bytes_received=35, messages_received=1, records_received=0) if is_axfr else None
        qname = task.target if is_axfr else "3b70ce75553e1511a86ae046d2d448ef.controlled.example."
        attempt = Attempt(branch=scope.probe_type, qname=qname, qtype="AXFR" if is_axfr else "A",
                          endpoint=scope.endpoint, port=53, transport="tcp" if is_axfr else "udp",
                          started_at=stamp, finished_at=stamp, duration_ms=0, outcome="response", rcode=5,
                          request_wire="", axfr_summary=summary)
        fields = dict(target=task.target, endpoint=scope.endpoint, reason="refused", completeness="complete",
                      attempt_count=1, started_at=stamp, finished_at=stamp,
                      measurement_ids=[uuid4() if wrong_reference else attempt.measurement_id])
        if summary:
            result = TransferResult(verdict="refused", transfer_started=False, **fields, **summary.model_dump())
        else:
            result = RecursionResult(verdict="recursion_refused", qname=qname, recursion_available=False, **fields)
        members = [Event.for_task(task, kind="attempt", attempt=attempt), Event.for_task(task, kind="result", result=result)]
        return [*members, Event.for_task(task, kind="finished", manifest=Manifest(
            members={str(e.event_id): e.digest() for e in members}, result_event_id=members[1].event_id))]

    def out_of_zone_events(self, task, **overrides):
        stamp = now()
        names = out_of_zone_names(task.target)
        attempts = []
        for name in names:
            query = dns.message.make_query(name, "A")
            response = dns.message.make_response(query)
            response.set_rcode(dns.rcode.REFUSED)
            attempts.append(Attempt(
                branch="resolver_behavior", qname=name, qtype="A", endpoint=task.policy_scope.endpoint, port=53,
                transport="udp", started_at=stamp, finished_at=stamp, duration_ms=1, outcome="response", rcode=5,
                flags=response.flags, request_wire=base64.b64encode(query.to_wire()).decode(),
                response_wire=base64.b64encode(response.to_wire()).decode()))
        result = RecursionResult(**{
            "target": task.target, "endpoint": task.policy_scope.endpoint, "verdict": "recursion_refused",
            "method": "out_of_zone", "completeness": "complete", "reason": "refused", "qname": None,
            "query_names": names, "recursion_available": False, "attempt_count": len(attempts),
            "measurement_ids": [a.measurement_id for a in attempts], "started_at": stamp, "finished_at": stamp,
            **overrides})
        members = [*(Event.for_task(task, kind="attempt", attempt=a) for a in attempts),
                   Event.for_task(task, kind="result", result=result)]
        return [*members, Event.for_task(task, kind="finished", manifest=Manifest(
            members={str(e.event_id): e.digest() for e in members}, result_event_id=members[-1].event_id))]

    def test_out_of_zone_recursion_is_recomputed_on_ingest(self):
        task = self.grant(PolicyScope(probe_type="resolver_behavior", endpoint="9.9.9.1"))
        for event in self.out_of_zone_events(task):
            db.ingest(self.dsn, event)
        status = db.status(self.dsn, task.task_id)
        self.assertEqual((status["state"], status["verdict"], status["completeness"]),
                         ("complete", "recursion_refused", "complete"))
        for claim in ({"verdict": "recursion_observed", "reason": "resolved_out_of_zone_names"},
                      {"recursion_available": True}):
            with self.subTest(claim=claim):
                forged = self.grant(PolicyScope(probe_type="resolver_behavior", endpoint="9.9.9.1"))
                with self.assertRaisesRegex(ValueError, "Recursion verdict"):
                    for event in self.out_of_zone_events(forged, **claim):
                        db.ingest(self.dsn, event)
                self.assertNotEqual(db.status(self.dsn, forged.task_id)["state"], "complete")
                # The rejected task stays live; release it so the scheduler can dispatch the next grant.
                self.finish_tasks("expired")

    def test_published_endpoints_are_the_targets_own_nameserver_addresses(self):
        with db.connect(self.dsn) as conn:
            self.assertEqual(db.published_endpoints(conn, "fixture."), [])
        self.ingest_trace()
        with db.connect(self.dsn) as conn:
            published = db.published_endpoints(conn, "fixture.")
        self.assertEqual(published, [
            {"endpoint": "9.9.9.1", "hosts": ["ns1.fixture."]},
            {"endpoint": "9.9.9.2", "hosts": ["ns.provider."]},
            {"endpoint": "9.9.9.5", "hosts": ["ns.provider."]},
            {"endpoint": "2620:fe::fe", "hosts": ["ns.provider."]},
        ])

    def test_policy_manifest_rejects_mismatched_evidence(self):
        task = self.grant(PolicyScope(probe_type="zone_transfer", endpoint="1.1.1.1"))
        with self.assertRaisesRegex(ValueError, "scope"):
            db.ingest(self.dsn, self.events(task.model_copy(update={"policy_scope": None}))[0])
        other = task.model_copy(update={"policy_scope": PolicyScope(probe_type="zone_transfer", endpoint="1.0.0.1")})
        with self.assertRaisesRegex(ValueError, "scope"):
            db.ingest(self.dsn, self.policy_events(other)[0])
        first, second, finished = self.policy_events(task, wrong_reference=True)
        db.ingest(self.dsn, first)
        db.ingest(self.dsn, second)
        with self.assertRaisesRegex(ValueError, "measurement"):
            db.ingest(self.dsn, finished)

    def test_policy_result_does_not_mutate_inventory(self):
        self.ingest_trace()
        task = self.grant(PolicyScope(probe_type="zone_transfer", endpoint="1.1.1.1"))
        def snapshot():
            with db.connect(self.dsn) as conn:
                return [conn.execute(f"SELECT * FROM observatory.{table} ORDER BY 1,2").fetchall()
                        for table in ("current_record", "discovery_evidence")]
        before = snapshot()
        for event in self.policy_events(task):
            db.ingest(self.dsn, event)
        self.assertEqual(before, snapshot())
        status = db.status(self.dsn, task.task_id)
        self.assertEqual((status["probe_type"], status["endpoint"], status["verdict"], status["completeness"]),
                         ("zone_transfer", "1.1.1.1", "refused", "complete"))

    def test_trace_run_picker_excludes_policy_probes(self):
        trace = self.grant()
        for event in self.events(trace):
            db.ingest(self.dsn, event)
        self.grant(PolicyScope(probe_type="zone_transfer", endpoint="1.1.1.1"))
        dashboard = json.loads(Path("deploy/grafana/dashboards/ns-glue.json").read_text())
        picker = next(item["query"] for item in dashboard["templating"]["list"] if item["name"] == "run_id")
        with db.connect(self.dsn) as conn:
            runs = conn.execute(picker.replace("${target:sqlstring}", "%s"), ("fixture.",)).fetchall()
        self.assertEqual([row["__value"] for row in runs], [str(trace.task_id)])

    def test_nameserver_addresses_server_checks_and_instances(self):
        nsids = {(ROOT, "."): b"root-a".hex(), (ROOT, "fixture."): b"root-b".hex(),
                 ("9.9.9.5", "fixture."): b"pop-ams".hex()}
        result = self.ingest_trace(nsids=nsids)
        with db.connect(self.dsn) as conn:
            review = {(r["zone"], r["nameserver"]): (r["bailiwick"], r["address_status"], r["address_outcome"], r["addresses"])
                      for r in conn.execute("SELECT * FROM observatory.nameserver_review WHERE target='fixture.'")}
            self.assertEqual(review[("fixture.", "ns1.fixture.")], ("in", "glue", None, "9.9.9.1"))
            self.assertEqual(review[("fixture.", "ns.provider.")],
                             ("sibling", "resolved", "resolved", "2620:fe::fe, 9.9.9.2, 9.9.9.5"))
            self.assertEqual(review[("provider.", "ns.provider.")][1], "glue+resolved")
            self.assertEqual(review[("provider.", "gone.other.")], ("sibling", "no_address", "nxdomain", "not_observed"))
            self.assertEqual(review[("other.", "ns.deep.")], ("sibling", "not_attempted", "skipped:depth_limit", "not_observed"))
            empty = conn.execute("SELECT scope_status FROM observatory.scope_status WHERE role='resolved' AND zone='gone.other.'").fetchone()
            self.assertEqual(empty, {"scope_status": "complete_empty"})
            self.assertIn(resolved_scope("gone.other.", "other.", "9.9.9.3"), result.scope_complete)
            checks = {r["address"]: (r["outcome"], r["soa_serial"], r["serial_status"], r["nsid"], r["nameservers"])
                      for r in conn.execute("SELECT * FROM observatory.zone_server_status WHERE zone='fixture.'")}
            self.assertEqual(checks, {
                "9.9.9.1": ("ok", 7, "consistent", None, "ns1.fixture."),
                "9.9.9.2": ("rcode_error", None, None, None, "ns.provider."),
                "9.9.9.5": ("ok", 7, "consistent", "pop-ams", "ns.provider."),
            })
            addresses = {r["address"]: (r["ip_version"], r["sources"], r["glue_from"], r["answered_by"])
                         for r in conn.execute("SELECT * FROM observatory.nameserver_address WHERE nameserver='ns.provider.'")}
            self.assertEqual(addresses, {"9.9.9.2": ("v4", "glue+resolved", ".", "provider."),
                                         "9.9.9.5": ("v4", "resolved", None, "provider."),
                                         "2620:fe::fe": ("v6", "resolved", None, "provider.")})
            overview = conn.execute("SELECT * FROM observatory.nameserver_overview WHERE nameserver='ns.provider.'").fetchone()
            self.assertEqual((overview["address_count"], overview["ipv4_count"], overview["ipv6_count"],
                              overview["address_outcome"], overview["checks_ok"], overview["checks_total"]),
                             (3, 2, 1, "resolved", 1, 2))
            root = conn.execute("SELECT anycast_status,anycast_basis FROM observatory.dns_server WHERE address=%s", (ROOT,)).fetchone()
            self.assertEqual(root, {"anycast_status": "suspected", "anycast_basis": "multiple_nsid_single_site"})
            conn.execute("UPDATE observatory.dns_server SET anycast_status='unicast',anycast_basis='operator' WHERE address=%s", (ROOT,))
            conn.commit()
        # A later run that runs out of budget must not erase conclusive outcomes or operator assertions.
        self.ingest_trace(limit=6, nsids={(ROOT, "."): b"root-c".hex()})
        with db.connect(self.dsn) as conn:
            outcomes = {r["nameserver"]: r["address_outcome"] for r in conn.execute(
                "SELECT nameserver,address_outcome FROM observatory.nameserver_overview")}
            self.assertEqual(outcomes["dns.other."], "resolved")
            self.assertEqual(outcomes["ns.deep."], "skipped:depth_limit")
            self.assertEqual(conn.execute("SELECT anycast_status FROM observatory.dns_server WHERE address=%s",
                                          (ROOT,)).fetchone()["anycast_status"], "unicast")
            self.assertEqual(conn.execute("SELECT count(*) n FROM observatory.server_instance_observation "
                                          "WHERE nsid_text LIKE 'root-%%'").fetchone()["n"], 3)
            conn.execute("SET ROLE grafana_ro")
            for view in ("nameserver_review", "nameserver_overview", "nameserver_address", "zone_server_status"):
                conn.execute(sql.SQL("SELECT * FROM observatory.{} LIMIT 1").format(sql.Identifier(view))).fetchall()

    def test_address_status_flags_missing_and_borrowed_glue(self):
        task = self.grant()
        stamp = now()
        attempt = Attempt(branch="main", qname="fixture.", qtype="NS", endpoint="192.0.2.1", port=53,
                          transport="udp", started_at=stamp, finished_at=stamp, duration_ms=1,
                          outcome="response", flags=0, rcode=0, request_wire="")

        def record(zone, role, owner, rrtype, value):
            return Record(measurement_id=attempt.measurement_id, zone=zone, parent_zone=".", owner=owner,
                          rrtype=rrtype, value=value, role=role, ttl=300, endpoint=attempt.endpoint,
                          observed_at=stamp)

        records = [record("fixture.", "parent_ns", "fixture.", "NS", "ns1.fixture."),
                   record("fixture.", "parent_ns", "fixture.", "NS", "ns.other."),
                   record("other.", "parent_ns", "other.", "NS", "ns.other."),
                   record("other.", "glue", "ns.other.", "A", "192.0.2.53")]
        scopes = [scope_key(role, zone, ".", attempt.endpoint)
                  for role in ("parent_ns", "glue") for zone in ("fixture.", "other.")]
        result = TraceResult(target=task.target, completeness="complete", reason="fixture", records=records,
                             attempt_count=1, scope_complete=scopes, started_at=stamp, finished_at=stamp)
        events = [Event.for_task(task, kind="attempt", attempt=attempt), Event.for_task(task, kind="result", result=result)]
        events.append(Event.for_task(task, kind="finished", manifest=Manifest(
            members={str(e.event_id): e.digest() for e in events}, result_event_id=events[1].event_id,
        )))
        for event in events:
            db.ingest(self.dsn, event)
        with db.connect(self.dsn) as conn:
            review = {(r["zone"], r["nameserver"]): (r["bailiwick"], r["address_status"], r["addresses"])
                      for r in conn.execute("SELECT * FROM observatory.nameserver_review WHERE target='fixture.'")}
        self.assertEqual(review, {
            ("fixture.", "ns1.fixture."): ("in", "missing_glue_in_bailiwick", "not_observed"),
            ("fixture.", "ns.other."): ("sibling", "glue_other_zone", "192.0.2.53"),
            ("other.", "ns.other."): ("in", "glue", "192.0.2.53"),
        })

    def test_resolved_scope_requires_matching_authoritative_answer(self):
        task = self.grant()
        attempt, result, manifest = self.events(task)
        result.result.scope_complete.append(resolved_scope("ns.other.", "other.", "192.0.2.1"))
        manifest.manifest.members[str(result.event_id)] = result.digest()
        db.ingest(self.dsn, attempt)
        db.ingest(self.dsn, result)
        with self.assertRaisesRegex(ValueError, "no supporting record set"):
            db.ingest(self.dsn, manifest)

    def test_inventory_revision_replay_withdrawal_and_validation(self):
        first = self.inventory()
        self.assertEqual(self.inventory(), first)
        middle = self.inventory([])
        self.assertNotEqual(first, middle)
        self.assertNotIn(self.inventory(), {first, middle})
        with self.assertRaises(ValueError):
            self.inventory([{"zone": "printer_1.local."}])
        with db.connect(self.dsn) as conn:
            self.assertEqual(conn.execute("SELECT expected_ns FROM observatory.manual_entry").fetchone()["expected_ns"], None)
            self.assertEqual(conn.execute("SELECT count(*) n FROM observatory.source_revision").fetchone()["n"], 3)

    def test_reorder_replay_conflict_and_late_evidence(self):
        task = self.grant()
        events = self.events(task)
        for event in reversed(events):
            db.ingest(self.dsn, event)
        for event in events:
            db.ingest(self.dsn, event)
        self.assertEqual(db.status(self.dsn, task.task_id)["state"], "complete")
        with db.connect(self.dsn) as conn:
            self.assertEqual(conn.execute("SELECT count(*) n FROM observatory.received_event").fetchone()["n"], 3)
            self.assertEqual(conn.execute("SELECT count(*) n FROM observatory.zone_delegation_evidence").fetchone()["n"], 1)
            self.assertEqual(conn.execute("SELECT count(*) n FROM observatory.zone WHERE inventory_role='dependency' "
                                         "AND tracking_state='tracked'").fetchone()["n"], 0)
        with self.assertRaisesRegex(ValueError, "Conflicting"):
            db.ingest(self.dsn, events[0].model_copy(update={"event_at": now()}))
        with self.assertRaisesRegex(ValueError, "after a completed"):
            db.ingest(self.dsn, events[0].model_copy(update={"event_id": uuid4()}))

    def test_missing_manifest_and_foreign_measurement_never_complete(self):
        task = self.grant()
        attempt, result, manifest = self.events(task)
        db.ingest(self.dsn, attempt)
        result.result.records[0].measurement_id = uuid4()
        db.ingest(self.dsn, result)
        self.assertEqual(db.status(self.dsn, task.task_id)["state"], "dispatched")
        manifest.manifest.members[str(result.event_id)] = result.digest()
        with self.assertRaisesRegex(ValueError, "responding measurement"):
            db.ingest(self.dsn, manifest)
        with db.connect(self.dsn) as conn:
            self.assertEqual(conn.execute("SELECT count(*) n FROM observatory.current_record").fetchone()["n"], 0)

    def test_old_and_partial_observations_cannot_withdraw(self):
        for age, complete, value in ((0, True, "new.fixture."), (-10, True, "old.fixture."), (1, False, "extra.fixture.")):
            task = self.grant()
            for event in self.events(task, value=value, age=age, complete=complete):
                db.ingest(self.dsn, event)
        with db.connect(self.dsn) as conn:
            values = {r["value"] for r in conn.execute("SELECT value FROM observatory.current_record")}
        self.assertEqual(values, {"new.fixture.", "extra.fixture."})

    def test_one_active_idempotent_request_and_expiry(self):
        task = self.grant()
        second = db.submit(self.dsn, "fixture.", "same")
        self.assertEqual(second, db.submit(self.dsn, "fixture.", "same"))
        db.schedule(self.dsn)
        with db.connect(self.dsn) as conn:
            self.assertEqual(conn.execute("SELECT count(*) n FROM observatory.probe_execution").fetchone()["n"], 1)
            conn.execute("UPDATE observatory.probe_execution SET expires_at=now()-interval '1 second'")
        db.schedule(self.dsn)
        self.assertEqual(db.status(self.dsn, task.task_id)["state"], "dispatched")
        with db.connect(self.dsn) as conn:
            self.assertEqual(conn.execute("SELECT count(*) n FROM observatory.probe_execution WHERE allowance IS NULL"
                                          ).fetchone()["n"], 2)
            conn.execute("UPDATE observatory.probe_execution SET expires_at=now()-interval '1 second'")
        db.schedule(self.dsn)
        self.assertEqual(db.status(self.dsn, task.task_id)["state"], "expired")

    def test_no_outstanding_or_daily_limit_and_concurrent_grants(self):
        task = self.grant()
        with db.connect(self.dsn) as conn:
            conn.execute("UPDATE observatory.probe_task SET state='complete'")
            conn.execute("UPDATE observatory.probe_execution SET state='finished'")
            for _ in range(200):
                conn.execute("INSERT INTO observatory.probe_execution(execution_id,task_id,worker_startup,"
                             "expires_at,allowance,state) VALUES(%s,%s,%s,now(),128,'expired')",
                             (uuid4(), task.task_id, task.worker_startup))
        queued = [db.submit(self.dsn, "fixture.", f"queue-{i}") for i in range(150)]

        def dispatched_after(concurrency):
            db.heartbeat(self.dsn, task.worker_startup, now())
            db.schedule(self.dsn, concurrency)
            with db.connect(self.dsn) as conn:
                return conn.execute("SELECT count(*) AS n FROM observatory.probe_task "
                                    "WHERE state='dispatched' AND task_id=ANY(%s)", (queued,)).fetchone()["n"]

        self.assertEqual(dispatched_after(4), 4)
        self.assertEqual(dispatched_after(4), 4)
        self.assertEqual(dispatched_after(6), 6)
        with self.assertRaisesRegex(ValueError, "Stale"):
            db.heartbeat(self.dsn, uuid4(), now() - timedelta(seconds=30))

    def tld_list(self, version=2026112901, tlds=("aaa", "bbb", "ccc")):
        digest = hashlib.sha256(f"{version}:{','.join(tlds)}".encode()).hexdigest()
        return TldList(TLD_LIST_URL, version, now(), tuple(tlds), digest)

    def start_sweep(self, **options):
        sweep_db.store_tld_list(self.dsn, self.tld_list())
        return sweep_db.start_sweep(self.dsn, **options)

    def sweep_tasks(self):
        with db.connect(self.dsn) as conn:
            return conn.execute(
                "SELECT t.task_id,t.target,t.probe_type,t.state,t.error FROM observatory.sweep_item i "
                "JOIN observatory.probe_task t USING(task_id) ORDER BY i.ordinal").fetchall()

    def dispatch(self):
        startup = self.__dict__.setdefault("startup", uuid4())
        db.heartbeat(self.dsn, startup, now())
        db.schedule(self.dsn)
        with db.connect(self.dsn) as conn:
            row = conn.execute(
                "SELECT o.payload FROM observatory.dispatch_outbox o JOIN observatory.probe_task t USING(execution_id) "
                "WHERE t.state='dispatched'").fetchone()
        return Task.model_validate(row["payload"]) if row else None

    def allowances(self):
        with db.connect(self.dsn) as conn:
            return [r["allowance"] for r in conn.execute(
                "SELECT allowance FROM observatory.probe_execution ORDER BY reserved_at,execution_id")]

    def finish_tasks(self, state="complete"):
        with db.connect(self.dsn) as conn:
            conn.execute("UPDATE observatory.probe_task SET state=%s WHERE state IN ('queued','dispatched','running')",
                         (state,))

    def seal(self, task, result, *attempts):
        events = [Event.for_task(task, kind="attempt", attempt=a) for a in attempts]
        events.append(Event.for_task(task, kind="result", result=result))
        events.append(Event.for_task(task, kind="finished", manifest=Manifest(
            members={str(e.event_id): e.digest() for e in events}, result_event_id=events[-1].event_id)))
        return events

    def nxdomain_events(self, task):
        stamp = now()
        attempt = Attempt(branch="main", qname=task.target, qtype="NS", endpoint="192.0.2.1", port=53,
                          transport="udp", started_at=stamp, finished_at=stamp, duration_ms=1, outcome="response",
                          flags=1024, rcode=3, request_wire="")
        result = TraceResult(target=task.target, completeness="partial", reason="authoritative_negative:rcode=3",
                             records=[], attempt_count=1, scope_complete=[], started_at=stamp, finished_at=stamp)
        return self.seal(task, result, attempt)

    def rdap_events(self, task):
        stamp = now()
        observation = RDAPHttpObservation(
            stage="registry", url="https://rdap.example/domain/" + AAA.rstrip("."), status_code=200,
            content_type="application/rdap+json", response_bytes=10, response_sha256="0" * 64, redirects=[])
        result = RDAPResult(
            target=task.target, completeness="complete", verdict="found", reason="found", lookup_subject=task.target,
            registrar_name="Example Registrar", registrar_iana_id="42", bootstrap_cached=True,
            bootstrap_fetched_at=stamp, observations=[observation], attempt_count=1, started_at=stamp, finished_at=stamp)
        return self.seal(task, result)

    def test_tld_list_storage_is_idempotent_and_never_downgrades(self):
        first = self.tld_list()
        version_id, stored = sweep_db.store_tld_list(self.dsn, first)
        self.assertTrue(stored)
        self.assertEqual(sweep_db.store_tld_list(self.dsn, first), (version_id, False))
        with self.assertRaisesRegex(ValueError, "not newer"):
            sweep_db.store_tld_list(self.dsn, self.tld_list(version=first.version - 1, tlds=("aaa", "zzz")))
        newer_id, stored = sweep_db.store_tld_list(
            self.dsn, self.tld_list(version=first.version + 1, tlds=("aaa", "bbb", "ccc", "ddd")))
        self.assertTrue(stored)
        self.assertNotEqual(version_id, newer_id)
        latest = sweep_db.latest_tld_list(self.dsn)
        self.assertEqual((latest["version_id"], latest["entry_count"]), (newer_id, 4))

    def test_sweep_registers_every_zone_and_feeds_a_bounded_idempotent_window(self):
        sweep_db.store_tld_list(self.dsn, self.tld_list())
        with self.assertRaisesRegex(ValueError, "allowance"):
            sweep_db.start_sweep(self.dsn, trace_allowance=0)
        sweep_id = sweep_db.start_sweep(self.dsn, window_size=2)
        with self.assertRaisesRegex(ValueError, "already active"):
            sweep_db.start_sweep(self.dsn)
        with db.connect(self.dsn) as conn:
            names = [r["canonical_name"] for r in conn.execute(
                "SELECT canonical_name FROM observatory.dns_name WHERE canonical_name LIKE %s ORDER BY 1", (SWEEP_NAMES,))]
        self.assertEqual(names, [AAA, BBB, CCC])
        self.assertEqual(sweep_db.feed_sweeps(self.dsn), 2)
        self.assertEqual(sweep_db.feed_sweeps(self.dsn), 0)
        self.assertEqual([(t["target"], t["probe_type"]) for t in self.sweep_tasks()],
                         [(AAA, "dns_trace"), (AAA, "rdap_enrich")])
        with db.connect(self.dsn) as conn:
            keys = [r["request_key"] for r in conn.execute("SELECT request_key FROM observatory.probe_task ORDER BY 1")]
        self.assertEqual(keys, sorted(sweep_db.request_key(sweep_id, p, AAA) for p in ("dns_trace", "rdap_enrich")))
        for expected in (2, 2):
            self.finish_tasks()
            self.assertEqual(sweep_db.feed_sweeps(self.dsn), expected)
        self.finish_tasks()
        self.assertEqual(sweep_db.feed_sweeps(self.dsn), 0)
        self.assertEqual(sweep_db.sweep_status(self.dsn)["sweep"]["state"], "complete")
        self.assertEqual(len(self.sweep_tasks()), 6)
        sweep_db.start_sweep(self.dsn)

    def test_sweep_yields_to_manual_tasks_pauses_and_cancels(self):
        self.inventory()
        self.start_sweep(window_size=2)
        sweep_db.feed_sweeps(self.dsn)
        manual = db.submit(self.dsn, "fixture.", "manual-first")
        first = self.dispatch()
        self.assertEqual(first.task_id, manual)
        with db.connect(self.dsn) as conn:
            conn.execute("UPDATE observatory.probe_task SET state='complete' WHERE task_id=%s", (manual,))
            conn.execute("UPDATE observatory.probe_execution SET state='finished'")
        sweep_db.set_sweep_state(self.dsn, "pause")
        sweep_db.feed_sweeps(self.dsn)
        self.assertIsNone(self.dispatch())
        with self.assertRaisesRegex(ValueError, "nothing to pause"):
            sweep_db.set_sweep_state(self.dsn, "pause")
        sweep_db.set_sweep_state(self.dsn, "resume")
        self.assertEqual(self.dispatch().target, AAA)
        sweep_db.set_sweep_state(self.dsn, "cancel")
        states = [(t["state"], t["error"]) for t in self.sweep_tasks()]
        self.assertEqual(states, [("dispatched", None), ("failed", "sweep_cancelled")])
        self.assertEqual(sweep_db.sweep_status(self.dsn)["sweep"]["state"], "cancelled")
        self.assertEqual(sweep_db.feed_sweeps(self.dsn), 0)

    def test_sweep_reserves_then_reconciles_budget_and_classifies_results(self):
        self.start_sweep(window_size=1, trace_allowance=16)
        sweep_db.feed_sweeps(self.dsn)
        trace = self.dispatch()
        self.assertEqual((trace.target, trace.probe_type, trace.max_attempts), (AAA, "dns_trace", 16))
        self.assertEqual(self.allowances(), [16])
        for event in self.nxdomain_events(trace):
            db.ingest(self.dsn, event)
        self.assertEqual(self.allowances(), [1])
        self.assertEqual(sweep_db.sweep_status(self.dsn)["outcomes"], {"nonexistent": 1, "pending": 2})
        sweep_db.feed_sweeps(self.dsn)
        rdap = self.dispatch()
        self.assertEqual((rdap.target, rdap.probe_type, rdap.max_attempts), (AAA, "rdap_enrich", 12))
        self.assertEqual(self.allowances(), [1, 12])
        for event in self.rdap_events(rdap):
            db.ingest(self.dsn, event)
        self.assertEqual(self.allowances(), [1, 1])
        with db.connect(self.dsn) as conn:
            self.assertEqual(conn.execute("SELECT charged,daily_limit FROM observatory.attempt_budget_daily").fetchall(),
                             [{"charged": 2, "daily_limit": None}])
        report = sweep_db.sweep_report(self.dsn)
        self.assertEqual([(z["zone"], z["registrar_name"], z["registrar_iana_id"]) for z in report["zones"]],
                         [(AAA, "Example Registrar", "42")])
        self.assertEqual(report["rdap"], {"found": 1, "pending": 2})

    def sweep_row(self):
        with db.connect(self.dsn) as conn:
            return conn.execute("SELECT * FROM observatory.sweep ORDER BY created_at DESC LIMIT 1").fetchone()

    def make_refresh_due(self):
        with db.connect(self.dsn) as conn:
            conn.execute("UPDATE observatory.sweep SET next_refresh_at=now() WHERE state='pending'")

    async def run_scheduler(self, channel, fetch):
        """Run the scheduler's real loops against a fake worker until the sweep leaves pending/active."""
        startup = uuid4()
        handled = 0
        ready = Path(self.enterContext(tempfile.TemporaryDirectory())) / "ready"
        running = asyncio.create_task(scheduler.run(channel, self.dsn, fetch=fetch, interval=0.02, ready=ready))
        try:
            async with asyncio.timeout(60):
                while True:
                    if running.done():
                        running.result()
                    await asyncio.to_thread(db.heartbeat, self.dsn, startup, now())
                    while handled < len(channel.granted):
                        task = channel.granted[handled]
                        handled += 1
                        events = self.rdap_events(task) if task.probe_type == "rdap_enrich" else self.nxdomain_events(task)
                        for event in events:
                            await asyncio.to_thread(db.ingest, self.dsn, event)
                    state = (await asyncio.to_thread(sweep_db.sweep_status, self.dsn))["sweep"]["state"]
                    if state not in ("pending", "active"):
                        self.assertTrue(ready.exists())
                        return
                    await asyncio.sleep(0.02)
        finally:
            running.cancel()
            await asyncio.gather(running, return_exceptions=True)

    def test_scheduler_runs_a_requested_sweep_without_any_cli_refresh(self):
        listing = self.tld_list()
        fetches = []

        def fetch():
            fetches.append(1)
            return listing

        # The operator only records the request: nothing is fetched or stored until the scheduler acts.
        sweep_db.request_sweep(self.dsn, window_size=2)
        self.assertIsNone(sweep_db.latest_tld_list(self.dsn))
        self.assertEqual(sweep_db.sweep_status(self.dsn)["sweep"]["state"], "pending")
        self.assertEqual(fetches, [])

        channel = FakeChannel()
        asyncio.run(self.run_scheduler(channel, fetch))

        self.assertEqual(len(fetches), 1)
        stored = sweep_db.latest_tld_list(self.dsn)
        self.assertEqual((stored["iana_version"], stored["entry_count"], stored["sha256"]),
                         (listing.version, 3, listing.sha256))
        status = sweep_db.sweep_status(self.dsn)
        self.assertEqual((status["sweep"]["state"], status["sweep"]["list_source"], status["sweep"]["entry_count"]),
                         ("complete", "latest", 3))
        self.assertEqual({queue for queue, _ in channel.default_exchange.published}, {"gdo.tasks"})
        expected = sorted((sweep_zone(tld), probe) for tld in ("aaa", "bbb", "ccc") for probe in ("dns_trace", "rdap_enrich"))
        self.assertEqual(sorted((task.target, task.probe_type) for task in channel.granted), expected)
        self.assertEqual(status["progress"], {"dns_trace": {"partial": 3}, "rdap_enrich": {"complete": 3}})
        self.assertEqual(status["outcomes"], {"nonexistent": 3})
        with db.connect(self.dsn) as conn:
            names = [r["canonical_name"] for r in conn.execute(
                "SELECT canonical_name FROM observatory.dns_name WHERE canonical_name LIKE %s ORDER BY 1", (SWEEP_NAMES,))]
        self.assertEqual(names, [AAA, BBB, CCC])
        self.assertEqual([(z["zone"], z["registrar_name"]) for z in sweep_db.sweep_report(self.dsn)["zones"]],
                         [(sweep_zone(tld), "Example Registrar") for tld in ("aaa", "bbb", "ccc")])

    def test_a_slow_iana_fetch_never_delays_task_dispatch(self):
        self.inventory()
        sweep_db.request_sweep(self.dsn)
        release = threading.Event()
        entered = threading.Event()

        def stuck():
            entered.set()
            release.wait(30)
            raise ValueError("fetch released by the test")

        channel = FakeChannel()

        async def drive():
            startup = uuid4()
            ready = Path(self.enterContext(tempfile.TemporaryDirectory())) / "ready"
            running = asyncio.create_task(scheduler.run(channel, self.dsn, fetch=stuck, interval=0.02, ready=ready))
            try:
                async with asyncio.timeout(30):
                    self.assertTrue(await asyncio.to_thread(entered.wait, 20))
                    manual = await asyncio.to_thread(db.submit, self.dsn, "fixture.", "manual-while-fetching")
                    while not channel.granted:
                        if running.done():
                            running.result()
                        await asyncio.to_thread(db.heartbeat, self.dsn, startup, now())
                        await asyncio.sleep(0.02)
                self.assertFalse(release.is_set())
                self.assertEqual([task.task_id for task in channel.granted], [manual])
            finally:
                release.set()
                running.cancel()
                await asyncio.gather(running, return_exceptions=True)

        asyncio.run(drive())

    def test_failed_list_fetches_back_off_then_fail_without_using_a_stale_list(self):
        sweep_db.store_tld_list(self.dsn, self.tld_list(version=2026112900))
        sweep_id = sweep_db.request_sweep(self.dsn)
        calls = []

        def broken():
            calls.append(1)
            raise ValueError("IANA TLD list request returned HTTP 503")

        self.assertEqual(sweep_db.refresh_pending_sweep(self.dsn, broken), sweep_id)
        row = self.sweep_row()
        self.assertEqual((row["state"], row["refresh_attempts"], row["last_error"]),
                         ("pending", 1, "IANA TLD list request returned HTTP 503"))
        self.assertGreater(row["next_refresh_at"], now() + timedelta(seconds=30))
        self.assertIsNone(sweep_db.refresh_pending_sweep(self.dsn, broken))
        self.assertEqual(len(calls), 1)
        self.assertEqual(sweep_db.sweep_status(self.dsn)["sweep"]["state"], "pending")
        for _ in range(2, sweep_db.MAX_REFRESH_ATTEMPTS + 1):
            self.make_refresh_due()
            sweep_db.refresh_pending_sweep(self.dsn, broken)
        row = self.sweep_row()
        self.assertEqual((row["state"], row["refresh_attempts"], len(calls)),
                         ("failed", sweep_db.MAX_REFRESH_ATTEMPTS, sweep_db.MAX_REFRESH_ATTEMPTS))
        self.assertIsNotNone(row["ended_at"])
        self.assertIsNone(row["next_refresh_at"])
        self.assertEqual(sweep_db.feed_sweeps(self.dsn), 0)
        with db.connect(self.dsn) as conn:
            self.assertEqual(conn.execute("SELECT count(*) AS n FROM observatory.sweep_item").fetchone()["n"], 0)
        self.assertIsNone(sweep_db.refresh_pending_sweep(self.dsn, broken))
        sweep_db.request_sweep(self.dsn)

    def test_refresh_claims_are_leased_and_a_crashed_scheduler_is_retried_then_abandoned(self):
        sweep_id = sweep_db.request_sweep(self.dsn)
        self.assertEqual(sweep_db.claim_pending_sweep(self.dsn), sweep_id)
        self.assertIsNone(sweep_db.claim_pending_sweep(self.dsn))
        self.make_refresh_due()
        self.assertEqual(sweep_db.claim_pending_sweep(self.dsn), sweep_id)
        self.assertEqual(self.sweep_row()["refresh_attempts"], 2)
        with db.connect(self.dsn) as conn:
            conn.execute("UPDATE observatory.sweep SET refresh_attempts=%s,next_refresh_at=now()",
                         (sweep_db.MAX_REFRESH_ATTEMPTS,))
        self.assertIsNone(sweep_db.claim_pending_sweep(self.dsn))
        row = self.sweep_row()
        self.assertEqual((row["state"], row["last_error"]),
                         ("failed", "the scheduler stopped before the list was stored"))

    def test_two_schedulers_never_fetch_the_list_for_one_request_together(self):
        sweep_id = sweep_db.request_sweep(self.dsn)
        started, release, calls = threading.Event(), threading.Event(), []

        def slow():
            calls.append(1)
            started.set()
            release.wait(30)
            return self.tld_list()

        with ThreadPoolExecutor(2) as pool:
            first = pool.submit(sweep_db.refresh_pending_sweep, self.dsn, slow)
            self.assertTrue(started.wait(30))
            self.assertIsNone(pool.submit(sweep_db.refresh_pending_sweep, self.dsn, slow).result(30))
            release.set()
            self.assertEqual(first.result(30), sweep_id)
        self.assertEqual(len(calls), 1)
        self.assertEqual(self.sweep_row()["state"], "active")

    def test_a_pending_sweep_can_be_cancelled_even_while_its_list_is_being_fetched(self):
        listing = self.tld_list()
        sweep_db.request_sweep(self.dsn)
        status = sweep_db.sweep_status(self.dsn)
        self.assertEqual((status["sweep"]["state"], status["sweep"]["iana_version"], status["progress"]),
                         ("pending", None, {}))
        sweep_db.set_sweep_state(self.dsn, "cancel")
        self.assertEqual(self.sweep_row()["state"], "cancelled")
        self.assertIsNone(sweep_db.refresh_pending_sweep(self.dsn, lambda: self.fail("fetched for a cancelled sweep")))

        sweep_db.request_sweep(self.dsn)

        def cancel_during_fetch():
            sweep_db.set_sweep_state(self.dsn, "cancel")
            return listing

        sweep_db.refresh_pending_sweep(self.dsn, cancel_during_fetch)
        with db.connect(self.dsn) as conn:
            states = [r["state"] for r in conn.execute("SELECT state FROM observatory.sweep ORDER BY created_at")]
            self.assertEqual(states, ["cancelled", "cancelled"])
            self.assertEqual(conn.execute("SELECT count(*) AS n FROM observatory.sweep_item").fetchone()["n"], 0)
            self.assertEqual(conn.execute(
                "SELECT count(*) AS n FROM observatory.dns_name WHERE canonical_name LIKE %s", (SWEEP_NAMES,)).fetchone()["n"], 0)
        self.assertEqual(sweep_db.latest_tld_list(self.dsn)["iana_version"], listing.version)

    def test_a_requested_sweep_reuses_an_unchanged_stored_list_and_retries_a_stale_one(self):
        current = self.tld_list()
        version_id, _ = sweep_db.store_tld_list(self.dsn, current)
        sweep_db.request_sweep(self.dsn)
        stale = self.tld_list(version=current.version - 1, tlds=("aaa", "zzz"))
        sweep_db.refresh_pending_sweep(self.dsn, lambda: stale)
        row = self.sweep_row()
        self.assertEqual(row["state"], "pending")
        self.assertIn("not newer", row["last_error"])
        self.make_refresh_due()
        sweep_db.refresh_pending_sweep(self.dsn, lambda: current)
        row = self.sweep_row()
        self.assertEqual((row["state"], row["list_version_id"], row["last_error"]), ("active", version_id, None))
        self.assertEqual(sweep_db.sweep_status(self.dsn)["sweep"]["entry_count"], 3)
        self.assertEqual(sweep_db.feed_sweeps(self.dsn), 4)

    def test_only_one_sweep_may_be_open_and_stored_starts_do_not_wait_for_the_scheduler(self):
        sweep_db.request_sweep(self.dsn)
        for start in (sweep_db.request_sweep, sweep_db.start_sweep):
            with self.assertRaisesRegex(ValueError, "already active, pending or paused"):
                start(self.dsn)
        sweep_db.set_sweep_state(self.dsn, "cancel")
        with self.assertRaisesRegex(ValueError, "No stored TLD list"):
            sweep_db.start_sweep(self.dsn)
        sweep_db.store_tld_list(self.dsn, self.tld_list())
        sweep_db.start_sweep(self.dsn)
        self.assertEqual(self.sweep_row()["list_source"], "stored")
        self.assertEqual(self.sweep_row()["state"], "active")

    def test_registering_the_zones_never_holds_the_feed_lock_that_guards_dispatch(self):
        self.inventory()
        sweep_db.request_sweep(self.dsn)
        inside, release = threading.Event(), threading.Event()
        register = sweep_db.register_entries

        def registering(conn, *args):
            result = register(conn, *args)  # the registration transaction stays open while the test inspects locks
            inside.set()
            release.wait(30)
            return result

        with mock.patch.object(sweep_db, "register_entries", registering), ThreadPoolExecutor(2) as pool:
            activation = pool.submit(sweep_db.refresh_pending_sweep, self.dsn, self.tld_list)
            self.assertTrue(inside.wait(30))
            try:
                dispatch_side = pool.submit(
                    lambda: (db.submit(self.dsn, "fixture.", "during-registration"), sweep_db.feed_sweeps(self.dsn)))
                task_id, fed = dispatch_side.result(10)
            finally:
                release.set()
            activation.result(30)
        self.assertEqual(fed, 0)
        self.assertEqual(db.status(self.dsn, task_id)["state"], "queued")
        self.assertEqual(self.sweep_row()["state"], "active")

    def test_a_cancel_that_lands_while_zones_are_being_registered_still_wins(self):
        sweep_db.request_sweep(self.dsn)
        register = sweep_db.register_entries

        def registering(conn, *args):
            result = register(conn, *args)
            sweep_db.set_sweep_state(self.dsn, "cancel")
            return result

        with mock.patch.object(sweep_db, "register_entries", registering):
            sweep_db.refresh_pending_sweep(self.dsn, self.tld_list)
        self.assertEqual(self.sweep_row()["state"], "cancelled")
        with db.connect(self.dsn) as conn:
            self.assertEqual(conn.execute("SELECT count(*) AS n FROM observatory.sweep_item").fetchone()["n"], 0)
        self.assertEqual(sweep_db.feed_sweeps(self.dsn), 0)
        sweep_db.start_sweep(self.dsn)  # the zones registered meanwhile are reused, not duplicated
        self.assertEqual(sweep_db.feed_sweeps(self.dsn), 4)

    def sweep_dashboard(self, sweep_id):
        """Run every query of the sweep dashboard as the read-only Grafana role, with Grafana's macros expanded."""
        dashboard = json.loads(Path("deploy/grafana/dashboards/sweep-overview.json").read_text())
        queries = {"sweep selector": next(item["query"] for item in dashboard["templating"]["list"]
                                          if item["name"] == "sweep")}
        queries |= {panel["title"]: target["rawSql"] for panel in dashboard["panels"]
                    for target in panel.get("targets", [])}
        shown = {}
        with db.connect(self.dsn) as conn:
            conn.execute("SET ROLE grafana_ro")
            for title, query in queries.items():
                query = query.replace("${sweep}", sweep_id).replace(
                    "$__timeFilter(day)", "day BETWEEN now() - interval '7 days' AND now()")
                self.assertNotIn("$", query, title)
                shown[title] = conn.execute(query).fetchall()
        return shown

    def test_the_sweep_dashboard_queries_work_for_the_read_only_role_in_every_sweep_state(self):
        data_panels = ("Progress by probe and state", "Trace outcomes", "RDAP verdicts",
                       REGISTRARS_PANEL, "Zones that exist or were found in RDAP")

        requested = str(sweep_db.request_sweep(self.dsn))
        shown = self.sweep_dashboard(requested)
        self.assertEqual([row["__value"] for row in shown["sweep selector"]], [requested])
        self.assertTrue(shown["sweep selector"][0]["__text"].endswith(" pending"))
        (status,) = shown["Sweep status"]
        self.assertEqual((status["state"], status["list_source"], status["iana_version"], status["tlds"],
                          status["refresh_attempts"], status["last_error"]), ("pending", "latest", None, None, 0, None))
        self.assertIsNotNone(status["next_refresh_at"])
        self.assertEqual({title: shown[title] for title in data_panels}, {title: [] for title in data_panels})

        def broken():
            raise ValueError("IANA TLD list request returned HTTP 503")

        for _ in range(sweep_db.MAX_REFRESH_ATTEMPTS):
            self.make_refresh_due()
            sweep_db.refresh_pending_sweep(self.dsn, broken)
        (failed,) = self.sweep_dashboard(requested)["Sweep status"]
        self.assertEqual((failed["state"], failed["iana_version"], failed["refresh_attempts"], failed["last_error"]),
                         ("failed", None, sweep_db.MAX_REFRESH_ATTEMPTS, "IANA TLD list request returned HTTP 503"))
        self.assertIsNone(failed["next_refresh_at"])
        self.assertIsNotNone(failed["ended_at"])

        self.start_sweep(window_size=1, trace_allowance=16)
        sweep_db.feed_sweeps(self.dsn)
        for event in self.nxdomain_events(self.dispatch()):
            db.ingest(self.dsn, event)
        sweep_db.feed_sweeps(self.dsn)
        for event in self.rdap_events(self.dispatch()):
            db.ingest(self.dsn, event)
        active = str(self.sweep_row()["sweep_id"])
        shown = self.sweep_dashboard(active)
        self.assertEqual([(row["__value"], row["__text"].rsplit(" ", 1)[-1]) for row in shown["sweep selector"]],
                         [(active, "active"), (requested, "failed")])
        (status,) = shown["Sweep status"]
        self.assertEqual((status["state"], status["list_source"], status["iana_version"], status["tlds"],
                          status["last_error"]), ("active", "stored", 2026112901, 3, None))
        self.assertEqual({(row["probe_type"], row["item_state"]): row["items"]
                          for row in shown["Progress by probe and state"]},
                         {("dns_trace", "partial"): 1, ("dns_trace", "pending"): 2,
                          ("rdap_enrich", "complete"): 1, ("rdap_enrich", "pending"): 2})
        self.assertEqual({row["outcome"]: row["zones"] for row in shown["Trace outcomes"]},
                         {"nonexistent": 1, "pending": 2})
        self.assertEqual({row["verdict"]: row["zones"] for row in shown["RDAP verdicts"]}, {"found": 1, "pending": 2})
        self.assertEqual([(row["registrar"], row["registrar_iana_id"], row["zones"])
                          for row in shown[REGISTRARS_PANEL]], [("Example Registrar", "42", 1)])
        self.assertEqual([(row["zone"], row["outcome"], row["rdap_verdict"])
                          for row in shown["Zones that exist or were found in RDAP"]],
                         [(AAA, "nonexistent", "found")])
        self.assertEqual([row["charged"] for row in shown["Daily DNS attempts"]], [2])

    def test_inventory_admits_special_use_names_but_not_malformed_ones(self):
        data = {"version": 1, "source": "sweep-test", "entries": [{"zone": sweep_zone("xyz")}]}
        db.apply_inventory(self.dsn, data, PRIMARY_TARGET)
        db.apply_inventory(self.dsn, {**data, "source": "public", "entries": [{"zone": "unrelated.com."}]},
                           PRIMARY_TARGET)
        for zone in ("printer.local.", "router.home.arpa.", "10.in-addr.arpa."):
            db.apply_inventory(self.dsn, {**data, "source": "special-" + zone, "entries": [{"zone": zone}]},
                               PRIMARY_TARGET)
        for zone in ("bad..name.", "under_score.net.", "."):
            with self.assertRaises(ValueError):
                db.apply_inventory(self.dsn, {**data, "source": "bad-" + zone, "entries": [{"zone": zone}]}, PRIMARY_TARGET)

    def test_migrations_replay_and_bootstrap_adoption(self):
        db.migrate(self.dsn, self.directory)
        with db.connect(self.dsn) as conn:
            applied = {row["name"] for row in conn.execute("SELECT name FROM public.gdo_migrations")}
            self.assertEqual(applied, {path.name for path in self.directory.glob("*.sql")})
        other = self.name + "_bootstrap"
        with psycopg.connect(self.admin, autocommit=True) as conn:
            conn.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(other)))
        try:
            dsn = make_conninfo(self.admin, dbname=other)
            with db.connect(dsn) as conn:
                conn.execute((self.directory / "0001_initial_inventory.sql").read_bytes())
            db.migrate(dsn, self.directory)
        finally:
            with psycopg.connect(self.admin, autocommit=True) as conn:
                conn.execute(sql.SQL("DROP DATABASE {}").format(sql.Identifier(other)))

    def test_existing_graph_bootstrap_and_readonly_permissions(self):
        with db.connect(self.dsn) as conn:
            conn.execute(Path("tests/integration/postgres_inventory_bootstrap.sql").read_bytes())

    def test_complete_empty_glue_withdraws_only_its_scope(self):
        glue_scope = scope_key("glue", "fixture.", ".", "192.0.2.1")
        for with_glue in (True, False):
            task = self.grant()
            attempt, result, manifest = self.events(task)
            result.result.scope_complete.append(glue_scope)
            if with_glue:
                result.result.records.append(Record(
                    measurement_id=attempt.attempt.measurement_id, zone="fixture.", parent_zone=".",
                    owner="ns.fixture.", rrtype="A", value="192.0.2.53", role="glue", ttl=300,
                    endpoint="192.0.2.1", observed_at=attempt.attempt.finished_at,
                ))
            manifest.manifest.members[str(result.event_id)] = result.digest()
            for event in (attempt, result, manifest):
                db.ingest(self.dsn, event)
        with db.connect(self.dsn) as conn:
            row = conn.execute("SELECT scope_status,record_count FROM observatory.scope_status WHERE role='glue'").fetchone()
            self.assertEqual(row, {"scope_status": "complete_empty", "record_count": 0})
            self.assertEqual(conn.execute("SELECT count(*) n FROM observatory.current_record").fetchone()["n"], 1)

    @unittest.skipUnless(os.environ.get("GDO_TEST_HISTORY"), "Set GDO_TEST_HISTORY to test broker and ClickHouse")
    def test_broker_manifest_gating_history_replay_and_outage(self):
        task = self.grant()
        events = self.events(task)
        settings = replace(Settings.load(), postgres_dsn=self.dsn)

        async def deliver(batch):
            connection, channel = await open_channel(settings.rabbitmq_url)
            async with connection:
                queue = await channel.declare_queue(exclusive=True)
                for event in batch:
                    await publish(channel, queue.name, event.encoded(), str(event.event_id))
                    message = await queue.get(timeout=5)
                    db.ingest(self.dsn, Event.model_validate_json(message.body))
                    await message.ack()
        asyncio.run(deliver([events[1], events[0], events[0]]))
        with self.assertRaises(Exception):
            history.export_batch(replace(settings, clickhouse_password="deliberately-invalid-test-password"))
        self.assertEqual(db.status(self.dsn, task.task_id)["history_pending"], 2)
        history.export_batch(settings)
        with history.client(settings) as ch:
            self.assertEqual(ch.query("SELECT count() FROM trace_results_complete WHERE task_id={id:UUID}",
                                     parameters={"id": task.task_id}).first_item["count()"], 0)
        db.ingest(self.dsn, events[2])
        history.export_batch(settings)
        with db.connect(self.dsn) as conn:
            conn.execute("UPDATE observatory.history_outbox SET delivered_at=NULL")
        history.export_batch(settings)
        history.export_batch(settings)
        with history.client(settings) as ch:
            rows = ch.query("SELECT count() FROM trace_events_read WHERE task_id={id:UUID}",
                            parameters={"id": task.task_id}).result_rows
            self.assertEqual(rows, [(3,)])
            self.assertEqual(ch.query("SELECT count() FROM trace_results_complete WHERE task_id={id:UUID}",
                                     parameters={"id": task.task_id}).result_rows, [(1,)])
        self.assertEqual(db.status(self.dsn, task.task_id)["history_pending"], 0)
        policy_runs = []
        for probe_type, verdict in (("zone_transfer", "refused"), ("resolver_behavior", "recursion_refused")):
            policy = self.grant(PolicyScope(probe_type=probe_type, endpoint="1.1.1.1"))
            asyncio.run(deliver(self.policy_events(policy)))
            self.assertEqual(db.status(self.dsn, policy.task_id)["verdict"], verdict)
            policy_runs.append(policy.task_id)
        history.export_batch(settings)
        history.export_batch(settings)
        with history.client(settings) as ch:
            for task_id in policy_runs:
                params = {"id": task_id}
                self.assertEqual(ch.query("SELECT count() FROM policy_results_complete WHERE task_id={id:UUID}",
                                          parameters=params).result_rows, [(1,)])
                self.assertEqual(ch.query("SELECT count() FROM trace_events_read WHERE task_id={id:UUID}",
                                          parameters=params).result_rows, [(0,)])
