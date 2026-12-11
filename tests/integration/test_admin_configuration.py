import os
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock
from uuid import uuid4

import psycopg
from psycopg import sql
from psycopg.conninfo import make_conninfo

from global_dns_observatory.contracts.models import InventoryEntry
from global_dns_observatory.contracts.policy import PolicyScope
from global_dns_observatory.probes.policy_config import PolicyDenied
from global_dns_observatory.storage.postgres import admin, database as db
from global_dns_observatory.sweep.targets import PRIMARY_TARGET, sweep_zone

CH = sweep_zone("ch")
CH_BARE = CH.rstrip(".")


def bare(tld):
    return sweep_zone(tld).rstrip(".")


@unittest.skipUnless(os.environ.get("GDO_TEST_POSTGRES_DSN"), "Set GDO_TEST_POSTGRES_DSN for isolated database tests")
class AdminConfigurationTests(unittest.TestCase):
    def setUp(self):
        self.owner = os.environ["GDO_TEST_POSTGRES_DSN"]
        self.database = "gdo_admin_" + uuid4().hex
        with psycopg.connect(self.owner, autocommit=True) as c:
            c.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(self.database)))
        self.dsn = make_conninfo(self.owner, dbname=self.database)
        db.migrate(self.dsn, Path("deploy/postgres/migrations"))
        db.provision_admin(self.dsn, "test_admin_password")
        self.admin_dsn = make_conninfo(self.dsn, user="observatory_admin", password="test_admin_password")

    def tearDown(self):
        with psycopg.connect(self.owner, autocommit=True) as c:
            c.execute(sql.SQL("DROP DATABASE {} WITH (FORCE)").format(sql.Identifier(self.database)))

    def test_group_defaults_override_off_and_manual_source_survives(self):
        db.apply_inventory(self.dsn, {"version": 1, "source": "manual-second",
                                     "entries": [{"zone": CH}]}, PRIMARY_TARGET)
        admin.edit_entry(self.admin_dsn, "admin", None, CH, InventoryEntry(zone=CH))
        with db.connect(self.dsn) as c:
            self.assertEqual(c.execute("SELECT count(*) AS n FROM gdo_admin.timer").fetchone()["n"], 0)
        cfg = admin.config(self.admin_dsn)
        admin.create_group(self.admin_dsn, cfg["revision"], "Swiss")
        group = admin.config(self.admin_dsn)["groups"][0]
        admin.edit_group(self.admin_dsn, group["id"], admin.config(self.admin_dsn)["revision"], "Swiss",
                         {"rdap_enrich": 60, "dns_trace": 120})
        rev = admin.config(self.admin_dsn)["revision"]
        membership_preview = admin.preview_membership(self.admin_dsn, CH, rev, group["id"])
        self.assertIn({"probe_type": "rdap_enrich", "from_minutes": None, "to_minutes": 60},
                      membership_preview["changes"])
        admin.set_group(self.admin_dsn, CH, rev, group["id"])
        with self.assertRaises(admin.Conflict):
            admin.preview_membership(self.admin_dsn, CH, rev, group["id"])
        detail = admin.zone_detail(self.admin_dsn, CH)
        rdap = next(r for r in detail["schedules"] if r["probe_type"] == "rdap_enrich")
        self.assertEqual((rdap["mode"], rdap["effective_minutes"]), ("inherit", 60))
        preview = admin.preview_group(self.admin_dsn, group["id"], "Swiss", {"rdap_enrich": 30})
        self.assertEqual(preview["affected"], 1)
        change = next(x for x in preview["zones"][0]["changes"] if x["probe_type"] == "rdap_enrich")
        self.assertEqual(change,
                         {"probe_type": "rdap_enrich", "from_minutes": 60, "to_minutes": 30})

        admin.set_schedule(self.admin_dsn, CH, "rdap_enrich", detail["revision"], "off", None, None)
        detail = admin.zone_detail(self.admin_dsn, CH)
        admin.edit_group(self.admin_dsn, group["id"], detail["revision"], "Swiss", {"rdap_enrich": 30})
        rdap = next(r for r in admin.zone_detail(self.admin_dsn, CH)["schedules"]
                    if r["probe_type"] == "rdap_enrich")
        self.assertEqual((rdap["mode"], rdap["effective_minutes"]), ("off", None))

        detail = admin.zone_detail(self.admin_dsn, CH)
        admin.edit_entry(self.admin_dsn, "admin", detail["entries"][0]["head"] if detail["entries"][0]["source"] == "admin"
                         else next(e["head"] for e in detail["entries"] if e["source"] == "admin"),
                         CH, InventoryEntry(zone=CH, tags=["changed"]))
        with self.assertRaises(admin.Conflict):
            admin.edit_entry(self.admin_dsn, "admin", None, CH, InventoryEntry(zone=CH, tags=["stale"]))
        sources = [e["source"] for e in admin.zone_detail(self.admin_dsn, CH)["entries"]]
        self.assertEqual(sources, ["admin", "manual-second"])
        with self.assertRaises(ValueError):
            admin.edit_entry(self.admin_dsn, "iana-tld-sweep", None, CH, InventoryEntry(zone=CH))
        with self.assertRaises(ValueError):
            admin.set_schedule(self.admin_dsn, CH, "zone_transfer", detail["revision"], "interval", 30, None)
        with self.assertRaises(ValueError):
            admin.set_schedule(self.admin_dsn, CH, "mx_lookup", detail["revision"], "interval", 30,
                               {"endpoint": "1.1.1.1", "parameters": {}})

    def test_cli_style_inventory_revision_and_admin_role_are_scoped(self):
        admin.edit_entry(self.admin_dsn, "admin", None, PRIMARY_TARGET, InventoryEntry(zone=PRIMARY_TARGET))
        with db.connect(self.dsn) as c:
            self.assertEqual(c.execute("SELECT count(*) AS n FROM public.gdo_migrations").fetchone()["n"], len(list(Path("deploy/postgres/migrations").glob("*.sql"))))
            self.assertTrue(c.execute("SELECT has_schema_privilege('observatory_admin','observatory','USAGE') AS ok").fetchone()["ok"])
            self.assertFalse(c.execute("SELECT has_table_privilege('observatory_admin','observatory.probe_execution','SELECT') AS ok").fetchone()["ok"])
            self.assertTrue(c.execute(
                "SELECT has_column_privilege('observatory_admin','observatory.probe_task','state','SELECT') AS ok"
            ).fetchone()["ok"])
            self.assertFalse(c.execute(
                "SELECT has_column_privilege('observatory_admin','observatory.probe_task','result','SELECT') AS ok"
            ).fetchone()["ok"])
            self.assertFalse(c.execute("SELECT has_table_privilege('grafana_ro','gdo_admin.timer','SELECT') AS ok").fetchone()["ok"])

    def test_csv_import_is_one_additive_revision_and_table_search_spans_sources(self):
        with db.connect(self.dsn) as c:
            db.register_entries(c, "iana-test", "dataset", [{"zone": CH}], "1"*64, "test")
        db.apply_inventory(self.dsn, {"version": 1, "source": "manual-test", "entries": [
            {"zone": CH, "tags": ["keep"]}, {"zone": PRIMARY_TARGET},
        ]}, PRIMARY_TARGET)
        def head():
            return next(s["head"] for s in admin.config(self.admin_dsn)["sources"] if s["source"] == "manual-test")

        old = head()
        incoming = [InventoryEntry(zone=CH_BARE.upper(), tags=["ignore"]), InventoryEntry(zone=bare("fr")),
                    InventoryEntry(zone=bare("de"))]
        self.assertEqual(admin.import_entries(self.admin_dsn, "manual-test", old, incoming), {"added": 2, "skipped": 1})
        new = head()
        self.assertNotEqual(old, new)
        self.assertEqual(admin.import_entries(self.admin_dsn, "manual-test", new, incoming), {"added": 0, "skipped": 3})
        self.assertEqual(head(), new)
        with self.assertRaises(admin.Conflict):
            admin.import_entries(self.admin_dsn, "manual-test", old, [InventoryEntry(zone=bare("be"))])
        with self.assertRaisesRegex(ValueError, "manual sources"):
            admin.import_entries(self.admin_dsn, "iana-test", None, incoming)
        with self.assertRaisesRegex(ValueError, "Unsupported inventory target"):
            admin.import_entries(self.admin_dsn, "manual-test", new, [InventoryEntry(zone=bare("be")), InventoryEntry(zone="x.test")])
        self.assertEqual(head(), new)
        ch = admin.config(self.admin_dsn, CH_BARE.upper())
        self.assertEqual((ch["total"], ch["zones"][0]["sources"]), (1, ["iana-test", "manual-test"]))
        manual = next(e for e in admin.zone_detail(self.admin_dsn, CH_BARE)["entries"] if e["source"] == "manual-test")
        self.assertEqual(manual["entry"]["tags"], ["keep"])
        page = admin.config(self.admin_dsn, offset=2, limit=2)
        self.assertEqual((page["total"], [r["zone"] for r in page["zones"]]), (4, [sweep_zone("de"), sweep_zone("fr")]))
        with db.connect(self.dsn) as c:
            self.assertEqual(c.execute("SELECT count(*) AS n FROM observatory.source_revision").fetchone()["n"], 3)
            self.assertEqual(c.execute("SELECT count(*) AS n FROM observatory.probe_task").fetchone()["n"], 0)

    def test_run_now_reuses_live_manual_run_without_changing_cadence(self):
        zone = CH
        admin.edit_entry(self.admin_dsn, "admin", None, zone, InventoryEntry(zone=zone))
        rev = admin.config(self.admin_dsn)["revision"]
        admin.set_schedule(self.admin_dsn, zone, "rdap_enrich", rev, "interval", 60, None)
        admin.set_paused(self.admin_dsn, rev + 1, True)
        before = admin.zone_detail(self.admin_dsn, zone)
        def request():
            return admin.run_now(self.admin_dsn, zone, "rdap_enrich", None)
        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [pool.submit(request) for _ in range(2)]
            a, b = [f.result() for f in futures]
        self.assertEqual(a["task_id"], b["task_id"])
        self.assertEqual({a["already_active"], b["already_active"]}, {True, False})
        with db.connect(self.dsn) as c:
            row = c.execute("SELECT state,recurring FROM observatory.probe_task").fetchone()
            self.assertEqual(row, {"state": "queued", "recurring": False})
            c.execute("UPDATE observatory.probe_task SET state='complete' WHERE task_id=%s", (a["task_id"],))
        self.assertNotEqual(request()["task_id"], a["task_id"])
        self.assertEqual(admin.zone_detail(self.admin_dsn, zone), before)

    def test_run_now_requires_active_inventory_and_current_exact_policy(self):
        zone = CH
        with self.assertRaises(admin.NotFound):
            admin.run_now(self.admin_dsn, zone, "dns_trace", None)
        admin.edit_entry(self.admin_dsn, "admin", None, zone, InventoryEntry(zone=zone))
        scope = {"endpoint": "1.1.1.1", "parameters": {}}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "policy.yaml"
            path.write_text(f"authorized:\n  - {{zone: {CH}, endpoint: 1.1.1.1, probe_type: mx_lookup}}\n")
            with mock.patch.dict(os.environ, {"GDO_POLICY_CONFIG": str(path)}):
                for probe in ("zone_transfer", "resolver_behavior", "ns_rate_limit", "unknown", "dns_trace"):
                    with self.subTest(probe=probe), self.assertRaises(ValueError):
                        admin.run_now(self.admin_dsn, zone, probe, scope)
                with self.assertRaises(ValueError):
                    admin.run_now(self.admin_dsn, zone, "mx_lookup", None)
                with self.assertRaises(PolicyDenied):
                    admin.run_now(self.admin_dsn, zone, "mx_lookup", {"endpoint": "1.0.0.1"})
                accepted = admin.run_now(self.admin_dsn, zone, "mx_lookup", scope)
                path.write_text("authorized: []\n")
                with self.assertRaises(PolicyDenied):
                    admin.run_now(self.admin_dsn, zone, "mx_lookup", scope)
        with db.connect(self.dsn) as c:
            rows = c.execute("SELECT task_id,endpoint FROM observatory.probe_task").fetchall()
            self.assertEqual(rows, [{"task_id": accepted["task_id"], "endpoint": scope["endpoint"]}])

    def test_initial_checks_are_policy_scoped_and_deduplicated(self):
        admin.edit_entry(self.admin_dsn, "admin", None, CH, InventoryEntry(zone=CH))
        detail = admin.zone_detail(self.admin_dsn, CH)
        policy_text = f"""
authorized:
  - {{zone: {CH}, endpoint: 1.1.1.1, probe_type: zone_transfer}}
  - {{zone: {CH}, endpoint: 1.0.0.1, probe_type: resolver_behavior}}
  - {{zone: {CH}, endpoint: 1.1.1.1, probe_type: ns_rate_limit}}
recursion_fixture:
  zone: fixture.test.
  answer_ip: 192.0.2.1
  observation_dir: observations
rate_limit:
  classes:
    apex_soa: {{qname: {CH}, qtype: SOA, expected_rcode: 0, rates: [4, 12, 20]}}
  stage_ms: 1500
  timeout_ms: 400
"""
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "policy.yaml"
            path.write_text(policy_text)
            with mock.patch.dict(os.environ, {"GDO_POLICY_CONFIG": str(path)}):
                initial = {probe["probe_type"]: probe for probe in admin.zone_detail(self.admin_dsn, CH)["initial_probes"]}
                self.assertEqual(initial["zone_transfer"]["choices"], [{"endpoint": "1.1.1.1", "parameters": {}}])
                self.assertIsNone(initial["zone_transfer"]["blocked"])
                self.assertGreater(initial["ns_rate_limit"]["rate_limit"]["max_sends"], 0)
                self.assertLessEqual(initial["ns_rate_limit"]["rate_limit"]["max_seconds"], 300)

                transfer = PolicyScope(probe_type="zone_transfer", endpoint="1.1.1.1")
                task_id = admin.submit_initial_probe(
                    self.admin_dsn, CH, detail["revision"], "zone_transfer", transfer,
                )
                self.assertEqual(task_id, admin.submit_initial_probe(
                    self.admin_dsn, CH, detail["revision"], "zone_transfer", transfer,
                ))
                with self.assertRaises(PolicyDenied):
                    admin.submit_initial_probe(
                        self.admin_dsn, CH, detail["revision"], "zone_transfer",
                        PolicyScope(probe_type="zone_transfer", endpoint="1.0.0.1"),
                    )
                with self.assertRaises(admin.Conflict):
                    admin.submit_initial_probe(
                        self.admin_dsn, CH, detail["revision"] - 1, "resolver_behavior",
                        PolicyScope(probe_type="resolver_behavior", endpoint="1.0.0.1"),
                    )
                admin.submit_initial_probe(
                    self.admin_dsn, CH, detail["revision"], "resolver_behavior",
                    PolicyScope(probe_type="resolver_behavior", endpoint="1.0.0.1"),
                )
                admin.submit_initial_probe(
                    self.admin_dsn, CH, detail["revision"], "ns_rate_limit",
                    PolicyScope(probe_type="ns_rate_limit", endpoint="1.1.1.1"),
                )

        with db.connect(self.dsn) as c:
            self.assertEqual(c.execute(
                "SELECT count(*) AS n FROM observatory.probe_task WHERE target=%s AND recurring=false", (CH,)
            ).fetchone()["n"], 3)

    def test_policy_status_and_removal_impact(self):
        zone, scope = CH, {"endpoint": "1.1.1.1", "parameters": {}}
        admin.edit_entry(self.admin_dsn, "admin", None, zone, InventoryEntry(zone=zone))
        grant = {"zone": zone, "probe_type": "mx_lookup", **scope}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "policy.yaml"

            def initial():
                detail = admin.zone_detail(self.admin_dsn, zone)
                return detail["policy_status"], {p["probe_type"]: p for p in detail["initial_probes"]}["ns_rate_limit"]

            with mock.patch.dict(os.environ, {"GDO_POLICY_CONFIG": ""}):
                status, probe = initial()
                self.assertEqual((status, probe["blocked"]), ("not_configured", admin.POLICY_UNAVAILABLE["not_configured"]))
            with mock.patch.dict(os.environ, {"GDO_POLICY_CONFIG": str(path)}):
                self.assertEqual(initial()[0], "missing")
                path.write_text("authorized: [\n")
                self.assertEqual(initial(), ("invalid", mock.ANY))
                self.assertIn("invalid", initial()[1]["blocked"])
                path.write_text(f"""
authorized:
  - {{zone: {CH}, endpoint: 1.1.1.1, probe_type: mx_lookup}}
  - {{zone: {CH}, endpoint: 1.1.1.1, probe_type: ns_rate_limit}}
rate_limit:
  classes:
    apex_soa: {{qname: {PRIMARY_TARGET}, qtype: SOA, expected_rcode: 0, rates: [4, 12]}}
""")
                status, probe = initial()
                self.assertEqual((status, probe["choices"], probe["rate_limit"]), ("loaded", [], None))
                self.assertIn(f"does not fit {CH}", probe["blocked"])

                self.assertEqual(admin.policy_impact(self.admin_dsn, [grant]), {"schedules": 0, "live_tasks": 0})
                revision = admin.zone_detail(self.admin_dsn, zone)["revision"]
                admin.set_schedule(self.admin_dsn, zone, "mx_lookup", revision, "interval", 30, scope)
                admin.run_now(self.admin_dsn, zone, "mx_lookup", scope)
        self.assertEqual(admin.policy_impact(self.admin_dsn, [grant]), {"schedules": 1, "live_tasks": 1})
        self.assertEqual(admin.policy_impact(self.admin_dsn, [{**grant, "endpoint": "1.0.0.1"}]),
                         {"schedules": 0, "live_tasks": 0})
        self.assertEqual(admin.policy_impact(self.admin_dsn, []), {"schedules": 0, "live_tasks": 0})
        with db.connect(self.dsn) as c:
            c.execute("UPDATE observatory.probe_task SET state='complete'")
        self.assertEqual(admin.policy_impact(self.admin_dsn, [grant]), {"schedules": 1, "live_tasks": 0})
