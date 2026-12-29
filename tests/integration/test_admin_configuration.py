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
        group = next(g for g in admin.config(self.admin_dsn)["groups"] if g["name"] == "Swiss")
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
        revision = admin.zone_detail(self.admin_dsn, CH)["revision"]
        with self.assertRaisesRegex(ValueError, "Unsupported recurring probe"):
            admin.set_schedule(self.admin_dsn, CH, "ns_rate_limit", revision, "interval", 30,
                               {"endpoint": "1.1.1.1", "parameters": {}})
        with self.assertRaisesRegex(ValueError, "not a published nameserver address"):
            admin.set_schedule(self.admin_dsn, CH, "zone_transfer", revision, "interval", 30,
                               {"endpoint": "1.1.1.1", "parameters": {}})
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
        with self.assertRaisesRegex(ValueError, "must be well-formed DNS names"):
            admin.import_entries(self.admin_dsn, "manual-test", new, [InventoryEntry(zone=bare("be")), InventoryEntry(zone="x_y.test")])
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

    def test_referral_cache_setting_is_revisioned_and_visible_to_explorer(self):
        config = admin.config(self.admin_dsn)
        self.assertEqual(config["referral_cache_seconds"], 3600)
        admin.set_referral_cache(self.admin_dsn, config["revision"], -1)
        with self.assertRaises(admin.Conflict):
            admin.set_referral_cache(self.admin_dsn, config["revision"], 0)
        self.assertEqual(admin.config(self.admin_dsn)["referral_cache_seconds"], -1)
        with db.connect(self.dsn) as c:
            row = c.execute("SELECT referral_cache_seconds FROM gdo_explorer.trace_settings").fetchone()
        self.assertEqual(row["referral_cache_seconds"], -1)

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
        # A legacy protocol grant is tolerated but never turns AXFR into an initial, policy-scoped check.
        policy_text = f"""
authorized:
  - {{zone: {CH}, endpoint: 1.1.1.1, probe_type: zone_transfer}}
  - {{zone: {CH}, endpoint: 1.1.1.1, probe_type: ns_rate_limit}}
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
                detail = admin.zone_detail(self.admin_dsn, CH)
                initial = {probe["probe_type"]: probe for probe in detail["initial_probes"]}
                self.assertEqual(set(initial), {"ns_rate_limit"})
                self.assertEqual(initial["ns_rate_limit"]["choices"], [{"endpoint": "1.1.1.1", "parameters": {}}])
                self.assertIsNone(initial["ns_rate_limit"]["blocked"])
                self.assertGreater(initial["ns_rate_limit"]["rate_limit"]["max_sends"], 0)
                self.assertLessEqual(initial["ns_rate_limit"]["rate_limit"]["max_seconds"], 300)
                protocol = {s["probe_type"]: (s["choices"], s["blocked"]) for s in detail["schedules"]
                            if s["probe_type"] in ("zone_transfer", "resolver_behavior")}
                self.assertEqual(protocol, {"zone_transfer": ([], admin.NO_PUBLISHED),
                                            "resolver_behavior": ([], admin.NO_PUBLISHED)})

                rate = PolicyScope(probe_type="ns_rate_limit", endpoint="1.1.1.1")
                task_id = admin.submit_initial_probe(self.admin_dsn, CH, detail["revision"], "ns_rate_limit", rate)
                self.assertEqual(task_id, admin.submit_initial_probe(
                    self.admin_dsn, CH, detail["revision"], "ns_rate_limit", rate))
                with self.assertRaises(PolicyDenied):
                    admin.submit_initial_probe(self.admin_dsn, CH, detail["revision"], "ns_rate_limit",
                                               PolicyScope(probe_type="ns_rate_limit", endpoint="1.0.0.1"))
                with self.assertRaises(admin.Conflict):
                    admin.submit_initial_probe(self.admin_dsn, CH, detail["revision"] - 1, "ns_rate_limit", rate)
                with self.assertRaisesRegex(ValueError, "Unsupported initial-discovery probe"):
                    admin.submit_initial_probe(
                        self.admin_dsn, CH, detail["revision"], "zone_transfer",  # pyright: ignore[reportArgumentType]
                        PolicyScope(probe_type="zone_transfer", endpoint="1.1.1.1"))

        with db.connect(self.dsn) as c:
            rows = c.execute("SELECT task_id,probe_type FROM observatory.probe_task WHERE target=%s AND recurring=false",
                             (CH,)).fetchall()
        self.assertEqual(rows, [{"task_id": task_id, "probe_type": "ns_rate_limit"}])

    def test_protocol_checks_cover_published_nameservers_without_policy(self):
        admin.edit_entry(self.admin_dsn, "admin", None, CH, InventoryEntry(zone=CH))
        published = [{"endpoint": "9.9.9.1", "hosts": [f"ns1.{CH}"]}, {"endpoint": "2620:fe::fe", "hosts": [f"ns2.{CH}"]}]
        with mock.patch.dict(os.environ, {"GDO_POLICY_CONFIG": ""}), \
             mock.patch.object(admin, "published_endpoints", return_value=published) as known:
            detail = admin.zone_detail(self.admin_dsn, CH)
            transfer = next(s for s in detail["schedules"] if s["probe_type"] == "zone_transfer")
            self.assertEqual((transfer["choices"], transfer["blocked"]), ([
                {"endpoint": "9.9.9.1", "parameters": {}, "hosts": [f"ns1.{CH}"]},
                {"endpoint": "2620:fe::fe", "parameters": {}, "hosts": [f"ns2.{CH}"]}], None))

            first = admin.run_now(self.admin_dsn, CH, "zone_transfer", None)
            self.assertEqual((first["queued"], first["active"], first["already_active"]), (2, 0, False))
            again = admin.run_now(self.admin_dsn, CH, "zone_transfer", None)
            self.assertEqual((again["queued"], again["active"], again["already_active"], again["task_ids"]),
                             (0, 2, True, first["task_ids"]))
            single = admin.run_now(self.admin_dsn, CH, "resolver_behavior", {"endpoint": "2620:fe::fe"})
            self.assertEqual((single["queued"], len(single["task_ids"])), (1, 1))
            with self.assertRaisesRegex(ValueError, "not a published nameserver address"):
                admin.run_now(self.admin_dsn, CH, "resolver_behavior", {"endpoint": "1.1.1.1"})

            revision = detail["revision"]
            admin.set_schedule(self.admin_dsn, CH, "resolver_behavior", revision, "interval", 30,
                               {"endpoint": "9.9.9.1", "parameters": {}})
            with self.assertRaisesRegex(ValueError, "not a published nameserver address"):
                admin.set_schedule(self.admin_dsn, CH, "zone_transfer", revision + 1, "interval", 30,
                                   {"endpoint": "1.1.1.1", "parameters": {}})
            admin.set_schedule(self.admin_dsn, CH, "zone_transfer", revision + 1, "interval", 30, None)

            known.return_value = published[1:]
            schedules = {s["probe_type"]: s for s in admin.zone_detail(self.admin_dsn, CH)["schedules"]}
            self.assertIn("no longer published", schedules["resolver_behavior"]["blocked"])
            self.assertIsNone(schedules["zone_transfer"]["blocked"])
            known.return_value = []
            schedules = {s["probe_type"]: s for s in admin.zone_detail(self.admin_dsn, CH)["schedules"]}
            self.assertEqual(schedules["zone_transfer"]["blocked"], admin.NO_PUBLISHED)
            with self.assertRaisesRegex(ValueError, "Run dns_trace first"):
                admin.run_now(self.admin_dsn, CH, "zone_transfer", None)

        with db.connect(self.dsn) as c:
            rows = c.execute("SELECT probe_type,endpoint,recurring FROM observatory.probe_task WHERE target=%s "
                             "ORDER BY probe_type,endpoint", (CH,)).fetchall()
        self.assertEqual([(r["probe_type"], r["endpoint"], r["recurring"]) for r in rows], [
            ("resolver_behavior", "2620:fe::fe", False),
            ("zone_transfer", "2620:fe::fe", False), ("zone_transfer", "9.9.9.1", False)])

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
