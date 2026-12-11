import os
import unittest
from datetime import timedelta
from pathlib import Path
from unittest import mock
from uuid import uuid4

import psycopg
from psycopg import sql
from psycopg.conninfo import make_conninfo

from global_dns_observatory.contracts.models import now
from global_dns_observatory.contracts.models import InventoryEntry
from global_dns_observatory.storage.postgres import admin, database as db
from global_dns_observatory.storage.postgres.recurrence import feed_recurring
from global_dns_observatory.sweep.targets import sweep_zone

CH = sweep_zone("ch")


@unittest.skipUnless(os.environ.get("GDO_TEST_POSTGRES_DSN"), "Set GDO_TEST_POSTGRES_DSN for isolated database tests")
class RecurringAdmissionTests(unittest.TestCase):
    def setUp(self):
        self.owner = os.environ["GDO_TEST_POSTGRES_DSN"]
        self.database = "gdo_recurring_" + uuid4().hex
        with psycopg.connect(self.owner, autocommit=True) as c:
            c.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(self.database)))
        self.owner_dsn = make_conninfo(self.owner, dbname=self.database)
        db.migrate(self.owner_dsn, Path("deploy/postgres/migrations"))
        db.provision_runtime(self.owner_dsn, "test_runtime")
        db.provision_admin(self.owner_dsn, "test_admin")
        self.runtime = make_conninfo(self.owner_dsn, user="observatory_runtime", password="test_runtime")
        self.operator = make_conninfo(self.owner_dsn, user="observatory_admin", password="test_admin")
        admin.edit_entry(self.operator, "admin", None, CH, InventoryEntry(zone=CH))
        detail = admin.zone_detail(self.operator, CH)
        admin.set_schedule(self.operator, CH, "rdap_enrich", detail["revision"], "interval", 1, None)

    def tearDown(self):
        with psycopg.connect(self.owner, autocommit=True) as c:
            c.execute(sql.SQL("DROP DATABASE {} WITH (FORCE)").format(sql.Identifier(self.database)))

    def test_due_admission_is_exact_once_and_skips_missed_periods(self):
        stamp = now()
        with db.connect(self.owner_dsn) as c:
            c.execute("UPDATE gdo_admin.timer SET next_due_at=%s WHERE probe_type='rdap_enrich'", (stamp-timedelta(seconds=1),))
        feed_recurring(self.runtime, stamp)
        with db.connect(self.owner_dsn) as c:
            tasks = c.execute("SELECT task_id,target,probe_type,recurring FROM observatory.probe_task").fetchall()
            timer = c.execute("SELECT next_due_at,last_task_id FROM gdo_admin.timer WHERE probe_type='rdap_enrich'").fetchone()
        self.assertEqual(len(tasks), 1)
        self.assertEqual((tasks[0]["target"], tasks[0]["probe_type"], tasks[0]["recurring"]), (CH, "rdap_enrich", True))
        self.assertEqual(timer["last_task_id"], tasks[0]["task_id"])
        self.assertGreater(timer["next_due_at"], stamp)
        feed_recurring(self.runtime, stamp)
        with db.connect(self.owner_dsn) as c:
            self.assertEqual(c.execute("SELECT count(*) AS n FROM observatory.probe_task").fetchone()["n"], 1)

    def test_manual_only_and_paused_rules_do_not_enqueue(self):
        with db.connect(self.owner_dsn) as c:
            c.execute("UPDATE gdo_admin.settings SET paused=true")
            c.execute("UPDATE gdo_admin.timer SET next_due_at=%s", (now()-timedelta(seconds=1),))
        feed_recurring(self.runtime, now())
        with db.connect(self.owner_dsn) as c:
            self.assertEqual(c.execute("SELECT count(*) AS n FROM observatory.probe_task").fetchone()["n"], 0)

    def test_protocol_timers_fan_out_to_published_nameservers_without_policy(self):
        published = [{"endpoint": "9.9.9.1", "hosts": [f"ns1.{CH}"]}, {"endpoint": "2620:fe::fe", "hosts": [f"ns2.{CH}"]}]
        with mock.patch.dict(os.environ, {"GDO_POLICY_CONFIG": ""}), \
             mock.patch.object(admin, "published_endpoints", return_value=published):
            revision = admin.zone_detail(self.operator, CH)["revision"]
            admin.set_schedule(self.operator, CH, "zone_transfer", revision, "interval", 1, None)
            admin.set_schedule(self.operator, CH, "resolver_behavior", revision + 1, "interval", 1,
                               {"endpoint": "2620:fe::fe", "parameters": {}})

        def due_and_feed(addresses):
            stamp = now()
            with db.connect(self.owner_dsn) as c:
                c.execute("UPDATE observatory.probe_task SET state='complete'")
                c.execute("UPDATE gdo_admin.timer SET next_due_at=%s WHERE probe_type<>'rdap_enrich'",
                          (stamp - timedelta(seconds=1),))
            with mock.patch.dict(os.environ, {"GDO_POLICY_CONFIG": ""}), \
                 mock.patch.object(db, "published_endpoints", return_value=addresses):
                feed_recurring(self.runtime, stamp)
                feed_recurring(self.runtime, stamp)
            with db.connect(self.owner_dsn) as c:
                return c.execute("SELECT task_id,probe_type,endpoint,recurring,request_key FROM observatory.probe_task "
                                 "WHERE state='queued' ORDER BY probe_type,endpoint").fetchall()

        tasks = due_and_feed(published)
        self.assertEqual([(t["probe_type"], t["endpoint"], t["recurring"]) for t in tasks], [
            ("resolver_behavior", "2620:fe::fe", True), ("zone_transfer", "2620:fe::fe", True), ("zone_transfer", "9.9.9.1", True)])
        self.assertTrue(all(t["request_key"].endswith(":" + t["endpoint"]) for t in tasks))
        with db.connect(self.owner_dsn) as c:
            last = c.execute("SELECT last_task_id FROM gdo_admin.timer WHERE probe_type='zone_transfer'").fetchone()
        self.assertIn(last["last_task_id"], {t["task_id"] for t in tasks if t["probe_type"] == "zone_transfer"})

        # A bound address that is no longer published is skipped; the all-address timer follows the new set.
        tasks = due_and_feed(published[:1])
        self.assertEqual([(t["probe_type"], t["endpoint"]) for t in tasks], [("zone_transfer", "9.9.9.1")])
        self.assertEqual(due_and_feed([]), [])
