import os
import unittest
from unittest.mock import patch
from uuid import uuid4

from fastapi.testclient import TestClient
from psycopg.types.json import Jsonb

from apps.explorer_api import analytics, main
from global_dns_observatory.contracts.models import scope_key
from global_dns_observatory.storage.postgres.database import connect


@unittest.skipUnless(os.getenv("EXPLORER_TEST_API_DSN") and os.getenv("EXPLORER_TEST_WORKER_DSN"),
                     "requires isolated explorer API and worker database roles")
class ExplorerAnalyticsIntegration(unittest.TestCase):
    @unittest.skipUnless(os.getenv("EXPLORER_TEST_ADMIN_DSN"), "requires isolated database owner")
    def test_inventory_projection_has_only_dns_evidence(self):
        import psycopg

        task, execution = uuid4(), uuid4()
        zone = f"inventory-{uuid4().hex}.net."
        host = f"ns.{zone}"
        endpoint = "192.0.2.1"
        scope = scope_key("parent_ns", zone, "net.", endpoint)
        with connect(os.environ["EXPLORER_TEST_ADMIN_DSN"]) as conn:
            conn.execute("INSERT INTO observatory.probe_task(task_id,request_key,target,state) VALUES (%s,%s,%s,'complete')",
                         (task, str(task), zone))
            conn.execute("INSERT INTO observatory.probe_execution(execution_id,task_id,worker_startup,expires_at,allowance) "
                         "VALUES (%s,%s,%s,now(),1)", (execution, task, uuid4()))
            conn.execute("INSERT INTO observatory.evidence_scope VALUES (%s,%s,now())", (zone, scope))
            conn.execute("INSERT INTO observatory.current_record VALUES (%s,%s,%s,'NS',%s,now(),%s,%s,%s,%s)",
                         (zone, scope, zone, host, task, execution, uuid4(), Jsonb(dict(
                             zone=zone, parent_zone="net.", role="parent_ns", endpoint=endpoint))))
            conn.execute("SET LOCAL ROLE gdo_explorer_api")
            rows = conn.execute("SELECT * FROM gdo_explorer.analytics_evidence WHERE name=%s", (zone,)).fetchall()
            self.assertEqual([(row["source"], row["complete"]) for row in rows], [("inventory", True)])
            data = analytics.project(rows, [])
            self.assertEqual(data.parents, {zone: "net."})
            self.assertEqual(analytics.summarize(data, 10).dnssec["not_validated"], 2)
            relationships = analytics.zone_relationships(data, zone, 0, 50)
            self.assertIsNotNone(relationships.parent)
            self.assertEqual(relationships.nameservers[0].model_dump(),
                             {"name": host, "parent_lists": True, "child_lists": False})
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                conn.execute("SELECT * FROM observatory.current_record")
            conn.rollback()

    def test_public_projection_with_explorer_roles(self):
        api_dsn = os.environ["EXPLORER_TEST_API_DSN"]
        worker_dsn = os.environ["EXPLORER_TEST_WORKER_DSN"]
        zone = f"analytics-{uuid4().hex}.net."
        host = f"ns.{zone}"
        endpoint = "192.0.2.1"
        records = [
            dict(zone=zone, parent_zone=parent, owner=zone, role=role, value=host, rrtype="NS", endpoint=endpoint)
            for role, parent in [("parent_ns", "net."), ("child_ns", None)]
        ]
        payload = {"result": {"records": records, "scope_complete": [
            scope_key(r["role"], zone, r["parent_zone"], endpoint) for r in records
        ]}, "dnssec": {"status": "secure"}, "conformance": {"lookups": {
            "hosts": {host: {"terminal_aaaa": "present", "internal_field": "should not be published"}},
        }}}

        client = TestClient(main.app)
        with patch.dict(os.environ, EXPLORER_DSN=api_dsn, EXPLORER_RATE_KEY=uuid4().hex):
            job = client.post("/api/v1/discoveries", json={"kind": "zone", "name": zone}).json()["id"]
            try:
                with connect(worker_dsn) as conn:
                    conn.execute("UPDATE gdo_explorer.job SET state='complete', payload=%s WHERE id=%s",
                                 (Jsonb(payload), job))
                    conn.execute(
                        "INSERT INTO gdo_explorer.run_health(run_id,zone,observed_at,state,scorer_version,score,grade,"
                        "level,summary,facts) VALUES (%s,%s,now(),'complete',%s,95,'Healthy','good',%s,%s)",
                        (job, zone, analytics.SCORER_VERSION, Jsonb({"score": 95}), Jsonb({})))
                with patch.object(analytics, "_cache", None):
                    summary = client.get("/api/v1/analytics/summary")
                    self.assertEqual(summary.status_code, 200, summary.text)
                    self.assertGreaterEqual(summary.json()["nameservers"], 1)
                    self.assertGreaterEqual(summary.json()["health"]["good"], 1)
                    self.assertIn(zone, [row["name"] for row in summary.json()["single_ns"]])
                    graph = client.get("/api/v1/analytics/graph", params={"branch": zone})
                    self.assertEqual(graph.status_code, 200, graph.text)
                    node = next(n for n in graph.json()["nodes"] if n["name"] == zone)
                    self.assertEqual((node["dnssec"], node["ipv6"], node["health"]), ("secure", "present", "good"))
                    self.assertEqual(node["subtree"]["health"]["good"], 1)
                    self.assertIn({"parent": "net.", "child": zone, "weight": 0}, graph.json()["edges"])
                    self.assertNotIn("internal_field", graph.text)
                    relationships = client.get("/api/v1/analytics/relationships", params={"zone": zone})
                    self.assertEqual(relationships.status_code, 200, relationships.text)
                    self.assertEqual(relationships.json()["nameservers"],
                                     [{"name": host, "parent_lists": True, "child_lists": True}])
                    self.assertEqual(relationships.json()["parent_zone"], "net.")
                    self.assertTrue(relationships.json()["child"]["complete"])
                    self.assertNotIn("internal_field", relationships.text)
                    network = client.get("/api/v1/analytics/relationship-network",
                                         params={"kind": "nameserver", "name": host, "zone": zone})
                    self.assertEqual(network.status_code, 200, network.text)
                    self.assertEqual({edge["kind"] for edge in network.json()["edges"]}, {"parent_ns", "child_ns"})
                    self.assertEqual({node["name"] for node in network.json()["nodes"]}, {zone, host})
                    self.assertNotIn("internal_field", network.text)
            finally:
                with connect(worker_dsn) as conn:
                    conn.execute("DELETE FROM gdo_explorer.run_health WHERE run_id=%s", (job,))
                    conn.execute("DELETE FROM gdo_explorer.job WHERE id=%s", (job,))
