"""Accounts, organizations and managed zones against a disposable database with the explorer roles."""
import csv
import io
import json
import os
import unittest
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

from fastapi.testclient import TestClient
from psycopg.types.json import Jsonb

from apps.explorer_api import main
from global_dns_observatory.storage.postgres.database import connect

FIXTURE = Path(__file__).parents[1] / "unit" / "fixtures" / "health" / "in" / "fx-0f5c8febcac8.json"
CSRF = {"X-GDO-CSRF": "1"}


def seed_run(admin_dsn: str, zone: str) -> str:
    """Store a finished zone discovery of `zone`, rewritten from a recorded fixture."""
    detail = json.loads(FIXTURE.read_text().replace("deep.example.", zone))
    payload = {"result": detail["result"], "attempts": detail["attempts"], "dnssec": detail["dnssec"],
               "conformance": detail.get("conformance")}
    with connect(admin_dsn) as conn:
        row = conn.execute("INSERT INTO gdo_explorer.job(kind,name,requester,state,payload) "
                           "VALUES ('zone',%s,%s,'complete',%s) RETURNING id",
                           (zone, "f" * 64, Jsonb(payload))).fetchone()
        assert row
        members = {("zone", zone)} | {("zone", r["zone"]) for r in detail["result"]["records"]} | {
            ("nameserver", r["value"]) for r in detail["result"]["records"] if r["role"] in ("parent_ns", "child_ns")}
        for kind, name in members:
            conn.execute("INSERT INTO gdo_explorer.member VALUES (%s,%s,%s)", (kind, name, row["id"]))
    return str(row["id"])


@unittest.skipUnless(os.getenv("EXPLORER_TEST_API_DSN") and os.getenv("EXPLORER_TEST_WORKER_DSN")
                     and os.getenv("EXPLORER_TEST_ADMIN_DSN"), "requires isolated explorer database roles")
class ManagedZonesIntegration(unittest.TestCase):
    def setUp(self):
        self.env = patch.dict(os.environ, EXPLORER_DSN=os.environ["EXPLORER_TEST_API_DSN"])
        self.env.start()
        self.addCleanup(self.env.stop)
        self.alice, self.bob = TestClient(main.app), TestClient(main.app)

    def register(self, client: TestClient) -> str:
        email = f"user-{uuid4().hex[:12]}@example.net"
        response = client.post("/api/v1/auth/register", json={"email": email, "password": "correct horse battery"},
                               headers=CSRF)
        self.assertEqual(response.status_code, 201, response.text)
        return email

    def test_accounts_organizations_and_invitations(self):
        email = self.register(self.alice)
        self.assertEqual(self.alice.get("/api/v1/auth/me").json()["user"]["email"], email)
        self.assertEqual(self.alice.post("/api/v1/orgs", json={"name": "No header"}).status_code, 403)
        self.assertEqual(self.alice.post("/api/v1/auth/register", headers=CSRF, json={
            "email": email.upper(), "password": "another long password"}).status_code, 409)
        self.assertEqual(TestClient(main.app).post("/api/v1/auth/login", headers=CSRF, json={
            "email": email, "password": "wrong password here"}).status_code, 401)
        org = self.alice.post("/api/v1/orgs", json={"name": "Ops"}, headers=CSRF).json()

        self.register(self.bob)
        self.assertEqual(self.bob.get(f"/api/v1/orgs/{org['id']}").status_code, 404)
        self.assertEqual(self.bob.get(f"/api/v1/orgs/{org['id']}/zones").status_code, 404)
        invite = self.alice.post(f"/api/v1/orgs/{org['id']}/invitations", json={"role": "member"}, headers=CSRF).json()
        preview = self.bob.post("/api/v1/invitations/preview", json={"token": invite["token"]}, headers=CSRF)
        self.assertEqual(preview.json()["organization"], "Ops")
        self.assertEqual(self.bob.post("/api/v1/invitations/accept", json={"token": invite["token"]},
                                       headers=CSRF).status_code, 200)
        self.assertEqual(self.bob.post("/api/v1/invitations/accept", json={"token": invite["token"]},
                                       headers=CSRF).status_code, 404)
        detail = self.bob.get(f"/api/v1/orgs/{org['id']}").json()
        self.assertEqual((detail["role"], len(detail["members"]), detail["invitations"]), ("member", 2, []))
        self.assertEqual(self.bob.post(f"/api/v1/orgs/{org['id']}/invitations", json={}, headers=CSRF).status_code, 403)

        me = self.alice.get("/api/v1/auth/me").json()["user"]["id"]
        self.assertEqual(self.alice.patch(f"/api/v1/orgs/{org['id']}/members/{me}", json={"role": "member"},
                                          headers=CSRF).status_code, 409)
        self.assertEqual(self.alice.post("/api/v1/auth/logout", headers=CSRF).status_code, 204)
        self.assertIsNone(self.alice.get("/api/v1/auth/me").json()["user"])

    def test_managed_zones_groups_csv_and_scheduling(self):
        from apps.explorer_api import worker
        zone = f"managed-{uuid4().hex[:12]}.net."
        run_id = seed_run(os.environ["EXPLORER_TEST_ADMIN_DSN"], zone)
        with patch.dict(os.environ, EXPLORER_DSN=os.environ["EXPLORER_TEST_WORKER_DSN"]):
            self.assertTrue(worker.score(run_id, zone))
        detail = self.alice.get("/api/v1/zones", params={"name": zone}).json()
        expected = detail["health"]["score"]["score"]
        self.assertIsInstance(expected, int)

        self.register(self.alice)
        org = self.alice.post("/api/v1/orgs", json={"name": "Zones"}, headers=CSRF).json()["id"]
        base = f"/api/v1/orgs/{org}"
        group = self.alice.post(f"{base}/ns-groups", headers=CSRF, json={
            "name": "Primary", "servers": [{"host": f"ns.{zone}", "addresses": ["192.0.2.53"]},
                                           {"host": "ns.other.example.net"}],
            "expect_ds": True, "soa_mname": f"ns.{zone}"})
        self.assertEqual(group.status_code, 201, group.text)
        group = group.json()

        found = self.alice.get(f"{base}/ns-groups/discover", params={"zone": zone.upper().rstrip(".")})
        self.assertEqual(found.status_code, 200, found.text)
        found = found.json()
        self.assertEqual((found["zone"], found["run_id"], found["pending"]), (zone, str(run_id), False))
        self.assertEqual({s["host"] for s in found["servers"]}, {f"ns.{zone}", f"ns2.{zone}"})
        self.assertEqual(self.alice.get(f"{base}/ns-groups/discover",
                                        params={"zone": f"unseen-{uuid4().hex[:8]}.net"}).status_code, 404)
        self.assertEqual(self.alice.get(f"{base}/ns-groups/discover", params={"zone": "localhost"}).status_code, 422)

        added = self.alice.post(f"{base}/zones", headers=CSRF, json={
            "zone": zone.upper().rstrip("."), "tags": ["prod"], "notes": "=HYPERLINK(1)", "ns_group_id": group["id"]})
        self.assertEqual(added.status_code, 201, added.text)
        row = added.json()
        self.assertEqual((row["zone"], row["run_id"], row["health"]["score"]), (zone, run_id, expected))
        self.assertEqual(row["conformance"]["status"], "drift")
        self.assertEqual(row["conformance"]["reason"], f"missing ns.other.example.net.; unexpected ns2.{zone}")
        self.assertEqual(self.alice.post(f"{base}/zones", headers=CSRF, json={"zone": zone}).status_code, 409)

        exported = self.alice.get(f"{base}/zones.csv")
        self.assertEqual(exported.status_code, 200)
        self.assertIn("attachment", exported.headers["content-disposition"])
        rows = list(csv.DictReader(io.StringIO(exported.text)))
        self.assertEqual((rows[0]["zone"], rows[0]["health_score"], rows[0]["notes"], rows[0]["nameserver_group"]),
                         (zone, str(expected), "'=HYPERLINK(1)", "Primary"))

        fresh = f"fresh-{uuid4().hex[:12]}.net"
        upload = (f"zone,tags,notes,nameserver_group,health_score\n{zone},prod;edge,,,1\n{fresh},,new,primary,\n"
                  f"{zone},,,,\nnot a zone,,,,\nbad-{uuid4().hex[:6]}.net,,,Missing,\n").encode()
        preview = self.alice.post(f"{base}/imports", content=upload, headers=dict(CSRF, **{"Content-Type": "text/csv"}))
        self.assertEqual(preview.status_code, 201, preview.text)
        body = preview.json()
        self.assertEqual(body["summary"], {"create": 1, "update": 1, "unchanged": 0, "error": 3, "total": 5})
        self.assertEqual(body["ignored_columns"], ["health_score"])
        self.assertEqual([r["action"] for r in body["rows"]], ["update", "create", "error", "error", "error"])
        applied = self.alice.post(f"{base}/imports/{body['id']}/apply", headers=CSRF).json()
        self.assertEqual((applied["outcome"]["created"], applied["outcome"]["updated"]), (1, 1))
        again = self.alice.post(f"{base}/imports/{body['id']}/apply", headers=CSRF).json()
        self.assertEqual(again["applied_at"], applied["applied_at"])

        zones = {z["zone"]: z for z in self.alice.get(f"{base}/zones").json()["items"]}
        self.assertEqual(zones[zone]["tags"], ["prod", "edge"])
        self.assertEqual(zones[zone]["notes"], "=HYPERLINK(1)")
        self.assertEqual((zones[fresh + "."]["notes"], zones[fresh + "."]["ns_group"]["name"]), ("new", "Primary"))

        # Bulk discovery: the freshly imported zone is already queued, the seeded one was discovered just now.
        bulk = self.alice.post(f"{base}/discoveries", headers=CSRF, json={"scope": "org"})
        self.assertEqual(bulk.status_code, 202, bulk.text)
        self.assertEqual({k: bulk.json()[k] for k in ("matched", "queued", "pending", "recent")},
                         {"matched": 2, "queued": 0, "pending": 1, "recent": 1})
        by_tag = self.alice.post(f"{base}/discoveries", headers=CSRF, json={"scope": "tag", "tag": "EDGE"})
        self.assertEqual(by_tag.status_code, 202, by_tag.text)
        by_tag = by_tag.json()
        self.assertEqual((by_tag["matched"], by_tag["recent"]), (1, 1))
        by_group = self.alice.post(f"{base}/discoveries", headers=CSRF,
                                   json={"scope": "group", "ns_group_id": group["id"]}).json()
        self.assertEqual(by_group["matched"], 2)
        self.assertEqual(self.alice.post(f"{base}/discoveries", headers=CSRF,
                                         json={"scope": "tag", "tag": "none"}).status_code, 404)
        self.assertEqual(self.alice.post(f"{base}/discoveries", headers=CSRF,
                                         json={"scope": "group", "ns_group_id": str(uuid4())}).status_code, 404)
        self.assertEqual(self.alice.post(f"{base}/discoveries", json={"scope": "org"}).status_code, 403)
        with connect(os.environ["EXPLORER_TEST_ADMIN_DSN"]) as conn:
            conn.execute("UPDATE gdo_explorer.job SET updated_at=now()-interval '1 hour' WHERE name=%s", (zone,))
        listed = self.alice.post(f"{base}/discoveries", headers=CSRF,
                                 json={"scope": "zones", "zones": [zone.rstrip("."), f"unmanaged-{uuid4().hex[:8]}.net"]}).json()
        self.assertEqual((listed["matched"], listed["queued_zones"]), (1, [zone]))
        with connect(os.environ["EXPLORER_TEST_ADMIN_DSN"]) as conn:
            job = conn.execute("SELECT priority,requester FROM gdo_explorer.job WHERE kind='zone' AND name=%s "
                               "AND state='queued'", (zone,)).fetchone()
            self.assertEqual((job["priority"], job["requester"]), (-1, "managed-bulk"))
            conn.execute("DELETE FROM gdo_explorer.job WHERE name=%s AND state='queued'", (zone,))
        # The newly managed zone was queued for background discovery behind interactive jobs.
        with connect(os.environ["EXPLORER_TEST_ADMIN_DSN"]) as conn:
            job = conn.execute("SELECT priority,requester FROM gdo_explorer.job WHERE kind='zone' AND name=%s "
                               "AND state='queued'", (fresh + ".",)).fetchone()
            self.assertEqual((job["priority"], job["requester"]), (-1, "managed-schedule"))
            conn.execute("DELETE FROM gdo_explorer.job WHERE name=%s", (fresh + ".",))

        matching = dict(group, servers=[{"host": f"ns.{zone}", "addresses": ["192.0.2.53"]},
                                        {"host": f"ns2.{zone}"}], expect_ds=None)
        matching = {k: matching[k] for k in ("name", "servers", "expect_ds", "soa_mname", "soa_rname")}
        self.assertEqual(self.alice.put(f"{base}/ns-groups/{group['id']}", json=matching, headers=CSRF).status_code, 200)
        conform = self.alice.get(f"{base}/zones").json()["items"]
        self.assertEqual({z["zone"]: z["conformance"]["status"] for z in conform},
                         {zone: "match", fresh + ".": "unknown"})
        self.assertEqual(self.alice.delete(f"{base}/ns-groups/{group['id']}", headers=CSRF).status_code, 204)
        self.assertIsNone(self.alice.get(f"{base}/zones").json()["items"][0]["ns_group"])
        self.assertEqual(self.alice.delete(f"{base}/zones/{zone}", headers=CSRF).status_code, 204)

    def test_scheduled_jobs_never_block_or_outrank_public_discovery(self):
        from apps.explorer_api import worker
        admin = os.environ["EXPLORER_TEST_ADMIN_DSN"]
        names = [f"sched-{i}-{uuid4().hex[:10]}.net." for i in range(40)]
        with connect(admin) as conn:
            conn.execute("DELETE FROM gdo_explorer.job WHERE state IN ('queued','running')")
            org = conn.execute("INSERT INTO gdo_explorer.organization(name) VALUES ('Scheduler') RETURNING id").fetchone()
            for name in names:
                conn.execute("INSERT INTO gdo_explorer.managed_zone(org_id,zone) VALUES (%s,%s)", (org["id"], name))
        try:
            with patch.dict(os.environ, EXPLORER_DSN=os.environ["EXPLORER_TEST_WORKER_DSN"]):
                for _ in range(3):
                    worker.schedule()
            with connect(admin) as conn:
                queued = conn.execute("SELECT count(*) AS n,max(priority) AS p FROM gdo_explorer.job WHERE "
                                      "name = ANY(%s) AND state='queued'", (names,)).fetchone()
                backlog = conn.execute("SELECT count(*) AS n FROM gdo_explorer.job WHERE priority<0 "
                                       "AND state='queued'").fetchone()
            self.assertEqual((queued["n"], queued["p"]), (40, -1))
            self.assertLessEqual(backlog["n"], 64)
            with patch.dict(os.environ, EXPLORER_RATE_KEY=uuid4().hex):
                public = self.alice.post("/api/v1/discoveries", json={"kind": "zone", "name": f"pub-{uuid4().hex[:8]}.net"})
                self.assertEqual(public.status_code, 202, public.text)
                joined = self.alice.post("/api/v1/discoveries", json={"kind": "zone", "name": names[0]})
                self.assertEqual(joined.status_code, 202, joined.text)
            with connect(admin) as conn:
                promoted = conn.execute("SELECT priority FROM gdo_explorer.job WHERE id=%s",
                                        (joined.json()["id"],)).fetchone()
                self.assertEqual(promoted["priority"], 0)
                first = worker.claim(conn)
                second = worker.claim(conn)
                self.assertEqual({first["name"], second["name"]}, {public.json()["entity"]["name"], names[0]})
        finally:
            with connect(admin) as conn:
                conn.execute("DELETE FROM gdo_explorer.job WHERE name = ANY(%s) OR name LIKE 'pub-%%'", (names,))
                conn.execute("DELETE FROM gdo_explorer.organization WHERE id=%s", (org["id"],))


if __name__ == "__main__":
    unittest.main()
