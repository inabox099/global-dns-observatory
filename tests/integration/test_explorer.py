"""Use only a disposable database initialized with the explorer migration and roles."""
import hashlib
import hmac
import os
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch
from uuid import uuid4

import psycopg
from fastapi.testclient import TestClient
from psycopg.types.json import Jsonb

from apps.explorer_api import main
from global_dns_observatory.storage.postgres.database import connect


def rdap_result(name):
    when = "2026-01-15T12:00:00Z"
    return {
        "target": name, "lookup_subject": name, "probe_type": "rdap_enrich",
        "completeness": "partial", "verdict": "found", "reason": "registrar_related_link_unavailable",
        "started_at": when, "finished_at": when, "registry_handle": "DOMAIN-1", "registry_status": ["active"],
        "registry_events": [{"action": "registration", "date": when, "private": "sensitive-contact@example.invalid"}],
        "dns_nameservers": ["ns.example.net."], "registrar_name": "Example Registrar",
        "secure_dns": {
            "zone_signed": None, "delegation_signed": False, "max_sig_life": 0,
            "ds_data": [{"key_tag": 12345, "algorithm": 13, "digest_type": 2, "digest": "ABCD",
                         "private": "sensitive-contact@example.invalid"}],
            "key_data": [{"flags": 257, "protocol": 3, "algorithm": 13, "public_key": "AQID",
                          "url": "https://rdap.example/private"}],
            "private": "sensitive-contact@example.invalid",
        },
        "registrar_handle": "REG-1", "registrar_iana_id": "42", "registrar_status": [],
        "registrar_events": [{"action": "last changed", "date": when, "private": "sensitive-contact@example.invalid"}],
        "bootstrap_cached": False, "bootstrap_fetched_at": when, "bootstrap_sha256": "a" * 64, "attempt_count": 1,
        "observations": [{"stage": "registry", "status_code": 200, "retry_after": None,
                          "url": "https://rdap.example/private", "parsed_summary": {"contact": "sensitive-contact@example.invalid"}}],
        "raw": {"email": "sensitive-contact@example.invalid"},
    }


@unittest.skipUnless(os.getenv("EXPLORER_TEST_API_DSN") and os.getenv("EXPLORER_TEST_WORKER_DSN"),
                     "requires isolated explorer API and worker database roles")
class ExplorerIntegration(unittest.TestCase):
    def test_zone_discovery_embeds_minimized_rdap_and_pins_history(self):
        from apps.explorer_api import worker
        name = f"www.bundled-{uuid4().hex}.net."
        api_dsn = os.environ["EXPLORER_TEST_API_DSN"]
        worker_dsn = os.environ["EXPLORER_TEST_WORKER_DSN"]
        client = TestClient(main.app)
        jobs = []
        with patch.dict(os.environ, EXPLORER_DSN=api_dsn, EXPLORER_RATE_KEY=uuid4().hex):
            try:
                observations = []
                for index in range(2):
                    started = client.post("/api/v1/discoveries", json={"kind": "zone", "name": name})
                    self.assertEqual(started.status_code, 202, started.text)
                    job = started.json()["id"]
                    jobs.append(job)
                    rdap = rdap_result(name)
                    rdap["registrar_name"] = f"Registrar {index}"
                    rdap["finished_at"] = f"2026-01-15T12:0{index}:00Z"  # distinct, so "latest" is deterministic
                    if index == 0:
                        rdap.update(verdict="rate_limited", reason="registrar_rate_limited")
                    payload = {"result": {
                        "target": name, "finished_at": "2026-01-15T12:00:00Z", "completeness": "complete",
                        "reason": "answer", "records": [
                            {"zone": "net.", "role": "parent_ns", "value": "ns.dns.example.net."}]},
                        "attempts": [], "dnssec": {"status": "not_validated", "reason": "fixture"},
                        "rdap": rdap}
                    with patch.dict(os.environ, EXPLORER_DSN=worker_dsn), \
                            patch.object(worker, "collect", return_value=payload), \
                            patch.object(worker, "collect_registration",
                                         side_effect=AssertionError("unexpected separate RDAP job")):
                        self.assertTrue(worker.work_one())
                    response = client.get("/api/v1/zones", params={"name": name})
                    self.assertEqual(response.status_code, 200, response.text)
                    data = response.json()
                    observations.append(data)
                    self.assertEqual((data["snapshot"]["run_id"], data["snapshot"]["completeness"]),
                                     (job, "complete"))
                    self.assertEqual((data["rdap"]["run_id"], data["rdap"]["state"]), (job, "partial"))
                    self.assertEqual(data["rdap"]["result"]["registrar_name"], f"Registrar {index}")
                    secure_dns = data["rdap"]["result"]["secure_dns"]
                    self.assertIsNone(secure_dns["zone_signed"])
                    self.assertIs(secure_dns["delegation_signed"], False)
                    self.assertEqual(secure_dns["max_sig_life"], 0)
                    self.assertEqual(secure_dns["ds_data"],
                                     [{"key_tag": 12345, "algorithm": 13, "digest_type": 2, "digest": "ABCD"}])
                    self.assertEqual(secure_dns["key_data"],
                                     [{"flags": 257, "protocol": 3, "algorithm": 13, "public_key": "AQID"}])
                    for private in ("sensitive-contact", "https://rdap.example/private", '"raw"'):
                        self.assertNotIn(private, response.text)
                    self.assertIsNone(client.get("/api/v1/zones", params={"name": "net.", "run_id": job})
                                      .json()["rdap"])
                    self.assertEqual(client.get(f"/api/v1/rdap/discoveries/{job}").status_code, 404)
                    self.assertEqual(client.get(f"/api/v1/discoveries/{job}").json()["state"], "complete")
                    with connect(api_dsn) as conn:
                        public = conn.execute("SELECT payload FROM gdo_explorer.runs WHERE id=%s", (job,)).fetchone()
                        self.assertNotIn("rdap", public["payload"])
                        self.assertNotIn("sensitive-contact", str(public))
                    with connect(worker_dsn) as conn:
                        self.assertEqual(conn.execute(
                            "SELECT count(*) AS n FROM gdo_explorer.member WHERE run_id=%s AND name=%s",
                            (job, "ns.example.net.")).fetchone()["n"], 0)
                        self.assertEqual(conn.execute(
                            "SELECT count(*) AS n FROM gdo_explorer.job WHERE name=%s", (name,)).fetchone()["n"],
                            index + 1)
                pinned = client.get("/api/v1/zones", params={"name": name, "run_id": jobs[0]})
                self.assertEqual(pinned.json(), observations[0])
                self.assertEqual(client.get("/api/v1/rdap", params={"name": name}).json()["item"]["run_id"], jobs[1])
                self.assertEqual(len(client.get("/api/v1/history", params={"kind": "zone", "name": name})
                                     .json()["items"]), 2)
                with connect(worker_dsn) as conn:
                    conn.execute("UPDATE gdo_explorer.job SET state='expired',payload=NULL WHERE id=%s", (jobs[0],))
                self.assertEqual(client.get("/api/v1/zones", params={"name": name, "run_id": jobs[0]}).status_code, 410)
                self.assertEqual(client.get("/api/v1/rdap", params={"name": name}).json()["item"]["run_id"], jobs[1])
            finally:
                with connect(worker_dsn) as conn:
                    conn.execute("DELETE FROM gdo_explorer.member WHERE run_id=ANY(%s::uuid[])", (jobs,))
                    conn.execute("DELETE FROM gdo_explorer.job WHERE id=ANY(%s::uuid[])", (jobs,))

    def test_rdap_job_projection_and_dns_snapshot_isolation(self):
        from apps.explorer_api import worker
        name = f"www.z-{uuid4().hex}.net."
        api_dsn = os.environ["EXPLORER_TEST_API_DSN"]
        worker_dsn = os.environ["EXPLORER_TEST_WORKER_DSN"]
        client = TestClient(main.app)
        jobs = []
        with patch.dict(os.environ, EXPLORER_DSN=api_dsn, EXPLORER_RATE_KEY=uuid4().hex):
            try:
                self.assertEqual(client.get("/api/v1/rdap", params={"name": name}).json(), {"item": None})
                dns = client.post("/api/v1/discoveries", json={"kind": "zone", "name": name}).json()["id"]
                jobs.append(dns)
                dns_payload = {"result": {"target": name, "finished_at": "2026-01-15T12:00:00Z",
                                          "completeness": "complete", "records": [], "reason": "answer"},
                               "attempts": [], "dnssec": {"status": "not_validated", "reason": "fixture"}}
                with patch.dict(os.environ, EXPLORER_DSN=worker_dsn), patch.object(worker, "collect", return_value=dns_payload):
                    self.assertTrue(worker.work_one())
                original = client.get("/api/v1/zones", params={"name": name}).json()
                self.assertEqual(original["snapshot"]["run_id"], dns)
                self.assertIsNone(original["rdap"])

                started = client.post("/api/v1/rdap/discoveries", json={"name": name.upper().rstrip(".")})
                self.assertEqual(started.status_code, 202, started.text)
                job = started.json()["id"]
                jobs.append(job)
                self.assertNotEqual(job, dns)
                again = client.post("/api/v1/rdap/discoveries", json={"name": name})
                self.assertEqual(again.json()["id"], job)
                self.assertEqual(client.get(started.headers["Location"]).json()["state"], "queued")
                self.assertEqual(client.get(f"/api/v1/discoveries/{job}").status_code, 404)
                self.assertEqual(client.get(f"/api/v1/rdap/discoveries/{dns}").status_code, 404)

                with patch.dict(os.environ, EXPLORER_DSN=worker_dsn), \
                        patch.object(worker, "collect_registration", return_value={"result": rdap_result(name)}) as collect, \
                        patch.object(worker, "collect", side_effect=AssertionError("unexpected DNS work")):
                    self.assertTrue(worker.work_one())
                    collect.assert_called_once_with(name)
                finished = client.get(started.headers["Location"])
                self.assertEqual(finished.status_code, 200, finished.text)
                self.assertEqual(finished.json()["state"], "partial")
                observation = finished.json()["observation"]
                self.assertEqual((observation["name"], observation["result"]["lookup_subject"]), (name, name))
                self.assertEqual((observation["result"]["verdict"], observation["result"]["completeness"]),
                                 ("found", "partial"))
                self.assertEqual(observation["result"]["http_observations"],
                                 [{"stage": "registry", "status_code": 200, "retry_after": None}])
                self.assertEqual(observation["result"]["registry_events"],
                                 [{"action": "registration", "date": "2026-01-15T12:00:00Z"}])
                for private in ("sensitive-contact", "https://rdap.example/private", '"raw"'):
                    self.assertNotIn(private, finished.text)
                with connect(api_dsn) as conn:
                    projection = conn.execute("SELECT result FROM gdo_explorer.rdap_runs WHERE id=%s", (job,)).fetchone()
                    self.assertNotIn("sensitive-contact", str(projection["result"]))
                    self.assertNotIn("https://rdap.example/private", str(projection["result"]))
                self.assertEqual(client.get("/api/v1/rdap", params={"name": name}).json()["item"]["run_id"], job)
                self.assertEqual(client.get("/api/v1/zones", params={"name": name}).json(), original)
                self.assertEqual([x["run_id"] for x in client.get(
                    "/api/v1/history", params={"kind": "zone", "name": name}).json()["items"]], [dns])
                self.assertEqual(client.get("/api/v1/graph", params={"run_id": job}).status_code, 404)
                self.assertEqual(client.get("/api/v1/zones", params={"name": name, "run_id": job}).status_code, 404)
                with connect(worker_dsn) as conn:
                    self.assertEqual(conn.execute("SELECT count(*) AS n FROM gdo_explorer.member WHERE run_id=%s",
                                                  (job,)).fetchone()["n"], 0)
                refreshed = client.post("/api/v1/rdap/discoveries", json={"name": name})
                self.assertEqual(refreshed.status_code, 202, refreshed.text)
                jobs.append(refreshed.json()["id"])
                self.assertNotEqual(refreshed.json()["id"], job)
                self.assertEqual(client.get("/api/v1/rdap", params={"name": name}).json()["item"]["run_id"], job)
                with self.assertRaises(psycopg.errors.InsufficientPrivilege), connect(api_dsn) as conn:
                    conn.execute("SELECT FROM observatory.probe_task")
                with self.assertRaises(psycopg.errors.InsufficientPrivilege), connect(api_dsn) as conn:
                    conn.execute("SELECT payload FROM gdo_explorer.job WHERE id=%s", (job,))
                with connect(worker_dsn) as conn:
                    conn.execute("UPDATE gdo_explorer.job SET state='expired',payload=NULL WHERE id=%s", (job,))
                self.assertEqual(client.get(started.headers["Location"]).status_code, 410)
                self.assertEqual(client.get("/api/v1/graph", params={"run_id": job}).status_code, 404)
                self.assertEqual(client.get("/api/v1/rdap", params={"name": name}).json(), {"item": None})
            finally:
                with connect(worker_dsn) as conn:
                    conn.execute("DELETE FROM gdo_explorer.job WHERE id=ANY(%s::uuid[])", (jobs,))

    def test_rdap_shares_client_quota_with_dns_but_inflight_jobs_join(self):
        api_dsn = os.environ["EXPLORER_TEST_API_DSN"]
        worker_dsn = os.environ["EXPLORER_TEST_WORKER_DSN"]
        client = TestClient(main.app)
        jobs = []
        with patch.dict(os.environ, EXPLORER_DSN=api_dsn, EXPLORER_RATE_KEY=uuid4().hex):
            try:
                for index in range(6):
                    name = f"q{index}-{uuid4().hex}.net."
                    kind = ("zone", "nameserver", "rdap")[index % 3]
                    url = "/api/v1/rdap/discoveries" if kind == "rdap" else "/api/v1/discoveries"
                    body = {"name": name} if kind == "rdap" else {"kind": kind, "name": name}
                    response = client.post(url, json=body)
                    self.assertEqual(response.status_code, 202, response.text)
                    jobs.append(response.json()["id"])
                    if index == 5:
                        joined = client.post(url, json=body)
                        self.assertEqual((joined.status_code, joined.json()["id"]), (202, jobs[-1]))
                limited = client.post("/api/v1/rdap/discoveries", json={"name": f"q-{uuid4().hex}.net."})
                self.assertEqual(limited.status_code, 429)
                self.assertGreaterEqual(int(limited.headers["Retry-After"]), 1)
                self.assertLessEqual(int(limited.headers["Retry-After"]), 60)
                with connect(worker_dsn) as conn:
                    conn.execute("UPDATE gdo_explorer.job SET created_at=now()-interval '40 seconds' WHERE id=%s",
                                 (jobs[0],))
                limited = client.post("/api/v1/rdap/discoveries", json={"name": f"q-{uuid4().hex}.net."})
                self.assertEqual(limited.status_code, 429)
                self.assertGreaterEqual(int(limited.headers["Retry-After"]), 15)
                self.assertLessEqual(int(limited.headers["Retry-After"]), 20)
                with connect(worker_dsn) as conn:
                    conn.execute("UPDATE gdo_explorer.job SET created_at=now()-interval '61 seconds' WHERE id=%s",
                                 (jobs[0],))
                fresh = client.post("/api/v1/rdap/discoveries", json={"name": f"q-{uuid4().hex}.net."})
                self.assertEqual(fresh.status_code, 202, fresh.text)
                jobs.append(fresh.json()["id"])
                self.assertEqual(client.post("/api/v1/discoveries", json={
                    "kind": "zone", "name": f"q-{uuid4().hex}.net."}).status_code, 429)
                other_client = TestClient(main.app, client=("198.51.100.1", 50000))
                other = other_client.post("/api/v1/rdap/discoveries", json={"name": f"q-{uuid4().hex}.net."})
                self.assertEqual(other.status_code, 202, other.text)
                jobs.append(other.json()["id"])
            finally:
                with connect(worker_dsn) as conn:
                    conn.execute("DELETE FROM gdo_explorer.job WHERE id=ANY(%s::uuid[])", (jobs,))

    def test_concurrent_submissions_respect_six_per_minute(self):
        api_dsn = os.environ["EXPLORER_TEST_API_DSN"]
        worker_dsn = os.environ["EXPLORER_TEST_WORKER_DSN"]
        secret, peer = uuid4().hex, "192.0.2.33"
        requester = hmac.new(secret.encode(), peer.encode(), hashlib.sha256).hexdigest()
        names = [f"concurrent-{uuid4().hex}.net." for _ in range(12)]

        def submit(name):
            with TestClient(main.app, client=(peer, 50000)) as client:
                return client.post("/api/v1/discoveries", json={"kind": "zone", "name": name})

        with patch.dict(os.environ, EXPLORER_DSN=api_dsn, EXPLORER_RATE_KEY=secret):
            try:
                with ThreadPoolExecutor(max_workers=12) as pool:
                    responses = list(pool.map(submit, names))
                self.assertEqual(sum(r.status_code == 202 for r in responses), 6)
                self.assertEqual(sum(r.status_code == 429 for r in responses), 6)
                self.assertEqual(len({r.json()["id"] for r in responses if r.status_code == 202}), 6)
                with connect(worker_dsn) as conn:
                    self.assertEqual(conn.execute(
                        "SELECT count(*) AS n FROM gdo_explorer.job WHERE requester=%s", (requester,)
                    ).fetchone()["n"], 6)
            finally:
                with connect(worker_dsn) as conn:
                    conn.execute("DELETE FROM gdo_explorer.job WHERE requester=%s", (requester,))

    def test_global_queue_capacity_and_inflight_join_are_preserved(self):
        api_dsn = os.environ["EXPLORER_TEST_API_DSN"]
        worker_dsn = os.environ["EXPLORER_TEST_WORKER_DSN"]
        jobs, names = [], []
        with patch.dict(os.environ, EXPLORER_DSN=api_dsn, EXPLORER_RATE_KEY=uuid4().hex):
            try:
                for index in range(32):
                    name = f"capacity-{uuid4().hex}.net."
                    client = TestClient(main.app, client=(f"198.51.100.{index + 1}", 50000))
                    response = client.post("/api/v1/discoveries", json={"kind": "zone", "name": name})
                    self.assertEqual(response.status_code, 202, response.text)
                    names.append(name)
                    jobs.append(response.json()["id"])
                other = TestClient(main.app, client=("198.51.100.100", 50000))
                joined = other.post("/api/v1/discoveries", json={"kind": "zone", "name": names[0]})
                self.assertEqual((joined.status_code, joined.json()["id"]), (202, jobs[0]))
                body = {"kind": "zone", "name": f"capacity-{uuid4().hex}.net."}
                limited = other.post("/api/v1/discoveries", json=body)
                self.assertEqual((limited.status_code, limited.headers["Retry-After"]), (429, "60"))
                with connect(worker_dsn) as conn:
                    conn.execute("UPDATE gdo_explorer.job SET state='failed' WHERE id=%s", (jobs[0],))
                admitted = other.post("/api/v1/discoveries", json=body)
                self.assertEqual(admitted.status_code, 202, admitted.text)
                jobs.append(admitted.json()["id"])
            finally:
                with connect(worker_dsn) as conn:
                    conn.execute("DELETE FROM gdo_explorer.job WHERE id=ANY(%s::uuid[])", (jobs,))

    @unittest.skipUnless(os.getenv("EXPLORER_TEST_ADMIN_DSN"), "requires isolated database owner for history fixture")
    def test_prior_hourly_jobs_and_same_name_do_not_block_six_per_minute(self):
        api_dsn = os.environ["EXPLORER_TEST_API_DSN"]
        worker_dsn = os.environ["EXPLORER_TEST_WORKER_DSN"]
        admin_dsn = os.environ["EXPLORER_TEST_ADMIN_DSN"]
        secret, name = uuid4().hex, f"history-{uuid4().hex}.net."
        requester = hmac.new(secret.encode(), b"testclient", hashlib.sha256).hexdigest()
        with connect(admin_dsn) as conn:
            conn.execute(
                "INSERT INTO gdo_explorer.job(kind,name,requester,state,created_at,updated_at) "
                "SELECT 'zone',%s,%s,'failed',now()-interval '2 minutes',now()-interval '2 minutes' "
                "FROM generate_series(1,101)", (name, requester))
            recent = conn.execute(
                "INSERT INTO gdo_explorer.job(kind,name,requester,state,created_at) "
                "SELECT 'zone',%s,%s,'failed',now()-age*interval '1 second' FROM unnest(%s::integer[]) AS age "
                "RETURNING id", (name, requester, [55, 50, 45, 40, 35, 30, 25, 20])
            ).fetchall()
        client = TestClient(main.app)
        body = {"kind": "zone", "name": name}
        with patch.dict(os.environ, EXPLORER_DSN=api_dsn, EXPLORER_RATE_KEY=secret):
            try:
                limited = client.post("/api/v1/discoveries", json=body)
                self.assertEqual(limited.status_code, 429)
                self.assertGreaterEqual(int(limited.headers["Retry-After"]), 10)
                self.assertLessEqual(int(limited.headers["Retry-After"]), 15)
                with connect(worker_dsn) as conn:
                    conn.execute("UPDATE gdo_explorer.job SET created_at=now()-interval '61 seconds' "
                                 "WHERE id=ANY(%s::uuid[])", ([str(row["id"]) for row in recent],))
                for _ in range(6):
                    response = client.post("/api/v1/discoveries", json=body)
                    self.assertEqual(response.status_code, 202, response.text)
                    with connect(worker_dsn) as conn:
                        conn.execute("UPDATE gdo_explorer.job SET state='failed' WHERE id=%s",
                                     (response.json()["id"],))
                self.assertEqual(client.post("/api/v1/discoveries", json=body).status_code, 429)
            finally:
                with connect(worker_dsn) as conn:
                    conn.execute("DELETE FROM gdo_explorer.job WHERE requester=%s", (requester,))

    def test_rdap_verdicts_and_completeness_remain_distinct(self):
        from apps.explorer_api import worker
        api_dsn = os.environ["EXPLORER_TEST_API_DSN"]
        worker_dsn = os.environ["EXPLORER_TEST_WORKER_DSN"]
        client = TestClient(main.app)
        jobs = []
        cases = [
            ("not_found", "complete", "registry_not_found", 404, None),
            ("rate_limited", "partial", "registry_rate_limited", 429, "30"),
            ("unsupported_bootstrap", "partial", "no_domain_service", 200, None),
            ("error", "partial", "host_resolution_failed", None, None),
        ]
        with patch.dict(os.environ, EXPLORER_DSN=api_dsn, EXPLORER_RATE_KEY=uuid4().hex):
            try:
                for verdict, completeness, reason, status, retry in cases:
                    name = f"verdict-{uuid4().hex}.net."
                    started = client.post("/api/v1/rdap/discoveries", json={"name": name})
                    self.assertEqual(started.status_code, 202, started.text)
                    jobs.append(started.json()["id"])
                    result = rdap_result(name)
                    result.update(verdict=verdict, completeness=completeness, reason=reason,
                                  registry_handle=None, registry_status=[], registry_events=[], dns_nameservers=[],
                                  registrar_name=None, registrar_handle=None, registrar_iana_id=None, registrar_events=[])
                    result["observations"] = ([{"stage": "registry", "status_code": status, "retry_after": retry}]
                                              if status else [])
                    result["attempt_count"] = len(result["observations"])
                    with patch.dict(os.environ, EXPLORER_DSN=worker_dsn), \
                            patch.object(worker, "collect_registration", return_value={"result": result}):
                        self.assertTrue(worker.work_one())
                    response = client.get(started.headers["Location"])
                    self.assertEqual(response.status_code, 200, response.text)
                    body = response.json()
                    self.assertEqual((body["state"], body["observation"]["result"]["verdict"],
                                      body["observation"]["result"]["reason"]), (completeness, verdict, reason))
                    if retry:
                        self.assertEqual(body["observation"]["result"]["http_observations"][0]["retry_after"], retry)
            finally:
                with connect(worker_dsn) as conn:
                    conn.execute("DELETE FROM gdo_explorer.job WHERE id=ANY(%s::uuid[])", (jobs,))

    @unittest.skipUnless(os.getenv("EXPLORER_TEST_ADMIN_DSN"), "requires isolated database owner for operator fixture")
    def test_operator_rdap_is_read_only_and_minimized(self):
        name = f"operator-{uuid4().hex}.net."
        task_id = uuid4()
        admin_dsn = os.environ["EXPLORER_TEST_ADMIN_DSN"]
        api_dsn = os.environ["EXPLORER_TEST_API_DSN"]
        result = rdap_result(name)
        result["registry_events"].append({"action": "transfer", "private": "sensitive-contact@example.invalid"})
        with connect(admin_dsn) as conn:
            conn.execute("INSERT INTO observatory.probe_task(task_id,request_key,target,state,probe_type,result) "
                         "VALUES (%s,%s,%s,'partial','rdap_enrich',%s)",
                         (task_id, str(task_id), name, Jsonb(result)))
        try:
            with patch.dict(os.environ, EXPLORER_DSN=api_dsn), patch(
                    "apps.explorer_api.store.submit", side_effect=AssertionError("read enqueued a job")):
                response = TestClient(main.app).get("/api/v1/rdap", params={"name": name})
            self.assertEqual(response.status_code, 200, response.text)
            item = response.json()["item"]
            self.assertEqual((item["run_id"], item["source"], item["state"]), (str(task_id), "operator", "partial"))
            self.assertEqual(item["result"]["registrar_events"],
                             [{"action": "last changed", "date": "2026-01-15T12:00:00Z"}])
            self.assertEqual(item["result"]["registry_events"][-1], {"action": "transfer", "date": None})
            self.assertNotIn("sensitive-contact", response.text)
            self.assertNotIn("https://rdap.example/private", response.text)
        finally:
            with connect(admin_dsn) as conn:
                conn.execute("DELETE FROM observatory.probe_task WHERE task_id=%s", (task_id,))

    @unittest.skipUnless(os.getenv("EXPLORER_TEST_ADMIN_DSN"), "requires isolated database owner to read the queue")
    def test_discovery_evidence_is_queued_for_the_observatory_but_not_stored_with_the_run(self):
        from apps.explorer_api import worker
        name = f"q-{uuid4().hex}.net."
        observation = {"v": 1, "qname": "www." + name, "qtype": "A", "rcode": 3, "aa": True, "rd": False,
                       "chain": [], "answer_types": [], "answer_soa": [], "auth_soa": [name], "auth_ns": []}
        entries = [{"key": str(uuid4()), "source_mode": "explorer_trace", "observed_at": "2026-01-15T12:00:00Z",
                    "observation": observation},
                   {"key": "bad key", "source_mode": "explorer_trace", "observed_at": "2026-01-15T12:00:00Z",
                    "observation": observation}]
        payload = {"result": {"target": name, "finished_at": "2026-01-15T12:00:00Z", "completeness": "partial",
                              "records": [], "reason": "deadline"},
                   "attempts": [], "dnssec": {"status": "indeterminate", "reason": "deadline"}}
        with patch.dict(os.environ, EXPLORER_DSN=os.environ["EXPLORER_TEST_API_DSN"], EXPLORER_RATE_KEY=uuid4().hex):
            started = TestClient(main.app).post("/api/v1/discoveries", json={"name": name, "kind": "zone"})
        self.assertEqual(started.status_code, 202, started.text)
        job = started.json()["id"]
        admin_dsn = os.environ["EXPLORER_TEST_ADMIN_DSN"]
        try:
            # One invalid entry rejects the batch, but the run itself is still stored.
            with patch.dict(os.environ, EXPLORER_DSN=os.environ["EXPLORER_TEST_WORKER_DSN"]), \
                    patch.object(worker, "collect", return_value={**payload, "_discovery": entries}), \
                    patch.object(worker, "score", return_value=False):
                self.assertTrue(worker.work_one())
            with connect(admin_dsn) as conn:
                row = conn.execute("SELECT state,payload FROM gdo_explorer.job WHERE id=%s", (job,)).fetchone()
                self.assertEqual(row["state"], "partial")
                self.assertNotIn("_discovery", row["payload"])
                self.assertIsNone(conn.execute("SELECT 1 FROM observatory.response_observation WHERE source_key "
                                               "LIKE %s", (f"explorer:{job}:%",)).fetchone())
                conn.execute("DELETE FROM gdo_explorer.member WHERE run_id=%s", (job,))
                conn.execute("UPDATE gdo_explorer.job SET state='queued' WHERE id=%s", (job,))
            with patch.dict(os.environ, EXPLORER_DSN=os.environ["EXPLORER_TEST_WORKER_DSN"]), \
                    patch.object(worker, "collect", return_value={**payload, "_discovery": entries[:1]}), \
                    patch.object(worker, "score", return_value=False):
                self.assertTrue(worker.work_one())
            with connect(admin_dsn) as conn:
                queued = conn.execute("SELECT source_key,source_mode,observation FROM observatory.response_observation "
                                      "WHERE source_key LIKE %s", (f"explorer:{job}:%",)).fetchall()
                self.assertEqual(queued, [{"source_key": f"explorer:{job}:{entries[0]['key']}",
                                           "source_mode": "explorer_trace", "observation": observation}])
        finally:
            with connect(admin_dsn) as conn:
                conn.execute("DELETE FROM observatory.response_observation WHERE source_key LIKE %s",
                             (f"explorer:{job}:%",))
                conn.execute("DELETE FROM gdo_explorer.job WHERE id=%s", (job,))

    def test_submit_discover_read_and_refresh(self):
        from apps.explorer_api import worker
        name = f"z-{uuid4().hex}.net."
        host = f"ns1.{name}"
        client = TestClient(main.app)
        api_dsn = os.environ["EXPLORER_TEST_API_DSN"]
        worker_dsn = os.environ["EXPLORER_TEST_WORKER_DSN"]
        with patch.dict(os.environ, EXPLORER_DSN=api_dsn, EXPLORER_RATE_KEY=uuid4().hex):
            self.assertEqual(client.get("/api/v1/zones", params={"name": name}).status_code, 404)
            body = {"name": name.upper().rstrip("."), "kind": "zone"}
            started = client.post("/api/v1/discoveries", json=body)
            self.assertEqual(started.status_code, 202, started.text)
            job = started.json()["id"]
            again = client.post("/api/v1/discoveries", json=dict(body, name=name))
            self.assertEqual(again.json()["id"], job)
            self.assertEqual(client.get(started.headers["Location"]).json()["state"], "queued")
            with self.assertRaises(psycopg.errors.InsufficientPrivilege), connect(api_dsn) as conn:
                conn.execute("SELECT FROM observatory.probe_task")
            with self.assertRaises(psycopg.errors.InsufficientPrivilege), connect(api_dsn) as conn:
                conn.execute("DELETE FROM gdo_explorer.job WHERE id=%s", (job,))
            when = "2026-01-15T12:00:00Z"
            m = str(uuid4())
            sample = {"measurement_id": m, "branch": "server-check:" + host, "qname": name, "qtype": "SOA",
                      "outcome": "response", "transport": "udp", "duration_ms": 8.5, "endpoint": "192.0.2.1",
                      "flags": 1024, "finished_at": when}
            record = {"role": "parent_ns", "zone": name, "parent_zone": "net.", "rrtype": "NS", "owner": name,
                      "value": host, "measurement_id": m, "observed_at": when, "ttl": 300, "endpoint": "192.0.2.1"}
            payload = {"result": {"target": name, "finished_at": when, "completeness": "partial",
                                  "records": [record], "reason": "deadline"},
                       "attempts": [sample], "dnssec": {"status": "indeterminate", "reason": "deadline"}}
            with patch.dict(os.environ, EXPLORER_DSN=worker_dsn), patch.object(worker, "collect", return_value=payload):
                self.assertTrue(worker.work_one())
            self.assertEqual(client.get(started.headers["Location"]).json()["state"], "partial")
            details = client.get("/api/v1/zones", params={"name": name, "run_id": job}).json()
            self.assertEqual(details["snapshot"]["run_id"], job)
            self.assertEqual(details["dnssec"]["status"], "indeterminate")
            ns = client.get("/api/v1/nameservers", params={"name": host}).json()
            self.assertEqual(ns["timings"][0]["duration_ms"], 8.5)
            self.assertEqual(ns["zones"][0]["zone"], name)
            self.assertEqual(ns["dnssec"]["status"], "not_validated")
            self.assertEqual(client.get("/api/v1/search", params={"q": host}).json()["items"][0]["kind"], "nameserver")
            edges = client.get("/api/v1/graph", params={"run_id": job}).json()["edges"]
            self.assertEqual(edges[0]["source"], "zone:net.")
            self.assertEqual(client.get("/api/v1/history", params={"kind": "zone", "name": name}).json()["items"][0]["run_id"], job)
            # A newer nameserver trace crossing this zone must not replace the zone's own latest run.
            via = client.post("/api/v1/discoveries", json={"name": host, "kind": "nameserver"}).json()["id"]
            crossing = {"result": dict(payload["result"], target=host, completeness="complete", reason="resolved"),
                        "attempts": [], "dnssec": {"status": "not_validated", "reason": "nameserver_address_lookup"}}
            with patch.dict(os.environ, EXPLORER_DSN=worker_dsn), patch.object(worker, "collect", return_value=crossing):
                self.assertTrue(worker.work_one())
            latest = client.get("/api/v1/zones", params={"name": name}).json()
            self.assertEqual(latest["snapshot"]["run_id"], job)
            self.assertEqual(latest["dnssec"]["status"], "indeterminate")
            self.assertEqual([i["run_id"] for i in client.get("/api/v1/history", params={"kind": "zone", "name": name}).json()["items"]],
                             [via, job])
            self.assertEqual(client.get("/api/v1/nameservers", params={"name": host}).json()["snapshot"]["run_id"], via)
            refreshed = client.post("/api/v1/discoveries", json=body)
            self.assertEqual(refreshed.status_code, 202, refreshed.text)
            fresh = refreshed.json()
            self.assertNotEqual(fresh["id"], job)
            self.assertEqual(client.get("/api/v1/zones", params={"name": name}).json()["snapshot"]["run_id"], job)
            with connect(worker_dsn) as conn:
                conn.execute("DELETE FROM gdo_explorer.job WHERE id IN (%s,%s,%s)", (job, fresh["id"], via))

    def test_worker_runs_queued_jobs_concurrently_and_wakes_on_notify(self):
        import threading
        import time

        from apps.explorer_api import store, worker
        names = [f"c{i}-{uuid4().hex}.net." for i in range(3)]
        running, release = threading.Semaphore(0), threading.Event()

        def collect(kind, name):
            running.release()
            release.wait(10)
            return {"result": {"target": name, "finished_at": "2026-01-15T12:00:00Z", "completeness": "complete",
                               "records": [], "reason": "answer"},
                    "attempts": [], "dnssec": {"status": "not_validated", "reason": "test"}}

        def connection():
            # The worker and the API share one store module; route each side to its own role.
            name = threading.current_thread().name
            return connect(os.environ["EXPLORER_TEST_WORKER_DSN" if name.startswith(("discovery", "lookup", "queue"))
                                      else "EXPLORER_TEST_API_DSN"])

        client = TestClient(main.app)
        stop = threading.Event()
        serving = threading.Thread(target=worker.serve, args=(stop,), name="queue")
        with patch.dict(os.environ, EXPLORER_RATE_KEY=uuid4().hex), patch.object(store, "connection", connection), \
                patch.object(worker, "collect", side_effect=collect):
            serving.start()
            try:
                time.sleep(0.5)
                jobs = [client.post("/api/v1/discoveries", json={"name": n, "kind": "zone"}).json()["id"]
                        for n in names]
                # All three must be in flight together, and well before the fallback poll would fire.
                for _ in names:
                    self.assertTrue(running.acquire(timeout=worker.POLL - 1))
                release.set()
                deadline = time.monotonic() + 10
                while time.monotonic() < deadline and any(
                        client.get(f"/api/v1/discoveries/{j}").json()["state"] != "complete" for j in jobs):
                    time.sleep(0.1)
                self.assertEqual({client.get(f"/api/v1/discoveries/{j}").json()["state"] for j in jobs}, {"complete"})
            finally:
                release.set()
                stop.set()
                serving.join(worker.POLL + 5)
        self.assertFalse(serving.is_alive())
