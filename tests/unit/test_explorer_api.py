import os
import unittest
from datetime import datetime, timezone
from unittest.mock import patch
from uuid import uuid4

from fastapi.testclient import TestClient

from apps.explorer_api.main import app, canonical_name


class PublicExplorerAPI(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app)

    def test_canonicalize_names(self):
        self.assertEqual(canonical_name("BÜCHER.DE."), "xn--bcher-kva.de.")
        self.assertEqual(canonical_name("."), ".")

    def test_public_submit_rejects_non_names_and_policy_parameters(self):
        for value in ("127.0.0.1", "::1", "localhost.", "server.home.arpa.", "x:53", "https://example.net",
                      "a..b", "foo..", "bad\\046name.net.", "*.net."):
            with self.subTest(value=value):
                self.assertEqual(self.client.post("/api/v1/discoveries", json={"name": value, "kind": "zone"}).status_code, 422)
        self.assertEqual(self.client.post("/api/v1/discoveries", json={
            "name": "example.net.", "kind": "zone", "probe_type": "zone_transfer"}).status_code, 422)

    @patch("apps.explorer_api.store.submit", side_effect=AssertionError("unexpected submission"))
    @patch("apps.explorer_api.store.search", return_value=[])
    def test_search_does_not_enqueue(self, search, _submit):
        result = self.client.get("/api/v1/search", params={"q": "Unknown.NET"})
        self.assertEqual(result.status_code, 200)
        self.assertEqual(result.json()["items"], [])
        search.assert_called_once_with("unknown.net.", None, 0)

    @patch("apps.explorer_api.store.submit", side_effect=AssertionError("unexpected submission"))
    @patch("apps.explorer_api.store.rdap_run", return_value=None)
    def test_rdap_read_uses_exact_canonical_name_without_enqueuing(self, rdap_run, _submit):
        result = self.client.get("/api/v1/rdap", params={"name": "WWW.BÜCHER.DE"})
        self.assertEqual(result.status_code, 200)
        self.assertEqual(result.json(), {"item": None})
        rdap_run.assert_called_once_with(name="www.xn--bcher-kva.de.")

    @patch("apps.explorer_api.store.submit", side_effect=AssertionError("unexpected submission"))
    def test_rdap_rejects_root_private_names_and_extra_fields(self, _submit):
        for value in (".", "localhost.", "server.home.arpa.", "1.0.0.127.in-addr.arpa.", "127.0.0.1",
                      "https://example.net", "foo.."):
            with self.subTest(value=value):
                self.assertEqual(self.client.post("/api/v1/rdap/discoveries", json={"name": value}).status_code, 422)
                self.assertEqual(self.client.get("/api/v1/rdap", params={"name": value}).status_code, 422)
        self.assertEqual(self.client.post("/api/v1/rdap/discoveries", json={
            "name": "example.net.", "url": "https://internal.example/"}).status_code, 422)

    def test_rdap_submit_dedup_status_isolation_and_limit(self):
        job_id = uuid4()
        row = {"id": job_id, "kind": "rdap", "name": "www.example.net.", "state": "queued",
               "created_at": datetime.now(timezone.utc)}
        with patch.dict(os.environ, {"EXPLORER_RATE_KEY": "test-key"}), \
                patch("apps.explorer_api.store.submit", return_value={"job_id": job_id, "retry_after": 0}) as submit, \
                patch("apps.explorer_api.store.job", return_value=row):
            first = self.client.post("/api/v1/rdap/discoveries", json={"name": "WWW.EXAMPLE.NET"})
            again = self.client.post("/api/v1/rdap/discoveries", json={"name": "www.example.net."})
            self.assertEqual(first.status_code, 202)
            self.assertEqual(first.headers["location"], f"/api/v1/rdap/discoveries/{job_id}")
            self.assertEqual((first.json()["id"], first.json()["state"]), (str(job_id), "queued"))
            self.assertEqual(again.json()["id"], str(job_id))
            self.assertEqual(submit.call_args.args[:2], ("rdap", "www.example.net."))
            self.assertEqual(self.client.get(first.headers["location"]).status_code, 200)
            self.assertEqual(self.client.get(f"/api/v1/discoveries/{job_id}").status_code, 404)
            submit.return_value = {"job_id": None, "retry_after": 60}
            limited = self.client.post("/api/v1/rdap/discoveries", json={"name": "www.example.net."})
            self.assertEqual((limited.status_code, limited.headers["retry-after"]), (429, "60"))

    def test_rdap_job_rejects_dns_ids_and_reports_expiry_and_failure(self):
        job_id = uuid4()
        row = {"id": job_id, "kind": "zone", "name": "example.net.", "state": "complete",
               "created_at": datetime.now(timezone.utc)}
        with patch("apps.explorer_api.store.job", return_value=row):
            url = f"/api/v1/rdap/discoveries/{job_id}"
            self.assertEqual(self.client.get(url).status_code, 404)
            row.update(kind="rdap", state="failed")
            failure = self.client.get(url)
            self.assertEqual(failure.status_code, 200)
            self.assertEqual(failure.json()["failure"]["code"], "worker_failure")
            row["state"] = "expired"
            self.assertEqual(self.client.get(url).status_code, 410)
            with patch("apps.explorer_api.store.raw_run", return_value=None):
                self.assertEqual(self.client.get("/api/v1/graph", params={"run_id": str(job_id)}).status_code, 404)

    def test_zone_detail_reads_only_same_run_registration_without_probing(self):
        job_id = uuid4()
        when = datetime.now(timezone.utc)
        name = "www.example.net."
        row = {"id": job_id, "observed_at": when, "state": "complete", "reason": "answer",
               "trace_kind": "zone", "trace_name": name, "payload": {
                   "result": {"records": [], "reason": "answer"}, "attempts": [],
                   "dnssec": {"status": "not_validated"}}}
        registration = {"id": job_id, "name": name, "observed_at": when, "state": "partial",
                        "source": "explorer", "result": {"verdict": "rate_limited", "secure_dns": None}}
        with patch("apps.explorer_api.store.runs", return_value=[row]), \
                patch("apps.explorer_api.store.rdap_run", return_value=registration) as read, \
                patch("apps.explorer_api.store.submit", side_effect=AssertionError("unexpected submission")):
            response = self.client.get("/api/v1/zones", params={"name": name, "run_id": str(job_id)})
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.json()["rdap"]["run_id"], str(job_id))
            self.assertEqual(response.json()["snapshot"]["completeness"], "complete")
            read.assert_called_once_with(name=name, run_id=job_id)
            read.return_value = None
            self.assertIsNone(self.client.get("/api/v1/zones", params={"name": name}).json()["rdap"])
            read.reset_mock()
            row["trace_name"] = "other.example.net."
            self.assertIsNone(self.client.get("/api/v1/zones", params={"name": name}).json()["rdap"])
            read.assert_not_called()
