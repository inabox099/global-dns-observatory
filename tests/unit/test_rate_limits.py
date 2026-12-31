import unittest
from unittest import mock

from fastapi.testclient import TestClient

from apps.explorer_api import ratelimit
from apps.explorer_api.main import app
from global_dns_observatory.probes.dns_trace.adapter import Adapter, BudgetExceeded, Probe
from global_dns_observatory.probes.pacing import Pacer, pacer


class PacerTests(unittest.TestCase):
    def test_unlimited_never_waits(self):
        p = Pacer()
        self.assertEqual([p.reserve("192.0.2.1") for _ in range(100)], [0.0] * 100)

    def test_total_rate_spaces_all_sends(self):
        p = Pacer()
        p.configure(10, 0)
        with mock.patch("time.monotonic", return_value=100.0):
            waits = [p.reserve(ip) for ip in ("192.0.2.1", "192.0.2.2", "192.0.2.3")]
        self.assertEqual([round(w, 6) for w in waits], [0.0, 0.1, 0.2])

    def test_server_rate_spaces_one_address_only(self):
        p = Pacer()
        p.configure(0, 2)
        with mock.patch("time.monotonic", return_value=100.0):
            waits = [p.reserve(ip) for ip in ("192.0.2.1", "192.0.2.1", "192.0.2.2")]
        self.assertEqual(waits, [0.0, 0.5, 0.0])

    def test_both_limits_take_the_later_slot(self):
        p = Pacer()
        p.configure(100, 1)
        with mock.patch("time.monotonic", return_value=100.0):
            waits = [p.reserve(ip) for ip in ("192.0.2.1", "192.0.2.1", "192.0.2.2")]
        self.assertEqual([round(w, 6) for w in waits], [0.0, 1.0, 1.01])

    def test_adapter_waits_on_its_category_pacer(self):
        class Refusing(Adapter):
            category = "test-category"

            def reserve_send(self, endpoint):
                raise BudgetExceeded("stop")

        with mock.patch.object(pacer("test-category"), "wait") as wait:
            _, stop = Refusing().query_many([Probe("example.", "NS", "192.0.2.1", "b")])
        wait.assert_called_once_with("192.0.2.1")
        self.assertEqual(str(stop), "stop")


class BucketTests(unittest.TestCase):
    def test_bucket_holds_one_minute_and_refills(self):
        now = [0.0]
        b = ratelimit.Buckets(lambda: now[0])
        self.assertEqual([b.take([("ip:a", 3)]) for _ in range(3)], [0.0] * 3)
        self.assertAlmostEqual(b.take([("ip:a", 3)]), 20.0)
        now[0] = 20.0
        self.assertEqual(b.take([("ip:a", 3)]), 0.0)
        self.assertEqual(b.take([("ip:a", 0)]), 0.0)

    def test_request_takes_from_every_bucket_or_none(self):
        b = ratelimit.Buckets(lambda: 0.0)
        self.assertEqual(b.take([("user:1", 5), ("group:g", 1)]), 0.0)
        self.assertGreater(b.take([("user:1", 5), ("group:g", 1)]), 0)
        # The refused request did not use the user's allowance.
        self.assertEqual([b.take([("user:1", 5)]) for _ in range(4)], [0.0] * 4)
        self.assertGreater(b.take([("user:1", 5)]), 0)


class MiddlewareTests(unittest.TestCase):
    def setUp(self):
        ratelimit.buckets = ratelimit.Buckets()
        self.client = TestClient(app)

    def test_unauthenticated_callers_are_limited_per_ip(self):
        with mock.patch.object(ratelimit, "anonymous_rpm", return_value=2), \
                mock.patch("apps.explorer_api.store.search", return_value=[]):
            codes = [self.client.get("/api/v1/search?q=example").status_code for _ in range(3)]
            refused = self.client.get("/api/v1/search?q=example")
        self.assertEqual(codes[:2], [200, 200])
        self.assertEqual(codes[2], 429)
        self.assertGreaterEqual(int(refused.headers["retry-after"]), 1)

    def test_signed_in_users_use_user_and_group_limits(self):
        caller = {"user_id": "u1", "group_id": "g1", "user_rpm": 0, "group_rpm": 1}
        with mock.patch.object(ratelimit, "identity", return_value=caller), \
                mock.patch.object(ratelimit, "anonymous_rpm", side_effect=AssertionError("anonymous")), \
                mock.patch("apps.explorer_api.store.search", return_value=[]):
            self.assertEqual(self.client.get("/api/v1/search?q=example").status_code, 200)
            self.assertEqual(self.client.get("/api/v1/search?q=example").status_code, 429)

    def test_unknown_api_key_is_rejected(self):
        with mock.patch.object(ratelimit, "_one", return_value=None):
            response = self.client.get("/api/v1/search?q=example", headers={"Authorization": "Bearer gdo_nope"})
        self.assertEqual(response.status_code, 401)


if __name__ == "__main__":
    unittest.main()
