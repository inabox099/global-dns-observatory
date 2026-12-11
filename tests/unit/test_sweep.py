import io
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock
from uuid import UUID

import httpx2

from apps.cli.main import main, render_sweep
from global_dns_observatory.contracts.models import RateLimitResult, now
from global_dns_observatory.storage.postgres import database as db
from global_dns_observatory.storage.postgres.sweep import MAX_REFRESH_ATTEMPTS
from global_dns_observatory.sweep import tld_list
from global_dns_observatory.sweep.targets import (
    PRIMARY_TARGET, SWEEP_LABEL, is_allowed_target, is_sweep_target, sweep_zone,
)
from global_dns_observatory.sweep.tld_list import (
    FETCH_TIMEOUT, MAX_LIST_BYTES, TLD_LIST_URL, fetch_tld_list, parse_tld_list,
)

HEADER = "# Version 2026112901, Last Updated Mon Nov 30 07:07:02 2026 UTC"


def listing(extra=(), count=450, header=HEADER, include_com=True):
    names = [f"TLD{index}" for index in range(count)] + list(extra)
    if include_com:
        names.append("COM")
    return "\n".join([header, *names]) + "\n"


class TargetTests(unittest.TestCase):
    def test_only_primary_and_sweep_tld_names_are_allowed(self):
        label = SWEEP_LABEL
        for name in (PRIMARY_TARGET, PRIMARY_TARGET.rstrip(".").upper(), f"{label}.xyz.", f"{label}.xn--p1ai.",
                     f"{label}.co-op."):
            self.assertTrue(is_allowed_target(name), name)
        for name in ("other.org.", f"{label}.example.com.", f"www.{PRIMARY_TARGET}", f"not{label}.com.", f"{label}.",
                     f"{label}..com.", f"{label}.-bad.", f"{label}.bad-.", f"{label}.under_score.", ""):
            self.assertFalse(is_allowed_target(name), name)

    def test_custom_primary_target_stays_allowed_beside_sweep_zones(self):
        self.assertTrue(is_allowed_target("fixture.", "fixture."))
        self.assertTrue(is_allowed_target(sweep_zone("test"), "fixture."))
        self.assertFalse(is_allowed_target("fixture.", PRIMARY_TARGET))

    def test_sweep_zone_is_the_sweep_label_under_the_tld(self):
        self.assertEqual(sweep_zone("XYZ"), f"{SWEEP_LABEL}.xyz.")
        self.assertTrue(is_sweep_target(f"{SWEEP_LABEL}.xyz."))
        self.assertFalse(is_sweep_target(f"{SWEEP_LABEL}.com.example."))
        for bad in ("", "a.b", "-x", "x-", "x" * 64, "bad_label"):
            with self.assertRaises(ValueError):
                sweep_zone(bad)


class TldListTests(unittest.TestCase):
    def test_parses_header_lowercases_and_hashes_the_exact_bytes(self):
        raw = listing().encode()
        parsed = parse_tld_list(raw)
        self.assertEqual(parsed.version, 2026112901)
        self.assertEqual((parsed.last_updated.year, parsed.last_updated.month, parsed.last_updated.day), (2026, 11, 30))
        self.assertEqual(parsed.last_updated.tzinfo.utcoffset(None).total_seconds(), 0)
        self.assertEqual(len(parsed.tlds), 451)
        self.assertEqual((parsed.tlds[0], parsed.tlds[-1]), ("tld0", "com"))
        self.assertEqual(len(parsed.sha256), 64)
        self.assertEqual(parsed.sha256, parse_tld_list(raw).sha256)
        self.assertNotEqual(parsed.sha256, parse_tld_list(listing(extra=["NET"]).encode()).sha256)

    def test_accepts_idn_a_labels(self):
        self.assertIn("xn--p1ai", parse_tld_list(listing(extra=["XN--P1AI"]).encode()).tlds)

    def test_rejects_malformed_lists(self):
        cases = {
            "missing header": "COM\n" * 1,
            "wrong header": listing(header="# Version x, Last Updated Mon Nov 30 07:07:02 2026 UTC"),
            "bad month": listing(header="# Version 1, Last Updated Mon Xyz 30 07:07:02 2026 UTC"),
            "impossible date": listing(header="# Version 1, Last Updated Mon Feb 31 07:07:02 2026 UTC"),
            "too few": listing(count=10),
            "too many": listing(count=5001),
            "no com": listing(include_com=False),
            "duplicate": listing(extra=["TLD1"]),
            "invalid label": listing(extra=["bad_label"]),
            "non ascii": listing(extra=["caf\u00e9"]),
            "dotted": listing(extra=["a.b"]),
            "leading hyphen": listing(extra=["-abc"]),
        }
        for label, text in cases.items():
            with self.subTest(label), self.assertRaises(ValueError):
                parse_tld_list(text.encode("utf-8"))

    def test_rejects_oversized_input(self):
        with self.assertRaises(ValueError):
            parse_tld_list(b"x" * (MAX_LIST_BYTES + 1))

    def fetch(self, handler):
        client = httpx2.Client(transport=httpx2.MockTransport(handler))
        try:
            return fetch_tld_list(client)
        finally:
            client.close()

    def test_fetch_requires_a_plain_text_200_without_redirects(self):
        body = listing()
        parsed = self.fetch(lambda request: httpx2.Response(200, headers={"content-type": "text/plain; charset=UTF-8"},
                                                             text=body))
        self.assertEqual(len(parsed.tlds), 451)
        failures = (
            httpx2.Response(500),
            httpx2.Response(302, headers={"location": "https://evil.example/tlds.txt"}),
            httpx2.Response(200, headers={"content-type": "text/html"}, text=body),
            httpx2.Response(200, headers={"content-type": "text/plain"}, content=b"x" * (MAX_LIST_BYTES + 1)),
        )
        for response in failures:
            with self.subTest(status=response.status_code), self.assertRaises(ValueError):
                self.fetch(lambda request, response=response: response)

    def test_transport_errors_are_reported_as_value_errors(self):
        def boom(request):
            raise httpx2.ConnectError("unreachable")

        with self.assertRaisesRegex(ValueError, "request failed"):
            self.fetch(boom)

    def test_raw_os_errors_are_reported_as_value_errors_so_the_scheduler_can_retry(self):
        def down(request):
            raise OSError("network is down")

        with self.assertRaisesRegex(ValueError, "request failed: OSError"):
            self.fetch(down)

    def default_client_fetch(self):
        sent, built = [], {}
        real_client = httpx2.Client

        def client(**kwargs):
            built.update(kwargs)

            def handler(request):
                sent.append(request)
                return httpx2.Response(200, headers={"content-type": "text/plain"}, text=listing())

            return real_client(transport=httpx2.MockTransport(handler), **kwargs)

        with mock.patch.object(tld_list.httpx2, "Client", client):
            return fetch_tld_list(), sent, built

    def test_default_client_asks_for_the_fixed_url_unencoded_and_ignores_proxies_and_redirects(self):
        parsed, sent, built = self.default_client_fetch()
        self.assertEqual(len(parsed.tlds), 451)
        self.assertEqual([str(request.url) for request in sent], [TLD_LIST_URL])
        self.assertEqual(sent[0].headers["accept-encoding"], "identity")
        self.assertEqual(sent[0].headers["accept"], "text/plain")
        self.assertIs(built["trust_env"], False)
        self.assertIs(built["follow_redirects"], False)
        self.assertEqual(built["timeout"], FETCH_TIMEOUT)

    def test_download_is_abandoned_once_the_total_deadline_has_passed(self):
        with mock.patch.object(tld_list, "FETCH_DEADLINE", -1.0), \
                self.assertRaisesRegex(ValueError, "exceeded its time limit"):
            self.default_client_fetch()


class SweepCommandTests(unittest.TestCase):
    SWEEP_ID = UUID("00000000-0000-4000-8000-000000000001")

    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch("apps.cli.main.Settings.load") as settings, mock.patch("apps.cli.main.sweep_db") as store, \
                redirect_stdout(out), redirect_stderr(err):
            settings.return_value.postgres_dsn = "dsn"
            store.request_sweep.return_value = store.start_sweep.return_value = self.SWEEP_ID
            code = main(["sweep", *argv])
        return code, out.getvalue(), store

    def test_start_requests_a_sweep_for_the_scheduler_instead_of_fetching_anything(self):
        code, out, store = self.run_cli("start")
        self.assertEqual(code, 0)
        store.request_sweep.assert_called_once_with("dsn", trace_allowance=64, window_size=4)
        store.start_sweep.assert_not_called()
        self.assertIn(f"sweep_id={self.SWEEP_ID} state=pending", out)
        self.assertIn("scheduler fetches the latest IANA list", out)

    def test_start_can_use_the_stored_list_immediately(self):
        for argv, version in ((("--stored",), None), (("--list-version", "7"), 7)):
            with self.subTest(argv=argv):
                code, out, store = self.run_cli("start", *argv, "--window", "2", "--trace-allowance", "32")
                self.assertEqual(code, 0)
                store.start_sweep.assert_called_once_with(
                    "dsn", list_version_id=version, trace_allowance=32, window_size=2)
                store.request_sweep.assert_not_called()
                self.assertEqual(out.strip(), f"sweep_id={self.SWEEP_ID}")

    def test_stored_and_list_version_are_mutually_exclusive(self):
        with self.assertRaises(SystemExit) as raised:
            self.run_cli("start", "--stored", "--list-version", "7")
        self.assertEqual(raised.exception.code, 2)

    def report(self, **sweep):
        return {"sweep": {
            "sweep_id": "s1", "state": "pending", "list_source": "latest", "iana_version": None, "entry_count": None,
            "trace_allowance": 64, "window_size": 4, "refresh_attempts": 0, "next_refresh_at": None,
            "last_error": None, **sweep}, "progress": {}, "outcomes": {}, "rdap": {}, "attempts_charged_today": 0}

    def test_pending_sweep_status_explains_what_the_scheduler_is_doing(self):
        text = render_sweep(self.report(refresh_attempts=2, next_refresh_at="2026-12-01 10:00:00",
                                        last_error="IANA TLD list request returned HTTP 503"))
        self.assertIn("[pending] IANA list not stored yet", text)
        self.assertIn(f"attempt 2 of {MAX_REFRESH_ATTEMPTS}, next try 2026-12-01 10:00:00", text)
        self.assertIn("Last list error: IANA TLD list request returned HTTP 503", text)

    def test_active_sweep_status_names_the_list_and_hides_refresh_details(self):
        text = render_sweep(self.report(state="active", iana_version=2026112901, entry_count=1435))
        self.assertIn("[active] IANA list 2026112901 (1435 TLDs)", text)
        self.assertNotIn("Last list error", text)
        self.assertNotIn("attempt", text)


class BudgetTests(unittest.TestCase):
    def test_reservations_are_provisional_and_scale_with_the_probe(self):
        self.assertEqual(db.reservation("dns_trace", 64), 64)
        self.assertEqual(db.reservation("dns_trace"), db.DEFAULT_ALLOWANCE)
        self.assertEqual(db.reservation("rdap_enrich", 64), db.RDAP_ALLOWANCE)
        self.assertEqual(db.reservation("ns_rate_limit"), db.RATE_LIMIT_ALLOWANCE)
        self.assertEqual(db.reservation("mx_lookup", 64), db.DEFAULT_ALLOWANCE)
        self.assertLess(db.reservation("dns_trace", 64) * 2 + db.RDAP_ALLOWANCE, db.DAILY_ATTEMPT_BUDGET)

    def test_attempts_used_prefers_sends_for_rate_limit_results(self):
        stamp = now()
        fields = dict(target=sweep_zone("test"), endpoint="192.0.2.1", completeness="partial", reason="x",
                      attempt_count=0, measurement_ids=[], started_at=stamp, finished_at=stamp)
        denied = RateLimitResult(verdict="not_run", **fields)
        self.assertEqual(db.attempts_used(denied), 0)
        sends = RateLimitResult.model_construct(**{**denied.model_dump(), "verdict": "no_limit_observed",
                                                   "evidence": {"sends": [1, 2, 3]}})
        self.assertEqual(db.attempts_used(sends), 3)
        unknown = RateLimitResult.model_construct(**{**denied.model_dump(), "verdict": "inconclusive",
                                                     "evidence": None})
        self.assertIsNone(db.attempts_used(unknown))


if __name__ == "__main__":
    unittest.main()
