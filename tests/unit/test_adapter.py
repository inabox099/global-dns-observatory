import base64
import time
import unittest

import dns.edns
import dns.flags
import dns.message
import dns.rrset

from global_dns_observatory.probes.dns_trace.adapter import Adapter, BudgetExceeded, Probe
from tests.fixtures.dns.server import FixtureDNS


class AdapterTests(unittest.TestCase):
    def test_explicit_nonrecursive_udp_tcp_and_wire(self) -> None:
        def respond(query: dns.message.Message, transport: str) -> dns.message.Message:
            response = dns.message.make_response(query)
            response.authority.append(dns.rrset.from_text("fixture.", 300, "IN", "NS", "ns.fixture."))
            response.additional.append(dns.rrset.from_text("ns.fixture.", 200, "IN", "AAAA", "2001:db8::1"))
            return response

        with FixtureDNS(respond) as fixture:
            adapter = Adapter(time.monotonic() + 10, fixture_endpoint=fixture.udp.server_address)
            for transport in ("udp", "tcp"):
                response, attempt = adapter.query("fixture.", "NS", "127.0.0.1", "main", transport)
                self.assertIsNotNone(response)
                self.assertEqual(len(response.authority), 1)
                self.assertEqual(len(response.additional), 1)
                self.assertEqual(base64.b64decode(attempt.response_wire), response.wire)
                self.assertEqual(attempt.outcome, "response")
            self.assertEqual(len(fixture.requests), 2)
            self.assertTrue(all(not q.flags & dns.flags.RD for q, _ in fixture.requests))
            self.assertEqual([p for _, p in fixture.requests], ["udp", "tcp"])

    def test_worker_rejects_non_unicast_endpoint(self) -> None:
        for endpoint in ("224.0.0.1", "0.0.0.0", "ff02::1", "ns.fixture."):
            with self.subTest(endpoint=endpoint), self.assertRaisesRegex(BudgetExceeded, "non_unicast_endpoint"):
                Adapter(time.monotonic() + 2).query("fixture.", "NS", endpoint, "main")

    def test_back_to_back_queries_are_not_paced(self) -> None:
        sends = []
        def respond(query, transport):
            sends.append(time.monotonic())
            return dns.message.make_response(query)
        with FixtureDNS(respond) as fixture, Adapter(
            time.monotonic() + 10, limit=3, fixture_endpoint=fixture.udp.server_address,
        ) as adapter:
            for _ in range(3):
                adapter.query("fixture.", "NS", "127.0.0.1", "main")
            with self.assertRaisesRegex(BudgetExceeded, "query_budget"):
                adapter.query("fixture.", "NS", "127.0.0.1", "main")
        self.assertEqual(len(sends), 3)
        self.assertLess(sends[-1] - sends[0], 0.5)

    def test_batch_runs_concurrently_and_reports_unsent_remainder(self) -> None:
        def respond(query, transport):
            time.sleep(0.3)
            return dns.message.make_response(query)
        with FixtureDNS(respond) as fixture, Adapter(
            time.monotonic() + 10, limit=6, fixture_endpoint=fixture.udp.server_address,
        ) as adapter:
            start = time.monotonic()
            results, stop = adapter.query_many([Probe(f"n{i}.fixture.", "A", "127.0.0.1", f"b{i}") for i in range(8)])
            elapsed = time.monotonic() - start
        self.assertLess(elapsed, 1.0)
        self.assertEqual([attempt.branch for _, attempt in results], [f"b{i}" for i in range(6)])
        self.assertTrue(all(reply is not None for reply, _ in results))
        self.assertEqual(str(stop), "query_budget")
        self.assertEqual(len(adapter.attempts), 6)

    def test_requests_and_records_nsid(self) -> None:
        def respond(query, transport):
            response = dns.message.make_response(query)
            response.use_edns(0, options=[dns.edns.GenericOption(dns.edns.OptionType.NSID, b"site-1")])
            return response

        with FixtureDNS(respond) as fixture:
            adapter = Adapter(time.monotonic() + 10, fixture_endpoint=fixture.udp.server_address)
            _, attempt = adapter.query("fixture.", "SOA", "127.0.0.1", "server-check:ns.fixture.")
        self.assertEqual(attempt.nsid, b"site-1".hex())
        sent = fixture.requests[0][0]
        self.assertEqual([(o.otype, o.to_wire()) for o in sent.options], [(dns.edns.OptionType.NSID, b"")])
