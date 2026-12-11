import json
import sys
import threading
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

import dns.flags
import dns.message
import dns.rrset

from apps.explorer_api import collector

_health_probes = collector.health_probes
from apps.explorer_api.discovery_policy import public_name, public_unicast
from global_dns_observatory.contracts.models import RDAPResult, TraceResult, now
from global_dns_observatory.probes.dns_trace.adapter import BudgetExceeded
from tests.fixtures.dns.scripted import ROOT, delegation_world


class CollectorTests(unittest.TestCase):
    def setUp(self):
        self.sent = []
        self.answer = delegation_world

        def resolve(queries):
            for index, query in enumerate(queries):
                self.assertEqual(query.port, 53)
                self.assertFalse(query.recursion_desired or query.message.flags & dns.flags.RD)
                self.assertTrue(public_unicast(query.nameserver))
                self.sent.append((query.message.question[0], query.nameserver, query.protocol))
                response = self.answer(query.message, query.nameserver, query.protocol)
                if response is not None:
                    response = dns.message.from_wire(response.to_wire())
                yield SimpleNamespace(response=response, error=None, index=index,
                                      status=SimpleNamespace(value="success" if response else "timeout"))

        self.resolver = self.enterContext(patch("global_dns_observatory.probes.dns_trace.adapter.presolv.Resolver"))
        self.resolver.return_value.resolve.side_effect = resolve
        self.enterContext(patch.object(collector, "root_addresses", return_value=[ROOT]))
        self.enterContext(patch.object(collector, "reachable_versions", return_value=["v4", "v6"]))
        self.validation = Mock(return_value={"status": "not_validated", "reason": "unit_test"})
        self.enterContext(patch.dict(sys.modules, {"apps.explorer_api.validation":
                                                   SimpleNamespace(validate_zone=self.validation)}))
        def registration(target):
            when = now()
            return RDAPResult(target=target, lookup_subject=target, verdict="rate_limited",
                              completeness="partial", reason="registry_rate_limited",
                              started_at=when, finished_at=when, observations=[], attempt_count=0)
        self.lookup = self.enterContext(patch("global_dns_observatory.probes.rdap.lookup_rdap",
                                              side_effect=registration))
        self.health = self.enterContext(patch.object(collector, "health_probes",
                                                     return_value={"zone": "fixture.", "endpoints": []}))

    def test_nameserver_walks_from_root_samples_only_selected_host(self):
        data = collector.collect("nameserver", "NS.provider")
        trace = TraceResult.model_validate(data["result"])
        self.assertEqual(trace.target, "ns.provider.")
        self.assertEqual(trace.completeness, "complete")
        self.assertEqual(trace.attempt_count, len(self.sent))
        # A and AAAA are independent walks that both start at the root, concurrently.
        self.assertEqual((self.sent[0][0].name.to_text(), self.sent[0][1]), ("ns.provider.", ROOT))
        at_root = {(q.name.to_text(), q.rdtype) for q, endpoint, _ in self.sent if endpoint == ROOT}
        self.assertEqual(at_root, {("ns.provider.", 1), ("ns.provider.", 28)})
        self.assertEqual({q.rdtype for q, _, _ in self.sent}, {1, 28})
        resolved = {r.value for r in trace.records if r.role == "resolved" and r.owner == trace.target}
        self.assertEqual(resolved, {"9.9.9.2", "9.9.9.5", "2620:fe::fe"})
        self.assertEqual(resolved, {a["endpoint"] for a in data["attempts"]})
        for sample in data["attempts"]:
            self.assertEqual(sample["branch"], "server-check:ns.provider.")
            self.assertEqual(sample["region"], "local")
            if sample["outcome"] == "response":
                self.assertEqual(sample["edns_version"], 0)
            else:
                self.assertNotIn("edns_version", sample)
            self.assertNotIn("request_wire", sample)
            self.assertNotIn("response_wire", sample)
        self.assertIn("timeout", {a["outcome"] for a in data["attempts"]})
        json.dumps(data)
        self.assertEqual(data["dnssec"]["status"], "not_validated")
        self.validation.assert_not_called()
        self.lookup.assert_not_called()
        self.assertIsNone(data["rdap"])

    def test_registration_collector_validates_and_preserves_exact_name(self):
        when = now()
        result = RDAPResult(target="www.example.net.", lookup_subject="www.example.net.",
                            verdict="not_found", completeness="complete", reason="registry_not_found",
                            started_at=when, finished_at=when, observations=[], attempt_count=0)
        with patch("global_dns_observatory.probes.rdap.lookup_rdap", return_value=result) as lookup:
            payload = collector.collect_registration("WWW.EXAMPLE.NET")
            lookup.assert_called_once_with("www.example.net.")
            self.assertEqual(payload["result"]["lookup_subject"], "www.example.net.")
            for name in (".", "localhost.", "1.0.0.127.in-addr.arpa."):
                with self.subTest(name=name), self.assertRaises(ValueError):
                    collector.collect_registration(name)
            self.assertEqual(lookup.call_count, 1)

    def test_zone_returns_trace_and_separate_validation(self):
        data = collector.collect("zone", "FIXTURE.")
        trace = TraceResult.model_validate(data["result"])
        self.assertEqual(trace.completeness, "complete", trace.reason)
        self.assertTrue(any(r.role == "child_ns" and r.zone == "fixture." for r in trace.records))
        self.assertTrue(data["attempts"])
        self.assertTrue(all(a["qtype"] == "SOA" and a["branch"].startswith("server-check:")
                            for a in data["attempts"]))
        hosts = {r.value for r in trace.records if r.zone == "fixture." and r.role in ("parent_ns", "child_ns")}
        addresses = {(r.owner, r.value) for r in trace.records if r.role in ("glue", "resolved") and r.owner in hosts}
        # The address that answered the apex SOA during the trace is labelled, not left unsampled.
        self.assertEqual({(a["branch"].removeprefix("server-check:"), a["endpoint"]) for a in data["attempts"]},
                         addresses)
        self.validation.assert_called_once_with("fixture.")
        self.assertEqual(data["dnssec"], self.validation.return_value)
        self.lookup.assert_called_once_with("fixture.")
        self.assertEqual(data["rdap"]["verdict"], "rate_limited")
        self.assertEqual(data["rdap"]["completeness"], "partial")
        self.assertEqual(data["result"]["completeness"], "complete")
        self.assertEqual(data["conformance"], self.health.return_value)
        self.assertEqual(self.health.call_args.args[0], "fixture.")

    def test_health_probe_failure_is_not_fatal(self):
        with patch("apps.explorer_api.conformance.targets", side_effect=RuntimeError("boom")), \
                self.assertLogs(collector.__name__, "ERROR"):
            self.assertIsNone(_health_probes("fixture.", None))

    def test_zone_trace_validation_and_rdap_start_concurrently(self):
        when = now()
        trace = TraceResult(target="www.fixture.", completeness="complete", reason="fixture",
                            records=[], attempt_count=0, scope_complete=[], started_at=when, finished_at=when)
        barrier = threading.Barrier(3, timeout=3)
        def validate(target):
            barrier.wait()
            return {"status": "not_validated", "reason": "fixture"}
        def registration(target):
            barrier.wait()
            return {"result": {"lookup_subject": target, "completeness": "partial", "verdict": "error"}}
        def run(target):
            barrier.wait()
            return trace
        self.validation.side_effect = validate
        with patch.object(collector, "collect_registration", side_effect=registration) as lookup, \
                patch.object(collector.PublicTrace, "run", side_effect=run):
            data = collector.collect("zone", "WWW.FIXTURE")
        lookup.assert_called_once_with("www.fixture.")
        self.assertEqual(data["rdap"]["lookup_subject"], "www.fixture.")
        self.assertEqual(data["result"]["completeness"], "complete")

    def test_root_discovery_skips_registration(self):
        when = now()
        trace = TraceResult(target=".", completeness="complete", reason="fixture",
                            records=[], attempt_count=0, scope_complete=[], started_at=when, finished_at=when)
        with patch.object(collector.PublicTrace, "run", return_value=trace):
            data = collector.collect("zone", ".")
        self.lookup.assert_not_called()
        self.assertIsNone(data["rdap"])
        self.validation.assert_called_once_with(".")

    def test_learned_addresses_filtered_and_samples_capped(self):
        def respond(query, endpoint, transport):
            reply = dns.message.make_response(query)
            if endpoint == ROOT:
                reply.flags |= dns.flags.AA
                if query.question[0].rdtype == 1:
                    reply.answer.append(dns.rrset.from_text("ns.fixture.", 5, "IN", "A", "127.0.0.1",
                        "224.1.1.1", "9.9.9.1", "9.9.9.2", "9.9.9.3", "9.9.9.4"))
            return reply
        self.answer = respond
        data = collector.collect("nameserver", "ns.fixture.")
        self.assertEqual(len(data["attempts"]), 3)
        self.assertTrue(all(a["endpoint"].startswith("9.9.9.") for a in data["attempts"]))

    def test_excluded_glued_referral_never_followed(self):
        def respond(query, endpoint, transport):
            reply = dns.message.make_response(query)
            reply.authority.append(dns.rrset.from_text("fixture.", 5, "IN", "NS", "ns.LOCAL."))
            reply.additional.append(dns.rrset.from_text("ns.local.", 5, "IN", "A", "9.9.9.2"))
            return reply
        self.answer = respond
        data = collector.collect("nameserver", "ns.fixture.")
        self.assertEqual({ip for _, ip, _ in self.sent}, {ROOT})
        self.assertEqual(data["result"]["completeness"], "partial")
        self.assertEqual(data["attempts"], [])

    def test_shared_budget_including_direct_samples(self):
        # Two families of two live hops each, then the first direct sample exhausts the budget.
        with patch.object(collector, "_QUERY_LIMIT", 5):
            data = collector.collect("nameserver", "ns.provider.")
        self.assertEqual(len(self.sent), 5)
        self.assertEqual(data["result"]["reason"], "query_budget")
        self.assertEqual(len(data["attempts"]), 1)
        with patch.object(collector, "_SECONDS", 0):
            data = collector.collect("nameserver", "ns.provider.")
        self.assertEqual(data["result"]["reason"], "deadline")
        self.assertEqual(data["result"]["attempt_count"], 0)

    def test_record_budget_keeps_whole_rrsets_and_reports_partial(self):
        with patch.object(collector, "_RECORD_LIMIT", 1):
            data = collector.collect("nameserver", "ns.provider.")
        self.assertEqual(data["result"]["reason"], "record_budget")
        self.assertEqual(data["result"]["completeness"], "partial")
        self.assertTrue(data["result"]["finished_at"])
        self.assertLessEqual(len(data["result"]["records"]), 1)

    def test_one_address_family_can_fail_without_losing_evidence(self):
        def respond(query, endpoint, transport):
            if query.question[0].rdtype == 28:
                return None
            return delegation_world(query, endpoint, transport)
        self.answer = respond
        data = collector.collect("nameserver", "ns.provider.")
        self.assertEqual(data["result"]["completeness"], "partial")
        self.assertEqual(data["result"]["address_outcomes"]["ns.provider."], "resolved")
        self.assertEqual({a["endpoint"] for a in data["attempts"]}, {"9.9.9.2", "9.9.9.5"})

    def test_public_policy_at_admission_and_send(self):
        for name in ("@", "name.test", "n.Alt", r"lo\099al.", "http://host", "*.net",
                     "ns.home.arpa.", "2001:4860::1", "127.0.0.1", "1.10.in-addr.arpa.", "f.ip6.arpa."):
            with self.subTest(name=name), self.assertRaises(ValueError):
                collector.collect("zone", name)
        self.assertEqual(public_name("Notlocal.NET"), "notlocal.net.")
        self.assertEqual(public_name("."), ".")
        self.assertEqual(public_name("8.8.in-addr.arpa"), "8.8.in-addr.arpa.")
        for kind, name in (("bad", "com."), ("nameserver", ".")):
            with self.assertRaises(ValueError):
                collector.collect(kind, name)
        adapter = collector.PublicAdapter()
        adapter.fixture_endpoint = ("127.0.0.1", 5555)
        for ip in ("127.0.0.1", "0.0.0.0", "224.0.0.1", "100.64.0.2", "192.0.2.1",
                   "::ffff:9.9.9.9", "64:ff9b::a00:1", "2002:7f00:1::", "ff0e::1",
                   "2001:4860::1%lo", "fec0::1", "ns.provider."):
            with self.subTest(ip=ip), self.assertRaisesRegex(BudgetExceeded, "unsafe_endpoint"):
                adapter.query("net.", "SOA", ip, "test")
        for name, kind, rd in (("x.local", "SOA", False), ("net.", "AXFR", False), ("net.", "NS", True)):
            with self.assertRaises(BudgetExceeded):
                adapter.query(name, kind, ROOT, "test", recursion_desired=rd)
        self.assertEqual(adapter.destination_port(ROOT), 53)
        self.resolver.assert_not_called()
