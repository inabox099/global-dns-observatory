import time
import unittest

import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rrset

from global_dns_observatory.contracts.models import resolved_scope, scope_key
from global_dns_observatory.probes.dns_trace.adapter import Adapter
from global_dns_observatory.probes.dns_trace.trace import Trace
from tests.fixtures.dns.scripted import ROOT, ScriptAdapter, delegation_world
from tests.fixtures.dns.server import FixtureDNS


class TraceTests(unittest.TestCase):
    def test_all_members_and_glue_preserved(self) -> None:
        visits = 0

        def respond(query, transport):
            nonlocal visits
            response = dns.message.make_response(query)
            name = query.question[0].name.to_text()
            if name == ".":
                response.flags |= dns.flags.AA
                response.answer.append(dns.rrset.from_text(".", 300, "IN", "SOA", "a.root. host.root. 1 60 60 60 60"))
            elif query.question[0].rdtype == 6:
                response.flags |= dns.flags.AA
                response.answer.append(dns.rrset.from_text("fixture.", 300, "IN", "SOA", "ns1.fixture. host.fixture. 1 60 60 60 60"))
            elif visits == 0:
                visits += 1
                response.authority.append(dns.rrset.from_text("fixture.", 300, "IN", "NS", "ns1.fixture.", "ns2.fixture."))
                response.additional.append(dns.rrset.from_text("ns1.fixture.", 200, "IN", "A", "127.0.0.1"))
                response.additional.append(dns.rrset.from_text("ns2.fixture.", 200, "IN", "AAAA", "2001:db8::2"))
            else:
                response.flags |= dns.flags.AA
                response.answer.append(dns.rrset.from_text("fixture.", 300, "IN", "NS", "ns1.fixture.", "ns2.fixture."))
            return response

        with FixtureDNS(respond) as fixture:
            adapter = Adapter(time.monotonic() + 15, fixture_endpoint=fixture.udp.server_address)
            result = Trace(adapter, ["127.0.0.1"]).run("fixture.")
        self.assertEqual(result.completeness, "complete", result.reason)
        self.assertEqual({r.value for r in result.records if r.role == "parent_ns"}, {"ns1.fixture.", "ns2.fixture."})
        self.assertEqual({r.value for r in result.records if r.role == "glue"}, {"127.0.0.1", "2001:db8::2"})
        self.assertEqual(result.attempt_count, 4)

    def test_budget_is_explicit_partial_result(self) -> None:
        result = Trace(Adapter(time.monotonic() - 1), ["198.41.0.4"]).run("example.com.")
        self.assertEqual(result.completeness, "partial")
        self.assertEqual(result.reason, "deadline")
        self.assertEqual(result.attempt_count, 0)

    def test_tcp_fallback_and_alternate_endpoint(self):
        def respond(query, endpoint, transport):
            if endpoint == "8.8.8.8":
                return None
            response = dns.message.make_response(query)
            if transport == "udp":
                response.flags |= dns.flags.TC
            else:
                response.flags |= dns.flags.AA
            return response
        adapter = ScriptAdapter(respond)
        reply, attempt = Trace(adapter, []).ask("fixture.", "NS", ["8.8.8.8", "9.9.9.9"], "main")
        self.assertTrue(reply.flags & dns.flags.AA)
        self.assertEqual(attempt.transport, "tcp")
        self.assertEqual(len(adapter.attempts), 4)
        self.assertIsNotNone(attempt.parent_measurement_id)

    def test_missing_glue_resolves_alternative_and_preserves_additional(self):
        def respond(query, endpoint, transport):
            response = dns.message.make_response(query)
            name, kind = query.question[0].name.to_text(), query.question[0].rdtype
            if name == ".":
                response.flags |= dns.flags.AA
                response.answer.append(dns.rrset.from_text(".", 300, "IN", "SOA", "a.root. host.root. 1 60 60 60 60"))
            elif name.startswith("bad."):
                return None
            elif name == "ns.outside.":
                response.flags |= dns.flags.AA
                if kind == 1:
                    response.answer.append(dns.rrset.from_text(name, 100, "IN", "A", "9.9.9.9"))
            elif endpoint == "198.41.0.4":
                response.authority.append(dns.rrset.from_text("fixture.", 300, "IN", "NS", "bad.outside.", "ns.outside."))
                response.additional.append(dns.rrset.from_text("unrelated.", 200, "IN", "A", "8.8.8.8"))
            else:
                response.flags |= dns.flags.AA
                response.answer.append(dns.rrset.from_text("fixture.", 300, "IN",
                    "SOA" if kind == 6 else "NS",
                    "ns.outside. host.fixture. 1 60 60 60 60" if kind == 6 else "ns.outside."))
            return response
        result = Trace(ScriptAdapter(respond), ["198.41.0.4"]).run("fixture.")
        self.assertEqual(result.completeness, "complete", result.reason)
        self.assertFalse(any(r.role == "glue" for r in result.records))
        self.assertEqual({r.value for r in result.records if r.role == "resolved"}, {"9.9.9.9"})
        self.assertEqual(len([r for r in result.records if r.role == "additional"]), 1)
        self.assertTrue(any('"glue"' in scope for scope in result.scope_complete))

    def test_root_sibling_glue_breaks_address_dependency_cycle(self):
        def respond(query, endpoint, transport):
            reply = dns.message.make_response(query)
            name, kind = query.question[0].name.to_text(), query.question[0].rdtype
            if name == ".":
                reply.flags |= dns.flags.AA
                reply.answer.append(dns.rrset.from_text(".", 300, "IN", "SOA", "a.root. host.root. 1 60 60 60 60"))
            elif endpoint == "198.41.0.4":
                reply.authority.append(dns.rrset.from_text("fixture.", 300, "IN", "NS", "ns.sibling."))
                reply.additional.append(dns.rrset.from_text("ns.sibling.", 300, "IN", "A", "9.9.9.9"))
            else:
                reply.flags |= dns.flags.AA
                reply.answer.append(dns.rrset.from_text("fixture.", 300, "IN",
                    "SOA" if kind == 6 else "NS",
                    "ns.sibling. host.fixture. 1 60 60 60 60" if kind == 6 else "ns.sibling."))
            return reply
        adapter = ScriptAdapter(respond)
        result = Trace(adapter, ["198.41.0.4"]).run("fixture.")
        self.assertEqual(result.completeness, "complete", result.reason)
        self.assertEqual({r.value for r in result.records if r.role == "glue"}, {"9.9.9.9"})
        self.assertEqual(result.attempt_count, 4)
        self.assertFalse(any(a.qtype in {"A", "AAAA"} for a in adapter.attempts))

    def test_glueless_dependency_cycle_is_detected_without_shared_answers(self):
        def respond(query, endpoint, transport):
            reply = dns.message.make_response(query)
            name = query.question[0].name
            if name.to_text() == ".":
                reply.flags |= dns.flags.AA
                reply.answer.append(dns.rrset.from_text(".", 300, "IN", "SOA", "a.root. host.root. 1 60 60 60 60"))
            elif name.is_subdomain(dns.name.from_text("fixture.")):
                reply.authority.append(dns.rrset.from_text("fixture.", 300, "IN", "NS", "ns.loop."))
            else:
                reply.authority.append(dns.rrset.from_text("loop.", 300, "IN", "NS", "ns.fixture."))
            return reply
        adapter = ScriptAdapter(respond)
        result = Trace(adapter, ["198.41.0.4"]).run("fixture.")
        self.assertEqual((result.completeness, result.reason), ("partial", "no_usable_address"))
        self.assertEqual(result.address_outcomes["ns.fixture."], "failed:address_dependency_loop_or_depth")
        # Bounded by the chain check, not by the query budget: every attempt is a referral from the root.
        self.assertLess(result.attempt_count, 16)
        self.assertEqual({a.endpoint for a in adapter.attempts}, {"198.41.0.4"})

    def test_authoritative_negative_alias_and_invalid_referral(self):
        for scenario, reason in (("negative", "authoritative_negative"), ("alias", "target_alias"),
                                 ("referral", "no_valid_referral")):
            def respond(query, endpoint, transport):
                reply = dns.message.make_response(query)
                if query.question[0].name.to_text() == ".":
                    reply.flags |= dns.flags.AA
                    reply.answer.append(dns.rrset.from_text(".", 300, "IN", "SOA", "a.root. host.root. 1 60 60 60 60"))
                elif scenario == "negative":
                    reply.flags |= dns.flags.AA
                    reply.set_rcode(3)
                elif scenario == "alias":
                    reply.flags |= dns.flags.AA
                    reply.answer.append(dns.rrset.from_text("fixture.", 60, "IN", "CNAME", "alias."))
                else:
                    reply.authority.append(dns.rrset.from_text("unrelated.", 60, "IN", "NS", "ns.unrelated."))
                return reply
            result = Trace(ScriptAdapter(respond), ["198.41.0.4"]).run("fixture.")
            self.assertEqual(result.completeness, "partial")
            self.assertIn(reason, result.reason)



class CompletionTests(unittest.TestCase):
    def test_completes_glueless_hosts_across_crossed_delegations(self):
        adapter = ScriptAdapter(delegation_world)
        result = Trace(adapter, [ROOT], ["v4"]).run("fixture.")
        self.assertEqual(result.completeness, "complete", result.reason)
        self.assertEqual(result.address_outcomes, {
            "ns.provider.": "resolved", "dns.other.": "resolved",
            "gone.other.": "nxdomain", "ns.deep.": "skipped:depth_limit",
        })
        self.assertEqual(result.ip_versions, ["v4"])
        resolved = {(r.owner, r.value, r.zone) for r in result.records if r.role == "resolved"}
        self.assertEqual(resolved, {
            ("ns.provider.", "9.9.9.2", "provider."), ("ns.provider.", "9.9.9.5", "provider."),
            ("ns.provider.", "2620:fe::fe", "provider."), ("dns.other.", "9.9.9.4", "other."),
        })
        # No referral is reused: every lookup, including each address family, walks from the root.
        root = sorted((a.qname, a.qtype) for a in adapter.attempts if a.endpoint == ROOT)
        self.assertEqual(root, sorted([(".", "SOA"), ("fixture.", "NS")] + [
            (host, kind) for host in ("ns.provider.", "dns.other.", "gone.other.") for kind in ("A", "AAAA")]))
        self.assertIn(resolved_scope("gone.other.", "other.", "9.9.9.3"), result.scope_complete)
        # Both families re-observed the provider. referral live; identical evidence is listed once.
        provider = [(r.value, r.endpoint) for r in result.records if r.role == "parent_ns" and r.zone == "provider."]
        self.assertEqual(sorted(provider), [("dns.other.", ROOT), ("gone.other.", ROOT), ("ns.provider.", ROOT)])
        self.assertFalse(any(":" in a.endpoint for a in adapter.attempts))

    def test_checks_target_soa_at_every_nameserver_address(self):
        adapter = ScriptAdapter(delegation_world)
        result = Trace(adapter, [ROOT], ["v4"]).run("fixture.")
        checks = {a.endpoint: a.rcode for a in adapter.attempts if a.branch == "server-check:ns.provider."}
        self.assertEqual(checks, {"9.9.9.2": dns.rcode.REFUSED, "9.9.9.5": 0})
        soa = {r.endpoint for r in result.records if r.role == "soa" and r.zone == "fixture."}
        self.assertEqual(soa, {"9.9.9.1", "9.9.9.5"})
        self.assertIn(scope_key("soa", "fixture.", None, "9.9.9.5"), result.scope_complete)
        self.assertNotIn(scope_key("soa", "fixture.", None, "9.9.9.2"), result.scope_complete)

    def test_budget_exhaustion_keeps_partial_addresses_and_marks_rest_skipped(self):
        # Main path (3) + apex SOA (1) + ns.provider. A/AAAA (2 live hops each); nothing is left for the rest.
        adapter = ScriptAdapter(delegation_world, limit=8)
        result = Trace(adapter, [ROOT], ["v4"]).run("fixture.")
        self.assertEqual(result.completeness, "complete", result.reason)
        self.assertEqual(result.attempt_count, 8)
        self.assertEqual(result.address_outcomes, {
            "ns.provider.": "resolved", "dns.other.": "skipped:query_budget", "gone.other.": "skipped:query_budget",
        })
        self.assertEqual({r.value for r in result.records if r.role == "resolved"}, {"9.9.9.2", "9.9.9.5", "2620:fe::fe"})

    def test_site_ip_versions_filter_endpoints(self):
        trace = Trace(ScriptAdapter(delegation_world), [ROOT], ["v4"])
        self.assertTrue(trace.usable("9.9.9.9"))
        self.assertFalse(trace.usable("2620:fe::fe"))
        self.assertFalse(trace.usable("10.0.0.1"))
        self.assertTrue(Trace(ScriptAdapter(delegation_world), [ROOT]).usable("2620:fe::fe"))
