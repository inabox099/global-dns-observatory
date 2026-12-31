import threading
import time
import unittest
from unittest import mock

import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rrset

from global_dns_observatory.contracts.models import resolved_scope, scope_key
from global_dns_observatory.probes.dns_trace.adapter import Adapter
from global_dns_observatory.probes.dns_trace.referral_cache import ReferralCache, configure, shared_cache
from global_dns_observatory.probes.dns_trace import trace as trace_module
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
        # Without address-range limits the documentation-range glue is server-checked as well.
        self.assertEqual(result.attempt_count, 5)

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

    def test_unresponsive_address_is_not_asked_again_in_the_same_trace(self):
        def respond(query, endpoint, transport):
            if endpoint == "8.8.8.8":
                return None
            response = dns.message.make_response(query)
            response.flags |= dns.flags.AA
            return response
        adapter = ScriptAdapter(respond)
        trace = Trace(adapter, [])
        trace.ask("fixture.", "NS", ["8.8.8.8", "9.9.9.9"], "main")
        self.assertEqual([a.endpoint for a in adapter.attempts], ["8.8.8.8", "8.8.8.8", "9.9.9.9"])
        trace.ask("ns1.fixture.", "A", ["8.8.8.8", "9.9.9.9"], "address:ns1.fixture.")
        self.assertEqual([a.endpoint for a in adapter.attempts][3:], ["9.9.9.9"])
        with self.assertRaisesRegex(Exception, "no_responding_authority"):
            trace.ask("other.", "NS", ["8.8.8.8"], "main")
        self.assertEqual(len(adapter.attempts), 4)
        # A fresh trace probes it again.
        Trace(adapter, []).ask("fixture.", "NS", ["8.8.8.8", "9.9.9.9"], "main")
        self.assertEqual(len(adapter.attempts), 7)

    def test_server_that_answered_is_not_marked_unresponsive(self):
        def respond(query, endpoint, transport):
            if query.question[0].name.to_text() == "silent.":
                return None
            response = dns.message.make_response(query)
            response.flags |= dns.flags.AA
            return response
        adapter = ScriptAdapter(respond)
        trace = Trace(adapter, [])
        trace.ask("fixture.", "NS", ["8.8.8.8"], "main")
        with self.assertRaisesRegex(Exception, "no_responding_authority"):
            trace.ask("silent.", "NS", ["8.8.8.8"], "main")
        trace.ask("fixture.", "SOA", ["8.8.8.8"], "main")
        self.assertEqual(len(adapter.attempts), 4)

    def test_silence_to_aaaa_only_skips_later_aaaa_queries(self):
        def respond(query, endpoint, transport):
            if query.question[0].rdtype == 28:
                return None
            response = dns.message.make_response(query)
            response.flags |= dns.flags.AA
            return response
        adapter = ScriptAdapter(respond)
        trace = Trace(adapter, [])
        with self.assertRaisesRegex(Exception, "no_responding_authority"):
            trace.ask("ns.fixture.", "AAAA", ["8.8.8.8"], "address:ns.fixture.")
        trace.ask("ns.fixture.", "A", ["8.8.8.8"], "address:ns.fixture.")
        with self.assertRaisesRegex(Exception, "no_responding_authority"):
            trace.ask("ns2.fixture.", "AAAA", ["8.8.8.8"], "address:ns2.fixture.")
        self.assertEqual(len(adapter.attempts), 3)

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
        self.assertEqual(result.address_outcomes["ns.fixture."], "failed:address_dependency_loop")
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
        self.assertTrue(trace.usable("10.0.0.1"))
        self.assertFalse(trace.usable("224.0.0.1"))
        self.assertTrue(Trace(ScriptAdapter(delegation_world), [ROOT]).usable("2620:fe::fe"))


class FamilyThreadTests(unittest.TestCase):
    def test_families_run_in_the_calling_thread_when_no_family_thread_is_free(self):
        with mock.patch.object(trace_module, "FAMILY_THREADS", 0):
            result = Trace(ScriptAdapter(delegation_world), [ROOT], ["v4"]).run("fixture.")
        self.assertEqual(result.completeness, "complete", result.reason)
        self.assertEqual(result.address_outcomes["ns.provider."], "resolved")

    def test_family_slots_are_returned_after_each_lookup(self):
        Trace(ScriptAdapter(delegation_world), [ROOT], ["v4"]).run("fixture.")
        acquired = [trace_module._family_slots.acquire(blocking=False) for _ in range(trace_module.FAMILY_THREADS)]
        for ok in acquired:
            if ok:
                trace_module._family_slots.release()
        self.assertTrue(all(acquired))


class ReferralCacheTests(unittest.TestCase):
    def test_second_trace_reuses_root_referrals_but_not_the_targets_delegation(self):
        cache = ReferralCache()
        first = ScriptAdapter(delegation_world)
        Trace(first, [ROOT], ["v4"], cache).run("fixture.")
        second = ScriptAdapter(delegation_world)
        result = Trace(second, [ROOT], ["v4"], cache).run("fixture.")
        self.assertEqual(result.completeness, "complete", result.reason)
        self.assertLess(len(second.attempts), len(first.attempts))
        branches = [(a.branch, a.endpoint) for a in second.attempts]
        self.assertNotIn("bootstrap", [b for b, _ in branches])
        # The target's own referral and glue are still observed live at the root.
        self.assertIn(("main/0", ROOT), branches)
        self.assertTrue(any(r.role == "parent_ns" and r.zone == "fixture." for r in result.records))
        self.assertFalse(any(e == ROOT and b.startswith("address:ns.provider.") for b, e in branches))
        self.assertEqual(result.address_outcomes["ns.provider."], "resolved")

    def test_tracing_the_root_always_bootstraps(self):
        cache = ReferralCache()
        cache.verify_root(300)
        adapter = ScriptAdapter(delegation_world)
        Trace(adapter, [ROOT], ["v4"], cache).bootstrap(".")
        self.assertEqual([a.branch for a in adapter.attempts], ["bootstrap"])

    def test_only_root_and_address_tld_hops_are_cacheable(self):
        trace = Trace(ScriptAdapter(delegation_world), [ROOT], ["v4"], ReferralCache())
        self.assertTrue(trace.cacheable(".", "main"))
        self.assertTrue(trace.cacheable("com.", "address:ns.example.com."))
        self.assertFalse(trace.cacheable("com.", "main"))
        self.assertFalse(trace.cacheable("example.com.", "address:ns.example.com."))
        self.assertFalse(Trace(ScriptAdapter(delegation_world), [ROOT]).cacheable(".", "main"))

    def test_unresponsive_cached_referral_is_dropped_and_walked_live(self):
        cache = ReferralCache()
        cache.put(".", "provider.", ["ns.provider."], ["9.9.9.99"], 300)
        adapter = ScriptAdapter(delegation_world)
        trace = Trace(adapter, [ROOT], ["v4"], cache)
        self.assertIn("9.9.9.2", trace.addresses("ns.provider.", "address:ns.provider.", 1))
        self.assertIn(("address:ns.provider./0", ROOT), [(a.branch, a.endpoint) for a in adapter.attempts])
        self.assertEqual(cache.get(".", "ns.provider.").endpoints, ("9.9.9.2",))

    def test_entries_expire_at_the_shorter_of_ttl_and_cap(self):
        clock = [0.0]
        cache = ReferralCache(3600, clock=lambda: clock[0])
        cache.put(".", "short.", ["ns.short."], ["9.9.9.1"], 300)
        cache.put(".", "long.", ["ns.long."], ["9.9.9.2"], 172800)
        clock[0] = 301
        self.assertIsNone(cache.get(".", "www.short."))
        self.assertIsNotNone(cache.get(".", "www.long."))
        clock[0] = 3601
        self.assertIsNone(cache.get(".", "www.long."))

    def test_deepest_cached_cut_below_the_parent_wins(self):
        cache = ReferralCache()
        cache.put("com.", "example.com.", ["ns.example.com."], ["9.9.9.1"], 300)
        cache.put(".", "com.", ["a.gtld."], ["9.9.9.2"], 300)
        self.assertEqual(cache.get(".", "ns.example.com.").cut, "com.")
        self.assertEqual(cache.get("com.", "ns.example.com.").cut, "example.com.")
        self.assertIsNone(cache.get("com.", "com."))

    def test_escaped_labels_resolve_to_their_real_parent(self):
        cache = ReferralCache()
        cache.put(".", "com.", ["a.gtld."], ["9.9.9.2"], 300)
        self.assertEqual(cache.get(".", "a\\.b.example.com.").cut, "com.")
        self.assertIsNone(cache.get(".", "a\\.com."))

    def test_relearning_a_fresh_referral_skips_the_write_lock(self):
        cache = ReferralCache()
        cache.put(".", "com.", ["a.gtld."], ["9.9.9.2"], 300)
        cache.lock = mock.MagicMock(wraps=threading.Lock())
        cache.put(".", "com.", ["a.gtld."], ["9.9.9.2"], 300)
        cache.drop(".", "net.")
        cache.lock.__enter__.assert_not_called()
        cache.put(".", "com.", ["b.gtld."], ["9.9.9.3"], 300)
        cache.lock.__enter__.assert_called_once()
        self.assertEqual(cache.get(".", "x.com.").endpoints, ("9.9.9.3",))

    def test_never_expiring_cache_ignores_ttl(self):
        clock = [0.0]
        cache = ReferralCache(-1, clock=lambda: clock[0])
        cache.put(".", "short.", ["ns.short."], ["9.9.9.1"], 1)
        cache.verify_root(1)
        clock[0] = 10 ** 9
        self.assertIsNotNone(cache.get(".", "www.short."))
        self.assertTrue(cache.root_verified())

    def test_configure_maps_operator_setting(self):
        self.assertIsNone(configure(0))
        self.assertIsNone(configure(None))
        hourly = configure(3600)
        self.assertIs(configure(3600), hourly)
        forever = configure(-1)
        self.assertIsNot(forever, hourly)
        self.assertIs(shared_cache(), forever)
        self.assertIsNone(configure(0))
        self.assertIsNone(shared_cache())
        with self.assertRaises(ValueError):
            ReferralCache(-2)
