import base64
import unittest
from datetime import UTC, datetime
from uuid import uuid4

import dns.flags
import dns.message
import dns.rcode
import dns.rdataclass
import dns.rrset

from global_dns_observatory.contracts.models import Attempt
from global_dns_observatory.discovery.response_apex import (
    Claim, MalformedObservation, attempt_observations, infer, observe, observe_wire,
)
from global_dns_observatory.discovery.scope import scope_rejection

SOA = "ns1.example.net. hostmaster.example.net. 1 7200 900 1209600 300"
FILTERS = {"namespaces": [], "operator_deny_list": [], "operator_allow_suffixes": None}


def exchange(qname: str, qtype: str = "A", *, rd: bool = False, aa: bool = True, rcode: int = dns.rcode.NOERROR,
             answer=(), authority=(), tc: bool = False):
    query = dns.message.make_query(qname, qtype)
    if not rd:
        query.flags &= ~dns.flags.RD
    response = dns.message.make_response(query)
    if aa:
        response.flags |= dns.flags.AA
    if tc:
        response.flags |= dns.flags.TC
    response.set_rcode(rcode)
    for owner, rtype, value in answer:
        response.answer.append(dns.rrset.from_text(owner, 300, "IN", rtype, value))
    for owner, rtype, value in authority:
        response.authority.append(dns.rrset.from_text(owner, 300, "IN", rtype, value))
    return query, response


def claim(*args, **kwargs) -> Claim | None:
    observation = observe(*exchange(*args, **kwargs))
    return infer(observation) if observation else None


class Inference(unittest.TestCase):
    def test_authoritative_soa_answer_names_the_apex(self):
        self.assertEqual(claim("Zone.ORG.", "SOA", answer=[("zone.org.", "SOA", SOA)]),
                         Claim("zone.org.", "zone.org.", "soa_answer"))

    def test_soa_answer_must_be_authoritative_and_at_the_question(self):
        self.assertIsNone(claim("zone.org.", "SOA", aa=False, answer=[("zone.org.", "SOA", SOA)]))
        self.assertIsNone(claim("www.zone.org.", "SOA", answer=[("zone.org.", "SOA", SOA)]))

    def test_negative_answer_claims_the_enclosing_soa_owner_not_the_name(self):
        self.assertEqual(claim("nope.zone.org.", rcode=dns.rcode.NXDOMAIN, authority=[("zone.org.", "SOA", SOA)]),
                         Claim("zone.org.", "nope.zone.org.", "soa_negative"))
        self.assertEqual(claim("www.zone.org.", "AAAA", authority=[("zone.org.", "SOA", SOA)]),
                         Claim("zone.org.", "www.zone.org.", "soa_negative"))

    def test_negative_soa_outside_the_name_or_at_label_suffix_is_ignored(self):
        self.assertIsNone(claim("www.zone.org.", authority=[("other.org.", "SOA", SOA)]))
        self.assertIsNone(claim("www.myzone.org.", authority=[("zone.org.", "SOA", SOA)]))
        self.assertIsNone(claim("www.zone.org.", authority=[("zone.org.", "SOA", SOA), ("org.", "SOA", SOA)]))

    def test_negative_answer_requires_authority_and_no_answer(self):
        self.assertIsNone(claim("www.zone.org.", aa=False, authority=[("zone.org.", "SOA", SOA)]))
        self.assertIsNone(claim("www.zone.org.", answer=[("www.zone.org.", "A", "192.0.2.1")],
                                authority=[("zone.org.", "SOA", SOA)]))

    def test_root_is_never_claimed(self):
        self.assertIsNone(claim("nope.", rcode=dns.rcode.NXDOMAIN, authority=[(".", "SOA", SOA)]))
        self.assertIsNone(claim("org.", aa=False, authority=[(".", "NS", "a.root-servers.net.")]))

    def test_iterative_referral_names_the_delegated_cut(self):
        self.assertEqual(claim("www.zone.org.", aa=False, authority=[("zone.org.", "NS", "ns1.host.net.")]),
                         Claim("zone.org.", "www.zone.org.", "referral"))

    def test_referral_requires_rd_clear_single_owner_and_enclosing_cut(self):
        ns = [("zone.org.", "NS", "ns1.host.net.")]
        self.assertIsNone(claim("www.zone.org.", aa=False, rd=True, authority=ns))
        self.assertIsNone(claim("www.zone.org.", aa=False, authority=[*ns, ("other.org.", "NS", "ns.host.net.")]))
        self.assertIsNone(claim("www.other.org.", aa=False, authority=ns))
        self.assertIsNone(claim("www.zone.org.", aa=True, authority=ns))
        self.assertIsNone(claim("www.zone.org.", aa=False, rcode=dns.rcode.NXDOMAIN, authority=ns))

    def test_bare_rdata_targets_and_ns_answers_are_not_evidence(self):
        self.assertIsNone(claim("zone.org.", "MX", answer=[("zone.org.", "MX", "10 mail.provider.net.")]))
        self.assertIsNone(claim("zone.org.", "NS", answer=[("zone.org.", "NS", "ns1.provider.net.")],
                                authority=[("zone.org.", "NS", "ns1.provider.net.")]))

    def test_cname_chain_carries_the_claim_to_its_target(self):
        observed = claim("www.zone.org.", "SOA", answer=[("www.zone.org.", "CNAME", "cdn.provider.net."),
                                                        ("cdn.provider.net.", "SOA", SOA)])
        self.assertEqual(observed, Claim("cdn.provider.net.", "cdn.provider.net.", "soa_answer"))
        negative = claim("www.zone.org.", answer=[("www.zone.org.", "CNAME", "gone.provider.net.")],
                         rcode=dns.rcode.NXDOMAIN, authority=[("provider.net.", "SOA", SOA)])
        self.assertEqual(negative, Claim("provider.net.", "gone.provider.net.", "soa_negative"))

    def test_answered_cname_target_is_not_negative_evidence(self):
        self.assertIsNone(claim("www.zone.org.", answer=[("www.zone.org.", "CNAME", "cdn.provider.net."),
                                                         ("cdn.provider.net.", "A", "192.0.2.1")],
                                authority=[("provider.net.", "SOA", SOA)]))

    def test_cname_loops_conflicts_and_strays_void_the_evidence(self):
        base = {"v": 1, "qname": "a.zone.org.", "qtype": "A", "rcode": 0, "aa": True, "rd": False,
                "answer_types": [], "answer_soa": [], "auth_soa": ["zone.org."], "auth_ns": []}
        self.assertIsNone(infer({**base, "chain": [["a.zone.org.", "b.zone.org."], ["b.zone.org.", "a.zone.org."]]}))
        self.assertIsNone(infer({**base, "chain": [["a.zone.org.", "b.zone.org."], ["a.zone.org.", "c.zone.org."]]}))
        self.assertIsNone(infer({**base, "chain": [["x.zone.org.", "y.zone.org."]]}))
        self.assertEqual(infer({**base, "chain": []}), Claim("zone.org.", "a.zone.org.", "soa_negative"))

    def test_mismatched_truncated_and_unsupported_responses_are_dropped(self):
        query, response = exchange("www.zone.org.", authority=[("zone.org.", "SOA", SOA)])
        other, _ = exchange("www.zone.org.")
        self.assertIsNone(observe(other, response))
        self.assertIsNone(observe(*exchange("www.zone.org.", tc=True, authority=[("zone.org.", "SOA", SOA)])))
        self.assertIsNone(observe(*exchange("www.zone.org.", rcode=dns.rcode.SERVFAIL,
                                            authority=[("zone.org.", "SOA", SOA)])))
        self.assertIsNone(observe(*exchange("zone.org.", "AXFR", answer=[("zone.org.", "SOA", SOA)])))
        chaos = dns.message.make_query("version.bind.", "TXT", "CH")
        self.assertIsNone(observe(chaos, dns.message.make_response(chaos)))
        self.assertIsNone(observe_wire(b"junk", b"junk"))

    def test_observation_is_bounded_and_round_trips(self):
        query, response = exchange("www.zone.org.", authority=[("zone.org.", "SOA", SOA)])
        observed = observe_wire(query.to_wire(), response.to_wire())
        self.assertEqual(observed, {"v": 1, "qname": "www.zone.org.", "qtype": "A", "rcode": 0, "aa": True,
                                    "rd": False, "chain": [], "answer_types": [], "answer_soa": [],
                                    "auth_soa": ["zone.org."], "auth_ns": []})

    def test_malformed_observations_raise(self):
        for bad in (None, {}, {"v": 2}, {"v": 1, "qname": "no-dot", "qtype": "A", "rcode": 0, "aa": True,
                                         "rd": False, "chain": [], "answer_types": [], "answer_soa": [],
                                         "auth_soa": [], "auth_ns": []}):
            with self.assertRaises(MalformedObservation):
                infer(bad)


class Attempts(unittest.TestCase):
    def attempt(self, query, response, *, flags=None, outcome="response"):
        at = datetime.now(UTC)
        return Attempt(measurement_id=uuid4(), branch="b", qname=str(query.question[0].name), qtype="A",
                       endpoint="192.0.2.53", port=53, transport="udp", started_at=at, finished_at=at, duration_ms=1,
                       outcome=outcome, rcode=response.rcode(), flags=response.flags if flags is None else flags,
                       request_wire=base64.b64encode(query.to_wire()).decode(),
                       response_wire=base64.b64encode(response.to_wire()).decode())

    def test_repeats_are_parsed_once_but_tcp_retries_after_truncation_are_kept(self):
        query, response = exchange("www.zone.org.", authority=[("zone.org.", "SOA", SOA)])
        truncated = self.attempt(query, response, flags=response.flags | dns.flags.TC)
        first, repeat = self.attempt(query, response), self.attempt(query, response)
        found = attempt_observations([truncated, first, repeat])
        self.assertEqual([a.measurement_id for a, _ in found], [first.measurement_id])

    def test_errors_and_limit(self):
        query, response = exchange("www.zone.org.", authority=[("zone.org.", "SOA", SOA)])
        self.assertEqual(attempt_observations([self.attempt(query, response, outcome="error")]), [])
        many = [self.attempt(*exchange(f"h{i}.zone.org.", authority=[("zone.org.", "SOA", SOA)])) for i in range(5)]
        self.assertEqual(len(attempt_observations(many, limit=3)), 3)


class Scope(unittest.TestCase):
    def test_policy_filters_match_on_label_boundaries(self):
        self.assertIsNone(scope_rejection("zone.org.", FILTERS))
        self.assertEqual(scope_rejection("foo.test.", {**FILTERS, "namespaces": ["test."]}), "excluded_namespace")
        self.assertIsNone(scope_rejection("foo.test.", FILTERS))
        self.assertIsNone(scope_rejection("contest.", {**FILTERS, "namespaces": ["test."]}))
        self.assertEqual(scope_rejection("bad.org.", {**FILTERS, "operator_deny_list": ["bad.org."]}),
                         "operator_deny_list")
        self.assertEqual(scope_rejection("zone.org.", {**FILTERS, "operator_allow_suffixes": ["net."]}),
                         "outside_allow_list")
        self.assertIsNone(scope_rejection("10.in-addr.arpa.", FILTERS))
        self.assertEqual(scope_rejection(".", FILTERS), "root")


if __name__ == "__main__":
    unittest.main()
