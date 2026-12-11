import json
import tempfile
import time
import unittest
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

import dns.flags
import dns.message
import dns.rcode
import dns.rrset

from global_dns_observatory.contracts.models import Task, now
from global_dns_observatory.contracts.policy import PolicyScope
from global_dns_observatory.probes.dns_trace.adapter import Adapter
from global_dns_observatory.probes.resolver_behavior import RecursionFixture, run_recursion
from tests.fixtures.dns.server import FixtureDNS


FIXTURE_ZONE = "controlled.example."
EXPECTED_IP = "192.0.2.1"


class ResolverBehaviorTests(unittest.TestCase):
    def run_fixture(self, mode):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)

            def respond(query, transport):
                question = query.question[0]
                response = dns.message.make_response(query)
                if mode == "refused":
                    response.set_rcode(dns.rcode.REFUSED)
                    return response
                response.flags |= dns.flags.RA
                if mode == "fallback" and transport == "udp":
                    response.flags |= dns.flags.TC
                    return response
                if mode == "timeout":
                    return None
                if mode == "referral":
                    response.authority.append(dns.rrset.from_text(FIXTURE_ZONE, 60, "IN", "NS", "ns." + FIXTURE_ZONE))
                    return response
                if mode == "flags":
                    return response
                if mode == "authoritative":
                    response.flags |= dns.flags.AA
                response.answer.append(dns.rrset.from_text(question.name, 60, "IN", "A",
                                                           "192.0.2.2" if mode == "wrong_address" else EXPECTED_IP))
                qname = question.name.to_text()
                stamp = now() - timedelta(seconds=30) if mode == "stale" else now()
                if mode != "missing":
                    (directory / (qname.split(".")[0] + ".json")).write_text(json.dumps({
                        "qname": qname, "qtype": "A", "observed_at": stamp.isoformat(),
                    }))
                return response

            with FixtureDNS(respond) as dns_server:
                task = Task(task_id=uuid4(), execution_id=uuid4(), worker_startup=uuid4(), target="tracked.example.",
                            expires_at=now() + timedelta(seconds=5), probe_type="resolver_behavior",
                            policy_scope=PolicyScope(probe_type="resolver_behavior", endpoint="127.0.0.1"))
                adapter = Adapter(time.monotonic() + (.25 if mode == "timeout" else 3),
                                  fixture_endpoint=dns_server.udp.server_address)
                with patch("global_dns_observatory.probes.resolver_behavior.OBSERVATION_WAIT", .04):
                    result = run_recursion(task, adapter, RecursionFixture(FIXTURE_ZONE, EXPECTED_IP, directory))
                self.assertEqual(len(dns_server.requests), 2 if mode == "fallback" else 1)
                self.assertTrue(all(query.flags & dns.flags.RD for query, _ in dns_server.requests))
            return result, adapter.attempts

    def test_corroborated_recursion(self):
        result, _ = self.run_fixture("expected")
        self.assertEqual((result.verdict, result.completeness), ("recursion_observed", "complete"))
        self.assertRegex(result.qname, r"^[0-9a-f]{32}\.controlled\.example\.$")
        self.assertEqual(result.observation_ref, result.qname.split(".")[0])

    def test_explicit_refusal(self):
        result, _ = self.run_fixture("refused")
        self.assertEqual((result.verdict, result.completeness), ("recursion_refused", "complete"))

    def test_flags_or_unexpected_answer_are_not_proof(self):
        for mode, reason in (("authoritative", "authoritative_answer"), ("referral", "referral"),
                             ("flags", "unexpected_answer"), ("wrong_address", "unexpected_answer")):
            with self.subTest(mode=mode):
                result, _ = self.run_fixture(mode)
                self.assertEqual((result.verdict, result.reason, result.recursion_available), ("indeterminate", reason, True))

    def test_missing_and_stale_observation(self):
        for mode in ("missing", "stale"):
            with self.subTest(mode=mode):
                result, _ = self.run_fixture(mode)
                self.assertEqual((result.verdict, result.reason, result.observation_ref),
                                 ("indeterminate", "missing_corroboration", None))

    def test_truncation_uses_one_linked_tcp_attempt(self):
        result, attempts = self.run_fixture("fallback")
        self.assertEqual(result.verdict, "recursion_observed")
        udp, tcp = attempts
        self.assertEqual((udp.transport, tcp.transport, tcp.parent_measurement_id, tcp.qname, tcp.endpoint),
                         ("udp", "tcp", udp.measurement_id, udp.qname, udp.endpoint))

    def test_timeout_is_not_refusal(self):
        result, _ = self.run_fixture("timeout")
        self.assertEqual((result.verdict, result.reason), ("indeterminate", "timeout"))
