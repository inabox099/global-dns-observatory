import tempfile
import time
import unittest
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rrset
from pydantic import ValidationError

from global_dns_observatory.contracts.models import RecursionResult, Task, now
from global_dns_observatory.contracts.policy import PolicyScope
from global_dns_observatory.probes.dns_trace.adapter import Adapter
from global_dns_observatory.probes.recursion_evidence import (
    OUT_OF_ZONE_PARENTS, check_out_of_zone, is_out_of_zone_name, out_of_zone_names,
)
from global_dns_observatory.probes.resolver_behavior import RecursionFixture, run_out_of_zone, run_resolver_behavior
from tests.fixtures.dns.server import FixtureDNS


def task_for(target="tracked.example."):
    return Task(task_id=uuid4(), execution_id=uuid4(), worker_startup=uuid4(), target=target,
                expires_at=now() + timedelta(seconds=5), probe_type="resolver_behavior",
                policy_scope=PolicyScope(probe_type="resolver_behavior", endpoint="127.0.0.1"))


def respond_with(mode):
    def respond(query, transport):
        qname = query.question[0].name
        response = dns.message.make_response(query)
        if mode == "timeout":
            return None
        if mode == "refused" or (mode == "one" and not qname.parent().to_text() == OUT_OF_ZONE_PARENTS[0]):
            response.set_rcode(dns.rcode.REFUSED)
            return response
        if mode in {"referral", "referral_ra"}:
            if mode == "referral_ra":
                response.flags |= dns.flags.RA
            response.authority.append(dns.rrset.from_text(".", 60, "IN", "NS", "a.root-servers.net."))
            return response
        response.flags |= dns.flags.RA
        if mode == "fallback" and transport == "udp":
            response.flags |= dns.flags.TC
            return response
        if mode == "nxdomain":
            response.set_rcode(dns.rcode.NXDOMAIN)
            response.authority.append(dns.rrset.from_text(
                qname.parent(), 60, "IN", "SOA", "ns. host. 1 2 3 4 5"))
            return response
        if mode == "authoritative":
            response.flags |= dns.flags.AA
        response.answer.append(dns.rrset.from_text(qname, 60, "IN", "A", "192.0.2.1"))
        return response
    return respond


class OutOfZoneRecursionTests(unittest.TestCase):
    def run_mode(self, mode, limit=128):
        with FixtureDNS(respond_with(mode)) as server:
            adapter = Adapter(time.monotonic() + (.6 if mode == "timeout" else 5), limit,
                              fixture_endpoint=server.udp.server_address)
            result = run_out_of_zone(task_for(), adapter)
            self.assertTrue(all(query.flags & dns.flags.RD for query, _ in server.requests))
        return result, adapter.attempts

    def test_names_are_random_and_outside_the_target(self):
        names = out_of_zone_names("example.com.")
        self.assertEqual([dns.name.from_text(n).parent().to_text() for n in names], list(OUT_OF_ZONE_PARENTS))
        self.assertEqual(len(set(names) | set(out_of_zone_names("example.com."))), 6)
        self.assertEqual(len(out_of_zone_names("iis.se.")), 2)
        self.assertFalse(is_out_of_zone_name("gdo-0123456789abcdef.iis.se.", "iis.se."))
        self.assertFalse(is_out_of_zone_name("other.iis.se.", "example.com."))

    def test_verdicts(self):
        cases = {
            "recursive": ("recursion_observed", "resolved_out_of_zone_names", "complete", True),
            "nxdomain": ("recursion_observed", "resolved_out_of_zone_names", "complete", True),
            "refused": ("recursion_refused", "refused", "complete", False),
            "referral": ("recursion_refused", "not_recursive", "complete", False),
            "referral_ra": ("indeterminate", "recursion_advertised", "partial", True),
            "authoritative": ("indeterminate", "authoritative_for_test_name", "partial", True),
            "one": ("indeterminate", "inconsistent_resolution", "partial", True),
        }
        for mode, (verdict, reason, completeness, ra) in cases.items():
            with self.subTest(mode=mode):
                result, attempts = self.run_mode(mode)
                self.assertEqual((result.verdict, result.reason, result.completeness, result.recursion_available),
                                 (verdict, reason, completeness, ra))
                self.assertEqual((result.method, result.qname, result.observation_ref), ("out_of_zone", None, None))
                self.assertEqual([a.qname for a in attempts], result.query_names)
                check_out_of_zone(result, attempts)

    def test_timeout_is_indeterminate(self):
        result, attempts = self.run_mode("timeout")
        self.assertEqual((result.verdict, result.completeness), ("indeterminate", "partial"))
        self.assertIn(result.reason, {"timeout", "incomplete", "incomplete_responses", "deadline"})
        check_out_of_zone(result, attempts)

    def test_truncation_retries_each_name_over_tcp(self):
        result, attempts = self.run_mode("fallback")
        self.assertEqual(result.verdict, "recursion_observed")
        self.assertEqual([a.transport for a in attempts], ["udp", "tcp"] * 3)
        for udp, tcp in zip(attempts[::2], attempts[1::2]):
            self.assertEqual((tcp.parent_measurement_id, tcp.qname), (udp.measurement_id, udp.qname))
        check_out_of_zone(result, attempts)

    def test_budget_exhaustion(self):
        result, attempts = self.run_mode("recursive", limit=0)
        self.assertEqual((result.verdict, result.attempt_count), ("not_run", 0))
        check_out_of_zone(result, attempts)
        result, attempts = self.run_mode("recursive", limit=1)
        self.assertEqual((result.verdict, result.completeness, len(attempts)), ("indeterminate", "partial", 1))
        check_out_of_zone(result, attempts)

    def test_validator_rejects_tampered_results(self):
        result, attempts = self.run_mode("refused")
        for change in ({"verdict": "recursion_observed", "reason": "x", "completeness": "complete"},
                       {"recursion_available": True},
                       {"query_names": [*result.query_names[:2], "gdo-0123456789abcdef.tracked.example."]},
                       {"endpoint": "192.0.2.53"}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                check_out_of_zone(result.model_copy(update=change), attempts)
        with self.assertRaises(ValueError):
            check_out_of_zone(result, attempts[:1] + attempts[1:][::-1])

    def test_contract_separates_methods(self):
        result, _ = self.run_mode("refused")
        data = result.model_dump()
        with self.assertRaises(ValidationError):
            RecursionResult.model_validate({**data, "qname": result.query_names[0]})
        with self.assertRaises(ValidationError):
            RecursionResult.model_validate({**data, "method": "fixture"})

    def test_fixture_is_optional_and_used_only_when_it_fits(self):
        with tempfile.TemporaryDirectory() as tmp, \
             patch("global_dns_observatory.probes.resolver_behavior.run_recursion", return_value="fixture") as fixture_run, \
             patch("global_dns_observatory.probes.resolver_behavior.run_out_of_zone", return_value="oz") as oz_run:
            usable = RecursionFixture("controlled.example.", "192.0.2.1", Path(tmp))
            inside = RecursionFixture("lab.tracked.example.", "192.0.2.1", Path(tmp))
            self.assertEqual(run_resolver_behavior(task_for(), None, None), "oz")  # type: ignore[arg-type]
            self.assertEqual(run_resolver_behavior(task_for(), None, inside), "oz")  # type: ignore[arg-type]
            self.assertEqual(run_resolver_behavior(task_for(), None, usable), "fixture")  # type: ignore[arg-type]
        self.assertEqual(oz_run.call_count, 2)
        fixture_run.assert_called_once()


if __name__ == "__main__":
    unittest.main()
