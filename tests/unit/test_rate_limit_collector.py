import time
import unittest
from collections import defaultdict

import dns.flags
import dns.message
import dns.rcode
import dns.rrset

from datetime import timedelta
from uuid import uuid4

from global_dns_observatory.contracts.models import RateLimitResult, Task, now
from global_dns_observatory.contracts.policy import PolicyScope
from global_dns_observatory.probes.dns_trace.adapter import Adapter
from global_dns_observatory.probes.rate_limit import evaluate
from global_dns_observatory.probes.rate_limit.collector import (
    MeasurePlan, MeasurementError, RateClassPlan, measure, plan_budget, run_rate_limit,
)
from global_dns_observatory.probes.rate_limit.fixture import reference_evidence
from tests.fixtures.dns.server import FixtureDNS

ZONE = "rrl.test."
SOA_RRSET = dns.rrset.from_text(ZONE, 900, "IN", "SOA", "ns.rrl.test. hostmaster.rrl.test. 1 900 90 604800 300")


def rrl_responder(soa_limit: int, nx_limit: int, slip_every: int = 2, window_s: float = 0.7):
    seen: dict[str, list[float]] = defaultdict(list)

    def respond(query: dns.message.Message, proto: str) -> dns.message.Message | None:
        name = str(query.question[0].name)
        kind = "soa" if name == ZONE else "nx"
        limit = soa_limit if kind == "soa" else nx_limit
        now = time.monotonic()
        seen[kind] = [t for t in seen[kind] if now - t < window_s] + [now]
        answer = dns.message.make_response(query)
        answer.flags |= dns.flags.AA
        excess = len(seen[kind]) - limit
        if excess > 0:
            if excess % slip_every == 0:
                answer.flags |= dns.flags.TC
                return answer
            return None
        if kind == "soa":
            answer.answer.append(SOA_RRSET)
        else:
            answer.set_rcode(dns.rcode.NXDOMAIN)
        return answer

    return respond


class MeasurePlanTests(unittest.TestCase):
    def plan(self, **overrides):
        args = dict(endpoint="127.0.0.1", zone=ZONE,
                    classes={
                        "apex_soa": RateClassPlan(ZONE, "SOA", 0, (5, 13)),
                        "absent_a": RateClassPlan("_rrl-absent.rrl.test.", "A", 3, (3,)),
                    }, stage_ms=800, timeout_ms=250)
        return MeasurePlan(**(args | overrides))

    def test_rejects_unsafe_or_invalid_plans(self):
        for overrides in (
            {"endpoint": "ns1.example.com"},
            {"classes": {"apex_soa": RateClassPlan(ZONE, "SOA", 0, (1001,))}},
            {"classes": {"apex_soa": RateClassPlan(ZONE, "SOA", 0, (12, 4))}},
            {"classes": {"apex_soa": RateClassPlan(ZONE, "SOA", 0, (5,) * 7)}},
            {"classes": {"apex_soa": RateClassPlan(ZONE, "SOA", 0, (1,))}, "stage_ms": 500},
            {"stage_ms": 50_001},
            {"timeout_ms": 50},
            {"zone": ""},
        ):
            with self.subTest(overrides=overrides), self.assertRaises(ValueError):
                self.plan(**overrides)

    def test_measure_detects_soa_onset_and_scopes_nxdomain(self):
        with FixtureDNS(rrl_responder(soa_limit=5, nx_limit=1000)) as server:
            plan = self.plan(port=server.udp.server_address[1])
            evidence = measure(plan)
        self.assertEqual(evidence.source, "live")
        report = evaluate(evidence)
        soa = report.classes["apex_soa"]
        self.assertEqual(soa.verdict, "limiting_observed")
        self.assertEqual((soa.last_clean_qps, soa.first_limiting_qps), (5.0, 13.0))
        self.assertEqual(len(soa.recovery), 2)
        self.assertEqual(report.classes["absent_a"].verdict, "not_observed_within_tested_range")
        truncated = sum(s.outcome == "truncated" for s in evidence.sends)
        self.assertGreater(truncated, 0)

    def test_run_rate_limit_returns_bus_result_with_embedded_evidence(self):
        with FixtureDNS(rrl_responder(soa_limit=5, nx_limit=1000)) as server:
            plan = self.plan(port=server.udp.server_address[1])
            adapter = Adapter(time.monotonic() + 60, limit=plan_budget(plan),
                              fixture_endpoint=server.udp.server_address)
            scope = PolicyScope(probe_type="ns_rate_limit", endpoint="127.0.0.1")
            task = Task(task_id=uuid4(), execution_id=uuid4(), worker_startup=uuid4(), target="rrl.test.",
                        expires_at=now() + timedelta(seconds=120), probe_type="ns_rate_limit", policy_scope=scope)
            result = run_rate_limit(task, adapter, plan)
        self.assertIsInstance(result, RateLimitResult)
        self.assertEqual((result.verdict, result.completeness), ("limiting_observed", "complete"))
        self.assertEqual(result.attempt_count, 0)
        self.assertGreater(len(result.evidence["sends"]), 10)
        self.assertEqual(result.report["classes"]["absent_a"]["verdict"], "not_observed_within_tested_range")

    def test_result_model_revalidates_embedded_evidence(self):
        from global_dns_observatory.probes.rate_limit import evaluate as run_eval
        evidence = reference_evidence()
        report = run_eval(evidence)
        base = dict(target="rrl.test.", endpoint="127.0.0.1", attempt_count=0, measurement_ids=[],
                    started_at=now(), finished_at=now())
        ok = RateLimitResult(verdict="limiting_observed", completeness="complete", reason="staircase_complete",
                             report=report.model_dump(mode="json"), evidence=evidence.model_dump(mode="json"), **base)
        self.assertEqual(ok.probe_type, "ns_rate_limit")
        denied = RateLimitResult(verdict="not_run", completeness="partial", reason="authorization_denied", **base)
        self.assertIsNone(denied.report)
        tampered = report.model_dump(mode="json")
        tampered["classes"]["absent_a"]["verdict"] = "inconclusive"
        for verdict, kwargs in (("not_run", dict(report=report.model_dump(mode="json"),
                                                 evidence=evidence.model_dump(mode="json"))),
                                ("limiting_observed", dict(report=tampered, evidence=evidence.model_dump(mode="json"))),
                                ("not_observed_within_tested_range",
                                 dict(report=report.model_dump(mode="json"), evidence=evidence.model_dump(mode="json")))):
            with self.subTest(verdict=verdict), self.assertRaises(ValueError):
                RateLimitResult(verdict=verdict, completeness="partial", reason="x", **kwargs, **base)

    def test_measure_rejects_unhealthy_baseline(self):
        with FixtureDNS(lambda query, proto: None) as server:
            plan = self.plan(port=server.udp.server_address[1])
            with self.assertRaises(MeasurementError):
                measure(plan)


if __name__ == "__main__":
    unittest.main()
