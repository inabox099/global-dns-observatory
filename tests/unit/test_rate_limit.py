import unittest

from global_dns_observatory.contracts.rate_limit import ExperimentEvidence
from global_dns_observatory.probes.rate_limit import evaluate
from global_dns_observatory.probes.rate_limit.fixture import reference_evidence


class RateLimitTests(unittest.TestCase):
    def data(self):
        return reference_evidence().model_dump(mode="json")

    def soa(self, data=None):
        artifact = reference_evidence() if data is None else ExperimentEvidence.model_validate(data)
        return evaluate(artifact).classes["apex_soa"]

    def test_independent_onset_ranges(self):
        results = evaluate(reference_evidence()).classes
        self.assertEqual({key: (row.verdict, row.last_clean_qps, row.first_limiting_qps) for key, row in results.items()},
                         {"apex_soa": ("limiting_observed", 4, 12), "absent_a": ("limiting_observed", 12, 20)})

    def test_send_shortfall_or_degraded_control_is_inconclusive(self):
        for phase in ("stage", "control", "baseline"):
            with self.subTest(phase=phase):
                data = self.data()
                window = next(w for w in data["windows"] if w["phase"] == phase)
                window["offered"] += 1
                row = self.soa(data)
                self.assertEqual((row.verdict, row.last_clean_qps, row.first_limiting_qps), ("inconclusive", None, None))

    def test_client_verified_slips_confirm_limiting_without_counters(self):
        data = self.data()
        for window in data["windows"]:
            window["counter_after"] = None
        result = self.soa(data)
        stage = next(s for s in result.stages if s.window.stage == 2)
        self.assertEqual((result.verdict, stage.window.truncated, stage.window.unanswered), ("limiting_observed", 2, 6))
        self.assertIsNone(stage.window.confirmed_dropped)
        self.assertIsNone(stage.slip_fraction)

    def test_timeouts_alone_do_not_confirm_limiting(self):
        data = self.data()
        for window in data["windows"]:
            window["counter_after"] = None
        for send in data["sends"]:
            if send["outcome"] == "truncated":
                send.update(outcome="unanswered", reply_ms=None, rcode=None, authoritative=None, case_match=False)
        result = self.soa(data)
        stage = next(s for s in result.stages if s.window.stage == 2)
        self.assertEqual((result.verdict, stage.window.unanswered), ("inconclusive", 8))
        self.assertIsNone(stage.window.confirmed_dropped)

    def test_attributed_counts_produce_slip_fraction(self):
        stages = self.soa().stages
        self.assertEqual([s.slip_fraction for s in stages if s.window.stage == 2], [.25, .25])
        self.assertEqual([s.slip_fraction for s in stages if s.window.stage == 1], [None, None])

    def test_nonrecovering_run_is_open_ended(self):
        data = self.data()
        for window in data["windows"]:
            if window["phase"] == "recovery" and window["query_class"] == "apex_soa":
                for send in data["sends"]:
                    if send["window_id"] == window["window_id"]:
                        send.update(outcome="unanswered", reply_ms=None)
        recovery = self.soa(data).recovery
        self.assertEqual([(r.last_unhealthy_ms, r.first_healthy_ms) for r in recovery], [(2000, None), (2000, None)])

    def test_no_signal_with_healthy_repeats_is_scoped(self):
        data = self.data()
        keep = [w for w in data["windows"] if w["stage"] != 2 or w["query_class"] != "apex_soa"]
        data["windows"] = keep
        data["sends"] = [s for s in data["sends"] if s["window_id"] in {w["window_id"] for w in keep}]
        result = self.soa(data)
        self.assertEqual(result.verdict, "not_observed_within_tested_range")
        self.assertEqual(result.tested_qps, (4, 4))

    def test_control_from_after_recovery_cannot_validate_stage(self):
        data = self.data()
        control = next(w for w in data["windows"] if w["phase"] == "control" and w["repetition"] == 1 and w["stage"] == 2)
        for field in ("start_ms", "end_ms"):
            control[field] += 20_000
        for send in data["sends"]:
            if send["window_id"] == control["window_id"]:
                for field in ("sent_ms", "cutoff_ms", "reply_ms"):
                    send[field] += 20_000
        self.assertEqual(self.soa(data).verdict, "inconclusive")

    def test_unrelated_loss_does_not_bracket_an_onset(self):
        data = self.data()
        stage = next(w for w in data["windows"] if w["phase"] == "stage" and w["stage"] == 2)
        stage["counter_after"]["dropped"] -= 1
        self.assertEqual(self.soa(data).verdict, "inconclusive")
