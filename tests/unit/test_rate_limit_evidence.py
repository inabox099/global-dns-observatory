import unittest

from pydantic import ValidationError

from global_dns_observatory.contracts.rate_limit import ExperimentEvidence, summarize
from global_dns_observatory.probes.rate_limit.fixture import reference_evidence


class EvidenceTests(unittest.TestCase):
    def data(self):
        return reference_evidence().model_dump(mode="json")

    def test_late_reply_stays_with_origin_window(self):
        data = self.data()
        first = data["windows"][0]
        send = next(s for s in data["sends"] if s["window_id"] == first["window_id"])
        send.update(reply_ms=first["end_ms"] + 2, cutoff_ms=first["end_ms"] + 5)
        summary = summarize(ExperimentEvidence.model_validate(data))[0]
        self.assertEqual((summary.full, summary.unanswered), (1, 0))
        send["reply_ms"] = first["end_ms"] + 6
        summary = summarize(ExperimentEvidence.model_validate(data))[0]
        self.assertEqual((summary.full, summary.unanswered), (0, 1))

    def test_duplicate_and_unknown_ids_rejected(self):
        data = self.data()
        data["sends"].append(data["sends"][0])
        with self.assertRaises(ValidationError):
            ExperimentEvidence.model_validate(data)
        data["sends"].pop()
        data["sends"][0]["window_id"] = "missing"
        with self.assertRaises(ValidationError):
            ExperimentEvidence.model_validate(data)

    def test_unattributed_counters_unavailable(self):
        for change in ({"query_class": "absent_a"}, {"generation": "reset"}, {"dropped": 0}, None):
            with self.subTest(change=change):
                data = self.data()
                window = next(w for w in data["windows"] if w["query_class"] == "apex_soa" and w["phase"] == "stage" and w["stage"] == 2)
                if change is None:
                    window["counter_after"] = None
                else:
                    window["counter_after"].update(change)
                row = next(s for s in summarize(ExperimentEvidence.model_validate(data)) if s.window_id == window["window_id"])
                self.assertIsNone(row.confirmed_dropped)
                self.assertIsNone(row.confirmed_slipped)

    def test_reference_evidence_is_deterministic_and_separates_classes(self):
        artifact = reference_evidence()
        self.assertEqual(artifact, reference_evidence())
        rows = [s for s in summarize(artifact) if s.phase == "stage" and s.stage == 2 and s.repetition == 1]
        self.assertEqual({s.query_class: s.confirmed_dropped for s in rows}, {"apex_soa": 6, "absent_a": 0})
