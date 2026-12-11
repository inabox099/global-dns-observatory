import json
import unittest
from pathlib import Path

from apps.explorer_api.health import health_score, zone_facts, zone_health

FIXTURES = Path(__file__).parent / "fixtures" / "health"


class ZoneHealthParityTests(unittest.TestCase):
    def test_matches_recorded_ui_results(self):
        files = sorted((FIXTURES / "in").glob("*.json"))
        self.assertGreater(len(files), 10)
        for path in files:
            with self.subTest(fixture=path.name):
                want = json.loads((FIXTURES / "out" / path.name).read_text())
                got = json.loads(json.dumps(zone_health(json.loads(path.read_text()))))
                self.assertEqual(got, want)

    def test_facts_are_extracted_from_fixture(self):
        for path in sorted((FIXTURES / "in").glob("*.json")):
            facts = zone_facts(json.loads(path.read_text()))
            self.assertIsInstance(facts["ns_count"], int)
            self.assertGreaterEqual(facts["ns_count"], len(facts["child_ns"]))


class HealthScoreTests(unittest.TestCase):
    def checks(self, **counts):
        return [{"status": s} for s, n in counts.items() for _ in range(n)]

    def test_grades(self):
        self.assertEqual(health_score(self.checks(**{"pass": 10}))["grade"], "Healthy")
        self.assertEqual(health_score(self.checks(**{"pass": 9, "warning": 2}))["score"], 91)
        one_fail = health_score(self.checks(**{"pass": 20, "fail": 1}))
        self.assertEqual((one_fail["score"], one_fail["grade"]), (87, "Minor issues"))
        self.assertEqual(health_score(self.checks(**{"pass": 3, "fail": 1}))["grade"], "Degraded")
        self.assertEqual(health_score(self.checks(**{"pass": 1, "fail": 1}))["grade"], "Unhealthy")
        self.assertIsNone(health_score(self.checks(inconclusive=2))["score"])

    def test_bogus_dnssec_caps_score(self):
        result = health_score(self.checks(**{"pass": 30}), critical=True)
        self.assertEqual((result["score"], result["grade"]), (40, "Unhealthy"))


if __name__ == "__main__":
    unittest.main()
