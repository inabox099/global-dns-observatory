import unittest

from global_dns_observatory.contracts.recurrence import can_recur, catalog, interval_minutes
from global_dns_observatory.probes.registry import PROBE_TYPES


class RecurrenceContractTests(unittest.TestCase):
    def test_catalog_matches_registry_without_enabling_manual_tests(self):
        self.assertEqual({row["probe_type"] for row in catalog()}, set(PROBE_TYPES))
        self.assertEqual({row["probe_type"] for row in catalog() if not row["recurring"]}, {"ns_rate_limit"})
        self.assertFalse(can_recur("future_probe"))

    def test_protocol_checks_recur_without_authorization(self):
        rows = {row["probe_type"]: row for row in catalog()}
        self.assertEqual({p for p, row in rows.items() if row["protocol"]}, {"zone_transfer", "resolver_behavior"})
        for probe in ("zone_transfer", "resolver_behavior"):
            self.assertTrue(can_recur(probe))
            self.assertTrue(rows[probe]["requires_endpoint"])
        self.assertFalse(rows["ns_rate_limit"]["protocol"])

    def test_interval_boundaries(self):
        for value in (1, 60, 525_600):
            self.assertEqual(interval_minutes(value), value)
        for invalid in (False, True, 0, "15", 1.5, 525_601):
            with self.subTest(value=invalid), self.assertRaises(ValueError):
                interval_minutes(invalid)
