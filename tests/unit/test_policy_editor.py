import hashlib
import os
import re
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml

from apps.admin_api import policy_editor
from apps.worker.main import rate_limit_plan
from global_dns_observatory.contracts.policy import PolicyScope
from global_dns_observatory.probes.policy_config import (
    PolicyDenied, load_policy_config, parse_policy, read_policy_state, zone_qname,
)
from global_dns_observatory.storage.postgres.admin import NotFound
from global_dns_observatory.sweep.targets import PRIMARY_TARGET, SWEEP_LABEL, sweep_zone

CH = sweep_zone("ch")

ENDPOINT = "2606:4700::1111"
RELATIVE_PLAN = {"classes": {
    "apex_soa": {"qname": "@", "qtype": "SOA", "expected_rcode": 0, "rates": [4, 12]},
    "absent_a": {"qname": "_rrl-absent", "qtype": "A", "expected_rcode": 3, "rates": [4, 8]},
}, "stage_ms": 600, "timeout_ms": 200}
ABSOLUTE_PLAN = f"""
authorized:
  - {{zone: {PRIMARY_TARGET}, endpoint: 2606:4700::1111, probe_type: ns_rate_limit}}
  - {{zone: {CH}, endpoint: 2606:4700::1111, probe_type: ns_rate_limit}}
rate_limit:
  classes:
    apex_soa: {{qname: {PRIMARY_TARGET}, qtype: SOA, expected_rcode: 0, rates: [4]}}
"""


def grant(zone=PRIMARY_TARGET, probe_type="mx_lookup", endpoint=ENDPOINT, **parameters):
    return {"zone": zone, "probe_type": probe_type, "endpoint": endpoint, "parameters": parameters}


def scope(probe_type="ns_rate_limit", endpoint=ENDPOINT):
    return PolicyScope(probe_type=probe_type, endpoint=endpoint)


class PolicyConfigTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "policy.yaml"

    def test_zone_qname_binds_relative_names_only(self):
        self.assertEqual(zone_qname("@", CH), CH)
        self.assertEqual(zone_qname("_rrl-absent", CH), f"_rrl-absent.{CH}")
        self.assertEqual(zone_qname(PRIMARY_TARGET, CH), PRIMARY_TARGET)

    def test_relative_plan_serves_every_authorized_zone(self):
        doc = {"authorized": [grant(probe_type="ns_rate_limit"), grant(CH, "ns_rate_limit")],
               "rate_limit": RELATIVE_PLAN}
        self.path.write_text(yaml.safe_dump(doc))
        config = load_policy_config(self.path)
        for zone in (PRIMARY_TARGET, CH):
            config.authorize(zone, scope())
            plan = rate_limit_plan(ENDPOINT, zone, config)
            self.assertEqual(plan.zone, zone)
            self.assertEqual(plan.classes["apex_soa"].qname, zone)
            self.assertEqual(plan.classes["absent_a"].qname, "_rrl-absent." + zone)

    def test_absolute_plan_outside_zone_is_denied_not_crashed(self):
        self.path.write_text(ABSOLUTE_PLAN)
        config = load_policy_config(self.path)
        config.authorize(PRIMARY_TARGET, scope())
        with self.assertRaisesRegex(PolicyDenied, re.escape(f"does not fit {CH}")):
            config.authorize(CH, scope())
        with self.assertRaisesRegex(PolicyDenied, re.escape(f"does not fit {CH}")):
            rate_limit_plan(ENDPOINT, CH, config)

    def test_policy_state_distinguishes_why_nothing_is_authorized(self):
        self.assertEqual(read_policy_state(None).status, "not_configured")
        missing = read_policy_state(self.path)
        self.assertEqual((missing.status, missing.revision, missing.config), ("missing", None, None))
        for text, fragment in (("authorized: [", "YAML syntax error"), ("surprise: 1\n", "surprise"),
                               (f"authorized:\n  - {{zone: {PRIMARY_TARGET}, endpoint: 10.0.0.1, probe_type: mx_lookup}}\n",
                                "public unicast")):
            with self.subTest(text=text):
                self.path.write_text(text)
                state = read_policy_state(self.path)
                self.assertEqual(state.status, "invalid")
                self.assertEqual(state.revision, hashlib.sha256(text.encode()).hexdigest())
                self.assertIn(fragment, state.error or "")
                self.assertIsNone(state.config)
        self.path.write_text(yaml.safe_dump({"authorized": [grant()]}))
        loaded = read_policy_state(self.path)
        self.assertEqual(loaded.status, "loaded")
        assert loaded.config is not None
        loaded.config.authorize(PRIMARY_TARGET, scope("mx_lookup"))


class PolicyEditorTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.path = self.dir / "policy.yaml"
        env = mock.patch.dict(os.environ, {"GDO_POLICY_CONFIG": str(self.path), "GDO_ADMIN_POLICY_EDIT": "1"})
        env.start()
        self.addCleanup(env.stop)

    def state(self):
        return read_policy_state(self.path)

    def test_validate_rejects_drafts_the_worker_could_not_use_safely(self):
        cases = {
            "duplicate": {"authorized": [grant(), grant()]},
            re.escape(f"only {PRIMARY_TARGET} and {SWEEP_LABEL}.<tld>."): {"authorized": [grant("other.org.")]},
            "public unicast": {"authorized": [grant(endpoint="10.0.0.1")]},
            "inside the policy directory": {"recursion_fixture": {
                "zone": "fixture.example.", "answer_ip": "192.0.2.10", "observation_dir": "../outside"}},
            "staircase plan": {"authorized": [grant(probe_type="ns_rate_limit")]},
            "unexpected": {"authorized": [], "unexpected": True},
            "selector": {"authorized": [grant(probe_type="dkim_key")]},
        }
        for fragment, draft in cases.items():
            with self.subTest(fragment=fragment), self.assertRaisesRegex(ValueError, fragment):
                policy_editor.validate(draft, self.state())
        with self.assertRaisesRegex(ValueError, "No policy file"):
            policy_editor.validate({"authorized": []}, read_policy_state(None))

    def test_validated_draft_round_trips_through_the_loader(self):
        draft = {"authorized": [grant(), grant(CH, "dkim_key", selector="s1"),
                                grant(CH, "ns_rate_limit")],
                 "recursion_fixture": {"zone": "fixture.example.", "answer_ip": "192.0.2.10",
                                       "observation_dir": "observations"},
                 "rate_limit": RELATIVE_PLAN}
        doc, config, data = policy_editor.validate(draft, self.state())
        self.assertTrue(data.startswith(policy_editor.HEADER))
        self.assertEqual(parse_policy(data), doc)
        self.assertEqual(policy_editor.document_json(doc)["authorized"], draft["authorized"])
        self.assertEqual(config.recursion_fixture.observation_dir, self.dir / "observations")
        [budget] = policy_editor.budgets(doc, config)
        self.assertEqual((budget["zone"], budget["endpoint"], budget["max_sends"]), (CH, ENDPOINT, 58))

    def test_save_is_atomic_revision_checked_and_versioned(self):
        original = f"# operator comment\nauthorized:\n  - {{zone: {PRIMARY_TARGET}, endpoint: 2606:4700::1111, probe_type: mx_lookup}}\n".encode()
        self.path.write_bytes(original)
        self.path.chmod(0o640)
        before = self.state()
        doc, _, data = policy_editor.validate({"authorized": [grant(), grant(CH)]}, before)
        changes = policy_editor.diff(before.document, doc)
        self.assertEqual(changes["added"], [grant(CH)])
        self.assertEqual(changes["removed"], [])
        result = policy_editor.save(self.path, before.revision, data, policy_editor.summary(changes))
        self.assertEqual(self.path.read_bytes(), data)
        self.assertEqual(result["revision"], hashlib.sha256(data).hexdigest())
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o640)
        self.assertEqual(sorted(p.name for p in self.dir.iterdir()), [".history", "policy.yaml"])

        saved, captured = policy_editor.list_history(self.path)
        self.assertEqual((saved["id"], saved["kind"], saved["sha256"]), (result["version"], "saved", result["revision"]))
        self.assertEqual(saved["summary"], "1 authorization(s) added, 0 removed")
        self.assertEqual((captured["kind"], captured["sha256"]), ("captured", before.revision))
        self.assertEqual((self.dir / ".history" / f"{captured['id']}.yaml").read_bytes(), original)
        self.assertEqual(policy_editor.load_version(self.path, captured["id"])["document"]["authorized"], [grant()])

        with self.assertRaises(policy_editor.PolicyConflict):
            policy_editor.save(self.path, before.revision, original, "stale")
        with self.assertRaisesRegex(ValueError, "No changes"):
            policy_editor.save(self.path, result["revision"], data, "again")
        self.assertEqual(len(policy_editor.list_history(self.path)), 2)
        for version in ("../policy", "20260101T000000000000Z-000000000000"):
            with self.subTest(version=version), self.assertRaises(NotFound):
                policy_editor.load_version(self.path, version)

    def test_saving_a_missing_policy_creates_it(self):
        state = self.state()
        self.assertEqual(state.status, "missing")
        _, _, data = policy_editor.validate({"authorized": [grant()]}, state)
        policy_editor.save(self.path, None, data, "created")
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o644)
        self.assertEqual(self.state().status, "loaded")
        self.assertEqual([v["kind"] for v in policy_editor.list_history(self.path)], ["saved"])

    def test_prune_keeps_only_recent_versions(self):
        history = self.dir / ".history"
        history.mkdir()
        names = [f"2026010{i}T000000000000Z-{i:012x}.yaml" for i in range(1, 6)]
        for name in [*names, "audit.jsonl", "notes.yaml"]:
            (history / name).write_text("authorized: []\n")
        with mock.patch.object(policy_editor, "KEEP_VERSIONS", 3):
            policy_editor._prune(history)
        self.assertEqual(sorted(p.name for p in history.iterdir()), sorted([*names[2:], "audit.jsonl", "notes.yaml"]))

    def test_protocol_grants_are_refused_when_new_and_ignored_when_legacy(self):
        with self.assertRaisesRegex(ValueError, "zone_transfer is a DNS protocol check and needs no authorization"):
            policy_editor.validate({"authorized": [grant(probe_type="zone_transfer")]}, self.state())
        legacy = grant(probe_type="resolver_behavior")
        self.path.write_text(yaml.safe_dump({"authorized": [grant(), legacy]}))
        doc, config, _ = policy_editor.validate({"authorized": [grant(), legacy, grant(CH)]}, self.state())
        self.assertEqual(len(doc.authorized), 3)
        self.assertEqual({kind for _, kind, _, _ in config.authorized}, {"mx_lookup"})
        view = policy_editor.overview()
        self.assertEqual(view["protocol_probe_types"], ["zone_transfer", "resolver_behavior"])
        self.assertNotIn("zone_transfer", view["probe_types"])
        self.assertNotIn("resolver_behavior", view["probe_types"])
        self.assertIn("Not needed", view["issues"][1])

    def test_overview_reports_denials_and_editability(self):
        self.path.write_text(yaml.safe_dump({"authorized": [grant(), grant(probe_type="ns_rate_limit")]}))
        view = policy_editor.overview()
        self.assertEqual((view["status"], view["editable"]), ("loaded", True))
        self.assertIsNone(view["issues"][0])
        self.assertIn("staircase plan", view["issues"][1])
        self.assertIn("ns_rate_limit", view["active_probe_types"])
        with mock.patch.dict(os.environ, {"GDO_ADMIN_POLICY_EDIT": ""}):
            self.assertFalse(policy_editor.overview()["editable"])
        with mock.patch.dict(os.environ, {"GDO_POLICY_CONFIG": ""}):
            self.assertEqual(policy_editor.overview()["status"], "not_configured")
            self.assertFalse(policy_editor.editing_enabled())


if __name__ == "__main__":
    unittest.main()
