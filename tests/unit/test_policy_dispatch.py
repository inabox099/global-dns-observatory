import io
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

from apps.cli.main import main
from apps.worker.main import execute_grant, execute_probe
from global_dns_observatory.contracts.models import Task, now
from global_dns_observatory.contracts.policy import PolicyScope
from global_dns_observatory.probes.dns_trace.adapter import Adapter
from global_dns_observatory.probes.policy_config import PolicyDenied, load_policy_config
from apps.worker.main import rate_limit_plan
from global_dns_observatory.probes.rate_limit.collector import RateClassPlan
from global_dns_observatory.sweep.targets import PRIMARY_TARGET


AUTHORIZATION = f"""
authorized:
  - {{zone: {PRIMARY_TARGET}, endpoint: 2606:4700:0:0:0:0:0:1111, probe_type: mx_lookup}}
  - {{zone: {PRIMARY_TARGET}, endpoint: 2606:4700::1111, probe_type: resolver_behavior}}
  - {{zone: {PRIMARY_TARGET}, endpoint: 2606:4700::1111, probe_type: ns_rate_limit}}
rate_limit:
  classes:
    apex_soa: {{qname: {PRIMARY_TARGET}, qtype: SOA, expected_rcode: 0, rates: [4, 12]}}
    absent_a: {{qname: _rrl-absent.{PRIMARY_TARGET}, qtype: A, expected_rcode: 3, rates: [4]}}
  stage_ms: 600
  timeout_ms: 200
"""

NO_PLAN = f"""
authorized:
  - {{zone: {PRIMARY_TARGET}, endpoint: 2606:4700:0:0:0:0:0:1111, probe_type: mx_lookup}}
  - {{zone: {PRIMARY_TARGET}, endpoint: 2606:4700::1111, probe_type: ns_rate_limit}}
"""


def grant(probe_type="ns_rate_limit", endpoint="2606:4700::1111"):
    scope = PolicyScope(probe_type=probe_type, endpoint=endpoint) if probe_type != "dns_trace" else None
    return Task(task_id=uuid4(), execution_id=uuid4(), worker_startup=uuid4(), target=PRIMARY_TARGET,
                expires_at=now() + timedelta(seconds=5), probe_type=probe_type, policy_scope=scope)


class PolicyDispatchTests(unittest.TestCase):
    def test_policy_requires_explicit_endpoint_and_allowlist(self):
        with patch.dict("os.environ", {"GDO_POLICY_CONFIG": ""}), patch("apps.cli.main.Settings.load") as settings, \
             patch("apps.cli.main.db.submit", side_effect=AssertionError("Unexpected run submission")), \
             redirect_stderr(io.StringIO()) as stderr:
            settings.return_value.target = PRIMARY_TARGET
            base = ["probe", "run", PRIMARY_TARGET, "--type", "ns_rate_limit"]
            self.assertEqual(main(base), 2)
            self.assertIn("--endpoint", stderr.getvalue())
            self.assertEqual(main([*base, "--endpoint", "1.1.1.1"]), 2)
            self.assertIn("not authorized", stderr.getvalue())

    def test_cli_protocol_checks_use_published_nameservers_only(self):
        published = [{"endpoint": "2606:4700::1111", "hosts": [f"ns1.{PRIMARY_TARGET}"]}]
        with patch.dict("os.environ", {"GDO_POLICY_CONFIG": ""}), patch("apps.cli.main.Settings.load") as settings, \
             patch("apps.cli.main.db.connect"), \
             patch("apps.cli.main.db.published_endpoints", return_value=published), \
             patch("apps.cli.main.db.submit", return_value=uuid4()) as submit, \
             redirect_stderr(io.StringIO()) as stderr, redirect_stdout(io.StringIO()):
            settings.return_value.target = PRIMARY_TARGET
            base = ["probe", "run", PRIMARY_TARGET, "--type", "zone_transfer"]
            self.assertEqual(main([*base, "--endpoint", "1.1.1.1"]), 2)
            self.assertIn("not a published nameserver address", stderr.getvalue())
            self.assertIn("2606:4700::1111", stderr.getvalue())
            submit.assert_not_called()
            self.assertEqual(main([*base, "--endpoint", "2606:4700:0::1111"]), 0)
        self.assertEqual(submit.call_args.kwargs["policy_scope"],
                         PolicyScope(probe_type="zone_transfer", endpoint="2606:4700::1111"))

    def test_worker_rechecks_revoked_authorization(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "policy.yaml"
            path.write_text(AUTHORIZATION)
            task = grant()
            load_policy_config(path).authorize(task.target, task.policy_scope)
            path.write_text("authorized: []\n")
            with patch("socket.socket", side_effect=AssertionError("Unexpected socket")):
                with self.assertRaises(PolicyDenied):
                    execute_grant(task, Adapter(time.monotonic() + 1), [], load_policy_config(path))

    def test_authorization_never_comes_from_inventory(self):
        task = grant(endpoint="1.0.0.1")
        with self.assertRaises(PolicyDenied):
            execute_probe(task, Adapter(time.monotonic() + 1), [], load_policy_config(None))

    def test_policy_never_authorizes_protocol_checks(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "policy.yaml"
            path.write_text(AUTHORIZATION)
            config = load_policy_config(path)
            self.assertEqual({kind for _, kind, _, _ in config.authorized}, {"mx_lookup", "ns_rate_limit"})
            for probe in ("zone_transfer", "resolver_behavior"):
                with self.subTest(probe=probe), self.assertRaisesRegex(PolicyDenied, "Not needed"):
                    config.authorize(PRIMARY_TARGET, grant(probe).policy_scope)

    def test_protocol_checks_run_without_policy_or_fixture(self):
        adapter = Adapter(time.monotonic() + 1)
        with patch("apps.worker.main.run_transfer", return_value="transfer") as transfer, \
             patch("apps.worker.main.run_resolver_behavior", return_value="recursion") as recursion:
            transfer_task, recursion_task = grant("zone_transfer"), grant("resolver_behavior")
            self.assertEqual(execute_grant(transfer_task, adapter, [], None), "transfer")
            self.assertEqual(execute_probe(recursion_task, adapter, [], load_policy_config(None)), "recursion")
        transfer.assert_called_once_with(transfer_task, adapter)
        recursion.assert_called_once_with(recursion_task, adapter, None)

    def test_protocol_checks_still_reject_non_public_endpoints(self):
        for probe in ("zone_transfer", "resolver_behavior"):
            for endpoint in ("127.0.0.1", "192.0.2.1", "::ffff:1.1.1.1"):
                with self.subTest(probe=probe, endpoint=endpoint), \
                     patch("socket.socket", side_effect=AssertionError("Unexpected socket")), \
                     self.assertRaises(PolicyDenied):
                    execute_probe(grant(probe, endpoint), Adapter(time.monotonic() + 1), [], load_policy_config(None))

    def test_missing_plan_blocks_rate_limit_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "policy.yaml"
            path.write_text(NO_PLAN)
            config = load_policy_config(path)
            config.authorize(PRIMARY_TARGET, grant("mx_lookup").policy_scope)
            with self.assertRaisesRegex(PolicyDenied, "plan"):
                config.authorize(PRIMARY_TARGET, grant("ns_rate_limit").policy_scope)

    def test_rate_limit_plan_comes_from_config_not_task(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "policy.yaml"
            path.write_text(AUTHORIZATION)
            config = load_policy_config(path)
            task = grant("ns_rate_limit")
            config.authorize(task.target, task.policy_scope)
            plan = rate_limit_plan(task.policy_scope.endpoint, task.target, config)
            self.assertEqual(plan.endpoint, "2606:4700::1111")
            self.assertEqual(plan.zone, PRIMARY_TARGET)
            self.assertEqual(plan.classes, {
                "apex_soa": RateClassPlan(PRIMARY_TARGET, "SOA", 0, (4, 12)),
                "absent_a": RateClassPlan(f"_rrl-absent.{PRIMARY_TARGET}", "A", 3, (4,)),
            })

    def test_default_trace_dispatch_unchanged(self):
        result = execute_grant(grant("dns_trace"), Adapter(time.monotonic() - 1), [], None)
        self.assertEqual(result.target, PRIMARY_TARGET)
        self.assertEqual(result.attempt_count, 0)
        self.assertFalse(hasattr(result, "verdict"))

    def test_invalid_destinations_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "policy.yaml"
            for endpoint in ("224.0.0.1", "127.0.0.1", "192.0.2.1"):
                with self.subTest(endpoint=endpoint):
                    path.write_text(AUTHORIZATION.replace("2606:4700:0:0:0:0:0:1111", endpoint))
                    with self.assertRaises(PolicyDenied):
                        load_policy_config(path)
