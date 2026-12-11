import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from apps.cli.main import main
from global_dns_observatory.contracts.rate_limit import ExperimentEvidence
from global_dns_observatory.probes.rate_limit.fixture import reference_evidence
from tests.fixtures.dns.server import FixtureDNS
from tests.unit.test_rate_limit_collector import rrl_responder


class RateLimitCLITests(unittest.TestCase):
    def analyze(self, *args, block_sockets: bool = True):
        stdout, stderr = io.StringIO(), io.StringIO()
        socket_patch = patch("socket.socket", side_effect=AssertionError("Unexpected socket"))
        with redirect_stdout(stdout), redirect_stderr(stderr), \
             patch("apps.cli.main.Settings.load", side_effect=AssertionError("Unexpected runtime settings")):
            if block_sockets:
                socket_patch.start()
            try:
                code = main(list(args))
            except SystemExit as exc:
                code = exc.code
            finally:
                if block_sockets:
                    socket_patch.stop()
        return code, stdout.getvalue(), stderr.getvalue()

    def test_demo_prints_both_classes_without_runtime_settings(self):
        code, stdout, stderr = self.analyze("probe", "rate-limit", "analyze", "--demo")
        self.assertEqual((code, stderr), (0, ""))
        result = json.loads(stdout)
        self.assertEqual(result["source"], "synthetic")
        self.assertEqual(set(result["classes"]), {"apex_soa", "absent_a"})

    def test_replay_preserves_configured_and_observed_window_distinction(self):
        data = reference_evidence().model_dump(mode="json")
        data["source"] = "lab_replay"
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "fixture.json"
            path.write_text(json.dumps(data))
            code, stdout, _ = self.analyze("probe", "rate-limit", "analyze", "--evidence", str(path))
        self.assertEqual(code, 0)
        result = json.loads(stdout)
        self.assertEqual(result["source"], "lab_replay")
        self.assertEqual(result["configured"]["window_ms"], 3000)
        intervals = result["classes"]["apex_soa"]["recovery"]
        self.assertEqual([(i["last_unhealthy_ms"], i["first_healthy_ms"]) for i in intervals], [(1000, 2000)] * 2)

    def test_measure_requires_authorization_and_valid_plan(self):
        base = ("probe", "rate-limit", "measure", "--endpoint", "127.0.0.1", "--zone", "rrl.test.")
        for args in (base, (*base, "--authorized", "--soa-rates", "1000"), (*base, "--authorized", "--nx-rates", "8,4")):
            with self.subTest(args=args):
                code, stdout, _ = self.analyze(*args)
                self.assertEqual((code, stdout), (2, ""))

    def test_measure_runs_bounded_sweep_and_writes_evidence(self):
        with FixtureDNS(rrl_responder(soa_limit=1000, nx_limit=1000)) as server, \
             tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "evidence.json"
            code, stdout, stderr = self.analyze(
                "probe", "rate-limit", "measure", "--endpoint", "127.0.0.1", "--port",
                str(server.udp.server_address[1]), "--zone", "rrl.test.", "--authorized",
                "--soa-rates", "5", "--nx-rates", "3", "--stage-ms", "1000", "--timeout-ms", "250",
                "--out", str(out), block_sockets=False)
            self.assertEqual((code, stderr), (0, ""))
            report = json.loads(stdout)
            self.assertEqual(report["source"], "live")
            self.assertEqual({k: v["verdict"] for k, v in report["classes"].items()},
                             {"apex_soa": "not_observed_within_tested_range",
                              "absent_a": "not_observed_within_tested_range"})
            self.assertEqual(ExperimentEvidence.model_validate_json(out.read_text()).source, "live")

    def test_invalid_input_cannot_trigger_network(self):
        prefix = ("probe", "rate-limit", "analyze")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.json"
            pipe = Path(tmp) / "pipe"
            os.mkfifo(pipe)
            for payload, message in ((b"{", "Invalid rate-limit evidence"), (b" " * (4 * 1024 * 1024 + 1), "exceeds")):
                path.write_bytes(payload)
                code, stdout, stderr = self.analyze(*prefix, "--evidence", str(path))
                self.assertEqual((code, stdout), (2, ""))
                self.assertIn(message, stderr)
            for args in ((*prefix, "--evidence", "https://example.test/data"), (*prefix, "--evidence", str(pipe)),
                         (*prefix, "--demo", "--endpoint", "192.0.2.1")):
                with self.subTest(args=args):
                    code, stdout, _ = self.analyze(*args)
                    self.assertEqual((code, stdout), (2, ""))
