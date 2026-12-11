import hashlib
import json
import unittest
from uuid import uuid4

from pydantic import ValidationError

from global_dns_observatory.contracts.models import AXFRSummary, Attempt, Event, RecursionResult, Task, TransferResult, now
from global_dns_observatory.storage.postgres.database import validate_policy_result


class PolicyContractTests(unittest.TestCase):
    def test_legacy_trace_digest_unchanged(self):
        data = {
            "schema_version": 1, "event_id": str(uuid4()), "task_id": str(uuid4()),
            "execution_id": str(uuid4()), "target": "example.",
            "site_id": "00000000-0000-0000-0000-000000000002", "region": "local",
            "event_at": "2026-01-01T00:00:00Z", "kind": "attempt", "result": None, "manifest": None,
            "attempt": {
                "measurement_id": str(uuid4()), "parent_measurement_id": None,
                "branch": "main", "qname": "example.", "qtype": "SOA", "endpoint": "192.0.2.1",
                "port": 53, "transport": "udp", "started_at": "2026-01-01T00:00:00Z",
                "finished_at": "2026-01-01T00:00:00Z", "duration_ms": 1.0, "outcome": "response",
                "rcode": 0, "flags": 1024, "error": None, "request_wire": "", "response_wire": None, "nsid": None,
            },
        }
        wire = json.dumps(data, sort_keys=True, separators=(",", ":")).encode()
        event = Event.model_validate_json(wire)
        self.assertEqual(event.encoded(), wire)
        self.assertEqual(event.digest(), hashlib.sha256(wire).hexdigest())

    def test_policy_scope_must_match_result(self):
        task = Task.model_validate(dict(task_id=uuid4(), execution_id=uuid4(), worker_startup=uuid4(),
                                        expires_at=now(), target="example.", probe_type="zone_transfer",
                                        policy_scope={"probe_type": "zone_transfer", "endpoint": "2606:4700:0:0:0:0:0:1111"}))
        stamp = now()
        event = Event.model_validate(dict(schema_version=2, task_id=task.task_id, execution_id=task.execution_id,
                                          target=task.target, policy_scope=task.policy_scope, kind="result", result={
            "probe_type": "zone_transfer", "endpoint": "2606:4700::1111", "verdict": "refused",
            "target": "example.", "completeness": "complete", "reason": "refused", "attempt_count": 1,
            "measurement_ids": [uuid4()], "started_at": stamp, "finished_at": stamp,
            "bytes_received": 33, "messages_received": 1, "records_received": 0, "transfer_started": False,
        }))
        self.assertEqual(event.policy_scope.endpoint, "2606:4700::1111")
        for change in ({"endpoint": "1.1.1.1"}, {"probe_type": "resolver_behavior"}):
            body = json.loads(event.encoded())
            body["policy_scope"].update(change)
            with self.assertRaises(ValidationError):
                Event.model_validate(body)

    def test_manifest_cannot_verify_a_conclusive_policy_verdict_without_evidence(self):
        stamp = now()
        base = dict(target="example.", endpoint="1.1.1.1", completeness="complete", reason="test",
                    attempt_count=0, measurement_ids=[], started_at=stamp, finished_at=stamp)
        transfer = TransferResult(**base, verdict="transfer_allowed", bytes_received=0, messages_received=0,
                                  records_received=0, transfer_started=False)
        recursion = RecursionResult(**base, verdict="recursion_observed", qname=None, recursion_available=None)
        for result in (transfer, recursion):
            with self.subTest(result=result.probe_type), self.assertRaises(ValueError):
                validate_policy_result(result, {})

    def test_manifest_rejects_claimed_allowed_transfer_with_refused_attempt(self):
        stamp = now()
        summary = AXFRSummary(bytes_received=30, messages_received=1, records_received=0)
        attempt = Attempt(branch="zone_transfer", qname="example.", qtype="AXFR", endpoint="1.1.1.1", port=53,
                          transport="tcp", started_at=stamp, finished_at=stamp, duration_ms=0, outcome="response",
                          rcode=5, request_wire="", axfr_summary=summary)
        result = TransferResult(target="example.", endpoint="1.1.1.1", completeness="complete",
                                reason="unexpected", verdict="transfer_allowed", attempt_count=1,
                                measurement_ids=[attempt.measurement_id], started_at=stamp, finished_at=stamp,
                                transfer_started=True, serial=42, **summary.model_dump())
        with self.assertRaises(ValueError):
            validate_policy_result(result, {attempt.measurement_id: attempt})
