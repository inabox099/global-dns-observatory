import unittest
from datetime import datetime
from uuid import uuid4
from unittest.mock import patch
from psycopg.conninfo import conninfo_to_dict

from pydantic import ValidationError
import dns.exception

from global_dns_observatory.contracts.models import (
    Attempt, Event, Inventory, Record, Task, TraceResult, canonical, now, resolved_scope,
)
from global_dns_observatory.settings import Settings, rabbitmq_url


class ContractTests(unittest.TestCase):
    def test_inventory_normalizes_and_rejects_expansion(self):
        inventory = Inventory.model_validate({"version": 1, "source": "fixture", "entries": [
            {"zone": "EXAMPLE.com", "expected_ns": ["NS.EXAMPLE."]},
        ]})
        self.assertEqual(inventory.entries[0].zone, "example.com.")
        self.assertEqual(inventory.entries[0].expected_ns, ["ns.example."])
        for invalid in (
            {"zone": "example.com.", "tags": "not-a-list"},
            {"zone": "example.com.", "discovery": {"follow_references": True}},
            {"zone": "example.com.", "unknown": True},
        ):
            with self.assertRaises(ValidationError):
                Inventory.model_validate({"version": 1, "source": "fixture", "entries": [invalid]})

    def test_invalid_names_and_naive_time_rejected(self):
        for name in ("", " example.com", "bad name.", "a" * 64 + ".com"):
            with self.assertRaises((ValueError, dns.exception.DNSException)) as caught:
                canonical(name)
            self.assertIsNotNone(caught.exception)
        with self.assertRaises(ValidationError):
            Task(task_id=uuid4(), execution_id=uuid4(), worker_startup=uuid4(),
                 target="example.com.", expires_at=datetime(2030, 1, 1))

    def test_envelope_requires_exact_matching_body(self):
        with self.assertRaises(ValidationError):
            Event(task_id=uuid4(), execution_id=uuid4(), target="example.com.", kind="result", event_at=now())

    def test_passwords_are_encoded_not_interpolated_into_dsns(self):
        with patch.dict("os.environ", {"POSTGRES_PASSWORD": "a@b:' \\",
                                     "RABBITMQ_DEFAULT_PASS": "p@ss:/%",
                                     "CLICKHOUSE_PASSWORD": "fixture"}, clear=True):
            settings = Settings.load()
            self.assertEqual(conninfo_to_dict(settings.postgres_dsn)["password"], "a@b:' \\")
            self.assertIn("p%40ss%3A%2F%25", rabbitmq_url())

    def test_resolved_scope_and_trace_outcomes(self):
        record = Record(measurement_id=uuid4(), zone="Provider.", owner="NS.provider.", rrtype="A", value="9.9.9.2",
                        role="resolved", ttl=60, endpoint="9.9.9.2", observed_at=now())
        self.assertEqual(record.scope(), '["resolved","ns.provider.","provider.","9.9.9.2"]')
        self.assertEqual(record.scope(), resolved_scope("ns.provider.", "provider.", "9.9.9.2"))
        stamp = now()
        result = TraceResult(target="fixture.", completeness="complete", reason="answer", records=[], attempt_count=0,
                             scope_complete=[], started_at=stamp, finished_at=stamp,
                             address_outcomes={"NS.Example.": "failed:no_valid_referral:rcode=5"}, ip_versions=["v4"])
        self.assertEqual(result.address_outcomes, {"ns.example.": "failed:no_valid_referral:rcode=5"})
        for invalid in ({"address_outcomes": {"ns.example.": "maybe"}}, {"ip_versions": []}, {"ip_versions": ["v5"]}):
            with self.assertRaises(ValidationError):
                TraceResult.model_validate({**result.model_dump(), **invalid})
        with self.assertRaises(ValidationError):
            Attempt(branch="main", qname="fixture.", qtype="NS", endpoint="9.9.9.9", port=53, transport="udp",
                    started_at=stamp, finished_at=stamp, duration_ms=0, outcome="response", request_wire="",
                    nsid="ABC")
