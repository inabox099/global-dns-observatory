import socketserver
import struct
import threading
import time
import unittest
from datetime import timedelta
from unittest.mock import patch
from uuid import uuid4

import dns.flags
import dns.message
import dns.rcode
import dns.rrset

from global_dns_observatory.contracts.models import Event, Task, now
from global_dns_observatory.contracts.policy import PolicyScope
from global_dns_observatory.probes.dns_trace.adapter import Adapter
from global_dns_observatory.probes.zone_transfer import run_transfer


ZONE = "test-zone.example."
SOA = "ns.test-zone.example. hostmaster.test-zone.example. 7 3 3 3 3"


def frame(message):
    body = message.to_wire()
    return struct.pack("!H", len(body)) + body


class ZoneTransferTests(unittest.TestCase):
    def run_fixture(self, mode):
        requests = []

        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                with self.request.makefile("rb") as source:
                    size = struct.unpack("!H", source.read(2))[0]
                    query = dns.message.from_wire(source.read(size))
                requests.append(query)
                first = dns.message.make_response(query)
                if mode in {"REFUSED", "NOTAUTH"}:
                    first.set_rcode(dns.rcode.from_text(mode))
                    self.request.sendall(frame(first))
                    return
                first.flags |= dns.flags.AA
                first.answer.append(dns.rrset.from_text(ZONE, 60, "IN", "SOA", SOA))
                first.answer.append(dns.rrset.from_text("private." + ZONE, 60, "IN", "TXT", '"private-payload"'))
                second = dns.message.make_response(query)
                second.flags |= dns.flags.AA
                second.question.clear()
                if mode == "wrong_id":
                    second.id ^= 1
                second.answer.append(dns.rrset.from_text(
                    ZONE, 60, "IN", "SOA", SOA.replace(" 7 ", " 8 ") if mode == "wrong_soa" else SOA))
                self.request.sendall(frame(first))
                if mode == "slow":
                    try:
                        for b in frame(second):
                            self.request.sendall(bytes([b]))
                            time.sleep(.025)
                    except OSError:
                        pass
                elif mode == "malformed":
                    self.request.sendall(b"\x00\x01\xff")
                elif mode != "partial":
                    self.request.sendall(frame(second))

        with socketserver.TCPServer(("127.0.0.1", 0), Handler) as server:
            thread = threading.Thread(target=server.handle_request, daemon=True)
            thread.start()
            task = Task(task_id=uuid4(), execution_id=uuid4(), worker_startup=uuid4(), target=ZONE,
                        expires_at=now() + timedelta(seconds=5), probe_type="zone_transfer",
                        policy_scope=PolicyScope(probe_type="zone_transfer", endpoint="127.0.0.1"))
            start = time.monotonic()
            adapter = Adapter(start + (.35 if mode == "slow" else 3), fixture_endpoint=server.server_address)
            result = run_transfer(task, adapter)
            elapsed = time.monotonic() - start
            thread.join(timeout=1)
        self.assertEqual(len(requests), 1)
        self.assertFalse(requests[0].flags & dns.flags.RD)
        self.assertEqual(len(adapter.attempts), 1)
        return task, result, adapter.attempts[0], elapsed

    def test_complete_transfer_omits_response_wire(self):
        task, result, attempt, _ = self.run_fixture("valid")
        self.assertEqual((result.verdict, result.serial, result.messages_received, result.records_received),
                         ("transfer_allowed", 7, 2, 3))
        self.assertIsNone(attempt.response_wire)
        self.assertNotIn(b"private", Event.for_task(task, kind="attempt", attempt=attempt).encoded())

    def test_explicit_rcodes(self):
        for mode, verdict in (("REFUSED", "refused"), ("NOTAUTH", "not_authoritative")):
            with self.subTest(mode=mode):
                _, result, attempt, _ = self.run_fixture(mode)
                self.assertEqual((result.verdict, result.completeness, attempt.outcome), (verdict, "complete", "response"))

    def test_incomplete_streams_do_not_count_as_allowed(self):
        for mode, reason in (("partial", "stream_ended"), ("wrong_id", "mismatched_response"),
                             ("wrong_soa", "closing_soa_mismatch"), ("malformed", "malformed_frame")):
            with self.subTest(mode=mode):
                _, result, _, _ = self.run_fixture(mode)
                self.assertEqual((result.verdict, result.reason, result.transfer_started), ("partial_transfer", reason, True))

    def test_cap_stops_collection(self):
        with patch("global_dns_observatory.probes.zone_transfer.MAX_MESSAGES", 1):
            _, result, _, _ = self.run_fixture("valid")
        self.assertEqual((result.verdict, result.reason, result.messages_received), ("partial_transfer", "message_cap", 1))

    def test_slow_frame_respects_total_deadline(self):
        _, result, _, elapsed = self.run_fixture("slow")
        self.assertEqual((result.verdict, result.reason), ("partial_transfer", "deadline"))
        self.assertLess(elapsed, .8)
