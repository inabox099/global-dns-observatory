import base64
import ipaddress
import socket
import struct
import time
from typing import Literal

import dns.exception
import dns.flags
import dns.message
import dns.opcode
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import dns.rrset

from global_dns_observatory.contracts.models import AXFRSummary, Attempt, Task, TransferResult, now
from global_dns_observatory.probes.dns_trace.adapter import Adapter, BudgetExceeded


MAX_BYTES = 1024 * 1024
MAX_MESSAGES = 128
MAX_RECORDS = 10_000


class StreamError(Exception):
    pass


def run_transfer(task: Task, adapter: Adapter) -> TransferResult:
    scope = task.policy_scope
    if scope is None or scope.probe_type != "zone_transfer":
        raise ValueError("An AXFR task with an explicit endpoint is required")
    endpoint = scope.endpoint
    started_at = now()
    count_bytes = count_messages = count_records = 0
    opening: dns.rrset.RRset | None = None
    serial: int | None = None
    rcode = flags = None
    query = dns.message.make_query(task.target, dns.rdatatype.AXFR)
    query.flags &= ~dns.flags.RD
    wire = query.to_wire()
    verdict: Literal["transfer_allowed", "refused", "not_authoritative", "partial_transfer",
                     "transport_failure", "protocol_failure", "not_run"] = "not_run"
    outcome: Literal["response", "timeout", "error"] = "error"
    reason = "not_run"
    attempt = None

    def set_timeout(sock: socket.socket) -> None:
        remaining = adapter.deadline - time.monotonic()
        if remaining <= 0:
            raise BudgetExceeded("deadline")
        sock.settimeout(min(2.0, remaining))

    def read_exact(sock: socket.socket, size: int) -> bytes:
        nonlocal count_bytes
        if size > MAX_BYTES - count_bytes:
            raise StreamError("byte_cap")
        data = bytearray()
        while len(data) < size:
            set_timeout(sock)
            chunk = sock.recv(size - len(data))
            if not chunk:
                raise StreamError("stream_ended")
            count_bytes += len(chunk)
            data.extend(chunk)
        return bytes(data)

    def collect(sock: socket.socket) -> None:
        nonlocal count_messages, count_records, opening, serial, verdict, reason, outcome, rcode, flags
        while count_messages < MAX_MESSAGES:
            size = struct.unpack("!H", read_exact(sock, 2))[0]
            response = dns.message.from_wire(read_exact(sock, size), xfr=True, multi=True, one_rr_per_rrset=True)
            if (response.id != query.id or not response.flags & dns.flags.QR
                    or response.opcode() != dns.opcode.QUERY or response.flags & dns.flags.TC
                    or (response.question != query.question and (response.question or count_messages == 0))):
                raise StreamError("mismatched_response")
            count_messages += 1
            rcode, flags = response.rcode(), response.flags
            if opening is None and rcode in (dns.rcode.REFUSED, dns.rcode.NOTAUTH) and not response.answer:
                verdict = "refused" if rcode == dns.rcode.REFUSED else "not_authoritative"
                reason, outcome = verdict, "response"
                return
            if rcode != dns.rcode.NOERROR:
                raise StreamError("unexpected_rcode")
            if not response.answer or not response.flags & dns.flags.AA:
                raise StreamError("non_authoritative_or_empty_frame")
            for i, rrset in enumerate(response.answer):
                count_records += len(rrset)
                if count_records > MAX_RECORDS:
                    count_records -= len(rrset)
                    raise StreamError("record_cap")
                if rrset.rdclass != dns.rdataclass.IN:
                    raise StreamError("wrong_record_class")
                apex_soa = rrset.rdtype == dns.rdatatype.SOA and rrset.name == query.question[0].name
                if opening is None:
                    if not apex_soa or len(rrset) != 1:
                        raise StreamError("missing_opening_soa")
                    opening = rrset
                    serial = int(getattr(rrset[0], "serial"))
                elif apex_soa:
                    if rrset != opening or rrset.ttl != opening.ttl:
                        raise StreamError("closing_soa_mismatch")
                    if i != len(response.answer) - 1:
                        raise StreamError("data_after_closing_soa")
                    verdict, reason, outcome = "transfer_allowed", "valid_closing_soa", "response"
                    return
        raise StreamError("message_cap")

    try:
        port = adapter.destination_port(endpoint)
        adapter.reserve_send(endpoint)
    except BudgetExceeded as exc:
        reason = str(exc)
    else:
        t0, started = time.monotonic(), now()
        ip = ipaddress.ip_address(endpoint)
        try:
            with socket.socket(socket.AF_INET if ip.version == 4 else socket.AF_INET6, socket.SOCK_STREAM) as sock:
                set_timeout(sock)
                sock.connect((endpoint, port))
                set_timeout(sock)
                sock.sendall(struct.pack("!H", len(wire)) + wire)
                collect(sock)
        except (TimeoutError, BudgetExceeded):
            verdict = "partial_transfer" if opening is not None else "transport_failure"
            reason = "deadline" if time.monotonic() >= adapter.deadline else "timeout"
            outcome = "timeout"
        except (OSError, StreamError, dns.exception.DNSException) as exc:
            reason = str(exc) if isinstance(exc, StreamError) else "transport_error" if isinstance(exc, OSError) else "malformed_frame"
            verdict = ("partial_transfer" if opening is not None else "transport_failure"
                       if isinstance(exc, OSError) or reason == "stream_ended" else "protocol_failure")
        attempt = Attempt(
            branch="zone_transfer", qname=task.target, qtype="AXFR", endpoint=endpoint, port=port, transport="tcp",
            started_at=started, finished_at=now(), duration_ms=(time.monotonic() - t0) * 1000, outcome=outcome,
            rcode=rcode, flags=flags, error=reason if outcome != "response" else None,
            request_wire=base64.b64encode(wire).decode(), axfr_summary=AXFRSummary(
                bytes_received=count_bytes, messages_received=count_messages, records_received=count_records),
        )
        adapter.record_attempt(attempt)

    return TransferResult(
        target=task.target, endpoint=endpoint, verdict=verdict,
        completeness="complete" if verdict in {"transfer_allowed", "refused", "not_authoritative"} else "partial",
        reason=reason, attempt_count=int(attempt is not None), measurement_ids=[attempt.measurement_id] if attempt else [],
        started_at=started_at, finished_at=now(), serial=serial, transfer_started=opening is not None,
        bytes_received=count_bytes, messages_received=count_messages, records_received=count_records,
    )
