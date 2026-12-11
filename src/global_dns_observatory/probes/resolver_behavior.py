import ipaddress
import json
import os
import secrets
import stat
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Literal

import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdataclass
import dns.rdatatype

from global_dns_observatory.contracts.models import Attempt, RecursionResult, Task, canonical, now
from global_dns_observatory.probes.dns_trace.adapter import Adapter, BudgetExceeded
from global_dns_observatory.probes.recursion_evidence import out_of_zone_names, verdict as out_of_zone_verdict


OBSERVATION_WAIT = 2.0
MAX_OBSERVATION_BYTES = 4096


@dataclass(frozen=True)
class RecursionFixture:
    zone: str
    answer_ip: str
    observation_dir: Path

    def __post_init__(self) -> None:
        object.__setattr__(self, "zone", canonical(self.zone))
        object.__setattr__(self, "answer_ip", str(ipaddress.IPv4Address(self.answer_ip)))
        # Validate maximum QNAME length before a worker can send a query.
        canonical("0" * 32 + "." + self.zone)

    def query_name(self, target: str, token: str) -> str:
        if dns.name.from_text(self.zone).is_subdomain(dns.name.from_text(target)):
            raise ValueError("Recursion fixture must be outside the tracked zone")
        return canonical(f"{token}.{self.zone}")


def observed(path: Path, qname: str, first_send: datetime, latest: datetime) -> bool:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as source:
            info = os.fstat(source.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_OBSERVATION_BYTES:
                return False
            data = source.read(MAX_OBSERVATION_BYTES + 1)
        if len(data) > MAX_OBSERVATION_BYTES:
            return False
        event = json.loads(data)
        if not isinstance(event, dict) or event.get("qname") != qname or event.get("qtype") != "A":
            return False
        stamp = datetime.fromisoformat(event["observed_at"])
        return stamp.tzinfo is not None and first_send <= stamp <= latest
    except (OSError, ValueError, TypeError, KeyError):
        return False


def is_expected_answer(response: dns.message.Message, qname: str, ip: str) -> bool:
    if len(response.answer) != 1:
        return False
    rrset = response.answer[0]
    return (rrset.name == dns.name.from_text(qname) and rrset.rdclass == dns.rdataclass.IN
            and rrset.rdtype == dns.rdatatype.A and len(rrset) == 1 and next(iter(rrset)).to_text() == ip)


def run_recursion(task: Task, adapter: Adapter, fixture: RecursionFixture) -> RecursionResult:
    scope = task.policy_scope
    if scope is None or scope.probe_type != "resolver_behavior":
        raise ValueError("A recursion task with an explicit endpoint is required")
    start = now()
    token = secrets.token_hex(16)
    qname = fixture.query_name(task.target, token)
    attempts: list[Attempt] = []
    verdict: Literal["recursion_observed", "recursion_refused", "indeterminate", "not_run"] = "indeterminate"
    ra = None
    observation_ref = None
    try:
        response, attempt = adapter.query(qname, "A", scope.endpoint, "resolver_behavior", recursion_desired=True)
        attempts.append(attempt)
        if response is not None and response.flags & dns.flags.TC:
            ra = bool(response.flags & dns.flags.RA)
            response, attempt = adapter.query(qname, "A", scope.endpoint, "resolver_behavior", "tcp",
                                              attempt.measurement_id, recursion_desired=True)
            attempts.append(attempt)
    except BudgetExceeded as exc:
        if not attempts:
            verdict = "not_run"
        reason = str(exc)
    else:
        if response is None:
            reason = "timeout" if attempt.outcome == "timeout" else "no_valid_response"
        else:
            ra = bool(response.flags & dns.flags.RA)
            rcode = response.rcode()
            if response.flags & dns.flags.TC:
                reason = "truncated_response"
            elif rcode == dns.rcode.REFUSED:
                verdict, reason = "recursion_refused", "refused"
            elif rcode != dns.rcode.NOERROR:
                reason = f"rcode:{dns.rcode.to_text(rcode)}"
            elif response.flags & dns.flags.AA:
                reason = "authoritative_answer"
            elif not response.answer and any(rrset.rdtype == dns.rdatatype.NS for rrset in response.authority):
                reason = "referral"
            elif not is_expected_answer(response, qname, fixture.answer_ip):
                reason = "unexpected_answer"
            else:
                reason = "missing_corroboration"
                deadline = min(adapter.deadline, time.monotonic() + OBSERVATION_WAIT)
                path = fixture.observation_dir / f"{token}.json"
                while time.monotonic() < deadline:
                    if observed(path, qname, attempts[0].started_at, now()):
                        verdict, reason, observation_ref = "recursion_observed", "corroborated_fixture_answer", token
                        break
                    time.sleep(max(0, min(.05, deadline - time.monotonic())))
    return RecursionResult(
        target=task.target, endpoint=scope.endpoint, verdict=verdict,
        completeness="complete" if verdict in {"recursion_observed", "recursion_refused"} else "partial",
        reason=reason, qname=qname, recursion_available=ra, observation_ref=observation_ref,
        attempt_count=len(attempts), measurement_ids=[attempt.measurement_id for attempt in attempts],
        started_at=start, finished_at=now(),
    )


def run_out_of_zone(task: Task, adapter: Adapter) -> RecursionResult:
    scope = task.policy_scope
    if scope is None or scope.probe_type != "resolver_behavior":
        raise ValueError("A recursion task with an explicit endpoint is required")
    start = now()
    names = out_of_zone_names(task.target)
    attempts: list[Attempt] = []
    finals: list[Attempt] = []
    exhausted = None
    try:
        for name in names:
            response, attempt = adapter.query(name, "A", scope.endpoint, "resolver_behavior", recursion_desired=True)
            attempts.append(attempt)
            finals.append(attempt)
            if response is not None and response.flags & dns.flags.TC:
                _, retry = adapter.query(name, "A", scope.endpoint, "resolver_behavior", "tcp",
                                         attempt.measurement_id, recursion_desired=True)
                attempts.append(retry)
                finals[-1] = retry
    except BudgetExceeded as exc:
        exhausted = str(exc)
    if attempts:
        verdict, reason, ra = out_of_zone_verdict(names, finals)
        if exhausted and verdict == "indeterminate":
            reason = exhausted
    else:
        verdict, reason, ra = "not_run", exhausted or "not_run", None
    return RecursionResult(
        target=task.target, endpoint=scope.endpoint, verdict=verdict, method="out_of_zone",
        completeness="complete" if verdict in {"recursion_observed", "recursion_refused"} else "partial",
        reason=reason, qname=None, query_names=names, recursion_available=ra,
        attempt_count=len(attempts), measurement_ids=[attempt.measurement_id for attempt in attempts],
        started_at=start, finished_at=now(),
    )


def run_resolver_behavior(task: Task, adapter: Adapter, fixture: RecursionFixture | None) -> RecursionResult:
    """Use the operator fixture when it can serve this target; otherwise test with out-of-zone names."""
    if fixture is not None:
        try:
            fixture.query_name(task.target, "0" * 32)
        except ValueError:
            fixture = None
    return run_recursion(task, adapter, fixture) if fixture else run_out_of_zone(task, adapter)
