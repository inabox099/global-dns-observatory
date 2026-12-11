"""Bounded response-rate-limit collection against an explicit endpoint.

Sends paced, sequential query staircases (SOA at the apex and a fixed
nonexistent name) through the shared presolv adapter — one query at a time,
no burst machinery. Each send is a blocking `Adapter.query`; drops therefore
stall subsequent sends by one timeout, so limited stages report the planned
rate as the onset upper bound and the achieved rate stays visible per stage.

Used by the CLI `measure` command directly and by the worker via
`run_rate_limit` for bus-dispatched, allowlist-authorized tasks. Unanswered
queries are recorded as unanswered, never as confirmed server drops.
"""

from __future__ import annotations

import ipaddress
import time
from dataclasses import dataclass
from typing import Literal, cast

import dns.exception
import dns.flags
import dns.name
import dns.rdatatype

from global_dns_observatory.contracts.models import RateLimitResult, Task, now
from global_dns_observatory.contracts.rate_limit import (
    ConfiguredRRL, ExperimentEvidence, Outcome, Phase, QueryClass, SendEvidence, WindowEvidence,
)
from global_dns_observatory.probes.dns_trace.adapter import Adapter, BudgetExceeded
from global_dns_observatory.probes.rate_limit import evaluate

MAX_STAGE_QPS = 1000
MAX_STAGES = 6
MIN_STAGE_MS, MAX_STAGE_MS = 500, 50000
MIN_TIMEOUT_MS, MAX_TIMEOUT_MS = 100, 2000
REPETITIONS = 2
MIN_OFFERED_PER_STAGE = 2
MAX_PLAN_SENDS = 4096
MAX_EXPERIMENT_SECONDS = 300
NX_LEAF = "_rrl-absent"


class MeasurementError(RuntimeError):
    pass


@dataclass(frozen=True)
class RateClassPlan:
    qname: str
    qtype: str
    expected_rcode: int
    rates: tuple[int, ...]


@dataclass(frozen=True)
class MeasurePlan:
    endpoint: str
    zone: str
    classes: dict[str, RateClassPlan]
    port: int = 53
    stage_ms: int = 1500
    timeout_ms: int = 400

    def __post_init__(self) -> None:
        ipaddress.ip_address(self.endpoint)
        try:
            zone = dns.name.from_text(self.zone)
        except dns.exception.DNSException as exc:
            raise ValueError(f"Invalid zone name: {exc}") from exc
        if not zone.is_absolute() or zone == dns.name.root:
            raise ValueError("Zone must be a fully qualified non-root DNS name")
        object.__setattr__(self, "zone", str(zone))
        if not 1 <= self.port <= 65535:
            raise ValueError("Invalid port")
        if not MIN_STAGE_MS <= self.stage_ms <= MAX_STAGE_MS:
            raise ValueError(f"stage_ms must be within {MIN_STAGE_MS}..{MAX_STAGE_MS}")
        if not MIN_TIMEOUT_MS <= self.timeout_ms <= MAX_TIMEOUT_MS:
            raise ValueError(f"timeout_ms must be within {MIN_TIMEOUT_MS}..{MAX_TIMEOUT_MS}")
        if not 1 <= len(self.classes) <= 16:
            raise ValueError("Rate plan must define 1..16 query classes")
        for kind, query_class in self.classes.items():
            if not kind.isascii() or not kind.replace("_", "").isalnum() or not kind[0].islower():
                raise ValueError(f"{kind}: invalid query class identifier")
            try:
                qname = dns.name.from_text(query_class.qname)
                dns.rdatatype.from_text(query_class.qtype)
            except dns.exception.DNSException as exc:
                raise ValueError(f"{kind}: invalid query name or type") from exc
            if not qname.is_subdomain(zone):
                raise ValueError(f"{kind}: query name must be within the experiment zone")
            if not 0 <= query_class.expected_rcode <= 4095:
                raise ValueError(f"{kind}: expected_rcode must be within 0..4095")
            rates = query_class.rates
            if not 1 <= len(rates) <= MAX_STAGES:
                raise ValueError(f"{kind}: 1..{MAX_STAGES} stages allowed")
            if tuple(sorted(set(rates))) != tuple(rates):
                raise ValueError(f"{kind}: rates must be strictly increasing")
            for rate in rates:
                if not 1 <= rate <= MAX_STAGE_QPS:
                    raise ValueError(f"{kind}: rate must be within 1..{MAX_STAGE_QPS} qps")
                if rate * self.stage_ms < MIN_OFFERED_PER_STAGE * 1000:
                    raise ValueError(f"{kind}: rate {rate} qps offers under {MIN_OFFERED_PER_STAGE} queries per stage")
        if plan_budget(self) > MAX_PLAN_SENDS:
            raise ValueError(f"Rate plan exceeds the {MAX_PLAN_SENDS}-send budget")
        if plan_seconds(self) > MAX_EXPERIMENT_SECONDS:
            raise ValueError(f"Rate plan exceeds the {MAX_EXPERIMENT_SECONDS}-second execution budget")

    def offered(self, rate: int) -> int:
        return max(MIN_OFFERED_PER_STAGE, rate * self.stage_ms // 1000)


def plan_budget(plan: MeasurePlan) -> int:
    """Maximum sends a run can perform, including recovery probes."""
    per_rep = sum(1 + sum(plan.offered(rate) + 3 for rate in query.rates)
                  for query in plan.classes.values())
    return REPETITIONS * per_rep


def plan_seconds(plan: MeasurePlan) -> float:
    """Worst-case wall time: windows plus one timeout stall per send."""
    windows = REPETITIONS * sum(
        2 * plan.timeout_ms + len(query.rates) * 2 * plan.stage_ms
        + 2 * (max(plan.stage_ms, 2 * plan.timeout_ms) + 2 * plan.timeout_ms)
        for query in plan.classes.values()
    )
    return (windows + plan_budget(plan) * plan.timeout_ms) / 1000


def _sleep_until(target: float) -> None:
    delay = target - time.monotonic()
    if delay > 0:
        time.sleep(delay)


def _classify(response, qname: str, rdtype: str,
              expected_rcode: int) -> tuple[Outcome, bool, int | None, bool | None]:
    """Map a response (or None after timeout) onto schema outcome fields."""
    if response is None:
        return "unanswered", False, None, None
    case = (len(response.question) == 1 and str(response.question[0].name) == qname
            and response.question[0].rdtype == dns.rdatatype.from_text(rdtype))
    authoritative = bool(response.flags & dns.flags.AA)
    if response.flags & dns.flags.TC and case:
        return "truncated", case, response.rcode(), authoritative
    if case and response.rcode() == expected_rcode and authoritative:
        return "full", case, response.rcode(), authoritative
    return "invalid", case, response.rcode(), authoritative


def run_staircase(adapter: Adapter, plan: MeasurePlan, run_id: str,
                  source: Literal["live", "lab_replay"]) -> ExperimentEvidence:
    """Execute the staircase. The adapter enforces the endpoint, budget and deadline."""
    if plan_budget(plan) > adapter.limit - len(adapter.attempts):
        raise MeasurementError("Query budget cannot cover the configured plan")
    windows: list[WindowEvidence] = []
    sends: list[SendEvidence] = []
    clock = lambda: int(time.monotonic() * 1000)
    query_classes = {
        key: QueryClass(qname=value.qname, qtype=value.qtype, expected_rcode=value.expected_rcode)
        for key, value in plan.classes.items()
    }

    def window(kind: str, rep: int, phase: Phase, stage: int | None,
               qname: str, rdtype: str, expected: int, offered: int, duration_ms: int,
               nominal_qps: float | None = None) -> tuple[WindowEvidence, list[SendEvidence]]:
        start = clock()
        wid = f"w{len(windows)}"
        first = len(sends)
        for i in range(offered):
            _sleep_until((start + i * duration_ms // offered) / 1000)
            sent = clock()
            try:
                response, attempt = adapter.query(qname, rdtype, plan.endpoint,
                                                  f"rrl:{kind}:r{rep}:{phase}{stage or 0}",
                                                  timeout=plan.timeout_ms / 1000)
            except BudgetExceeded as exc:
                raise MeasurementError(f"Adapter budget or deadline exhausted: {exc}") from exc
            if response is not None:
                outcome, case, rcode, authoritative = _classify(response, qname, rdtype, expected)
            elif attempt.outcome == "timeout":
                outcome, case, rcode, authoritative = cast(Outcome, "unanswered"), False, None, None
            else:
                outcome, case, rcode, authoritative = cast(Outcome, "invalid"), False, None, None
            sends.append(SendEvidence(
                send_id=f"s{len(sends)}", window_id=wid, sent_ms=sent,
                cutoff_ms=sent + plan.timeout_ms,
                reply_ms=None if response is None else sent + max(0, int(attempt.duration_ms)),
                outcome=outcome, rcode=rcode, authoritative=authoritative, case_match=case))
        end = max(start + duration_ms, sends[-1].sent_ms + 1)
        _sleep_until(end / 1000)
        row = WindowEvidence(window_id=wid, query_class=kind, repetition=rep,
                             phase=phase, stage=stage, start_ms=start, end_ms=clock(), offered=offered,
                             nominal_qps=nominal_qps)
        windows.append(row)
        return row, sends[first:]

    try:
        for kind, query_class in plan.classes.items():
            qname, rdtype, expected = query_class.qname, query_class.qtype, query_class.expected_rcode
            for rep in range(1, REPETITIONS + 1):
                window(kind, rep, "baseline", None, qname, rdtype, expected, 1, 2 * plan.timeout_ms)
                if sends[-1].outcome != "full":
                    raise MeasurementError(f"{kind} baseline failed: no authoritative full answer")
                for index, rate in enumerate(query_class.rates, 1):
                    window(kind, rep, "control", index, qname, rdtype, expected, 1, plan.stage_ms)
                    stage, stage_sends = window(kind, rep, "stage", index, qname, rdtype, expected,
                                                plan.offered(rate), plan.stage_ms, nominal_qps=float(rate))
                    if any(s.outcome in ("truncated", "unanswered") for s in stage_sends):
                        spacing = max(plan.stage_ms, 2 * plan.timeout_ms)
                        for offset in (spacing, 2 * spacing):
                            _sleep_until((stage.end_ms + offset) / 1000)
                            window(kind, rep, "recovery", index, qname, rdtype, expected,
                                   1, 2 * plan.timeout_ms)
                        break
    except BudgetExceeded as exc:
        raise MeasurementError(f"Adapter budget or deadline exhausted: {exc}") from exc
    return ExperimentEvidence(
        schema_version=2, run_id=run_id, source=source, fixture=f"{plan.endpoint}:{plan.port}",
        zone=plan.zone, query_classes=query_classes,
        configured=ConfiguredRRL(
            provenance="operator-supplied rate plan",
            rates_qps={key: max(value.rates) for key, value in plan.classes.items()},
        ),
        windows=windows, sends=sends,
    )


def build_adapter(plan: MeasurePlan, *, fixture_endpoint: tuple[str, int] | None = None) -> Adapter:
    """Adapter for direct CLI measurement with a plan-sized budget."""
    fixture = fixture_endpoint or ((plan.endpoint, plan.port) if plan.port != 53 else None)
    return Adapter(time.monotonic() + plan_seconds(plan) + 30, limit=plan_budget(plan), fixture_endpoint=fixture)


def measure(plan: MeasurePlan) -> ExperimentEvidence:
    """Direct measurement entry point used by the CLI (operator-authorized)."""
    adapter = build_adapter(plan)
    return run_staircase(adapter, plan, f"live-{plan.endpoint}-{int(time.time())}", "live")


def run_rate_limit(task: Task, adapter: Adapter, plan: MeasurePlan) -> RateLimitResult:
    """Worker entry point: execute an allowlisted staircase and evaluate it."""
    started = now()
    try:
        evidence = run_staircase(adapter, plan, f"worker-{task.execution_id}", "live")
        report = evaluate(evidence)
    except MeasurementError as exc:
        finished = now()
        return RateLimitResult(target=task.target, endpoint=plan.endpoint, verdict="inconclusive",
                               completeness="partial", reason=str(exc), attempt_count=0,
                               measurement_ids=[], started_at=started, finished_at=finished)
    overall = {row.verdict for row in report.classes.values()}
    verdict = ("limiting_observed" if "limiting_observed" in overall
               else "inconclusive" if "inconclusive" in overall
               else "not_observed_within_tested_range")
    return RateLimitResult(target=task.target, endpoint=plan.endpoint, verdict=verdict,
                           completeness="complete" if verdict != "inconclusive" else "partial",
                           reason="staircase_complete", attempt_count=0, measurement_ids=[],
                           started_at=started, finished_at=now(),
                           report=report.model_dump(mode="json"),
                           evidence=evidence.model_dump(mode="json"))
