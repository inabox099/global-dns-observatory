"""Evaluate bounded nameserver response-rate experiments."""

from collections import defaultdict
from typing import Literal

from global_dns_observatory.contracts.models import Model
from global_dns_observatory.contracts.rate_limit import (
    ClassId, ConfiguredRRL, ExperimentEvidence, QueryClass, WindowSummary, summarize,
)

Verdict = Literal["limiting_observed", "not_observed_within_tested_range", "inconclusive"]
StageState = Literal["clean", "limited", "ambiguous"]


class StageReport(Model):
    window: WindowSummary
    slip_fraction: float | None


class RecoveryInterval(Model):
    repetition: int
    stage: int
    last_unhealthy_ms: int
    first_healthy_ms: int | None


class ClassReport(Model):
    verdict: Verdict
    reason: str
    last_clean_qps: float | None = None
    first_limiting_qps: float | None = None
    tested_qps: tuple[float, float] | None = None
    stages: list[StageReport]
    recovery: list[RecoveryInterval]
    windows: list[WindowSummary]


class RateLimitReport(Model):
    schema_version: Literal[2] = 2
    detector_version: Literal[1] = 1
    run_id: str
    source: Literal["synthetic", "lab_replay", "live"]
    fixture: str
    zone: str
    query_classes: dict[ClassId, QueryClass]
    configured: ConfiguredRRL | None
    classes: dict[ClassId, ClassReport]


def planned_qps(w: WindowSummary) -> float:
    """Intended offered rate: nominal when the runner recorded it, else derived."""
    return w.nominal_qps if w.nominal_qps is not None else w.offered * 1000 / (w.end_ms - w.start_ms)


def healthy(w: WindowSummary) -> bool:
    return w.sent > 0 and w.sent == w.offered == w.full and not (w.confirmed_slipped or w.confirmed_dropped)


def usable_stage(w: WindowSummary) -> StageState:
    if healthy(w):
        return "clean"
    if w.sent != w.offered or w.invalid:
        return "ambiguous"
    slip, drop = w.confirmed_slipped, w.confirmed_dropped
    if slip is not None or drop is not None:
        if (slip is not None and drop is not None and slip + drop > 0
                and slip == w.truncated and drop == w.unanswered and slip + drop == w.sent - w.full):
            return "limited"
        return "ambiguous"
    # No server counters: received TC=1 responses are client-verified slips.
    # Unanswered queries alone never confirm limiting (could be loss).
    if w.truncated > 0:
        return "limited"
    return "ambiguous"


def stage_report(w: WindowSummary) -> StageReport:
    slip, drop = w.confirmed_slipped, w.confirmed_dropped
    fraction = slip / (slip + drop) if slip is not None and drop is not None and slip + drop else None
    return StageReport(window=w, slip_fraction=fraction)


def recovery_interval(w: WindowSummary, rows: list[WindowSummary], stage: int) -> RecoveryInterval | None:
    last_bad, first_good = 0, None
    windows = [r for r in rows if r.phase == "recovery" and r.stage == stage and r.repetition == w.repetition
               and r.start_ms >= w.end_ms and r.sent == r.offered and r.sent > 0 and not r.invalid]
    if not windows:
        return None
    for r in sorted(windows, key=lambda row: row.start_ms):
        elapsed = r.end_ms - w.end_ms
        if healthy(r):
            first_good = elapsed
            break
        last_bad = elapsed
    return RecoveryInterval(repetition=w.repetition, stage=stage, last_unhealthy_ms=last_bad, first_healthy_ms=first_good)


def evaluate_class(rows: list[WindowSummary]) -> ClassReport:
    stages: dict[int, list[WindowSummary]] = defaultdict(list)
    baselines = {w.repetition: w for w in rows if w.phase == "baseline"}
    controls = {(w.repetition, w.stage): w for w in rows if w.phase == "control"}
    for w in rows:
        if w.phase == "stage" and w.stage is not None:
            stages[w.stage].append(w)
    flat = [w for index in sorted(stages) for w in stages[index]]
    rates = [w.actual_qps for w in flat if w.sent > 0]
    result = ClassReport(verdict="inconclusive", reason="missing_stages", tested_qps=(min(rates), max(rates)) if rates else None,
                         stages=[stage_report(w) for w in flat], recovery=[], windows=rows)
    last_clean = None
    prior_rate: dict[int, float] = {}
    prior_end: dict[int, int] = {}
    repetitions: set[int] | None = None
    for expected_index, index in enumerate(sorted(stages), 1):
        stage = stages[index]
        reps = {w.repetition for w in stage}
        if index != expected_index or len(reps) < 2 or (repetitions is not None and reps != repetitions):
            result.reason = "missing_repetitions_or_stage"
            return result
        repetitions = reps
        states: set[StageState] = set()
        for w in stage:
            b, c = baselines.get(w.repetition), controls.get((w.repetition, index))
            if (not b or not c or not healthy(b) or not healthy(c) or b.end_ms > w.start_ms
                    or c.actual_qps >= planned_qps(w) or w.start_ms < prior_end.get(w.repetition, b.end_ms)
                    or c.start_ms < prior_end.get(w.repetition, b.end_ms) or c.end_ms > w.end_ms
                    or c.end_ms < w.start_ms - (w.end_ms - w.start_ms)
                    or planned_qps(w) <= prior_rate.get(w.repetition, 0)):
                result.reason = "unusable_baseline_control_or_order"
                return result
            prior_rate[w.repetition], prior_end[w.repetition] = planned_qps(w), w.end_ms
            states.add(usable_stage(w))
        if states == {"clean"}:
            last_clean = max(w.actual_qps for w in stage)
        elif states == {"limited"}:
            # Closed-loop runners stall on drops: bracket onset with the planned rate.
            first_limiting = min(planned_qps(w) for w in stage)
            if last_clean is not None and last_clean >= first_limiting:
                result.reason = "overlapping_achieved_rates"
                return result
            result.verdict, result.reason = "limiting_observed", "repeatable_attributed_limiting"
            result.last_clean_qps, result.first_limiting_qps = last_clean, first_limiting
            result.recovery = [interval for w in stage if (interval := recovery_interval(w, rows, index)) is not None]
            return result
        else:
            result.reason = "ambiguous_or_inconsistent_stage"
            return result
    if stages:
        result.verdict, result.reason = "not_observed_within_tested_range", "all_tested_stages_clean"
    return result


def evaluate(evidence: ExperimentEvidence) -> RateLimitReport:
    windows = summarize(evidence)
    return RateLimitReport(run_id=evidence.run_id, source=evidence.source, fixture=evidence.fixture, zone=evidence.zone,
                           query_classes=evidence.query_classes, configured=evidence.configured,
                           classes={kind: evaluate_class([w for w in windows if w.query_class == kind])
                                    for kind in evidence.query_classes})
