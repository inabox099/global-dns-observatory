from collections import Counter, defaultdict
from typing import Annotated, Literal

import dns.name
import dns.exception
import dns.rdatatype
from pydantic import Field, model_validator

from global_dns_observatory.contracts.models import Model, Name

ClassId = Annotated[str, Field(pattern=r"^[a-z][a-z0-9_]{0,63}$")]
Phase = Literal["baseline", "stage", "control", "recovery"]
Outcome = Literal["full", "truncated", "invalid", "unanswered"]
Count = Annotated[int, Field(strict=True, ge=0)]
Label = Annotated[str, Field(min_length=1, max_length=128)]


class QueryClass(Model):
    qname: Name
    qtype: str = Field(pattern=r"^[A-Z][A-Z0-9-]{0,15}$")
    expected_rcode: int = Field(strict=True, ge=0, le=4095)

    @model_validator(mode="after")
    def valid_qtype(self) -> "QueryClass":
        try:
            dns.rdatatype.from_text(self.qtype)
        except dns.exception.DNSException as exc:
            raise ValueError("Unsupported DNS query type") from exc
        return self


class ConfiguredRRL(Model):
    provenance: Label
    window_ms: Count | None = None
    slip: Count | None = None
    rates_qps: dict[ClassId, Count] = Field(default_factory=dict)


class CounterSnapshot(Model):
    run_id: Label
    window_id: Label
    query_class: ClassId
    generation: Label
    slipped: Count
    dropped: Count


class WindowEvidence(Model):
    window_id: Label
    query_class: ClassId
    repetition: int = Field(strict=True, ge=1)
    phase: Phase
    stage: int | None = Field(default=None, strict=True, ge=1)
    start_ms: Count
    end_ms: Count
    offered: Count
    nominal_qps: float | None = Field(default=None, gt=0)
    counter_before: CounterSnapshot | None = None
    counter_after: CounterSnapshot | None = None

    @model_validator(mode="after")
    def check_window(self) -> "WindowEvidence":
        if self.end_ms <= self.start_ms:
            raise ValueError("Window must have positive duration")
        if (self.stage is None) != (self.phase == "baseline"):
            raise ValueError("Only baseline windows omit the stage index")
        return self


class SendEvidence(Model):
    send_id: Label
    window_id: Label
    sent_ms: Count
    cutoff_ms: Count
    reply_ms: Count | None = None
    outcome: Outcome
    rcode: int | None = Field(default=None, strict=True, ge=0, le=4095)
    authoritative: bool | None = None
    case_match: bool = False

    @model_validator(mode="after")
    def check_timing(self) -> "SendEvidence":
        if self.cutoff_ms <= self.sent_ms or (self.reply_ms is not None and self.reply_ms < self.sent_ms):
            raise ValueError("Invalid send, reply or cutoff ordering")
        if (self.reply_ms is None) != (self.outcome == "unanswered"):
            raise ValueError("Only unanswered sends omit reply time")
        return self


class ExperimentEvidence(Model):
    schema_version: Literal[2]
    run_id: Label
    fixture: Label
    source: Literal["synthetic", "lab_replay", "live"]
    zone: Name
    query_classes: dict[ClassId, QueryClass] = Field(min_length=1, max_length=16)
    configured: ConfiguredRRL | None = None
    windows: list[WindowEvidence] = Field(min_length=1, max_length=256)
    sends: list[SendEvidence] = Field(max_length=10_000)

    @model_validator(mode="after")
    def check_artifact(self) -> "ExperimentEvidence":
        for class_id, query in self.query_classes.items():
            if not dns.name.from_text(query.qname).is_subdomain(dns.name.from_text(self.zone)):
                raise ValueError(f"Query class {class_id} is outside the experiment zone")
        if self.configured and set(self.configured.rates_qps) - set(self.query_classes):
            raise ValueError("Configured rates reference an unknown query class")
        windows = {w.window_id: w for w in self.windows}
        if len(windows) != len(self.windows):
            raise ValueError("Duplicate window ID")
        previous: dict[tuple[ClassId, int, Phase], int] = {}
        unique = set()
        for w in self.windows:
            if w.query_class not in self.query_classes:
                raise ValueError("Window references an unknown query class")
            key = (w.query_class, w.repetition, w.phase)
            if w.start_ms < previous.get(key, 0):
                raise ValueError("Windows must be ordered and nonoverlapping within a phase")
            previous[key] = w.end_ms
            if w.phase != "recovery":
                entry = (*key, w.stage)
                if entry in unique:
                    raise ValueError("Duplicate phase and stage within repetition")
                unique.add(entry)
        ids = set()
        counts: Counter[str] = Counter()
        for send in self.sends:
            window = windows.get(send.window_id)
            if send.send_id in ids or window is None:
                raise ValueError("Duplicate send ID or unknown origin window")
            if not window.start_ms <= send.sent_ms < window.end_ms:
                raise ValueError("Send is outside its origin window")
            ids.add(send.send_id)
            counts[send.window_id] += 1
            if counts[send.window_id] > window.offered:
                raise ValueError("Actual sends exceed offered count")
        return self


class WindowSummary(Model):
    window_id: str
    query_class: ClassId
    repetition: int
    phase: Phase
    stage: int | None
    start_ms: int
    end_ms: int
    offered: int
    nominal_qps: float | None
    sent: int
    actual_qps: float
    full: int
    truncated: int
    invalid: int
    unanswered: int
    confirmed_slipped: int | None
    confirmed_dropped: int | None


def summarize(evidence: ExperimentEvidence) -> list[WindowSummary]:
    by_window: dict[str, list[SendEvidence]] = defaultdict(list)
    for send in evidence.sends:
        by_window[send.window_id].append(send)
    rows = []
    for w in evidence.windows:
        sends = by_window[w.window_id]
        expected = evidence.query_classes[w.query_class].expected_rcode
        counts: Counter[Outcome] = Counter()
        for send in sends:
            if send.reply_ms is None or send.reply_ms > send.cutoff_ms:
                counts["unanswered"] += 1
            elif not send.case_match or (send.outcome == "full" and (send.rcode != expected or send.authoritative is not True)):
                counts["invalid"] += 1
            else:
                counts[send.outcome] += 1
        slipped = dropped = None
        b, a = w.counter_before, w.counter_after
        scope = (evidence.run_id, w.window_id, w.query_class)
        if (b and a and (b.run_id, b.window_id, b.query_class) == (a.run_id, a.window_id, a.query_class) == scope
                and b.generation == a.generation):
            s, d = a.slipped - b.slipped, a.dropped - b.dropped
            if s >= 0 and d >= 0 and s + d <= len(sends):
                slipped, dropped = s, d
        rows.append(WindowSummary(**w.model_dump(exclude={"counter_before", "counter_after"}), sent=len(sends),
                                  actual_qps=len(sends) * 1000 / (w.end_ms - w.start_ms), full=counts["full"],
                                  truncated=counts["truncated"], invalid=counts["invalid"], unanswered=counts["unanswered"],
                                  confirmed_slipped=slipped, confirmed_dropped=dropped))
    return rows
