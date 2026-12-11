"""Deterministic synthetic evidence fixture for rate-limit tests and demos."""

from global_dns_observatory.contracts.rate_limit import (
    ConfiguredRRL, CounterSnapshot, ExperimentEvidence, Phase, QueryClass, SendEvidence, WindowEvidence,
)


def reference_evidence() -> ExperimentEvidence:
    run = "synthetic-v1"
    queries = {
        "apex_soa": QueryClass(qname="rrl.test.", qtype="SOA", expected_rcode=0),
        "absent_a": QueryClass(qname="_rrl-absent.rrl.test.", qtype="A", expected_rcode=3),
    }
    windows: list[WindowEvidence] = []
    sends: list[SendEvidence] = []
    clock = 0

    def add(kind: str, rep: int, phase: Phase, stage: int | None, offered: int, full: int, slip: int = 0) -> None:
        nonlocal clock
        start = clock
        clock += 1000
        wid = f"w{len(windows)}"
        scope = dict(run_id=run, window_id=wid, query_class=kind, generation=f"{kind}-{rep}")
        windows.append(WindowEvidence(window_id=wid, query_class=kind, repetition=rep, phase=phase, stage=stage,
                                      start_ms=start, end_ms=clock, offered=offered,
                                      counter_before=CounterSnapshot(slipped=1, dropped=1, **scope),
                                      counter_after=CounterSnapshot(slipped=1 + slip, dropped=1 + offered - full - slip, **scope)))
        for i in range(offered):
            stamp = start + i * 1000 // offered
            outcome = "full" if i < full else "truncated" if i < full + slip else "unanswered"
            sends.append(SendEvidence(send_id=f"{wid}-{i}", window_id=wid, sent_ms=stamp, cutoff_ms=stamp + 250,
                                      reply_ms=None if outcome == "unanswered" else stamp + 1, outcome=outcome,
                                      rcode=queries[kind].expected_rcode if outcome != "unanswered" else None,
                                      authoritative=True if outcome == "full" else None,
                                      case_match=outcome != "unanswered"))

    rates = {"apex_soa": 4, "absent_a": 12}
    for kind in queries:
        for rep in (1, 2):
            add(kind, rep, "baseline", None, 1, 1)
            for index, offered in enumerate((4, 12, 20), 1):
                full = min(offered, rates[kind])
                add(kind, rep, "control", index, 1, 1)
                add(kind, rep, "stage", index, offered, full, (offered - full) // 4)
                if offered > full:
                    add(kind, rep, "recovery", index, 1, 0)
                    add(kind, rep, "recovery", index, 1, 1)
                    break
    return ExperimentEvidence(schema_version=2, run_id=run, fixture="virtual authoritative fixture", source="synthetic",
                              zone="rrl.test.", query_classes=queries,
                              configured=ConfiguredRRL(provenance="synthetic fixture parameters", window_ms=3000, slip=4,
                                                       rates_qps=rates), windows=windows, sends=sends)
