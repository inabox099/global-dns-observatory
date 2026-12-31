"""Public explorer worker entry point.

Run from the application directory containing config/root-hints.txt. Discovery
and its direct samples have no query or time cap; the independent zone validator
enforces its own limits. Only per-server samples are exposed:
server-check attempts, plus the trace's apex SOA query relabelled to the
nameserver that answered it (that address is not re-checked by the trace).
"""

import logging
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from itertools import islice
from pathlib import Path

from global_dns_observatory.contracts.models import TraceResult, now
from global_dns_observatory.probes.dns_trace.adapter import Adapter, BudgetExceeded, Probe, reachable_versions
from global_dns_observatory.probes.dns_trace.referral_cache import shared_cache
from global_dns_observatory.probes.dns_trace.trace import Trace, root_addresses

from . import discovery_queue
from .discovery_policy import public_name, public_unicast

_ROOT_HINTS = Path("config/root-hints.txt")
_SAMPLE_LIMIT = 3
_RECORD_LIMIT = 512
_SAMPLE_BRANCH = "server-check:"
_APEX_BRANCH = "child-soa"


class PublicAdapter(Adapter):
    category = "discovery"

    def __init__(self) -> None:
        super().__init__()
        self.samples: list[dict] = []

    def destination_port(self, endpoint: str) -> int:
        if not public_unicast(endpoint):
            raise BudgetExceeded("non_unicast_endpoint")
        return 53

    def screen(self, probe: Probe) -> Probe:
        try:
            target = public_name(probe.name)
        except ValueError as exc:
            raise BudgetExceeded("invalid_dns_name") from exc
        if probe.recursion_desired or probe.rrtype not in {"NS", "SOA", "A", "AAAA"}:
            raise BudgetExceeded("disallowed_query")
        return replace(probe, name=target)

    def attempt(self, probe: Probe, port, message, result, started, start):
        reply, attempt = super().attempt(probe, port, message, result, started, start)
        if probe.branch.startswith(_SAMPLE_BRANCH) or probe.branch == _APEX_BRANCH:
            sample = attempt.model_dump(mode="json", exclude={"request_wire", "response_wire"})
            sample["region"] = "local"  # Same single vantage as the explorer snapshot.
            if reply is not None and reply.edns >= 0:
                sample["edns_version"] = reply.edns
            self.samples.append(sample)
        return reply, attempt


class PublicTrace(Trace):
    adapter: PublicAdapter

    def admit(self, count: int) -> None:
        # Reject the entire RRset rather than claiming a complete truncated set.
        if len(self.records) + count > _RECORD_LIMIT:
            self.adapter.exhausted = "record_budget"
            raise BudgetExceeded("record_budget")

    def usable(self, ip: str) -> bool:
        return public_unicast(ip) and super().usable(ip)

    def eligible_host(self, name: str) -> bool:
        try:
            return public_name(name) != "."
        except ValueError:
            return False

    def run_host(self, target: str) -> TraceResult:
        started = now()
        complete = False
        try:
            values = self.addresses(target, f"address:{target}", 0)
            reason = self.outcomes[target]
            complete = all((target, kind) in self.answered_families for kind in ("A", "AAAA"))
            if not complete and reason == "resolved":
                reason = "incomplete_address_lookup"
            # Ask about the host itself with RD=0. This measures a response,
            # not whether the endpoint serves the enclosing (or any) zone.
            endpoints = (ip for ip in dict.fromkeys(values) if self.usable(ip))
            _, stop = self.adapter.query_many([Probe(target, "A", ip, _SAMPLE_BRANCH + target)
                                               for ip in islice(endpoints, _SAMPLE_LIMIT)])
            if stop is not None:
                raise stop
        except BudgetExceeded as exc:
            reason = str(exc)
            self.outcomes.setdefault(target, f"failed:{reason}")
            complete = False
        return TraceResult(
            target=target, completeness="complete" if complete else "partial", reason=reason,
            records=self.records, attempt_count=len(self.adapter.attempts), scope_complete=sorted(self.complete),
            started_at=started, finished_at=now(), address_outcomes=self.outcomes, ip_versions=self.versions,
        )


def attribute_apex_samples(result: TraceResult, samples: list[dict]) -> list[dict]:
    """Label apex SOA samples with the target nameserver whose address answered, like check_servers."""
    hosts = {r.value for r in result.records if r.zone == result.target and r.role in {"parent_ns", "child_ns"}}
    owners: dict[str, str] = {}
    for record in result.records:
        if record.role in {"glue", "resolved"} and record.owner in hosts:
            owners.setdefault(record.value, record.owner)
    kept = []
    for sample in samples:
        if sample["branch"] == _APEX_BRANCH:
            if sample["endpoint"] not in owners:
                continue
            sample["branch"] = _SAMPLE_BRANCH + owners[sample["endpoint"]]
        kept.append(sample)
    return kept


def collect(kind: str, name: str) -> dict:
    target = public_name(name)
    if kind not in {"zone", "nameserver"} or (kind == "nameserver" and target == "."):
        raise ValueError("invalid_discovery_target")
    rdap = None
    conformance = None
    with PublicAdapter() as adapter:
        trace = PublicTrace(adapter, root_addresses(_ROOT_HINTS), reachable_versions(), shared_cache())
        if kind == "zone":
            from .validation import validate_zone

            # RDAP and the independent validator have their own budgets and run alongside the trace.
            with ThreadPoolExecutor(2, thread_name_prefix="enrichment") as pool:
                validation = pool.submit(validate_zone, target)
                registration = pool.submit(collect_registration, target) if target != "." else None
                result = trace.run(target)
                # Conformance queries need the trace's nameserver addresses; they overlap the enrichments.
                conformance = health_probes(target, result)
                dnssec = validation.result()
                rdap = registration.result()["result"] if registration else None
        else:
            result = trace.run_host(target)
            dnssec = {"status": "not_validated", "reason": "nameserver_address_lookup"}
    if adapter.exhausted:
        result.completeness = "partial"
        result.reason = adapter.exhausted
    return {
        "result": result.model_dump(mode="json"),
        "attempts": attribute_apex_samples(result, adapter.samples),
        "dnssec": dnssec,
        "rdap": rdap,
        "conformance": conformance,
        # Not stored with the run: the worker hands these to the observatory discovery queue.
        "_discovery": discovery_queue.from_attempts(adapter.attempts),
    }


def health_probes(zone: str, result: TraceResult) -> dict | None:
    """Direct conformance queries and recursive name/PTR/ASN lookups, run concurrently.

    A failure here only loses Zone health evidence, never the trace, validation or RDAP.
    """
    try:
        from . import conformance
        from .validation import lookup_names

        endpoints, _, _ = conformance.targets(result, zone)
        hosts = sorted({r.value for r in result.records if r.zone == zone and r.role in {"parent_ns", "child_ns"}})
        with ThreadPoolExecutor(2, thread_name_prefix="health") as pool:
            lookups = pool.submit(lookup_names, hosts, list(endpoints))
            probes = conformance.probe(zone, result)
            return {**probes, "lookups": lookups.result()}
    except Exception:
        logging.getLogger(__name__).exception("health probes failed for %s", zone)
        return None


def collect_registration(name: str) -> dict:
    from global_dns_observatory.probes.rdap import lookup_rdap

    target = public_name(name)
    if target == ".":
        raise ValueError("RDAP requires a public domain name")
    return {"result": lookup_rdap(target).model_dump(mode="json")}
