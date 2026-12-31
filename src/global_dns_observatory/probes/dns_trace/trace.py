import ipaddress
import os
import threading
from collections.abc import Callable, Sequence
from concurrent.futures import Future, ThreadPoolExecutor
from itertools import count
from pathlib import Path

import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdatatype

from global_dns_observatory.contracts.models import (
    Attempt, IPVersion, Record, Role, RRType, TraceResult, canonical, now, resolved_scope, scope_key,
)
from global_dns_observatory.probes.dns_trace.adapter import Adapter, BudgetExceeded, Probe
from global_dns_observatory.probes.dns_trace.referral_cache import ReferralCache

# Level 0 is every delegation on the main path; level 1 adds delegations crossed while resolving those hosts.
COMPLETION_DEPTH = 1
EXHAUSTED = {"deadline", "query_budget", "record_budget"}
# Probes are I/O bound; the shared presolv engine does the socket work, threads only wait on it.
WORKERS = 32
# Process-wide threads that run a nameserver's AAAA lookup beside its A lookup. When all are busy the
# two families run one after the other in the caller's thread, so nested walks never multiply threads.
FAMILY_THREADS = int(os.environ.get("GDO_TRACE_FAMILY_THREADS", "32"))
_family_pool = ThreadPoolExecutor(max(FAMILY_THREADS, 1), thread_name_prefix="trace-aaaa")
_family_slots = threading.BoundedSemaphore(max(FAMILY_THREADS, 1))


def _beside(fn: Callable, *args) -> Future | None:
    """Start `fn(*args)` on an idle family thread, or return None if every one is busy."""
    if FAMILY_THREADS < 1 or not _family_slots.acquire(blocking=False):
        return None

    def run():
        try:
            return fn(*args)
        finally:
            _family_slots.release()
    return _family_pool.submit(run)


def root_addresses(path: Path) -> list[str]:
    addresses = []
    for line in path.read_text().splitlines():
        if line.strip() and not line.startswith(";"):
            fields = line.split()
            if len(fields) >= 4 and fields[-2] == "A":
                addresses.append(str(ipaddress.ip_address(fields[-1])))
    if not addresses:
        raise ValueError(f"No IPv4 root endpoints in {path}")
    return addresses


class Trace:
    def __init__(self, adapter: Adapter, roots: list[str], versions: list[IPVersion] | None = None,
                 cache: ReferralCache | None = None) -> None:
        self.adapter = adapter
        self.roots = roots
        self.versions: list[IPVersion] = versions or ["v4", "v6"]
        self.records: list[Record] = []
        # Output only: identical evidence re-observed by another live query is listed once.
        self.evidence: set[tuple] = set()
        self.complete: set[str] = set()
        # Only root and TLD referrals may be reused (see `cacheable`); every answer and every other
        # referral is a fresh observation, even when another probe asked the same.
        self.cache = cache
        self.lock = threading.RLock()
        self.answered_families: set[tuple[str, str]] = set()
        self.outcomes: dict[str, str] = {}
        self.soa_checked: set[str] = set()
        # Addresses that never replied in this trace; fallbacks skip them instead of waiting for the same
        # timeouts again. One that answered before only ignored that name, so it stays usable. Some servers
        # drop only AAAA queries, so silence to AAAA skips only later AAAA queries. Per-server checks still
        # probe every address.
        self.unresponsive: set[str] = set()
        self.unresponsive_aaaa: set[str] = set()
        self.responsive: set[str] = set()

    def admit(self, count: int) -> None:
        """Called under the lock before `count` new records are stored; may refuse them."""

    def record(self, rrset, role: Role, zone: str, parent: str | None, attempt: Attempt) -> None:
        kinds: dict[int, RRType] = {2: "NS", 6: "SOA", 1: "A", 28: "AAAA"}
        kind = kinds.get(rrset.rdtype)
        if kind is None:
            return
        owner = canonical(rrset.name.to_text())
        with self.lock:
            fresh = {}
            for value in rrset:
                text = value.to_text().lower()
                key = (zone, parent, owner, kind, text, role, rrset.ttl, attempt.endpoint)
                if key not in self.evidence:
                    fresh[key] = text
            if not fresh:
                return
            self.admit(len(fresh))
            self.evidence.update(fresh)
            for text in fresh.values():
                self.records.append(Record(
                    measurement_id=attempt.measurement_id, zone=zone, parent_zone=parent,
                    owner=owner, rrtype=kind, value=text,
                    role=role, ttl=rrset.ttl, endpoint=attempt.endpoint, observed_at=attempt.finished_at,
                ))

    def snapshot(self) -> list[Record]:
        with self.lock:
            return list(self.records)

    def parallel(self, tasks: Sequence[Callable[[], object]]) -> None:
        """Run independent probes at once; budget exhaustion wins over any other failure."""
        if not tasks:
            return
        with ThreadPoolExecutor(min(len(tasks), WORKERS), thread_name_prefix="trace") as pool:
            futures = [pool.submit(task) for task in tasks]
        errors = [error for future in futures if (error := future.exception()) is not None]
        for error in errors:
            if isinstance(error, BudgetExceeded) and str(error) in EXHAUSTED:
                raise error
        if errors:
            raise errors[0]

    def usable(self, ip: str) -> bool:
        address = ipaddress.ip_address(ip)
        if self.adapter.fixture_endpoint is not None and ip == self.adapter.fixture_endpoint[0]:
            return True
        return not (address.is_multicast or address.is_unspecified) and f"v{address.version}" in self.versions

    def eligible_host(self, name: str) -> bool:
        """May this learned NS name supply glue or be resolved as a dependency?"""
        return True

    def ask(self, name: str, kind: str, endpoints: list[str], branch: str):
        for ip in dict.fromkeys(endpoints):
            if not self.usable(ip) or ip in self.unresponsive or (kind == "AAAA" and ip in self.unresponsive_aaaa):
                continue
            parent = None
            for retry in range(2):
                reply, attempt = self.adapter.query(name, kind, ip, branch, parent=parent)
                parent = attempt.measurement_id
                if reply is not None:
                    self.responsive.add(ip)
                if reply is not None and reply.flags & dns.flags.TC:
                    reply, attempt = self.adapter.query(name, kind, ip, branch, "tcp", parent)
                if reply is not None and not reply.flags & dns.flags.TC:
                    if reply.rcode() not in {dns.rcode.SERVFAIL, dns.rcode.REFUSED}:
                        return reply, attempt
                if reply is not None:
                    break
            else:
                if kind == "AAAA":
                    self.unresponsive_aaaa.add(ip)
                elif ip not in self.responsive:
                    self.unresponsive.add(ip)
        raise BudgetExceeded("no_responding_authority")

    def addresses(self, name: str, branch: str, depth: int, chain: tuple[str, ...] = ()) -> list[str]:
        if not self.eligible_host(name):
            raise BudgetExceeded("ineligible_host")
        # A host already being resolved further up this dependency chain is a loop, as in a serial walk.
        if name in chain:
            raise BudgetExceeded("address_dependency_loop")
        chain = (*chain, name)

        def family(kind: str) -> tuple[list[str], str]:
            try:
                reply, attempt, zone = self.walk(name, kind, branch, depth, chain)
            except BudgetExceeded as exc:
                if str(exc) in EXHAUSTED:
                    raise
                return [], f"failed:{exc}"
            found = []
            rcode = reply.rcode()
            for rrset in (reply.answer if rcode == dns.rcode.NOERROR else ()):
                if rrset.name.to_text().lower() == name and dns.rdatatype.to_text(rrset.rdtype) == kind:
                    self.record(rrset, "resolved", zone, None, attempt)
                    found.extend(r.address for r in rrset)
            if rcode in {dns.rcode.NOERROR, dns.rcode.NXDOMAIN}:
                with self.lock:
                    self.answered_families.add((name, kind))
                    self.complete.add(resolved_scope(name, zone, attempt.endpoint))
            if found:
                return found, "resolved"
            if rcode == dns.rcode.NXDOMAIN:
                return found, "nxdomain"
            if any(rr.rdtype in {dns.rdatatype.CNAME, dns.rdatatype.DNAME} for rr in reply.answer):
                return found, "alias"
            if rcode == dns.rcode.NOERROR:
                return found, "nodata"
            return found, f"failed:rcode={rcode}"

        # Both families are independent live lookups from the root, so they run at once when a thread is free.
        pending = _beside(family, "AAAA")
        try:
            first: tuple[list[str], str] | BudgetExceeded = family("A")
        except BudgetExceeded as exc:
            first = exc
        try:
            second: tuple[list[str], str] | BudgetExceeded = pending.result() if pending else family("AAAA")
        except BudgetExceeded as exc:
            second = exc
        values = []
        outcomes = []
        for result in (first, second):
            if not isinstance(result, BudgetExceeded):
                values.extend(result[0])
                outcomes.append(result[1])
        # Also on budget exhaustion, so a host keeps the outcome of the family that did resolve.
        if outcomes:
            # Any address wins; otherwise an incomplete lookup outranks a conclusive empty answer.
            ranked = ["resolved"] + [o for o in outcomes if o.startswith("failed:")] + ["nxdomain", "alias", "nodata"]
            with self.lock:
                self.outcomes[name] = next(o for o in ranked if o in outcomes)
        for result in (first, second):
            if isinstance(result, BudgetExceeded):
                raise result
        return values

    def cacheable(self, zone: str, branch: str) -> bool:
        """Root referrals are reused by every walk; TLD referrals only by nameserver address lookups."""
        return self.cache is not None and (zone == "." or (zone.count(".") == 1 and branch.startswith("address:")))

    def walk(self, name: str, kind: str, branch: str, depth: int = 0, chain: tuple[str, ...] = (),
             live: bool = False):
        """Iterate from the root on live answers, reusing only cached root/TLD referrals unless `live`."""
        target = dns.name.from_text(name)
        zone, endpoints, hosts = ".", list(self.roots), []
        seen = set()
        cached: tuple[str, str] | None = None
        # Each referral must be strictly below the current zone and at or above the target, so the
        # walk ends after at most one hop per target label.
        for hop in count():
            if not live and self.cache is not None and self.cacheable(zone, branch):
                hit = self.cache.get(zone, name)
                # The walked name's own delegation and glue are always observed live.
                if (hit is not None and hit.cut != name and hit.cut not in seen
                        and any(self.usable(ip) for ip in hit.endpoints)):
                    seen.add(hit.cut)
                    cached = (zone, hit.cut)
                    zone, endpoints = hit.cut, list(hit.endpoints)
                    hosts = [host for host in hit.hosts if self.eligible_host(host)]
                    continue
            try:
                reply, attempt = self.ask(name, kind, endpoints, f"{branch}/{hop}")
            except BudgetExceeded as exc:
                if str(exc) != "no_responding_authority":
                    raise
                if cached is not None and cached[1] == zone and self.cache is not None:
                    # A stale referral: forget it and repeat the whole walk live.
                    self.cache.drop(*cached)
                    return self.walk(name, kind, branch, depth, chain, live=True)
                for host in hosts:
                    try:
                        alternatives = self.addresses(host, f"address:{host}", depth + 1, chain)
                        reply, attempt = self.ask(name, kind, alternatives, f"{branch}/{hop}/alternate")
                        break
                    except BudgetExceeded as fallback:
                        if str(fallback) in EXHAUSTED:
                            raise
                else:
                    raise
            if reply.flags & dns.flags.AA:
                return reply, attempt, zone
            referrals = [
                rr for rr in reply.authority
                if rr.rdtype == dns.rdatatype.NS and target.is_subdomain(rr.name)
                and rr.name.is_subdomain(dns.name.from_text(zone)) and rr.name.to_text() != zone
            ]
            if not referrals:
                raise BudgetExceeded(f"no_valid_referral:rcode={reply.rcode()}")
            referral = max(referrals, key=lambda rr: len(rr.name.labels))
            cut = canonical(referral.name.to_text())
            if cut in seen:
                raise BudgetExceeded("referral_loop")
            seen.add(cut)
            self.record(referral, "parent_ns", cut, zone, attempt)
            with self.lock:
                self.complete.add(scope_key("parent_ns", cut, zone, attempt.endpoint))
                self.complete.add(scope_key("glue", cut, zone, attempt.endpoint))
            hosts = [host for rr in referral if self.eligible_host(host := canonical(rr.target.to_text()))]
            endpoints = []
            ttl = referral.ttl
            for additional in reply.additional:
                owner = canonical(additional.name.to_text())
                if additional.rdtype in {dns.rdatatype.A, dns.rdatatype.AAAA}:
                    # Associated sibling glue is valid within the supplying parent's bailiwick.
                    usable = owner in hosts and additional.name.is_subdomain(dns.name.from_text(zone))
                    self.record(additional, "glue" if usable else "additional", cut, zone, attempt)
                    if usable:
                        endpoints.extend(r.address for r in additional)
                        ttl = min(ttl, additional.ttl)
            if not any(self.usable(ip) for ip in endpoints):
                for host in hosts:
                    endpoints = self.addresses(host, f"address:{host}", depth + 1, chain)
                    if any(self.usable(ip) for ip in endpoints):
                        break
            if not any(self.usable(ip) for ip in endpoints):
                raise BudgetExceeded("no_usable_address")
            if self.cache is not None and self.cacheable(zone, branch):
                self.cache.put(zone, cut, hosts, endpoints, ttl)
            zone = cut
        raise AssertionError("unreachable")

    def ns_hosts(self) -> dict[str, set[str]]:
        hosts: dict[str, set[str]] = {}
        for record in self.snapshot():
            if record.role in {"parent_ns", "child_ns"}:
                hosts.setdefault(record.value, set()).add(record.zone)
        return hosts

    def has_glue(self, host: str) -> bool:
        return any(r.role == "glue" and r.owner == host for r in self.snapshot())

    def resolve_one(self, host: str) -> None:
        with self.lock:
            if host in self.outcomes:
                return
        if self.has_glue(host):
            return
        try:
            self.addresses(host, f"address:{host}", 1)
        except BudgetExceeded as exc:
            if str(exc) in EXHAUSTED:
                raise
            with self.lock:
                self.outcomes[host] = f"failed:{exc}"

    def resolve(self, hosts: list[str]) -> None:
        self.parallel([lambda host=host: self.resolve_one(host) for host in hosts])

    def check_servers(self, zone: str) -> None:
        records = self.snapshot()
        hosts = {r.value for r in records if r.zone == zone and r.role in {"parent_ns", "child_ns"}
                 and self.eligible_host(r.value)}
        endpoints: dict[str, str] = {}
        for record in records:
            if record.role in {"glue", "resolved"} and record.owner in hosts:
                endpoints.setdefault(record.value, record.owner)
        with self.lock:
            due = [(ip, host) for ip, host in sorted(endpoints.items()) if ip not in self.soa_checked and self.usable(ip)]
            self.soa_checked.update(ip for ip, _ in due)
        if not due:
            return
        # One attempt per address, all addresses at once: a timeout here is itself the per-server observation.
        replies, stop = self.adapter.query_many([Probe(zone, "SOA", ip, f"server-check:{host}") for ip, host in due])
        truncated = [(i, attempt) for i, (reply, attempt) in enumerate(replies)
                     if reply is not None and reply.flags & dns.flags.TC]
        if truncated and stop is None:
            retried, stop = self.adapter.query_many([
                Probe(zone, "SOA", attempt.endpoint, attempt.branch, "tcp", attempt.measurement_id)
                for _, attempt in truncated
            ])
            for (i, _), result in zip(truncated, retried, strict=False):
                replies[i] = result
        for reply, attempt in replies:
            if reply is None or reply.flags & dns.flags.TC or not reply.flags & dns.flags.AA or reply.rcode() != 0:
                continue
            apex = [rr for rr in reply.answer if rr.rdtype == dns.rdatatype.SOA and canonical(rr.name.to_text()) == zone]
            for rrset in apex:
                self.record(rrset, "soa", zone, None, attempt)
            if apex:
                with self.lock:
                    self.complete.add(scope_key("soa", zone, None, attempt.endpoint))
        if stop is not None:
            raise stop

    def extend(self, target: str, established: bool, alongside: Sequence[Callable[[], object]] = ()) -> None:
        level0 = self.ns_hosts()
        mine = sorted(h for h, zones in level0.items() if target in zones)
        others = sorted(h for h, zones in level0.items() if target not in zones)
        reason = "depth_limit"
        try:
            # Tiers keep budget priority (target hosts, then the rest, then hosts they introduced);
            # every probe within a tier runs at once.
            check = [lambda: self.check_servers(target)] if established else []
            self.parallel([*alongside, *check, *(lambda host=host: self.resolve_one(host) for host in mine)])
            self.parallel(check + [lambda host=host: self.resolve_one(host) for host in others])
            self.resolve(sorted(set(self.ns_hosts()) - set(level0)))
        except BudgetExceeded as exc:
            reason = str(exc) if str(exc) in EXHAUSTED else "aborted"
        for host in self.ns_hosts():
            if host not in self.outcomes and not self.has_glue(host):
                self.outcomes[host] = f"skipped:{reason}"

    def bootstrap(self, target: str = ".") -> None:
        # The root's own authority is re-confirmed once per cache period, and on every trace of the root.
        if self.cache is not None and target != "." and self.cache.root_verified():
            return
        # The root is a bootstrap authority, not a fictional parent referral.
        root, attempt = self.ask(".", "SOA", self.roots, "bootstrap")
        root_soa = [rr for rr in root.answer if rr.rdtype == dns.rdatatype.SOA and rr.name == dns.name.root]
        if not root.flags & dns.flags.AA or root.rcode() != 0 or not root_soa:
            raise BudgetExceeded("invalid_root_authority")
        for rrset in root_soa:
            self.record(rrset, "soa", ".", None, attempt)
        if self.cache is not None:
            self.cache.verify_root(min(rr.ttl for rr in root_soa))

    def run(self, target: str) -> TraceResult:
        started = now()
        reason = "answer"
        completeness = "complete"
        established = False
        apex_endpoint = ""
        try:
            with ThreadPoolExecutor(1, thread_name_prefix="trace-root") as pool:
                root = pool.submit(self.bootstrap, target)
                try:
                    main: tuple | BudgetExceeded = self.walk(target, "NS", "main")
                except BudgetExceeded as exc:
                    main = exc
            root.result()  # A bootstrap failure outranks the main walk's, as when it ran first.
            if isinstance(main, BudgetExceeded):
                raise main
            reply, attempt, zone = main
            if reply.rcode() != dns.rcode.NOERROR:
                raise BudgetExceeded(f"authoritative_negative:rcode={reply.rcode()}")
            if any(rr.rdtype in {dns.rdatatype.CNAME, dns.rdatatype.DNAME} for rr in reply.answer):
                raise BudgetExceeded("target_alias_not_zone")
            child = [rr for rr in reply.answer if rr.rdtype == dns.rdatatype.NS and canonical(rr.name.to_text()) == target]
            if not child or zone != target:
                raise BudgetExceeded("target_apex_not_established")
            for rrset in child:
                self.record(rrset, "child_ns", target, None, attempt)
            self.complete.add(scope_key("child_ns", target, None, attempt.endpoint))
            established = True
            self.soa_checked.add(apex_endpoint := attempt.endpoint)
        except BudgetExceeded as exc:
            completeness, reason = "partial", str(exc)
        apex_failure: list[BudgetExceeded] = []

        def apex_soa() -> None:
            try:
                soa, soa_attempt = self.ask(target, "SOA", [apex_endpoint], "child-soa")
                apex = [rr for rr in soa.answer
                        if rr.rdtype == dns.rdatatype.SOA and canonical(rr.name.to_text()) == target]
                if not soa.flags & dns.flags.AA or soa.rcode() != 0 or not apex:
                    raise BudgetExceeded("child_soa_unavailable")
                for rrset in apex:
                    self.record(rrset, "soa", target, None, soa_attempt)
                with self.lock:
                    self.complete.add(scope_key("soa", target, None, soa_attempt.endpoint))
            except BudgetExceeded as exc:
                apex_failure.append(exc)

        self.extend(target, established, [apex_soa] if established else [])
        if apex_failure:
            completeness, reason = "partial", str(apex_failure[0])
        return TraceResult(
            target=target, completeness=completeness, reason=reason,
            records=self.records, attempt_count=len(self.adapter.attempts),
            scope_complete=sorted(self.complete), started_at=started, finished_at=now(),
            address_outcomes=self.outcomes, ip_versions=self.versions,
        )
