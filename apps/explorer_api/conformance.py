"""Direct per-server conformance queries backing the Zone health tab.

After the trace, every public address of the target zone's nameservers receives
a fixed set of queries modelled on Zonemaster's Connectivity and Nameserver
test plans, and the parent servers receive a referral-size query. All queries
run in parallel; nothing is cached or reused across runs. Only reviewed summary
fields are kept: no raw packets or zone data (an offered AXFR is cut off after
its first message and only reported as allowed).
"""

import errno
import ipaddress
import secrets
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime

import dns.edns
import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.query
import dns.rcode
import dns.rdataclass
import dns.rdatatype as rt

from global_dns_observatory.contracts.models import TraceResult
from global_dns_observatory.probes.pacing import pacer

from .discovery_policy import public_unicast

_TIMEOUT = 2.0
_ENDPOINT_LIMIT = 32
_PARENT_LIMIT = 8
_WORKERS = 128
UNKNOWN_OPTION = 65001  # Local/experimental EDNS option code range (RFC 6891).
UNKNOWN_FLAG = 0x0080  # A reserved Z bit of the EDNS header.
_RECURSION_PROBE = "xx--{}.xx--cannot-exist."


def mixed_case(name: dns.name.Name) -> dns.name.Name:
    labels = []
    for label in name.labels:
        text = bytearray(label)
        for i, c in enumerate(text):
            if 0x61 <= c <= 0x7a and i % 2 == 0:
                text[i] = c - 32
        labels.append(bytes(text))
    return dns.name.Name(labels)


def _banner(resp: dns.message.Message) -> str | None:
    for rrset in resp.answer:
        if rrset.rdtype == rt.TXT:
            for rdata in rrset:
                text = b" ".join(rdata.strings).decode("ascii", "replace")  # type: ignore[attr-defined]
                return "".join(c if c.isprintable() else "?" for c in text).strip()[:80] or None
    return None


def summarize(resp: dns.message.Message, query: dns.message.Message, elapsed: float, size: int | None) -> dict:
    question = resp.question[0] if resp.question else None
    out = {
        "outcome": "response", "duration_ms": round(elapsed * 1000, 1), "rcode": int(resp.rcode()),
        "aa": bool(resp.flags & dns.flags.AA), "tc": bool(resp.flags & dns.flags.TC),
        "ra": bool(resp.flags & dns.flags.RA), "size": size,
        "edns_version": resp.edns if resp.edns >= 0 else None,
        "edns_z": (resp.ednsflags & 0x7FFF) if resp.edns >= 0 else None,
        "edns_options": sorted({int(o.otype) for o in resp.options}) if resp.edns >= 0 else [],
        "answer": [{"owner": r.name.to_text(), "type": rt.to_text(r.rdtype), "count": len(r)} for r in resp.answer][:8],
        "authority": [{"owner": r.name.to_text(), "type": rt.to_text(r.rdtype), "count": len(r)}
                      for r in resp.authority][:8],
        "question_case_preserved": question is not None and question.name.labels == query.question[0].name.labels,
    }
    if query.question[0].rdclass == dns.rdataclass.CH:
        out["banner"] = _banner(resp) if resp.rcode() == dns.rcode.NOERROR else None
    return out


# Failures of the probe host itself (e.g. no IPv6 route), which say nothing about the server.
_LOCAL_ERRNOS = {errno.ENETUNREACH, errno.EADDRNOTAVAIL, errno.EAFNOSUPPORT}


def network_error(exc: BaseException) -> dict:
    if isinstance(exc, OSError) and exc.errno in _LOCAL_ERRNOS:
        return {"outcome": "no_route"}
    return {"outcome": "network_error"}


def send(endpoint: str, query: dns.message.Message, tcp: bool = False, retries: int = 1) -> dict:
    """One query, one retry on UDP timeout. A response from another source is an error, not ignored."""
    for attempt in range(retries + 1):
        pacer("discovery").wait(endpoint)
        started = time.monotonic()
        try:
            if tcp:
                resp = dns.query.tcp(query, endpoint, timeout=_TIMEOUT)
                return summarize(resp, query, time.monotonic() - started, None)
            resp, wire = _udp(query, endpoint)
            return summarize(resp, query, time.monotonic() - started, wire)
        except dns.query.UnexpectedSource:
            return {"outcome": "unexpected_source"}
        except dns.exception.Timeout:
            if tcp or attempt == retries:
                return {"outcome": "timeout"}
        except (OSError, EOFError) as exc:
            return network_error(exc)
        except dns.exception.DNSException as exc:
            return {"outcome": "malformed", "error": type(exc).__name__}
    return {"outcome": "timeout"}


def _udp(query: dns.message.Message, endpoint: str) -> tuple[dns.message.Message, int]:
    resp = dns.query.udp(query, endpoint, timeout=_TIMEOUT, ignore_unexpected=False,
                         ignore_trailing=True, raise_on_truncation=False)
    return resp, len(resp.to_wire())


def make(name, rdtype, *, edns: int | None = 0, payload: int = 1232, ednsflags: int = 0,
         options=None, rd: bool = False, dnssec: bool = False, rdclass=dns.rdataclass.IN) -> dns.message.Message:
    q = dns.message.make_query(name, rdtype, rdclass, use_edns=False if edns is None else edns,
                               payload=payload, ednsflags=ednsflags, options=options, want_dnssec=dnssec)
    if not rd:
        q.flags &= ~dns.flags.RD
    return q


def axfr(endpoint: str, zone: dns.name.Name) -> dict:
    """Request AXFR and read only its first message: is a transfer offered to anyone?"""
    query = make(zone, rt.AXFR, edns=None)
    pacer("discovery").wait(endpoint)
    started = time.monotonic()
    try:
        resp = dns.query.tcp(query, endpoint, timeout=_TIMEOUT)
    except dns.exception.Timeout:
        return {"outcome": "timeout"}
    except (OSError, EOFError) as exc:
        return network_error(exc)
    except dns.exception.DNSException as exc:
        return {"outcome": "malformed", "error": type(exc).__name__}
    return {"outcome": "response", "duration_ms": round((time.monotonic() - started) * 1000, 1),
            "rcode": int(resp.rcode()), "aa": bool(resp.flags & dns.flags.AA),
            "transfer_allowed": resp.rcode() == dns.rcode.NOERROR and bool(resp.answer)
            and resp.answer[0].rdtype == rt.SOA}


def tests(zone: dns.name.Name) -> dict[str, tuple]:
    """Test name → (query factory, TCP). A fresh message is built for every endpoint."""
    plan = {
        "soa_udp": (lambda: make(zone, rt.SOA), False),
        "soa_udp_noedns": (lambda: make(zone, rt.SOA, edns=None), False),
        "ns_udp": (lambda: make(zone, rt.NS), False),
        "soa_tcp": (lambda: make(zone, rt.SOA), True),
        "ns_tcp": (lambda: make(zone, rt.NS), True),
        "aaaa_udp": (lambda: make(zone, rt.AAAA), False),
        "edns_version1": (lambda: make(zone, rt.SOA, edns=1), False),
        "edns_unknown_option": (lambda: make(zone, rt.SOA, options=[dns.edns.GenericOption(dns.edns.OptionType.make(UNKNOWN_OPTION), b"")]), False),
        "edns_unknown_flag": (lambda: make(zone, rt.SOA, ednsflags=UNKNOWN_FLAG), False),
        "edns_512_do": (lambda: make(zone, rt.DNSKEY, payload=512, dnssec=True), False),
        "version_bind": (lambda: make("version.bind.", rt.TXT, rdclass=dns.rdataclass.CH), False),
        "recursion": (lambda: make(_RECURSION_PROBE.format(secrets.token_hex(6)), rt.A, rd=True), False),
    }
    if zone != dns.name.root:
        plan["upward_referral"] = (lambda: make(dns.name.root, rt.NS), False)
        plan["mixed_case_soa"] = (lambda: make(mixed_case(zone), rt.SOA), False)
    return plan


def targets(result: TraceResult, zone: str) -> tuple[dict[str, list[str]], list[str], int]:
    """Public addresses of the zone's nameservers (→ hosts), parent endpoints, and total address count."""
    hosts = {r.value for r in result.records if r.zone == zone and r.role in {"parent_ns", "child_ns"}}
    endpoints: dict[str, list[str]] = {}
    for r in result.records:
        if r.owner in hosts and r.role in {"glue", "resolved"} and r.rrtype in {"A", "AAAA"} and public_unicast(r.value):
            owners = endpoints.setdefault(r.value, [])
            if r.owner not in owners:
                owners.append(r.owner)
    parents = sorted({r.endpoint for r in result.records if r.zone == zone and r.role == "parent_ns"
                      and r.endpoint and public_unicast(r.endpoint)})
    chosen = dict(sorted(endpoints.items())[:_ENDPOINT_LIMIT])
    return chosen, parents[:_PARENT_LIMIT], len(endpoints)


def _one(endpoint: str, zone: dns.name.Name, test: str, factory, tcp: bool) -> tuple[str, str, dict]:
    return endpoint, test, axfr(endpoint, zone) if test == "axfr" else send(endpoint, factory(), tcp)


def probe(zone: str, result: TraceResult) -> dict:
    observed = datetime.now(UTC).isoformat()
    name = dns.name.from_text(zone)
    endpoints, parents, total = targets(result, zone)
    plan = {**tests(name), "axfr": (None, True)}
    out = {ip: {"endpoint": ip, "family": f"v{ipaddress.ip_address(ip).version}", "hosts": hosts, "tests": {}}
           for ip, hosts in endpoints.items()}
    with ThreadPoolExecutor(_WORKERS, thread_name_prefix="conformance") as pool:
        jobs = [pool.submit(_one, ip, name, test, factory, tcp)
                for ip in endpoints for test, (factory, tcp) in plan.items()]
        referrals = [(ip, pool.submit(send, ip, make(name, rt.NS, edns=None))) for ip in parents]
        for job in jobs:
            ip, test, res = job.result()
            out[ip]["tests"][test] = res
    return {"observed_at": observed, "finished_at": datetime.now(UTC).isoformat(), "zone": zone,
            "endpoints": [out[ip] for ip in endpoints], "endpoint_count": total, "endpoint_limit": _ENDPOINT_LIMIT,
            "parent_referrals": [{"endpoint": ip, **job.result()} for ip, job in referrals]}
