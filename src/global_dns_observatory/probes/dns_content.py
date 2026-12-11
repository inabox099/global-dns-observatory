import base64
from typing import Any

import dns.exception
import dns.message
import dns.name
import dns.rcode
import dns.rdatatype

from global_dns_observatory.contracts.models import (
    Attempt, DNSContentResult, RRsetEvidence, Task, canonical, now,
)
from global_dns_observatory.probes.dns_trace.adapter import Adapter, BudgetExceeded
from global_dns_observatory.probes.registry import is_content_probe

MAX_CONTENT_QUERIES = 32
MAX_CNAME_DEPTH = 8


def _query_start(task: Task) -> tuple[str, str]:
    scope = task.policy_scope
    if scope is None:
        raise ValueError("A DNS content task requires an explicit endpoint")
    if task.probe_type == "dmarc_policy":
        return canonical(f"_dmarc.{task.target}"), "TXT"
    if task.probe_type == "dkim_key":
        selector = scope.parameters["selector"]
        return canonical(f"{selector}._domainkey.{task.target}"), "TXT"
    return task.target, {
        "mx_lookup": "MX",
        "cname_lookup": "CNAME",
        "caa_policy": "CAA",
        "spf_policy": "TXT",
        "dnssec_inventory": "DS",
        "nameserver_content": "NS",
        "https_lookup": "HTTPS",
    }[task.probe_type]


def _txt_values(rrsets: list[RRsetEvidence]) -> list[str]:
    return [
        b"".join(base64.b64decode(chunk) for chunk in record).decode("utf-8", errors="replace")
        for rrset in rrsets if rrset.rrtype == "TXT"
        for record in rrset.txt_chunks or []
    ]


def _capture(attempt: Attempt, response: dns.message.Message) -> list[RRsetEvidence]:
    values = []
    for rrset in response.answer:
        chunks = (
            [[base64.b64encode(part).decode("ascii") for part in item.strings] for item in rrset]
            if rrset.rdtype == dns.rdatatype.TXT else None
        )
        values.append(RRsetEvidence(
            measurement_id=attempt.measurement_id,
            owner=str(rrset.name.canonicalize()),
            rrtype=dns.rdatatype.to_text(rrset.rdtype),
            ttl=rrset.ttl,
            rdata=[item.to_text() for item in rrset],
            txt_chunks=chunks,
        ))
    return values


def _interpret(probe_type: str, rrsets: list[RRsetEvidence]) -> dict[str, Any]:
    records: dict[str, list[str]] = {}
    for rrset in rrsets:
        records.setdefault(rrset.rrtype, []).extend(rrset.rdata)
    if probe_type == "spf_policy":
        values = _txt_values(rrsets)
        policies = [value for value in values if value.lstrip().lower().startswith("v=spf1")]
        return {"record_count": len(policies), "multiple_records": len(policies) > 1,
                "mechanisms": [policy.split()[1:] for policy in policies]}
    if probe_type == "dmarc_policy":
        values = _txt_values(rrsets)
        policies = [value for value in values if value.lstrip().lower().startswith("v=dmarc1")]
        tags = []
        for policy in policies:
            tags.append({
                key.strip().lower(): value.strip()
                for part in policy.split(";") if "=" in part
                for key, value in [part.split("=", 1)]
            })
        return {"record_count": len(policies), "multiple_records": len(policies) > 1, "tags": tags}
    if probe_type == "caa_policy":
        return {"records": records.get("CAA", [])}
    if probe_type == "mx_lookup":
        return {"records": records.get("MX", []), "address_records": records.get("A", []) + records.get("AAAA", [])}
    if probe_type == "cname_lookup":
        return {"chain": records.get("CNAME", []), "terminal_addresses": records.get("A", []) + records.get("AAAA", [])}
    if probe_type == "dkim_key":
        tags = []
        for raw in _txt_values(rrsets):
            tags.append({key.strip().lower(): value.strip() for part in raw.split(";") if "=" in part
                         for key, value in [part.split("=", 1)]})
        return {"records": tags, "key_count": len(tags)}
    return {"records": records}


def run_dns_content(task: Task, adapter: Adapter) -> DNSContentResult:
    scope = task.policy_scope
    if scope is None or not is_content_probe(task.probe_type) or scope.probe_type != task.probe_type:
        raise ValueError("A content task with an explicit authorized endpoint is required")
    probe_type = task.probe_type
    started_at = now()
    attempts: list[Attempt] = []
    rrsets: list[RRsetEvidence] = []
    query_names: list[str] = []
    query_types: list[str] = []
    pending = [_query_start(task)]
    seen: set[tuple[str, str]] = set()
    failed = False
    budget_exhausted = False

    while pending and len(attempts) < MAX_CONTENT_QUERIES:
        qname, qtype = pending.pop(0)
        key = (canonical(qname), qtype)
        if key in seen:
            continue
        seen.add(key)
        query_names.append(key[0])
        query_types.append(key[1])
        try:
            response, attempt = adapter.query(key[0], key[1], scope.endpoint, f"content:{probe_type}")
        except BudgetExceeded:
            budget_exhausted = True
            break
        attempts.append(attempt)
        if response is None:
            failed = True
            continue
        captured = _capture(attempt, response)
        rrsets.extend(captured)
        if response.rcode() not in (dns.rcode.NOERROR, dns.rcode.NXDOMAIN):
            failed = True
            continue
        if probe_type == "mx_lookup" and key[1] == "MX":
            exchanges = {
                canonical(str(item.exchange))
                for rrset in response.answer if rrset.rdtype == dns.rdatatype.MX
                for item in rrset
                if item.exchange != dns.name.root
            }
            pending.extend((exchange, qtype) for exchange in sorted(exchanges) for qtype in ("A", "AAAA"))
        elif probe_type == "cname_lookup" and len(seen) <= MAX_CNAME_DEPTH:
            aliases = {
                canonical(str(item.target))
                for rrset in response.answer if rrset.rdtype == dns.rdatatype.CNAME
                for item in rrset
            }
            if aliases:
                alias = sorted(aliases)[0]
                pending.append((alias, "CNAME"))
                if len(seen) + len(pending) + 2 <= MAX_CNAME_DEPTH:
                    pending.extend((alias, address_type) for address_type in ("A", "AAAA"))
            elif key[1] == "CNAME" and key[0] != task.target:
                pending.extend((key[0], address_type) for address_type in ("A", "AAAA"))
        elif probe_type == "dnssec_inventory" and key[1] == "DS":
            pending.append((task.target, "DNSKEY"))
        elif probe_type == "nameserver_content" and key[1] == "NS":
            pending.append((task.target, "SOA"))

    if pending and len(attempts) >= MAX_CONTENT_QUERIES:
        failed = True
    if not attempts:
        verdict = "not_run"
    elif failed or budget_exhausted:
        verdict = "partial"
    elif rrsets:
        verdict = "records_found"
    elif any(attempt.rcode == dns.rcode.NXDOMAIN for attempt in attempts):
        verdict = "nxdomain"
    else:
        verdict = "no_data"
    completeness = "complete" if verdict in {"records_found", "nxdomain", "no_data"} else "partial"
    return DNSContentResult(
        target=task.target, endpoint=scope.endpoint, verdict=verdict, completeness=completeness,
        reason="query_budget" if budget_exhausted else "query_failed" if failed else "query_complete",
        attempt_count=len(attempts), measurement_ids=[attempt.measurement_id for attempt in attempts],
        started_at=started_at, finished_at=now(), query_names=query_names, query_types=query_types,
        probe_type=probe_type, rrsets=rrsets, findings=_interpret(probe_type, rrsets),
    )
