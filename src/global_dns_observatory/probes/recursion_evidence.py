"""Out-of-zone recursion verdicts, shared by the worker and the ingestion validator.

Each run asks the nameserver (RD=1) for a fresh random name under unrelated public domains,
following Zonemaster NAMESERVER01. Only an answer the server could not hold itself counts as
recursion: a non-authoritative answer, or a negative answer carrying the queried domain's SOA.
RA=1 alone is never treated as proof.
"""
import base64
import re
import secrets
from typing import Literal

import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdatatype

from global_dns_observatory.contracts.models import Attempt, RecursionResult, canonical

OUT_OF_ZONE_PARENTS = ("iis.se.", "icann.org.", "ripe.net.")
LABEL = re.compile(r"gdo-[0-9a-f]{16}")

Classification = Literal["resolved", "refused", "authoritative", "referral", "no_response", "other"]
Verdict = Literal["recursion_observed", "recursion_refused", "indeterminate"]


def out_of_zone_names(target: str) -> list[str]:
    names = [canonical(f"gdo-{secrets.token_hex(8)}.{parent}") for parent in OUT_OF_ZONE_PARENTS]
    return [name for name in names if is_out_of_zone_name(name, target)]


def is_out_of_zone_name(name: str, target: str) -> bool:
    parsed = dns.name.from_text(name)
    return (len(parsed.labels) > 2 and LABEL.fullmatch(parsed.labels[0].decode("ascii")) is not None
            and parsed.parent().to_text().lower() in OUT_OF_ZONE_PARENTS
            and not parsed.is_subdomain(dns.name.from_text(target)))


def classify(attempt: Attempt) -> Classification:
    if attempt.outcome != "response" or attempt.rcode is None or attempt.response_wire is None:
        return "no_response"
    flags = attempt.flags or 0
    if flags & dns.flags.TC:
        return "other"
    if flags & dns.flags.AA:
        return "authoritative"
    if attempt.rcode == dns.rcode.REFUSED:
        return "refused"
    try:
        response = dns.message.from_wire(base64.b64decode(attempt.response_wire))
    except (dns.exception.DNSException, ValueError):
        return "other"
    qname = dns.name.from_text(attempt.qname)
    parent = qname.parent()
    if attempt.rcode == dns.rcode.NOERROR and any(rrset.name == qname for rrset in response.answer):
        return "resolved"
    if attempt.rcode in {dns.rcode.NOERROR, dns.rcode.NXDOMAIN} and not response.answer:
        if any(rrset.rdtype == dns.rdatatype.SOA and qname.is_subdomain(rrset.name) and rrset.name.is_subdomain(parent)
               for rrset in response.authority):
            return "resolved"
        if attempt.rcode == dns.rcode.NOERROR and any(rrset.rdtype == dns.rdatatype.NS for rrset in response.authority):
            return "referral"
    return "other"


def verdict(names: list[str], finals: list[Attempt]) -> tuple[Verdict, str, bool | None]:
    """Verdict, reason and RA observation from the last attempt for each name, in order."""
    kinds = [classify(attempt) for attempt in finals]
    responses = [attempt for attempt in finals if attempt.outcome == "response" and attempt.flags is not None]
    ra = any((attempt.flags or 0) & dns.flags.RA for attempt in responses) if responses else None
    resolved = kinds.count("resolved")
    if resolved >= 2:
        return "recursion_observed", "resolved_out_of_zone_names", ra
    if resolved == 1:
        return "indeterminate", "inconsistent_resolution", ra
    if not names or len(finals) < len(names):
        return "indeterminate", "incomplete", ra
    if all(kind == "refused" for kind in kinds):
        return "recursion_refused", "refused", ra
    if "no_response" in kinds:
        return "indeterminate", "timeout" if set(kinds) == {"no_response"} else "incomplete_responses", ra
    if "authoritative" in kinds:
        return "indeterminate", "authoritative_for_test_name", ra
    if ra:
        return "indeterminate", "recursion_advertised", ra
    return "recursion_refused", "not_recursive", ra


def final_attempts(names: list[str], ordered: list[Attempt]) -> list[Attempt]:
    """The UDP attempt per name in order, replaced by its TCP retry after truncation."""
    finals: list[Attempt] = []
    index = 0
    while index < len(ordered):
        udp = ordered[index]
        if (len(finals) >= len(names) or udp.qname != names[len(finals)] or udp.qtype != "A"
                or udp.transport != "udp" or udp.parent_measurement_id is not None):
            raise ValueError("Recursion attempts do not follow the listed query names")
        final = udp
        if index + 1 < len(ordered) and ordered[index + 1].parent_measurement_id is not None:
            tcp = ordered[index + 1]
            if (tcp.parent_measurement_id != udp.measurement_id or tcp.transport != "tcp" or tcp.qname != udp.qname
                    or tcp.qtype != "A" or not (udp.flags or 0) & dns.flags.TC):
                raise ValueError("Recursion TCP attempt requires a truncated UDP parent")
            final = tcp
            index += 1
        finals.append(final)
        index += 1
    return finals


def check_out_of_zone(result: RecursionResult, ordered: list[Attempt]) -> None:
    if result.verdict == "not_run":
        if ordered or result.completeness != "partial":
            raise ValueError("Unexecuted recursion result cannot include network attempts")
        return
    names = result.query_names
    if not names or len(set(names)) != len(names) or not all(is_out_of_zone_name(n, result.target) for n in names):
        raise ValueError("Out-of-zone recursion requires distinct test names outside the target")
    if any(attempt.endpoint != result.endpoint for attempt in ordered):
        raise ValueError("Recursion attempts must target the result endpoint")
    expected, _, ra = verdict(names, final_attempts(names, ordered))
    if result.verdict != expected or result.recursion_available != ra:
        raise ValueError("Recursion verdict does not match measurement evidence")
    if (result.completeness == "complete") != (expected != "indeterminate"):
        raise ValueError("Policy completeness contradicts the verdict")
