"""Zone apexes evidenced by one DNS response (rule ``response_apex``).

A response is reduced to a small, bounded *observation*: the question, a few header bits and the
names that matter for zone-cut evidence. ``infer`` turns an observation into at most one claim.
Only the response itself is evidence; a bare hostname, RDATA target, NS answer, glue or public
suffix boundary never proposes a zone. A claim names the apex and the name it covers: the
question, or the target reached through the response's own CNAME chain.

* ``soa_answer`` - an authoritative SOA answer at the (alias-followed) name.
* ``soa_negative`` - an authoritative NXDOMAIN/NODATA whose single SOA owner encloses the name.
* ``referral`` - a non-authoritative, iterative NOERROR with no answer, no SOA and one NS owner
  at or above the question name (never the root).
"""

import base64
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any, Literal

import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.opcode
import dns.rcode
import dns.rdataclass
import dns.rdatatype

from global_dns_observatory.contracts.models import Attempt

RULE_ID = "response_apex"
RULE_VERSION = 1
MAX_RRSETS = 64
MAX_CHAIN = 16
MAX_ANSWER_TYPES = 32
MAX_NAME = 255
_EXCLUDED_QTYPES = {"AXFR", "IXFR", "MAILA", "MAILB"}
_CHAIN_TYPES = {dns.rdatatype.CNAME, dns.rdatatype.DNAME, dns.rdatatype.RRSIG}

Basis = Literal["soa_answer", "soa_negative", "referral"]


class MalformedObservation(ValueError):
    """A stored observation that does not have the shape written by ``observe``."""


@dataclass(frozen=True)
class Claim:
    apex: str
    subject: str
    basis: Basis


def _name(value: dns.name.Name) -> str:
    return value.canonicalize().to_text()


def observe(query: dns.message.Message, response: dns.message.Message) -> dict[str, Any] | None:
    """Return a bounded observation when the matched response evidences an apex, else None."""
    if not query.is_response(response) or len(query.question) != 1 or len(response.question) != 1:
        return None
    question = query.question[0]
    if (response.opcode() != dns.opcode.QUERY or question.rdclass != dns.rdataclass.IN
            or response.flags & dns.flags.TC or response.rcode() not in (dns.rcode.NOERROR, dns.rcode.NXDOMAIN)):
        return None
    qtype = dns.rdatatype.to_text(question.rdtype)
    if qtype in _EXCLUDED_QTYPES or len(response.answer) + len(response.authority) > MAX_RRSETS:
        return None
    chain: list[list[str]] = []
    answer_types: list[list[str]] = []
    answer_soa: list[str] = []
    for rrset in response.answer:
        if rrset.rdclass != dns.rdataclass.IN:
            return None
        owner = _name(rrset.name)
        if rrset.rdtype == dns.rdatatype.CNAME:
            chain.extend([owner, _name(rdata.target)] for rdata in rrset)
        elif rrset.rdtype == dns.rdatatype.SOA:
            answer_soa.append(owner)
        elif rrset.rdtype not in _CHAIN_TYPES:
            answer_types.append([owner, dns.rdatatype.to_text(rrset.rdtype)])
    auth_soa = [_name(r.name) for r in response.authority if r.rdtype == dns.rdatatype.SOA]
    auth_ns = [_name(r.name) for r in response.authority if r.rdtype == dns.rdatatype.NS]
    if len(chain) > MAX_CHAIN or len(answer_types) > MAX_ANSWER_TYPES:
        return None
    observation = {
        "v": RULE_VERSION, "qname": _name(question.name), "qtype": qtype, "rcode": response.rcode(),
        "aa": bool(response.flags & dns.flags.AA), "rd": bool(query.flags & dns.flags.RD),
        "chain": chain, "answer_types": answer_types, "answer_soa": answer_soa,
        "auth_soa": auth_soa, "auth_ns": auth_ns,
    }
    return observation if infer(observation) else None


def observe_wire(query_wire: bytes, response_wire: bytes) -> dict[str, Any] | None:
    try:
        query = dns.message.from_wire(query_wire)
        response = dns.message.from_wire(response_wire)
    except (dns.exception.DNSException, ValueError):
        return None
    return observe(query, response)


def _names(value: Any, limit: int) -> list[str]:
    if not isinstance(value, list) or len(value) > limit:
        raise MalformedObservation("name list")
    for item in value:
        _check_name(item)
    return value


def _check_name(value: Any) -> str:
    if not isinstance(value, str) or not 1 <= len(value) <= MAX_NAME or not value.endswith("."):
        raise MalformedObservation("name")
    return value


def _within(name: str, apex: str) -> bool:
    return apex == "." or name == apex or name.endswith("." + apex)


def infer(observation: Any) -> Claim | None:
    """The single closest apex evidenced by an observation, or None."""
    if not isinstance(observation, dict) or observation.get("v") != RULE_VERSION:
        raise MalformedObservation("version")
    qname = _check_name(observation.get("qname"))
    qtype, rcode = observation.get("qtype"), observation.get("rcode")
    aa, rd = observation.get("aa"), observation.get("rd")
    if not isinstance(qtype, str) or rcode not in (0, 3) or not isinstance(aa, bool) or not isinstance(rd, bool):
        raise MalformedObservation("header")
    edges = observation.get("chain")
    if not isinstance(edges, list) or len(edges) > MAX_CHAIN:
        raise MalformedObservation("chain")
    answer_types = observation.get("answer_types")
    if not isinstance(answer_types, list) or len(answer_types) > MAX_ANSWER_TYPES:
        raise MalformedObservation("answer_types")
    answer_soa = _names(observation.get("answer_soa"), MAX_RRSETS)
    auth_soa = _names(observation.get("auth_soa"), MAX_RRSETS)
    auth_ns = _names(observation.get("auth_ns"), MAX_RRSETS)
    targets: dict[str, set[str]] = {}
    for edge in edges:
        if not isinstance(edge, list) or len(edge) != 2:
            raise MalformedObservation("chain edge")
        targets.setdefault(_check_name(edge[0]), set()).add(_check_name(edge[1]))
    answered_types: set[tuple[str, str]] = set()
    for pair in answer_types:
        if not isinstance(pair, list) or len(pair) != 2 or not isinstance(pair[1], str):
            raise MalformedObservation("answer type")
        answered_types.add((_check_name(pair[0]), pair[1]))

    # Follow only the alias chain established in this response; any ambiguity voids the evidence.
    terminal, seen = qname, {qname}
    while terminal in targets:
        following = targets[terminal]
        if len(following) != 1:
            return None
        terminal = next(iter(following))
        if terminal in seen:
            return None
        seen.add(terminal)
    if len(seen) - 1 != len(edges):
        return None  # A CNAME that is not on the chain from the question.

    if aa and qtype == "SOA" and terminal in answer_soa:
        return Claim(terminal, terminal, "soa_answer") if terminal != "." else None
    answered = (terminal, qtype) in answered_types or terminal in answer_soa
    owners = set(auth_soa)
    if aa and not answered and len(auth_soa) == 1 and not auth_ns:
        apex = auth_soa[0]
        if apex != "." and _within(terminal, apex):
            return Claim(apex, terminal, "soa_negative")
        return None
    cuts = set(auth_ns)
    if (not aa and not rd and rcode == 0 and not edges and not answer_types and not answer_soa
            and not owners and len(cuts) == 1):
        cut = next(iter(cuts))
        if cut != "." and _within(qname, cut):
            return Claim(cut, qname, "referral")
    return None


def attempt_observations(attempts: Iterable[Attempt], limit: int | None = None) -> list[tuple[Attempt, dict[str, Any]]]:
    """Observations from recorded exchanges, skipping repeats of an already parsed question."""
    found, asked = [], set()
    for attempt in attempts:
        question = (attempt.endpoint, attempt.qname, attempt.qtype)
        # A truncated reply is followed by its TCP retry, which must still be parsed.
        if (attempt.outcome != "response" or not attempt.response_wire or question in asked
                or (attempt.flags or 0) & dns.flags.TC):
            continue
        asked.add(question)
        try:
            observation = observe_wire(base64.b64decode(attempt.request_wire, validate=True),
                                       base64.b64decode(attempt.response_wire, validate=True))
        except ValueError:
            continue
        if observation is not None:
            found.append((attempt, observation))
            if limit is not None and len(found) >= limit:
                break
    return found
