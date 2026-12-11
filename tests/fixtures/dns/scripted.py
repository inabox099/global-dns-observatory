"""Scripted DNS: answers chosen per (query, endpoint, transport) without sockets."""
import time
from uuid import uuid4

import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdatatype
import dns.rrset

from global_dns_observatory.contracts.models import Attempt, now
from global_dns_observatory.probes.dns_trace.adapter import Adapter, BudgetExceeded


class ScriptAdapter(Adapter):
    def __init__(self, respond, limit=128):
        super().__init__(time.monotonic() + 120, limit)
        self.respond = respond

    def query(self, name, rrtype, endpoint, branch, transport="udp", parent=None):
        with self._lock:
            if len(self.attempts) >= self.limit:
                raise BudgetExceeded("query_budget")
            query = dns.message.make_query(name, rrtype)
            reply = self.respond(query, endpoint, transport)
            stamp = now()
            attempt = Attempt(measurement_id=uuid4(), parent_measurement_id=parent, branch=branch,
                              qname=name, qtype=rrtype, endpoint=endpoint, port=53, transport=transport,
                              started_at=stamp, finished_at=stamp, duration_ms=1,
                              outcome="response" if reply else "timeout", request_wire="",
                              flags=reply.flags if reply else None, rcode=reply.rcode() if reply else None)
            self.attempts.append(attempt)
        return reply, attempt

    def query_many(self, probes):
        results = []
        for probe in probes:
            try:
                results.append(self.query(probe.name, probe.rrtype, probe.endpoint, probe.branch,
                                          probe.transport, probe.parent))
            except BudgetExceeded as exc:
                return results, exc
        return results, None


ROOT = "198.41.0.4"


def delegation_world(query, endpoint, transport):
    """Root delegates fixture. (glued), provider. and other.; provider. hosts are glueless for fixture."""
    reply = dns.message.make_response(query)
    qname, kind = query.question[0].name, query.question[0].rdtype
    name = qname.to_text()

    def under(zone):
        return qname.is_subdomain(dns.name.from_text(zone))

    def refer(zone, hosts, glue):
        reply.authority.append(dns.rrset.from_text(zone, 300, "IN", "NS", *hosts))
        for host, address in glue:
            reply.additional.append(dns.rrset.from_text(host, 300, "IN", "A", address))

    def answer(owner, rrtype, *values):
        reply.flags |= dns.flags.AA
        if values:
            reply.answer.append(dns.rrset.from_text(owner, 300, "IN", rrtype, *values))

    if endpoint == ROOT:
        if name == ".":
            answer(".", "SOA", "a.root. host.root. 1 60 60 60 60")
        elif under("fixture."):
            refer("fixture.", ["ns1.fixture.", "ns.provider."], [("ns1.fixture.", "9.9.9.1")])
        elif under("provider."):
            refer("provider.", ["ns.provider.", "dns.other.", "gone.other."], [("ns.provider.", "9.9.9.2")])
        elif under("other."):
            refer("other.", ["ns.other.", "ns.deep."], [("ns.other.", "9.9.9.3")])
        else:
            answer(".", "SOA")
            reply.set_rcode(3)
    elif endpoint == "9.9.9.1":
        if kind == dns.rdatatype.NS:
            answer("fixture.", "NS", "ns1.fixture.", "ns.provider.")
        else:
            answer("fixture.", "SOA", "ns1.fixture. host.fixture. 7 60 60 60 60")
    elif endpoint == "9.9.9.2":
        if under("fixture."):
            reply.set_rcode(dns.rcode.REFUSED)
        elif kind == dns.rdatatype.A:
            answer("ns.provider.", "A", "9.9.9.2", "9.9.9.5")
        else:
            answer("ns.provider.", "AAAA", "2620:fe::fe")
    elif endpoint == "9.9.9.5":
        answer("fixture.", "SOA", "ns1.fixture. host.fixture. 7 60 60 60 60")
    elif endpoint == "9.9.9.3":
        if name == "dns.other." and kind == dns.rdatatype.A:
            answer("dns.other.", "A", "9.9.9.4")
        else:
            answer("dns.other.", "A")
            reply.set_rcode(3 if name == "gone.other." else 0)
    else:
        return None
    return reply
