"""Private entrypoint for the distro interpreter: recursive lookups for Zone health.

Resolves every NS name (A/AAAA, CNAME detection), each nameserver address's PTR,
and its origin AS/prefix from Team Cymru's public DNS mapping service. All
queries are issued asynchronously at once on a fresh libunbound context; stdout
contains only reviewed fields.
"""

import ipaddress
import json
import resource
import sys
import time
from importlib import import_module
from pathlib import Path

import dns.message
import dns.name
import dns.rcode
import dns.rdatatype as rt

CONFIG = Path(__file__).with_name("validator.conf")
_HOSTS = 32
_ADDRESSES = 64
_BUDGET = 11.0


def cymru_name(ip: str) -> str:
    address = ipaddress.ip_address(ip)
    if address.version == 4:
        return ".".join(reversed(ip.split("."))) + ".origin.asn.cymru.com."
    return ".".join(reversed(address.exploded.replace(":", ""))) + ".origin6.asn.cymru.com."


def _answers(packet: bytes | None, owner: str, typ: rt.RdataType):
    if not packet:
        return None, []
    msg = dns.message.from_wire(packet)
    name = dns.name.from_text(owner)
    cname = None
    for rrset in msg.answer:
        if rrset.rdtype == rt.CNAME and rrset.name == name:
            cname = next(r.target.to_text() for r in rrset)
    values = [r for rrset in msg.answer if rrset.rdtype == typ for r in rrset]
    meta = {"rcode": int(msg.rcode()), "cname": cname}
    if typ == rt.AAAA:
        meta["terminal_aaaa"] = _terminal_aaaa(msg, name)
    return meta, values


def _terminal_aaaa(msg: dns.message.Message, name: dns.name.Name) -> str:
    if msg.rcode() not in (dns.rcode.NOERROR, dns.rcode.NXDOMAIN) or msg.flags & dns.flags.TC:
        return "unknown"
    aliases = {rr.name: rr[0].target for rr in msg.answer if rr.rdtype == rt.CNAME and len(rr) == 1}
    seen = set()
    while name in aliases:
        if name in seen:
            return "unknown"
        seen.add(name)
        name = aliases[name]
    if msg.rcode() == dns.rcode.NOERROR and any(rr.name == name and rr.rdtype == rt.AAAA and rr
                                               for rr in msg.answer):
        return "present"
    # A relevant authority SOA distinguishes a terminal negative response from an unfinished alias.
    if any(rr.rdtype == rt.SOA and name.is_subdomain(rr.name) for rr in msg.authority):
        return "absent"
    return "unknown"


def drain(ctx, ids: list[int], done: dict, deadline: float) -> None:
    """Process async answers until all arrive or the deadline passes; cancel stragglers."""
    while len(done) < len(ids) and time.monotonic() < deadline:
        if ctx.poll():
            ctx.process()
        else:
            time.sleep(0.01)
    if len(done) < len(ids):
        for async_id in ids:
            ctx.cancel(async_id)


def lookup(ctx, hosts: list[str], addresses: list[str], budget: float = _BUDGET) -> dict:
    hosts, addresses = hosts[:_HOSTS], addresses[:_ADDRESSES]
    queries = [(h, rt.A) for h in hosts] + [(h, rt.AAAA) for h in hosts]
    queries += [(ipaddress.ip_address(ip).reverse_pointer + ".", rt.PTR) for ip in addresses]
    queries += [(cymru_name(ip), rt.TXT) for ip in addresses]
    replies: dict[tuple[str, int], bytes | None] = {}

    def done(key, status, result):
        replies[key] = bytes(result.packet) if not status and result and 0 < result.answer_len <= 65535 else None

    deadline = time.monotonic() + budget
    ids = [ctx.resolve_async(name, (name, int(typ)), done, int(typ), 1)[1] for name, typ in queries]
    drain(ctx, ids, replies, deadline)

    out_hosts = {}
    for host in hosts:
        entry = {"cname": None, "A": [], "AAAA": [], "rcode": {}}
        for typ in (rt.A, rt.AAAA):
            meta, values = _answers(replies.get((host, int(typ))), host, typ)
            key = rt.to_text(typ)
            entry["rcode"][key] = meta["rcode"] if meta else None
            entry[key] = sorted({r.address for r in values})[:16]
            entry["cname"] = entry["cname"] or (meta or {}).get("cname")
            if typ == rt.AAAA:
                entry["terminal_aaaa"] = meta["terminal_aaaa"] if meta else "unknown"
        out_hosts[host] = entry
    ptr, asn = {}, {}
    for ip in addresses:
        owner = ipaddress.ip_address(ip).reverse_pointer + "."
        meta, values = _answers(replies.get((owner, int(rt.PTR))), owner, rt.PTR)
        ptr[ip] = {"rcode": meta["rcode"] if meta else None,
                   "names": sorted({r.target.to_text().lower() for r in values})[:8]}
        meta, values = _answers(replies.get((cymru_name(ip), int(rt.TXT))), cymru_name(ip), rt.TXT)
        entry = {"rcode": meta["rcode"] if meta else None, "asns": [], "prefix": None}
        for r in values[:1]:
            fields = [f.strip() for f in b"".join(r.strings).decode("ascii", "replace").split("|")]
            entry["asns"] = sorted({int(a) for a in fields[0].split() if a.isdigit()})[:8]
            try:
                entry["prefix"] = str(ipaddress.ip_network(fields[1])) if len(fields) > 1 else None
            except ValueError:
                entry["prefix"] = None
        asn[ip] = entry
    return {"source": "local_libunbound", "complete": len(replies) == len(queries), "hosts": out_hosts, "ptr": ptr, "asn": asn,
            "asn_source": "Team Cymru IP-to-ASN DNS service"}


def main():
    resource.setrlimit(resource.RLIMIT_CPU, (8, 8))
    resource.setrlimit(resource.RLIMIT_AS, (256 << 20, 256 << 20))
    request = json.load(sys.stdin)
    unbound = import_module("unbound")
    ctx = unbound.ub_ctx()
    if ctx.config(str(CONFIG)):
        raise RuntimeError("configuration unavailable")
    # Many independent names are resolved at once; prefer throughput.
    ctx.set_option("outgoing-range:", "512")
    ctx.set_option("num-queries-per-thread:", "512")
    print(json.dumps(lookup(ctx, list(request["hosts"]), list(request["addresses"]))))


if __name__ == "__main__":
    main()
