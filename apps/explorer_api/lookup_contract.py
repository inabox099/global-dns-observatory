"""DNS lookup request contract: validation and the canonical stored form shared by the API and worker.

Invalid name lines are rejected one by one, not the whole request. Everything that selects
destinations or changes the packets sent is part of the canonical request and its digest;
display preferences (short output, sorting, colours) stay in the browser.
"""

import hashlib
import ipaddress
import json
from collections.abc import Iterator
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field

from .discovery_policy import public_name, public_unicast

TYPES = ("A", "AAAA", "ANY", "AXFR", "CAA", "CDNSKEY", "CDS", "CERT", "CNAME", "CSYNC", "DNAME", "DNSKEY", "DS",
         "HINFO", "HTTPS", "IPSECKEY", "LOC", "MX", "NAPTR", "NS", "NSEC", "NSEC3", "NSEC3PARAM", "OPENPGPKEY",
         "PTR", "RP", "RRSIG", "SMIMEA", "SOA", "SPF", "SRV", "SSHFP", "SVCB", "TLSA", "TXT", "URI", "ZONEMD")
QUICK_TYPES = ("A", "AAAA", "CNAME", "MX", "NS", "SOA", "TXT", "CAA", "DS", "DNSKEY", "SRV", "PTR", "ANY", "AXFR")
MODES = ("resolver", "all", "iterative", "authoritative", "parent", "custom", "selected")
# Modes whose servers are found by a live walk from the root.
WALKED = ("iterative", "authoritative", "parent")
CUSTOM_LIMIT = 64
LINE_LIMIT = 1024
Mode = Literal["resolver", "all", "iterative", "authoritative", "parent", "custom"]


class ContractError(ValueError):
    pass


class NoNames(ContractError):
    def __init__(self, rejected: list[dict]) -> None:
        super().__init__("No valid names to look up")
        self.rejected = rejected


class Options(BaseModel):
    model_config = ConfigDict(extra="forbid")
    rd: bool = True
    cd: bool = False
    ad: bool = False
    do: bool = False
    edns: bool = True
    bufsize: int = Field(default=1232, ge=512, le=65535)
    nsid: bool = False
    cookie: bool = False
    ecs: str | None = Field(default=None, max_length=64)
    tcp: bool = False
    timeout: float = Field(default=3.0, ge=1, le=10)
    retries: int = Field(default=1, ge=0, le=3)
    family: Literal["any", "v4", "v6"] = "any"
    trace: bool = False
    only_first: bool = False
    all_addresses: bool = False


class Servers(BaseModel):
    model_config = ConfigDict(extra="forbid")
    mode: Mode = "resolver"
    resolver: str | None = Field(default=None, max_length=32)
    custom: list[str] = Field(default_factory=list, max_length=CUSTOM_LIMIT)


class SelectedServers(BaseModel):
    model_config = ConfigDict(extra="forbid")
    mode: Literal["selected"]
    resolver_ids: list[Annotated[str, Field(min_length=1, max_length=32)]] = Field(default_factory=list)
    iterative: bool = False
    authoritative: bool = False
    parent: bool = False
    custom: list[str] = Field(default_factory=list, max_length=CUSTOM_LIMIT)


class LookupBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    # Bulk lookups are deliberately unlimited; each line is validated on its own.
    names: list[str] = Field(min_length=1)
    types: list[str] = Field(default_factory=lambda: ["A"], min_length=1, max_length=len(TYPES))
    qclass: Literal["IN", "CH"] = "IN"
    servers: Servers | SelectedServers = Field(default_factory=Servers)
    options: Options = Field(default_factory=lambda: Options())


_REASONS = {
    "invalid_dns_name": "Not a valid DNS name",
}


def parse_name(text: str) -> tuple[str, bool]:
    """Return (canonical name, is reverse lookup). IP literals become their PTR owner."""
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        pass
    else:
        if not public_unicast(text):
            raise ValueError("Only unicast IP addresses can be looked up")
        return public_name(address.reverse_pointer + ".", service_labels=True), True
    if text == ".":
        return ".", False
    try:
        ascii_name = text.removesuffix(".").encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("Not a valid DNS name") from exc
    if len(ascii_name) > 253:
        raise ValueError("Name is longer than 253 characters")
    try:
        return public_name(ascii_name + ".", service_labels=True), False
    except ValueError as exc:
        raise ValueError(_REASONS.get(str(exc), "Not a valid DNS name")) from exc


def server_entry(text: str) -> str:
    """A custom nameserver: a unicast address or a host name (port 53 only)."""
    value = text.strip()
    if not value:
        raise ContractError("Empty nameserver entry")
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        pass
    else:
        if not public_unicast(value):
            raise ContractError(f"Nameserver {value} is not a unicast address")
        return address.compressed
    try:
        host = public_name(value.removesuffix(".").encode("idna").decode("ascii").lower() + ".")
    except (UnicodeError, ValueError) as exc:
        raise ContractError(f"Nameserver {value!r} is not an IP address or host name") from exc
    if host == ".":
        raise ContractError("The root is not a nameserver host name")
    return host


def _ecs(value: str | None) -> str | None:
    if value is None or not value.strip():
        return None
    try:
        network = ipaddress.ip_network(value.strip(), strict=False)
    except ValueError as exc:
        raise ContractError("Client subnet must be an address prefix such as 198.51.100.0/24") from exc
    if not public_unicast(str(network.network_address)):
        raise ContractError("Client subnet must be a unicast prefix")
    return network.compressed


def _custom_servers(entries: list[str]) -> list[str]:
    return list(dict.fromkeys(server_entry(s) for s in entries if s.strip()))


def _normalize_servers(servers: Servers | SelectedServers, resolvers: list[dict]) -> dict:
    mode = servers.mode
    enabled = [{"id": r["id"], "label": r["label"], "addresses": [str(a) for a in r["addresses"]]} for r in resolvers]
    if isinstance(servers, SelectedServers):
        sources: list[dict] = []
        if servers.resolver_ids:
            ids = set(servers.resolver_ids)
            chosen = [r for r in enabled if r["id"] in ids]
            if len(chosen) != len(ids):
                raise ContractError("Choose only listed public resolvers; a selected resolver is no longer enabled")
            sources.append({"mode": "resolver", "resolvers": chosen})
        if servers.iterative:
            sources.append({"mode": "iterative"})
        if servers.authoritative:
            sources.append({"mode": "authoritative"})
        if servers.parent:
            sources.append({"mode": "parent"})
        if servers.custom:
            custom = _custom_servers(servers.custom)
            if not custom:
                raise ContractError("Enter at least one custom nameserver")
            sources.append({"mode": "custom", "custom": custom})
        if not sources:
            raise ContractError("Choose at least one nameserver")
        return {"mode": mode, "sources": sources}
    if mode == "resolver":
        chosen = servers.resolver or (enabled[0]["id"] if enabled else None)
        matching = [r for r in enabled if r["id"] == chosen]
        if not matching:
            raise ContractError("Choose one of the listed public resolvers")
        return {"mode": mode, "resolvers": matching}
    if mode == "all":
        if not enabled:
            raise ContractError("No public resolvers are enabled")
        return {"mode": mode, "resolvers": enabled}
    if mode == "custom":
        custom = _custom_servers(servers.custom)
        if not custom:
            raise ContractError("Enter at least one nameserver")
        return {"mode": mode, "custom": custom}
    return {"mode": mode}


def server_sources(servers: dict) -> list[dict]:
    """Get individual sources from either a selected or a legacy stored request."""
    return servers["sources"] if servers["mode"] == "selected" else [servers]


def normalize(body: LookupBody, resolvers: list[dict]) -> tuple[dict, list[dict]]:
    """Canonical request and rejected lines. Raises ContractError for request-wide problems."""
    types = list(dict.fromkeys(t.strip().upper() for t in body.types))
    unknown = [t for t in types if t not in TYPES]
    if unknown:
        raise ContractError(f"Unsupported record type: {', '.join(unknown)}")
    servers = _normalize_servers(body.servers, resolvers)
    if body.qclass == "CH":
        if types != ["TXT"]:
            raise ContractError("Class CH supports TXT queries only")
        if any(source["mode"] in WALKED for source in server_sources(servers)):
            raise ContractError("Class CH queries need a resolver or custom nameserver")
    options = body.options.model_copy(update={"ecs": _ecs(body.options.ecs)})
    if not options.edns and (options.do or options.nsid or options.cookie or options.ecs):
        raise ContractError("DNSSEC OK, NSID, cookies and client subnet need EDNS")

    names: list[dict] = []
    rejected: list[dict] = []
    seen: set[tuple[str, bool]] = set()
    for line, raw in enumerate(body.names, 1):
        text = raw.strip()
        if not text or text.startswith("#"):
            continue
        if len(text) > LINE_LIMIT:
            rejected.append({"line": line, "input": text[:80] + "…", "reason": "Line is too long"})
            continue
        try:
            name, ptr = parse_name(text)
        except ValueError as exc:
            rejected.append({"line": line, "input": text, "reason": str(exc)})
            continue
        if ptr and body.qclass != "IN":
            rejected.append({"line": line, "input": text, "reason": "Reverse lookups use class IN"})
            continue
        if (name, ptr) in seen:
            continue
        seen.add((name, ptr))
        names.append({"name": name, "input": text, "ptr": ptr})
    if not names:
        raise NoNames(rejected)
    request = {"v": 1, "names": names, "types": types, "qclass": body.qclass, "servers": servers,
               "options": options.model_dump(), "total": sum(1 if n["ptr"] else len(types) for n in names)}
    return request, rejected


def digest(request: dict) -> str:
    """Identical lookups (ignoring how names were typed) share one in-flight job."""
    canonical = {**request, "names": [[n["name"], n["ptr"]] for n in request["names"]]}
    return hashlib.sha256(json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def items(request: dict) -> Iterator[tuple[int, dict, list[tuple[int, str]]]]:
    """Per name, in request order: (name index, entry, [(item index, type)])."""
    item = 0
    for index, entry in enumerate(request["names"]):
        types = ["PTR"] if entry["ptr"] else request["types"]
        yield index, entry, [(item + i, t) for i, t in enumerate(types)]
        item += len(types)
