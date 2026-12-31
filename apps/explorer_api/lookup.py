"""Worker-only engine for Explorer DNS lookups.

Every (name, type) item is sent to each selected destination: one or all admin-managed public
resolvers, user-entered nameservers, or servers found by a live walk from the root (once per name;
no answer is cached or reused): every nameserver of the zone (iterative), only those in the zone's own
apex NS RRset (authoritative), or the parent zone's servers (parent). Destinations are unicast addresses
(private ones included) on port 53 only and are screened again right before each send. Results and every returned record
are written to PostgreSQL in batches; zone transfers are streamed, never held whole in memory.
"""

import base64
import errno
import hashlib
import ipaddress
import logging
import os
import secrets
import socket
import struct
import threading
import time
from collections.abc import Callable, Generator, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Protocol, cast

import dns.edns
import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdataclass
import dns.rdatatype
from psycopg.types.json import Jsonb

from global_dns_observatory.contracts.models import IPVersion, now
from global_dns_observatory.discovery.response_apex import observe
from global_dns_observatory.probes.dns_trace.adapter import BudgetExceeded, Probe, reachable_versions
from global_dns_observatory.probes.dns_trace.referral_cache import shared_cache
from global_dns_observatory.probes.pacing import pacer

from . import discovery_queue
from .collector import PublicAdapter, PublicTrace
from .discovery_policy import public_name, public_unicast
from .lookup_contract import WALKED, items, server_sources

log = logging.getLogger(__name__)

CONCURRENCY = int(os.environ.get("EXPLORER_LOOKUP_CONCURRENCY", "64"))
# Names whose servers are located (walked) at once per lookup job.
WALK_CONCURRENCY = int(os.environ.get("EXPLORER_LOOKUP_WALKS", "16"))
RECORD_BATCH = 2000
QUERY_BATCH = 200
FLUSH_SECONDS = 1.0
ROOT_HINTS = Path("config/root-hints.txt")
PORT = 53
_LOCAL_ERRNOS = {errno.ENETUNREACH, errno.EADDRNOTAVAIL, errno.EAFNOSUPPORT, errno.EHOSTUNREACH}
QUERY_COLUMNS = ("job_id", "item", "ord", "step", "name", "qtype", "qclass", "server_mode", "server_label",
                 "server_host", "zone", "address", "transport", "rcode", "flags", "edns", "nsid", "size", "messages",
                 "elapsed_ms", "truncated_retry", "error", "record_count", "answer_digest")
RECORD_COLUMNS = ("job_id", "item", "ord", "section", "idx", "owner", "ttl", "class", "type", "rdata")


# --- Transport -------------------------------------------------------------------------------------------

def _read_exact(sock: socket.socket, count: int) -> bytes:
    data = bytearray()
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            raise EOFError("connection closed")
        data += chunk
    return bytes(data)


class Transport:
    """Plain sockets to port 53, so sizes are exact wire sizes. Tests substitute a fake."""

    def _socket(self, address: str, kind: int) -> socket.socket:
        family = socket.AF_INET6 if ipaddress.ip_address(address).version == 6 else socket.AF_INET
        return socket.socket(family, kind)

    def udp(self, query: dns.message.Message, address: str, timeout: float) -> tuple[dns.message.Message, int]:
        wire = query.to_wire()
        deadline = time.monotonic() + timeout
        pacer("lookup").wait(address)
        with self._socket(address, socket.SOCK_DGRAM) as sock:
            # A connected UDP socket only receives datagrams from the destination address and port.
            sock.connect((address, PORT))
            sock.send(wire)
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise dns.exception.Timeout
                sock.settimeout(remaining)
                try:
                    data = sock.recv(65535)
                except TimeoutError as exc:
                    raise dns.exception.Timeout from exc
                response = dns.message.from_wire(data, ignore_trailing=True)
                if query.is_response(response):
                    return response, len(data)

    def _stream(self, query: dns.message.Message, address: str, timeout: float) -> Generator[tuple[bytes, int]]:
        pacer("lookup").wait(address)
        with self._socket(address, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            try:
                sock.connect((address, PORT))
                wire = query.to_wire()
                sock.sendall(struct.pack("!H", len(wire)) + wire)
                while True:
                    (length,) = struct.unpack("!H", _read_exact(sock, 2))
                    yield _read_exact(sock, length), length
            except TimeoutError as exc:
                raise dns.exception.Timeout from exc

    def tcp(self, query: dns.message.Message, address: str, timeout: float) -> tuple[dns.message.Message, int]:
        stream = self._stream(query, address, timeout)
        try:
            data, size = next(stream)
        finally:
            stream.close()
        response = dns.message.from_wire(data, ignore_trailing=True)
        if not query.is_response(response):
            raise dns.exception.FormError("response does not match the query")
        return response, size

    def xfr(self, query: dns.message.Message, address: str, timeout: float) -> Generator[tuple[dns.message.Message, int]]:
        for data, size in self._stream(query, address, timeout):
            response = dns.message.from_wire(data, ignore_trailing=True, one_rr_per_rrset=True)
            if response.id != query.id:
                raise dns.exception.FormError("zone transfer message does not match the query")
            yield response, size


# --- Messages --------------------------------------------------------------------------------------------

def build_query(name: str, qtype: str, qclass: str, options: dict) -> dns.message.Message:
    extra: list[dns.edns.Option] = []
    if options["nsid"]:
        extra.append(dns.edns.GenericOption(dns.edns.OptionType.NSID, b""))
    if options["cookie"]:
        extra.append(dns.edns.GenericOption(dns.edns.OptionType.COOKIE, secrets.token_bytes(8)))
    if options["ecs"]:
        network = ipaddress.ip_network(options["ecs"])
        extra.append(dns.edns.ECSOption(str(network.network_address), network.prefixlen))
    query = dns.message.make_query(
        name, dns.rdatatype.from_text(qtype), dns.rdataclass.from_text(qclass),
        use_edns=0 if options["edns"] else False, payload=options["bufsize"], options=extra or None,
        want_dnssec=options["do"])
    if not options["rd"]:
        query.flags &= ~dns.flags.RD
    if options["cd"]:
        query.flags |= dns.flags.CD
    if options["ad"]:
        query.flags |= dns.flags.AD
    return query


def _printable(data: bytes) -> str | None:
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError:
        return None
    return text if text.isprintable() else None


def option_text(option: dns.edns.Option) -> dict:
    code = int(option.otype)
    name = dns.edns.OptionType.to_text(option.otype)
    if code in (dns.edns.OptionType.NSID, dns.edns.OptionType.COOKIE) and isinstance(option, dns.edns.GenericOption):
        text = _printable(option.data) if code == dns.edns.OptionType.NSID else None
        value = option.data.hex() + (f' ("{text}")' if text else "")
    else:
        try:
            value = option.to_text()
        except Exception:
            value = (option.to_wire() or b"").hex()
    return {"code": code, "name": name, "value": value}


def response_meta(response: dns.message.Message) -> dict:
    meta: dict = {"rcode": dns.rcode.to_text(response.rcode()),
                  "flags": dns.flags.to_text(response.flags).lower(), "edns": None, "nsid": None}
    if response.edns >= 0:
        meta["edns"] = {"version": response.edns, "udp": response.payload,
                        "flags": dns.flags.edns_to_text(response.ednsflags).lower().split(),
                        "options": [option_text(o) for o in response.options]}
        for option in response.options:
            if option.otype == dns.edns.OptionType.NSID and isinstance(option, dns.edns.GenericOption):
                meta["nsid"] = _printable(option.data) or option.data.hex()
    return meta


def message_records(response: dns.message.Message) -> list[tuple[int, str, int, str, str, str]]:
    out = []
    for section, rrsets in enumerate((response.answer, response.authority, response.additional)):
        for rrset in rrsets:
            owner = rrset.name.to_text()
            rdclass = dns.rdataclass.to_text(rrset.rdclass)
            rdtype = dns.rdatatype.to_text(rrset.rdtype)
            for rdata in rrset:
                out.append((section, owner, rrset.ttl, rdclass, rdtype, rdata.to_text()))
    return out


class AnswerDigest:
    """Order-independent digest of the rcode and answer records (TTLs ignored) for comparing servers."""

    def __init__(self) -> None:
        self.total = 0

    def add(self, owner: str, rdclass: str, rdtype: str, rdata: str) -> None:
        h = hashlib.sha256(f"{owner.lower()}\t{rdclass}\t{rdtype}\t{rdata}".encode()).digest()
        self.total = (self.total + int.from_bytes(h)) % (1 << 256)

    def hexdigest(self, rcode: str) -> str:
        return hashlib.sha256(f"{rcode}:{self.total:064x}".encode()).hexdigest()[:32]


def network_error(exc: BaseException) -> str:
    if isinstance(exc, ConnectionRefusedError):
        return "connection_refused"
    if isinstance(exc, EOFError):
        return "connection_closed"
    if isinstance(exc, OSError) and exc.errno in _LOCAL_ERRNOS:
        return "no_route"
    return "network_error"


# --- Destinations ----------------------------------------------------------------------------------------

@dataclass
class Destination:
    label: str
    address: str | None
    host: str | None = None
    zone: str | None = None
    error: str | None = None


@dataclass
class Step:
    """One query of the live walk from the root, shown when trace is selected."""
    qname: str
    qtype: str
    address: str
    transport: str
    rcode: str | None
    flags: str | None
    elapsed_ms: float
    error: str | None
    size: int | None = None
    records: list[tuple[int, str, int, str, str, str]] = field(default_factory=list)
    discovery: dict | None = None  # Queue entry when the response evidences a zone apex.


@dataclass
class Located:
    zone: str | None
    destinations: list[Destination]
    steps: list[Step]
    error: str | None = None


class Walker(Protocol):
    def locate(self, name: str, mode: str, versions: list[str]) -> Located: ...

    def host_addresses(self, host: str, versions: list[str]) -> tuple[list[str], str | None]: ...


class LookupAdapter(PublicAdapter):
    """Discovery's adapter and budget, but service labels (_dmarc, _tcp) may be walked."""

    category = "lookup"

    def screen(self, probe: Probe) -> Probe:
        try:
            target = public_name(probe.name, service_labels=True)
        except ValueError as exc:
            raise BudgetExceeded("invalid_dns_name") from exc
        if probe.recursion_desired or probe.rrtype not in {"NS", "SOA", "A", "AAAA"}:
            raise BudgetExceeded("disallowed_query")
        return replace(probe, name=target)


def root_servers(path: Path = ROOT_HINTS) -> dict[str, list[str]]:
    servers: dict[str, list[str]] = {}
    for line in path.read_text().splitlines():
        fields = line.split()
        if line.startswith(";") or len(fields) < 4 or fields[-2] not in ("A", "AAAA"):
            continue
        servers.setdefault(fields[0].lower(), []).append(str(ipaddress.ip_address(fields[-1])))
    return servers


def soa_apex(reply: dns.message.Message, name: str) -> str | None:
    """The zone apex named by the authoritative reply's SOA (answer at the apex, authority below it)."""
    target = dns.name.from_text(name)
    for rrset in (*reply.answer, *reply.authority):
        if rrset.rdtype == dns.rdatatype.SOA and target.is_subdomain(rrset.name):
            return rrset.name.canonicalize().to_text()
    return None


def _steps(adapter: PublicAdapter) -> list[Step]:
    steps = []
    discovered = {e["key"]: e for e in discovery_queue.from_attempts(adapter.attempts)}
    for attempt in sorted(adapter.attempts, key=lambda a: a.started_at):
        records, rcode, flags, size = [], None, None, None
        if attempt.response_wire:
            wire = base64.b64decode(attempt.response_wire)
            size = len(wire)
            try:
                message = dns.message.from_wire(wire, ignore_trailing=True)
                records = message_records(message)
                rcode = dns.rcode.to_text(message.rcode())
                flags = dns.flags.to_text(message.flags).lower()
            except dns.exception.DNSException:
                pass
        steps.append(Step(qname=attempt.qname, qtype=attempt.qtype, address=attempt.endpoint,
                          transport=attempt.transport, rcode=rcode, flags=flags,
                          elapsed_ms=round(attempt.duration_ms, 1),
                          error=None if attempt.outcome == "response" else (attempt.error or attempt.outcome),
                          size=size, records=records, discovery=discovered.get(str(attempt.measurement_id))))
    return steps


class TraceWalker:
    """Finds a zone's or its parent's servers with discovery's iterative walk, reusing only cached root/TLD referrals."""

    def _trace(self, adapter: PublicAdapter, versions: list[str]) -> PublicTrace:
        roots = [ip for ips in root_servers().values() for ip in ips]
        return PublicTrace(adapter, roots, cast(list[IPVersion], versions), shared_cache())

    def locate(self, name: str, mode: str, versions: list[str]) -> Located:
        with LookupAdapter() as adapter:
            trace = self._trace(adapter, versions)
            zone: str | None = None
            destinations: list[Destination] = []
            error = None
            try:
                zone, hosts = self._servers(trace, name, mode)
                destinations = self._addresses(trace, zone, hosts)
            except BudgetExceeded as exc:
                error = str(exc)
            except Exception:
                log.exception("Lookup walk failed for %s", name)
                error = "walk_failed"
            return Located(zone=zone, destinations=destinations, steps=_steps(adapter), error=error)

    def _servers(self, trace: PublicTrace, name: str, mode: str) -> tuple[str, set[str]]:
        parent = mode == "parent"
        # A parent lookup needs the referral into the zone itself, so none of its hops may come from cache.
        reply, attempt, walked = trace.walk(name, "SOA", "lookup", live=parent)
        apex = soa_apex(reply, name) or walked
        if not dns.name.from_text(apex).is_subdomain(dns.name.from_text(walked)):
            apex = walked
        cuts: dict[str, str | None] = {}
        hosts: dict[str, set[str]] = {}
        for record in trace.snapshot():
            if record.role == "parent_ns":
                cuts[record.zone] = record.parent_zone
                hosts.setdefault(record.zone, set()).add(record.value)
        if parent:
            if apex == ".":
                raise BudgetExceeded("root_has_no_parent")
            # When one server set serves both zones the walk stops above the apex; its zone is the parent.
            zone = cuts.get(apex) or walked if apex in cuts else walked
            return zone, set(hosts.get(zone, ()))
        # Iterative: every server the walk met for the zone plus its apex NS; authoritative: the apex NS only.
        found = set(hosts.get(apex, ())) if mode == "iterative" or apex == "." else set()
        if apex != ".":
            # The zone's own NS RRset, from the server that answered authoritatively.
            try:
                answer, _ = trace.ask(apex, "NS", [attempt.endpoint], "lookup/apex-ns")
                for rrset in answer.answer:
                    if rrset.rdtype == dns.rdatatype.NS and rrset.name.canonicalize().to_text() == apex:
                        found.update(r.target.canonicalize().to_text() for r in rrset)
            except BudgetExceeded as exc:
                if not found:
                    raise
                log.debug("Apex NS query for %s failed: %s", apex, exc)
            if not found:
                raise BudgetExceeded("no_zone_ns")
        return apex, found

    def _addresses(self, trace: PublicTrace, zone: str, hosts: set[str]) -> list[Destination]:
        if zone == ".":
            return [Destination(label=host, address=ip, host=host, zone=zone)
                    for host, ips in sorted(root_servers().items()) for ip in ips]
        eligible = sorted(h for h in hosts if trace.eligible_host(h))
        try:
            trace.resolve(eligible)
        except BudgetExceeded as exc:
            # Keep every address found before the budget ran out; the rest report the reason.
            for host in eligible:
                trace.outcomes.setdefault(host, f"failed:{exc}")
        found: dict[str, list[str]] = {}
        for record in trace.snapshot():
            if record.role in ("glue", "resolved") and record.owner in hosts:
                ips = found.setdefault(record.owner, [])
                if record.value not in ips:
                    ips.append(record.value)
        destinations = []
        for host in sorted(hosts):
            ips = found.get(host, [])
            if not ips:
                destinations.append(Destination(label=host, address=None, host=host, zone=zone,
                                                error=trace.outcomes.get(host, "no_address")))
            destinations.extend(Destination(label=host, address=ip, host=host, zone=zone) for ip in ips)
        return destinations

    def host_addresses(self, host: str, versions: list[str]) -> tuple[list[str], str | None]:
        with LookupAdapter() as adapter:
            trace = self._trace(adapter, versions)
            try:
                values = trace.addresses(host, f"address:{host}", 0)
            except BudgetExceeded as exc:
                return [], str(exc)
            return [ip for ip in dict.fromkeys(values) if public_unicast(ip)], trace.outcomes.get(host)


def family_ok(address: str, versions: list[str]) -> bool:
    return f"v{ipaddress.ip_address(address).version}" in versions


def wanted_versions(family: str, reachable: Sequence[str]) -> list[str]:
    return ["v4"] if family == "v4" else ["v6"] if family == "v6" else list(reachable)


def static_destinations(servers: dict, options: dict, versions: list[str], walker: Walker) -> list[Destination]:
    out: list[Destination] = []

    def pick(label: str, addresses: list[str], host: str | None, error: str | None = None) -> None:
        usable = [a for a in addresses if family_ok(a, versions)]
        if not options["all_addresses"]:
            usable = usable[:1]
        if not usable:
            out.append(Destination(label=label, address=None, host=host,
                                   error=error or f"no_{'/'.join(versions)}_address"))
        out.extend(Destination(label=label, address=a, host=host) for a in usable)

    if servers["mode"] in ("resolver", "all"):
        for resolver in servers["resolvers"]:
            pick(resolver["label"], resolver["addresses"], None)
    else:
        for entry in servers["custom"]:
            try:
                ipaddress.ip_address(entry)
            except ValueError:
                addresses, error = walker.host_addresses(entry, versions)
                pick(entry, addresses, entry, error)
            else:
                pick(entry, [entry], None)
    return out


# --- Storage ---------------------------------------------------------------------------------------------

class Writer:
    """Buffers rows from many sender threads and writes them with COPY; also reports progress and cancellation."""

    def __init__(self, conn, job_id, total: int) -> None:
        self.conn = conn
        self.job_id = job_id
        self.lock = threading.Lock()
        self.records: list[tuple] = []
        self.queries: list[tuple] = []
        self.discovered: list[dict] = []
        self.progress = {"items_done": 0, "items_total": total, "queries": 0}
        self.flushed = time.monotonic()
        self.cancelled = threading.Event()

    def add_records(self, rows: list[tuple]) -> None:
        with self.lock:
            self.records.extend(rows)
            if len(self.records) >= RECORD_BATCH:
                self._flush()

    def add_query(self, row: dict, discovery: dict | None = None) -> None:
        values = tuple(Jsonb(row[c]) if c == "edns" and row.get(c) is not None else row.get(c) for c in QUERY_COLUMNS)
        with self.lock:
            self.queries.append(values)
            if discovery is not None:
                self.discovered.append(discovery)
            if row["step"] == "query":
                self.progress["queries"] += 1
            if len(self.queries) >= QUERY_BATCH or time.monotonic() - self.flushed >= FLUSH_SECONDS:
                self._flush()

    def add_discovery(self, entries: list[dict]) -> None:
        if entries:
            with self.lock:
                self.discovered.extend(entries)

    def item_done(self) -> None:
        with self.lock:
            self.progress["items_done"] += 1

    def flush(self) -> None:
        with self.lock:
            self._flush()

    def _flush(self) -> None:
        with self.conn.cursor() as cur:
            if self.records:
                with cur.copy(f"COPY gdo_explorer.lookup_record ({','.join(RECORD_COLUMNS)}) FROM STDIN") as copy:
                    for row in self.records:
                        copy.write_row(row)
            if self.queries:
                with cur.copy(f"COPY gdo_explorer.lookup_query ({','.join(QUERY_COLUMNS)}) FROM STDIN") as copy:
                    for row in self.queries:
                        copy.write_row(row)
            row = cur.execute("UPDATE gdo_explorer.job SET payload=jsonb_set(payload,'{progress}',%s),"
                              "updated_at=now() WHERE id=%s RETURNING cancel_requested",
                              (Jsonb(self.progress), self.job_id)).fetchone()
        discovery_queue.enqueue(self.conn, self.job_id, self.discovered)
        self.conn.commit()
        self.records.clear()
        self.queries.clear()
        self.discovered.clear()
        self.flushed = time.monotonic()
        if row and row["cancel_requested"]:
            self.cancelled.set()


# --- Execution -------------------------------------------------------------------------------------------

class Lookup:
    def __init__(self, job_id, request: dict, writer: Writer, transport, walker: Walker, versions: list[str]) -> None:
        self.job_id = job_id
        self.request = request
        self.options = request["options"]
        self.writer = writer
        self.transport = transport
        self.walker = walker
        self.versions = versions
        self.lock = threading.Lock()
        self.pending: dict[int, int] = {}
        self.skipped: set[int] = set()

    def row(self, item: int, ord_: int, step: str, name: str, qtype: str, **values) -> dict:
        return {"job_id": self.job_id, "item": item, "ord": ord_, "step": step, "name": name, "qtype": qtype,
                "qclass": self.request["qclass"], "truncated_retry": False,
                "record_count": 0, **values}

    def records(self, item: int, ord_: int, records: list[tuple[int, str, int, str, str, str]]) -> None:
        counters = [0, 0, 0]
        rows = []
        for section, owner, ttl, rdclass, rdtype, rdata in records:
            rows.append((self.job_id, item, ord_, section, counters[section], owner, ttl, rdclass, rdtype, rdata))
            counters[section] += 1
        if rows:
            self.writer.add_records(rows)

    def finish_one(self, item: int, skipped: bool = False) -> None:
        # An item with any query skipped by a cancel is not reported as done.
        with self.lock:
            self.pending[item] -= 1
            if skipped:
                self.skipped.add(item)
            done = self.pending[item] == 0 and item not in self.skipped
        if done:
            self.writer.item_done()

    def ask(self, item: int, ord_: int, name: str, qtype: str, mode: str, dest: Destination) -> None:
        skipped = False
        try:
            if self.writer.cancelled.is_set():
                skipped = True
                return
            base = {"server_mode": mode, "server_label": dest.label, "server_host": dest.host,
                    "zone": dest.zone, "address": dest.address}
            if dest.address is None:
                self.writer.add_query(self.row(item, ord_, "query", name, qtype, **base, error=dest.error))
            elif not public_unicast(dest.address):
                self.writer.add_query(self.row(item, ord_, "query", name, qtype, **base, error="non_unicast_destination"))
            elif qtype == "AXFR":
                self.transfer(item, ord_, name, base)
            else:
                self.exchange(item, ord_, name, qtype, base)
        except Exception:
            log.exception("Lookup query failed in job %s", self.job_id)
            self.writer.add_query(self.row(item, ord_, "query", name, qtype, server_mode=mode, server_label=dest.label,
                                           address=dest.address, error="internal_error"))
        finally:
            self.finish_one(item, skipped)

    def exchange(self, item: int, ord_: int, name: str, qtype: str, base: dict) -> None:
        options = self.options
        query = build_query(name, qtype, self.request["qclass"], options)
        address = base["address"]
        tcp, truncated, error = options["tcp"], False, None
        response, size, elapsed = None, None, None
        for attempt in range(options["retries"] + 1):
            started = time.monotonic()
            try:
                if tcp:
                    response, size = self.transport.tcp(query, address, options["timeout"])
                else:
                    response, size = self.transport.udp(query, address, options["timeout"])
                    if response.flags & dns.flags.TC:
                        truncated, tcp = True, True
                        started = time.monotonic()
                        response, size = self.transport.tcp(query, address, options["timeout"])
                error = None
                break
            except dns.exception.Timeout:
                error = "timeout"
            except (OSError, EOFError) as exc:
                error = network_error(exc)
                break
            except dns.exception.DNSException as exc:
                error = f"malformed:{type(exc).__name__}"
                break
            finally:
                elapsed = round((time.monotonic() - started) * 1000, 1)
        values = {**base, "transport": "tcp" if tcp else "udp", "truncated_retry": truncated, "elapsed_ms": elapsed}
        if response is None or error:
            self.writer.add_query(self.row(item, ord_, "query", name, qtype, **values, error=error or "no_response"))
            return
        meta = response_meta(response)
        records = message_records(response)
        digest = AnswerDigest()
        for section, owner, _, rdclass, rdtype, rdata in records:
            if section == 0:
                digest.add(owner, rdclass, rdtype, rdata)
        self.records(item, ord_, records)
        self.writer.add_query(self.row(item, ord_, "query", name, qtype, **values, **meta, size=size,
                                       record_count=len(records), answer_digest=digest.hexdigest(meta["rcode"])),
                              self.discovery(item, ord_, base["server_mode"], query, response))

    @staticmethod
    def discovery(item: int, ord_: int, server_mode: str, query: dns.message.Message,
                  response: dns.message.Message) -> dict | None:
        mode = discovery_queue.lookup_mode(server_mode)
        observation = observe(query, response) if mode else None
        if observation is None:
            return None
        return {"key": f"{item}:{ord_}", "source_mode": mode, "observed_at": now().isoformat(),
                "observation": observation}

    def transfer(self, item: int, ord_: int, name: str, base: dict) -> None:
        query = build_query(name, "AXFR", self.request["qclass"], self.options)
        address = base["address"]
        started = time.monotonic()
        meta: dict = {}
        digest = AnswerDigest()
        count = soa = messages = size = 0
        error = None
        stream = self.transport.xfr(query, address, self.options["timeout"])
        try:
            for response, length in stream:
                messages += 1
                size += length
                if not meta:
                    meta = response_meta(response)
                if response.rcode() != dns.rcode.NOERROR:
                    break
                rows = []
                for rrset in response.answer:
                    owner = rrset.name.to_text()
                    rdclass = dns.rdataclass.to_text(rrset.rdclass)
                    rdtype = dns.rdatatype.to_text(rrset.rdtype)
                    for rdata in rrset:
                        if count == 0 and rrset.rdtype != dns.rdatatype.SOA:
                            error = "transfer_not_started_with_soa"
                        soa += rrset.rdtype == dns.rdatatype.SOA
                        text = rdata.to_text()
                        rows.append((self.job_id, item, ord_, 0, count, owner, rrset.ttl, rdclass, rdtype, text))
                        digest.add(owner, rdclass, rdtype, text)
                        count += 1
                if rows:
                    self.writer.add_records(rows)
                if error or soa >= 2 or (messages == 1 and count == 0):
                    break
                if self.writer.cancelled.is_set():
                    error = "cancelled"
                    break
        except dns.exception.Timeout:
            error = "timeout"
        except (OSError, EOFError) as exc:
            error = network_error(exc)
        except dns.exception.DNSException as exc:
            error = f"malformed:{type(exc).__name__}"
        finally:
            stream.close()
        if not error and meta.get("rcode") == "NOERROR" and soa < 2:
            error = "incomplete_transfer"
        if not meta and not error:
            error = "no_response"
        self.writer.add_query(self.row(
            item, ord_, "query", name, "AXFR", **base, **meta, transport="tcp", size=size, messages=messages,
            elapsed_ms=round((time.monotonic() - started) * 1000, 1), error=error, record_count=count,
            answer_digest=digest.hexdigest(meta["rcode"]) if meta and not error else None))

    def write_steps(self, item: int, steps: list[tuple[str, Step]]) -> None:
        for ord_, (mode, step) in enumerate(steps):
            self.records(item, ord_, step.records)
            self.writer.add_query(self.row(item, ord_, "trace", step.qname, step.qtype, server_mode=mode, address=step.address,
                                           transport=step.transport, rcode=step.rcode, flags=step.flags,
                                           elapsed_ms=step.elapsed_ms, error=step.error, size=step.size,
                                           record_count=len(step.records)))

    def run(self, concurrency: int = CONCURRENCY) -> None:
        options = self.options
        sources = server_sources(self.request["servers"])
        walks_needed = [source["mode"] for source in sources if source["mode"] in WALKED]
        static: list[tuple[str, Destination]] = []
        for source in sources:
            mode = source["mode"]
            if mode not in walks_needed:
                destinations = static_destinations(source, options, self.versions, self.walker)
                static.extend((mode, d) for d in (destinations[:1] if options["only_first"] else destinations))
        query_gate = threading.BoundedSemaphore(concurrency * 4)
        name_gate = threading.BoundedSemaphore(WALK_CONCURRENCY * 2)

        with ThreadPoolExecutor(concurrency, thread_name_prefix="lookup") as queries, \
                ThreadPoolExecutor(WALK_CONCURRENCY, thread_name_prefix="lookup-walk") as walks:

            def send(*args) -> None:
                try:
                    self.ask(*args)
                finally:
                    query_gate.release()

            def handle(entry: dict, group: list[tuple[int, str]]) -> None:
                try:
                    name = entry["name"]
                    steps: list[tuple[str, Step]] = []
                    destinations = list(static)
                    for mode in walks_needed:
                        if self.writer.cancelled.is_set():
                            return
                        located = self.walker.locate(name, mode, self.versions)
                        self.writer.add_discovery([s.discovery for s in located.steps if s.discovery])
                        if options["trace"]:
                            steps.extend((mode, step) for step in located.steps)
                        found = [d for d in located.destinations if d.address is None or family_ok(d.address, self.versions)]
                        if not found:
                            error = (f"no_{'/'.join(self.versions)}_address" if located.destinations
                                     else located.error or "no_servers_found")
                            found = [Destination(label=mode, address=None, zone=located.zone, error=error)]
                        destinations.extend((mode, d) for d in (found[:1] if options["only_first"] else found))
                    if options["trace"] and not walks_needed:
                        located = self.walker.locate(name, "iterative", self.versions)
                        self.writer.add_discovery([s.discovery for s in located.steps if s.discovery])
                        steps.extend((sources[0]["mode"], step) for step in located.steps)
                    first = group[0][0]
                    with self.lock:
                        for item, _ in group:
                            self.pending[item] = len(destinations)
                    self.write_steps(first, steps)
                    for item, qtype in group:
                        offset = len(steps) if item == first else 0
                        for index, (mode, dest) in enumerate(destinations):
                            if self.writer.cancelled.is_set():
                                self.finish_one(item, skipped=True)
                                continue
                            query_gate.acquire()
                            queries.submit(send, item, offset + index, name, qtype, mode, dest)
                except Exception:
                    log.exception("Lookup of %s failed in job %s", entry.get("name"), self.job_id)
                finally:
                    name_gate.release()

            for _, entry, group in items(self.request):
                if self.writer.cancelled.is_set():
                    break
                name_gate.acquire()
                walks.submit(handle, entry, group)


def execute(job_id, request: dict, connection: Callable, *, transport=None, walker: Walker | None = None,
            reachable: list[str] | None = None, concurrency: int = CONCURRENCY) -> str:
    """Run one lookup job to completion and publish its summary. Returns the final job state."""
    versions = wanted_versions(request["options"]["family"], reachable or reachable_versions())
    with connection() as conn:
        writer = Writer(conn, job_id, request["total"])
        lookup = Lookup(job_id, request, writer, transport or Transport(), walker or TraceWalker(), versions)
        done = threading.Event()

        def tick() -> None:
            while not done.wait(FLUSH_SECONDS):
                try:
                    writer.flush()
                except Exception:
                    log.exception("Lookup progress update failed for job %s", job_id)

        ticker = threading.Thread(target=tick, name="lookup-progress", daemon=True)
        ticker.start()
        try:
            lookup.run(concurrency)
        finally:
            done.set()
            ticker.join()
        writer.flush()
        cancelled = writer.cancelled.is_set()
        summary = summarize(conn, job_id)
        summary.update(reason="cancelled" if cancelled else "complete",
                       finished_at=datetime.now(UTC).isoformat())
        state = "partial" if cancelled else "complete"
        conn.execute("UPDATE gdo_explorer.job SET state=%s,payload=payload||%s,updated_at=now() WHERE id=%s",
                     (state, Jsonb({"summary": summary, "progress": writer.progress}), job_id))
        if not cancelled and request["qclass"] == "IN":
            queued = conn.execute("SELECT gdo_explorer.enqueue_lookup_zones(%s) AS zones", (job_id,)).fetchone()
            if queued and queued["zones"]:
                conn.execute("UPDATE gdo_explorer.job SET payload=jsonb_set(payload,'{summary,discovery_queued}',%s) "
                             "WHERE id=%s", (Jsonb(queued["zones"]), job_id))
        conn.commit()
        return state


def summarize(conn, job_id) -> dict:
    outcomes = {r["outcome"]: r["n"] for r in conn.execute(
        "SELECT CASE WHEN error IS NOT NULL OR rcode IS NULL THEN 'ERROR' ELSE rcode END AS outcome,count(*) AS n "
        "FROM gdo_explorer.lookup_query "
        "WHERE job_id=%s AND step='query' GROUP BY 1", (job_id,))}
    totals = conn.execute("SELECT count(*) AS queries,coalesce(sum(record_count),0) AS records "
                          "FROM gdo_explorer.lookup_query WHERE job_id=%s AND step='query'", (job_id,)).fetchone()
    differing = conn.execute(
        "SELECT count(*) AS n FROM (SELECT item FROM gdo_explorer.lookup_query WHERE job_id=%s AND step='query' "
        "GROUP BY item HAVING count(DISTINCT coalesce(answer_digest,error))>1) d", (job_id,)).fetchone()
    return {"outcomes": outcomes, "queries": totals["queries"] if totals else 0,
            "records": int(totals["records"]) if totals else 0, "differing_items": differing["n"] if differing else 0}
