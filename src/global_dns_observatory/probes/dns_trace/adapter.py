import base64
import ipaddress
import math
import socket
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Self
from uuid import UUID

import dns.edns
import dns.flags
import dns.message
import presolv

from global_dns_observatory.contracts.models import Attempt, IPVersion, Transport, now
from global_dns_observatory.probes.pacing import pacer


class BudgetExceeded(Exception):
    pass


def nsid(response: dns.message.Message | None) -> str | None:
    for option in response.options if response is not None else ():
        if option.otype == dns.edns.OptionType.NSID:
            return option.to_wire()[:256].hex()
    return None


def reachable_versions() -> list[IPVersion]:
    # UDP connect only consults the routing table; no packet is sent.
    versions: list[IPVersion] = []
    probes: tuple[tuple[IPVersion, socket.AddressFamily, str], ...] = (
        ("v4", socket.AF_INET, "198.41.0.4"), ("v6", socket.AF_INET6, "2001:503:ba3e::2:30"),
    )
    for version, family, probe in probes:
        try:
            with socket.socket(family, socket.SOCK_DGRAM) as sock:
                sock.connect((probe, 53))
            versions.append(version)
        except OSError:
            pass
    return versions or ["v4"]


@dataclass(frozen=True)
class Probe:
    name: str
    rrtype: str
    endpoint: str
    branch: str
    transport: Transport = "udp"
    parent: UUID | None = None
    recursion_desired: bool = False
    timeout: float | None = None


class Adapter:
    """Sends probes paced by the operator's query rate for `category`; one multithreaded presolv engine
    carries every concurrent query."""

    category = "core"

    def __init__(
        self, deadline: float = math.inf, limit: int | None = None,
        fixture_endpoint: tuple[str, int] | None = None,
        callback: Callable[[Attempt], None] | None = None,
        *,
        timeout: float = 2.0,
    ) -> None:
        self.deadline = deadline
        self.limit = limit
        self.fixture_endpoint = fixture_endpoint
        self.callback = callback
        self.timeout = timeout
        self.attempts: list[Attempt] = []
        self.exhausted: str | None = None
        self._lock = threading.Lock()
        self._reserved = 0
        self._engines: dict[float, presolv.Resolver] = {}

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def close(self) -> None:
        with self._lock:
            engines, self._engines = list(self._engines.values()), {}
        for engine in engines:
            engine.close()

    def engine(self, timeout: float) -> tuple[presolv.Resolver, bool]:
        """Shared engine per configured timeout; deadline-clipped timeouts get a throwaway engine."""
        def build() -> presolv.Resolver:
            return presolv.Resolver(nameservers=[], retries=0, blacklist_after=None, timeout=timeout)
        if timeout < self.timeout and timeout not in self._engines:
            return build(), True
        with self._lock:
            if timeout not in self._engines:
                self._engines[timeout] = build()
            return self._engines[timeout], False

    def screen(self, probe: Probe) -> Probe:
        """Policy hook: may normalise a probe or refuse it with BudgetExceeded before any budget is used."""
        return probe

    def destination_port(self, endpoint: str) -> int:
        try:
            ip = ipaddress.ip_address(endpoint)
        except ValueError:
            raise BudgetExceeded(f"non_unicast_endpoint:{endpoint}") from None
        port = self.fixture_endpoint[1] if self.fixture_endpoint else 53
        if ip.is_multicast or ip.is_unspecified or getattr(ip, "scope_id", None):
            raise BudgetExceeded(f"non_unicast_endpoint:{endpoint}")
        return port

    def reserve_send(self, endpoint: str) -> float:
        self.destination_port(endpoint)
        with self._lock:
            if self.exhausted:
                raise BudgetExceeded(self.exhausted)
            if self.limit is not None and self._reserved >= self.limit:
                self.exhausted = "query_budget"
                raise BudgetExceeded("query_budget")
            remaining = self.deadline - time.monotonic()
            if remaining <= 0:
                self.exhausted = "deadline"
                raise BudgetExceeded("deadline")
            self._reserved += 1
        return remaining

    def record_attempt(self, attempt: Attempt) -> None:
        with self._lock:
            self.attempts.append(attempt)
        if self.callback:
            self.callback(attempt)

    def query(
        self, name: str, rrtype: str, endpoint: str, branch: str,
        transport: Transport = "udp", parent: UUID | None = None, *, recursion_desired: bool = False,
        timeout: float | None = None,
    ) -> tuple[dns.message.Message | None, Attempt]:
        results, stop = self.query_many([Probe(name, rrtype, endpoint, branch, transport, parent,
                                               recursion_desired, timeout)])
        if stop is not None:
            raise stop
        return results[0]

    def query_many(
        self, probes: list[Probe],
    ) -> tuple[list[tuple[dns.message.Message | None, Attempt]], BudgetExceeded | None]:
        """Send probes concurrently. Returns results for the admitted prefix and why the rest were not sent."""
        probes = [self.screen(probe) for probe in probes]
        admitted: list[tuple[Probe, int, float]] = []
        stop: BudgetExceeded | None = None
        for probe in probes:
            try:
                port = self.destination_port(probe.endpoint)
                pacer(self.category).wait(probe.endpoint)
                remaining = self.reserve_send(probe.endpoint)
            except BudgetExceeded as exc:
                stop = exc
                break
            admitted.append((probe, port, min(probe.timeout if probe.timeout is not None else self.timeout, remaining)))
        if not admitted:
            return [], stop
        messages = []
        for probe, _, _ in admitted:
            message = dns.message.make_query(
                probe.name, probe.rrtype, use_edns=0, payload=1232,
                options=[dns.edns.GenericOption(dns.edns.OptionType.NSID, b"")],
            )
            if probe.recursion_desired:
                message.flags |= dns.flags.RD
            else:
                message.flags &= ~dns.flags.RD
            messages.append(message)
        engine, throwaway = self.engine(min(timeout for _, _, timeout in admitted))
        out: list[tuple[dns.message.Message | None, Attempt] | None] = [None] * len(admitted)
        started = now()
        start = time.monotonic()
        try:
            for result in engine.resolve([
                presolv.Query(message=message, nameserver=probe.endpoint, port=port, protocol=probe.transport,
                              recursion_desired=probe.recursion_desired)
                for message, (probe, port, _) in zip(messages, admitted, strict=True)
            ]):
                probe = admitted[result.index][0]
                out[result.index] = self.attempt(probe, admitted[result.index][1], messages[result.index],
                                                 result, started, start)
        finally:
            if throwaway:
                engine.close()
        return [item for item in out if item is not None], stop

    def attempt(
        self, probe: Probe, port: int, message: dns.message.Message, result, started, start: float,
    ) -> tuple[dns.message.Message | None, Attempt]:
        response = result.response
        if response is not None and not isinstance(response, dns.message.Message):
            raise TypeError("presolv did not return a DNS Message")
        status = result.status.value
        if status not in {"success", "timeout", "network", "protocol", "pool_exhausted", "lame"}:
            raise ValueError(f"Unknown presolv outcome: {status}")
        valid = response is not None and message.is_response(response)
        wire = response.wire if response is not None else None
        if response is not None and wire is None:
            raise RuntimeError("Resolver omitted original response wire")
        if response is not None and not valid:
            error = "mismatched_response"
            response = None
        else:
            error = str(result.error) if result.error else None
        attempt = Attempt(
            parent_measurement_id=probe.parent, branch=probe.branch, qname=probe.name, qtype=probe.rrtype,
            endpoint=probe.endpoint, port=port, transport=probe.transport,
            started_at=started, finished_at=now(), duration_ms=(time.monotonic() - start) * 1000,
            outcome="response" if response else (
                "timeout" if status == "timeout" else "not_run" if status == "lame" else "error"
            ),
            rcode=response.rcode() if response else None,
            flags=response.flags if response else None, error=error,
            request_wire=base64.b64encode(message.to_wire()).decode(),
            response_wire=base64.b64encode(wire).decode() if wire is not None else None,
            nsid=nsid(response),
        )
        self.record_attempt(attempt)
        return response, attempt
