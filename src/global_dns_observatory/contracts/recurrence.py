"""Capabilities of the configuration console, independent of transport."""

from typing import TypedDict

from global_dns_observatory.probes.registry import PROBE_REGISTRY, is_content_probe, is_protocol_probe

MIN_INTERVAL = 1
MAX_INTERVAL = 365 * 24 * 60


class Capability(TypedDict):
    probe_type: str
    recurring: bool
    requires_endpoint: bool
    protocol: bool


def can_recur(probe_type: str) -> bool:
    return probe_type in {"dns_trace", "rdap_enrich"} or is_content_probe(probe_type) or is_protocol_probe(probe_type)


def catalog() -> list[Capability]:
    return [
        {"probe_type": name, "recurring": can_recur(name), "requires_endpoint": spec.requires_endpoint,
         "protocol": is_protocol_probe(name)}
        for name, spec in PROBE_REGISTRY.items()
    ]


def interval_minutes(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not MIN_INTERVAL <= value <= MAX_INTERVAL:
        raise ValueError(f"Interval must be a whole number of minutes from {MIN_INTERVAL} to {MAX_INTERVAL}")
    return value
