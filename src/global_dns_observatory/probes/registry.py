from dataclasses import dataclass
from typing import Final, Literal, TypeGuard

from global_dns_observatory.contracts.policy import PolicyProbeType, ProbeType


@dataclass(frozen=True)
class ProbeDefinition:
    probe_type: ProbeType
    requires_endpoint: bool
    allowed_qtypes: frozenset[str] = frozenset()


_DNS_CONTENT = frozenset({"A", "AAAA", "CAA", "CNAME", "DS", "DNSKEY", "HTTPS", "MX", "NS", "SOA", "TXT"})
ContentProbeType = Literal[
    "mx_lookup", "cname_lookup", "caa_policy", "spf_policy", "dmarc_policy", "dkim_key",
    "dnssec_inventory", "nameserver_content", "https_lookup",
]

PROBE_REGISTRY: Final[dict[str, ProbeDefinition]] = {
    "dns_trace": ProbeDefinition("dns_trace", False),
    "zone_transfer": ProbeDefinition("zone_transfer", True, frozenset({"AXFR"})),
    "resolver_behavior": ProbeDefinition("resolver_behavior", True, frozenset({"A"})),
    "ns_rate_limit": ProbeDefinition("ns_rate_limit", True),
    "mx_lookup": ProbeDefinition("mx_lookup", True, frozenset({"MX", "A", "AAAA"})),
    "cname_lookup": ProbeDefinition("cname_lookup", True, frozenset({"CNAME", "A", "AAAA"})),
    "caa_policy": ProbeDefinition("caa_policy", True, frozenset({"CAA"})),
    "spf_policy": ProbeDefinition("spf_policy", True, frozenset({"TXT"})),
    "dmarc_policy": ProbeDefinition("dmarc_policy", True, frozenset({"TXT"})),
    "dkim_key": ProbeDefinition("dkim_key", True, frozenset({"TXT"})),
    "dnssec_inventory": ProbeDefinition("dnssec_inventory", True, frozenset({"DNSKEY", "DS"})),
    "nameserver_content": ProbeDefinition("nameserver_content", True, frozenset({"NS", "SOA"})),
    "https_lookup": ProbeDefinition("https_lookup", True, frozenset({"HTTPS"})),
    "rdap_enrich": ProbeDefinition("rdap_enrich", False),
}

PROBE_TYPES: Final[tuple[ProbeType, ...]] = (
    "dns_trace", "zone_transfer", "resolver_behavior", "ns_rate_limit", "mx_lookup",
    "cname_lookup", "caa_policy", "spf_policy", "dmarc_policy", "dkim_key",
    "dnssec_inventory", "nameserver_content", "https_lookup", "rdap_enrich",
)
POLICY_PROBE_TYPES: Final[tuple[PolicyProbeType, ...]] = (
    "zone_transfer", "resolver_behavior", "ns_rate_limit", "mx_lookup", "cname_lookup",
    "caa_policy", "spf_policy", "dmarc_policy", "dkim_key", "dnssec_inventory",
    "nameserver_content", "https_lookup",
)
# Behaviour every nameserver exposes through the DNS protocol (AXFR, RD=1). These are
# never granted by the policy file; they only target the zone's published nameserver addresses.
PROTOCOL_PROBE_TYPES: Final[tuple[PolicyProbeType, ...]] = ("zone_transfer", "resolver_behavior")
MAX_PROTOCOL_ENDPOINTS: Final = 16


def is_protocol_probe(probe_type: str) -> bool:
    return probe_type in PROTOCOL_PROBE_TYPES


def definition(probe_type: str) -> ProbeDefinition:
    try:
        return PROBE_REGISTRY[probe_type]
    except KeyError as exc:
        raise ValueError(f"Unknown probe type: {probe_type}") from exc


def valid_probe_type(probe_type: str) -> bool:
    return probe_type in PROBE_REGISTRY


def content_qtypes(probe_type: str) -> frozenset[str]:
    return definition(probe_type).allowed_qtypes & _DNS_CONTENT


def is_content_probe(probe_type: str) -> TypeGuard[ContentProbeType]:
    return probe_type in {
        "mx_lookup", "cname_lookup", "caa_policy", "spf_policy", "dmarc_policy",
        "dkim_key", "dnssec_inventory", "nameserver_content", "https_lookup",
    }
