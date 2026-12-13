"""Admission and last-mile destination policy for public explorer discovery."""

import ipaddress
import re

from global_dns_observatory.contracts.models import canonical

_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
# DNS lookups may also ask for service owners (_dmarc, _443._tcp) and a leading wildcard label.
_SERVICE_LABEL = re.compile(r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?")
_EXCLUDED = frozenset({
    "local", "localhost", "invalid", "test", "example", "onion", "alt", "internal",
    "home.arpa", "resolver.arpa", "ipv4only.arpa", "empty.as112.arpa",
})
_PUBLIC_V6 = ipaddress.IPv6Network("2000::/3")
_SPECIAL_V6 = tuple(map(ipaddress.IPv6Network, ("2001::/23", "2002::/16")))


def public_unicast(endpoint: str) -> bool:
    try:
        address = ipaddress.ip_address(endpoint)
    except ValueError:
        return False
    if not address.is_global or address.is_multicast or address.is_reserved:
        return False
    if isinstance(address, ipaddress.IPv6Address):
        return (address.scope_id is None and address in _PUBLIC_V6
                and not any(address in net for net in _SPECIAL_V6))
    return True


def _excluded_reverse(labels: list[str]) -> bool:
    # Test the prefix represented by the reverse zone (not a single padded
    # host: e.g. 192.in-addr.arpa is not itself a private network).
    v4 = labels[-2:] == ["in-addr", "arpa"]
    if not v4 and labels[-2:] != ["ip6", "arpa"]:
        return False
    parts = list(reversed(labels[:-2]))
    if not parts:
        return False
    # An owner below a reverse zone can have non-address labels. Still
    # apply the policy to its containing reverse zone.
    prefix = []
    for part in parts[:4 if v4 else 32]:
        if v4 and re.fullmatch(r"[0-9]{1,3}", part) and int(part) <= 255:
            prefix.append(int(part))
        elif not v4 and re.fullmatch(r"[0-9a-f]", part):
            prefix.append(int(part, 16))
        else:
            break
    if not prefix:
        return False
    bits, width = (32, 8) if v4 else (128, 4)
    value = 0
    for part in prefix:
        value = (value << width) | part
    shift = bits - len(prefix) * width
    constructor = ipaddress.IPv4Network if v4 else ipaddress.IPv6Network
    network = constructor((value << shift, bits - shift))
    if isinstance(network, ipaddress.IPv6Network):
        if not network.overlaps(_PUBLIC_V6) or any(network.subnet_of(net) for net in _SPECIAL_V6):
            return True
    return not network.is_global or network.is_multicast or network.is_reserved


def public_name(name: str, *, service_labels: bool = False) -> str:
    if not isinstance(name, str) or not 1 <= len(name) <= 255 or "\\" in name:
        raise ValueError("invalid_dns_name")
    target = canonical(name)
    if name == ".":
        return target
    labels = target[:-1].split(".")
    pattern = _SERVICE_LABEL if service_labels else _LABEL
    checked = labels[1:] if service_labels and labels[0] == "*" else labels
    if (not checked or not all(pattern.fullmatch(label) for label in checked)
            or not _LABEL.fullmatch(labels[-1]) or labels[-1].isdigit()):
        raise ValueError("invalid_dns_name")
    if any(".".join(labels[i:]) in _EXCLUDED for i in range(len(labels))) or _excluded_reverse(labels):
        raise ValueError("excluded_namespace")
    return target
