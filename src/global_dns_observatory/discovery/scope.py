"""Name and destination validation shared by Explorer, sweeps and response discovery.

Only malformed names and non-unicast destinations are refused. Special-use namespaces
(localhost., local., home.arpa., ...), private reverse zones and private, loopback or
reserved addresses are in scope.
"""

import ipaddress
import re

from global_dns_observatory.contracts.models import canonical

_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
# DNS lookups may also ask for service owners (_dmarc, _443._tcp) and a leading wildcard label.
_SERVICE_LABEL = re.compile(r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?")


def public_unicast(endpoint: str) -> bool:
    """A unicast address a DNS query can be sent to; private, loopback and reserved ranges are allowed."""
    try:
        address = ipaddress.ip_address(endpoint)
    except ValueError:
        return False
    # A zone index (fe80::1%eth0) selects a local interface rather than naming a network address.
    return not (address.is_multicast or address.is_unspecified or getattr(address, "scope_id", None))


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
    return target


def _under(name: str, suffix: str) -> bool:
    suffix = canonical(suffix)
    return suffix == "." or name == suffix or name.endswith("." + suffix)


def scope_rejection(name: str, filters: dict) -> str | None:
    """Why the active discovery scope filters exclude an apex, or None when it is in scope."""
    try:
        target = public_name(name)
    except ValueError as exc:
        return str(exc)
    if target == ".":
        return "root"
    if any(_under(target, suffix) for suffix in filters.get("namespaces") or ()):
        return "excluded_namespace"
    if any(_under(target, suffix) for suffix in filters.get("operator_deny_list") or ()):
        return "operator_deny_list"
    allow = filters.get("operator_allow_suffixes")
    if allow is not None and not any(_under(target, suffix) for suffix in allow):
        return "outside_allow_list"
    return None
