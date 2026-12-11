"""Worker-only DNSSEC measurement. No system resolver or remote validation oracle."""

import json
import subprocess
from datetime import UTC, datetime
from pathlib import Path

from .discovery_policy import public_name, public_unicast

_HELPER = Path(__file__).with_name("_validator.py")
_DEADLINE = 18


def validate_zone(name: str) -> dict:
    """Validate an exact apex SOA. Invalid/nonpublic input raises ValueError."""
    qname = public_name(name)
    result = {
        "validated_at": datetime.now(UTC).isoformat(),
        "qname": qname,
        "qtype": "SOA",
        "validator_version": "unavailable",
        "anchor_version": "unavailable",
        "status": "indeterminate",
        "reason": "Validator or packaged trust material unavailable.",
        "checks": [],
    }
    if qname.count(".") > 10:
        return {**result, "reason": "Name exceeds the validation depth budget."}
    try:
        # -I ignores PYTHON* and user site-packages. Debian's binding belongs to
        # the distro interpreter, not the application virtual environment.
        completed = subprocess.run(
            ["/usr/bin/python3", "-I", str(_HELPER), qname],
            timeout=_DEADLINE, check=True, capture_output=False,
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            env={"LC_ALL": "C"},
        )
        return {**result, **json.loads(completed.stdout)}
    except subprocess.TimeoutExpired:
        return {**result, "reason": "Validation exceeded the wall-clock budget."}
    except (OSError, subprocess.SubprocessError, ValueError):
        return result


_LOOKUP = Path(__file__).with_name("_lookup.py")
_LOOKUP_DEADLINE = 15


def _public_or_none(name: str) -> str | None:
    try:
        return public_name(name)
    except ValueError:
        return None


def lookup_names(hosts: list[str], addresses: list[str]) -> dict:
    """NS name resolution, PTR and origin AS via a separate libunbound process; never the system resolver."""
    request = {"hosts": sorted({n for n in map(_public_or_none, hosts) if n and n != "."}),
               "addresses": sorted({a for a in addresses if public_unicast(a)})}
    base = {"looked_up_at": datetime.now(UTC).isoformat(), "status": "unavailable", "hosts": {}, "ptr": {}, "asn": {}}
    try:
        completed = subprocess.run(
            ["/usr/bin/python3", "-I", str(_LOOKUP)], input=json.dumps(request).encode(),
            timeout=_LOOKUP_DEADLINE, check=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            env={"LC_ALL": "C"},
        )
        out = json.loads(completed.stdout)
        return {**base, **out, "status": "complete" if out.get("complete", True) else "partial"}
    except subprocess.TimeoutExpired:
        return {**base, "status": "timeout"}
    except (OSError, subprocess.SubprocessError, ValueError):
        return base
