import re

from global_dns_observatory.contracts.models import canonical

PRIMARY_TARGET = "example.com."
SWEEP_LABEL = "example"
# One LDH label (letters, digits, hyphens; no leading/trailing hyphen), as IANA publishes TLDs and A-labels.
TLD_PATTERN = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def sweep_zone(tld: str) -> str:
    label = tld.lower()
    if not TLD_PATTERN.fullmatch(label):
        raise ValueError(f"Invalid TLD label: {tld!r}")
    return f"{SWEEP_LABEL}.{label}."


def is_sweep_target(name: str) -> bool:
    try:
        name = canonical(name)
    except ValueError:
        return False
    labels = name.rstrip(".").split(".")
    return len(labels) == 2 and labels[0] == SWEEP_LABEL and bool(TLD_PATTERN.fullmatch(labels[1]))


def is_allowed_target(name: str, primary: str = PRIMARY_TARGET) -> bool:
    """The only names the observatory may probe: its primary target or the sweep label under a TLD."""
    try:
        name = canonical(name)
    except ValueError:
        return False
    return name == primary or is_sweep_target(name)
