import hashlib
import ipaddress
import os
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Literal

import yaml
from pydantic import Field, ValidationError

from global_dns_observatory.contracts.models import Model, Name
from global_dns_observatory.contracts.policy import PolicyProbeType, PolicyScope
from global_dns_observatory.probes.registry import is_protocol_probe
from global_dns_observatory.probes.resolver_behavior import RecursionFixture
from global_dns_observatory.probes.rate_limit.collector import MeasurePlan, RateClassPlan

MAX_POLICY_BYTES = 64 * 1024
PROTOCOL_GRANT_UNUSED = ("Not needed: {} is a DNS protocol check that runs against the zone's published "
                         "nameservers without authorization")


class PolicyDenied(ValueError):
    pass


class Authorization(PolicyScope):
    zone: Name


class FixtureConfig(Model):
    zone: Name
    answer_ip: str
    observation_dir: Path


def zone_qname(qname: str, zone: str) -> str:
    """Absolute names stay fixed; "@" and relative names are bound inside the tested zone."""
    if qname == "@":
        return zone
    return qname if qname.endswith(".") else f"{qname}.{zone}"


class RateLimitConfig(Model):
    """Operator-controlled query classes and rates; task payloads select none."""

    classes: dict[str, RateClassPlan] = Field(default_factory=dict, min_length=1, max_length=16)
    stage_ms: int = 1500
    timeout_ms: int = 400

    def plan_for(self, endpoint: str, zone: str) -> MeasurePlan:
        classes = {kind: replace(query, qname=zone_qname(query.qname, zone)) for kind, query in self.classes.items()}
        return MeasurePlan(endpoint=endpoint, zone=zone, classes=classes,
                           stage_ms=self.stage_ms, timeout_ms=self.timeout_ms)


class PolicyDocument(Model):
    authorized: list[Authorization] = Field(default_factory=list)
    recursion_fixture: FixtureConfig | None = None
    rate_limit: RateLimitConfig | None = None


@dataclass(frozen=True)
class PolicyConfig:
    authorized: frozenset[tuple[str, PolicyProbeType, str, tuple[tuple[str, str], ...]]] = frozenset()
    recursion_fixture: RecursionFixture | None = None
    rate_limit_plan: RateLimitConfig | None = None

    def authorize(self, target: str, scope: PolicyScope) -> None:
        if is_protocol_probe(scope.probe_type):
            raise PolicyDenied(PROTOCOL_GRANT_UNUSED.format(scope.probe_type))
        key = (target, scope.probe_type, scope.endpoint, tuple(sorted(scope.parameters.items())))
        if key not in self.authorized:
            raise PolicyDenied("Probe type, zone and endpoint are not authorized")
        if scope.probe_type == "ns_rate_limit":
            if self.rate_limit_plan is None:
                raise PolicyDenied("Rate limiting requires a configured staircase plan")
            try:
                self.rate_limit_plan.plan_for(scope.endpoint, target)
            except ValueError as exc:
                raise PolicyDenied(f"Rate-limit plan does not fit {target}: {exc}") from exc


def policy_config_path() -> Path | None:
    path = os.environ.get("GDO_POLICY_CONFIG")
    return Path(path) if path else None


def read_policy_bytes(path: Path) -> bytes:
    with path.open("rb") as source:
        return source.read(MAX_POLICY_BYTES + 1)


def parse_policy(data: bytes) -> PolicyDocument:
    if len(data) > MAX_POLICY_BYTES:
        raise ValueError("Policy file exceeds 64 KiB")
    return PolicyDocument.model_validate(yaml.safe_load(data))


def check_endpoint(endpoint: str) -> None:
    ip = ipaddress.ip_address(endpoint)
    if not ip.is_global or ip.is_multicast or (isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped):
        raise ValueError("Authorized endpoints must be public unicast IP addresses")


def compile_policy(doc: PolicyDocument, base: Path) -> PolicyConfig:
    authorized = set()
    for entry in doc.authorized:
        check_endpoint(entry.endpoint)
        if not is_protocol_probe(entry.probe_type):
            authorized.add((entry.zone, entry.probe_type, entry.endpoint, tuple(sorted(entry.parameters.items()))))
    fixture = doc.recursion_fixture
    return PolicyConfig(frozenset(authorized), RecursionFixture(
        fixture.zone, fixture.answer_ip, base / fixture.observation_dir,
    ) if fixture else None, doc.rate_limit)


def load_policy_config(path: Path | None) -> PolicyConfig:
    if path is None:
        return PolicyConfig()
    try:
        return compile_policy(parse_policy(read_policy_bytes(path)), path.parent)
    except (OSError, ValueError, yaml.YAMLError) as exc:
        raise PolicyDenied(f"Cannot load policy configuration at {path}") from exc


def describe_error(exc: BaseException) -> str:
    if isinstance(exc, ValidationError):
        problems = [f"{'.'.join(str(part) for part in e['loc']) or 'document'}: {e['msg']}" for e in exc.errors()]
        return "; ".join(problems[:10]) + (f"; and {len(problems) - 10} more" if len(problems) > 10 else "")
    if isinstance(exc, yaml.YAMLError):
        mark = getattr(exc, "problem_mark", None)
        where = f" at line {mark.line + 1}" if mark else ""
        return f"YAML syntax error{where}: {getattr(exc, 'problem', None) or 'unreadable document'}"
    return str(exc)


PolicyStatus = Literal["not_configured", "missing", "invalid", "loaded"]


@dataclass(frozen=True)
class PolicyState:
    """What the policy file currently says, distinguishing why nothing is authorized."""

    status: PolicyStatus
    path: Path | None = None
    config: PolicyConfig | None = None
    document: PolicyDocument | None = None
    revision: str | None = None
    error: str | None = None


def read_policy_state(path: Path | None) -> PolicyState:
    if path is None:
        return PolicyState("not_configured")
    try:
        data = read_policy_bytes(path)
    except FileNotFoundError:
        return PolicyState("missing", path)
    except OSError as exc:
        return PolicyState("invalid", path, error=f"Cannot read policy file: {exc.strerror or exc}")
    revision = hashlib.sha256(data).hexdigest()
    try:
        doc = parse_policy(data)
        return PolicyState("loaded", path, compile_policy(doc, path.parent), doc, revision)
    except (ValueError, yaml.YAMLError) as exc:
        return PolicyState("invalid", path, revision=revision, error=describe_error(exc))
