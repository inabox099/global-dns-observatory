import hashlib
import json
import ipaddress
from datetime import datetime, timezone
from typing import Annotated, Any, Literal
from uuid import UUID, uuid4
from urllib.parse import urlsplit

import dns.name
import dns.exception
from pydantic import AfterValidator, AwareDatetime, BaseModel, ConfigDict, Field, SerializerFunctionWrapHandler, model_serializer, model_validator

from global_dns_observatory.contracts.policy import Endpoint, PolicyScope, ProbeType, canonical_endpoint


def now() -> datetime:
    return datetime.now(timezone.utc)


def canonical(value: str) -> str:
    if not value or value.strip() != value or any(c.isspace() for c in value):
        raise ValueError("DNS name must be nonempty and contain no whitespace")
    try:
        name = dns.name.from_text(value, origin=dns.name.root)
        name.to_wire()
    except dns.exception.DNSException as exc:
        raise ValueError(f"Invalid DNS name: {value}") from exc
    if any(not label for label in name.labels[:-1]):
        raise ValueError("Empty DNS label")
    return name.canonicalize().to_text()


def scope_key(role: str, zone: str, parent: str | None, endpoint: str) -> str:
    return json.dumps([role, zone, parent, endpoint], separators=(",", ":"))


def resolved_scope(host: str, zone: str, endpoint: str) -> str:
    # Address answers are complete per NS host, so the host takes the zone slot and the answering zone the parent slot.
    return scope_key("resolved", host, zone, endpoint)


class Model(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)


Name = Annotated[str, AfterValidator(canonical)]
Transport = Literal["udp", "tcp"]
Role = Literal["parent_ns", "child_ns", "glue", "resolved", "additional", "soa"]
RRType = Literal["NS", "SOA", "A", "AAAA"]
IPVersion = Literal["v4", "v6"]
AddressOutcome = Annotated[str, Field(pattern=r"^(resolved|nodata|nxdomain|alias|failed:[a-z0-9_:=.]+|skipped:[a-z_]+)$")]


class Discovery(Model):
    follow_references: Literal[False] = False


class InventoryDefaults(Model):
    discovery: Discovery = Field(default_factory=Discovery)


class InventoryEntry(InventoryDefaults):
    zone: Name
    expected_ns: list[Name] | None = None
    tags: list[str] = Field(default_factory=list)
    refresh_profile: Literal["zone-default"] = "zone-default"


class Inventory(Model):
    version: Literal[1]
    source: str = Field(min_length=1, max_length=255)
    defaults: InventoryDefaults = Field(default_factory=InventoryDefaults)
    entries: list[InventoryEntry]


class Heartbeat(Model):
    startup_id: UUID
    sent_at: AwareDatetime
    execution_id: UUID | None = None


class Task(Model):
    schema_version: Literal[1] = 1
    task_id: UUID
    execution_id: UUID
    worker_startup: UUID
    target: Name
    probe_type: ProbeType = "dns_trace"
    policy_scope: PolicyScope | None = None
    profile_version: Literal[1] = 1
    expires_at: AwareDatetime
    # None: no attempt cap (DNS traces); policy probes carry their reservation.
    max_attempts: int | None = Field(default=None, ge=1, le=4096)
    # Root/TLD referral cache lifetime set by the operator: -1 never expires, 0 or absent disables it.
    referral_cache_seconds: int | None = Field(default=None, ge=-1)
    # This worker's share of the operator's core DNS query rates (queries per second); 0 is unlimited.
    query_rate_total: float | None = Field(default=None, ge=0)
    query_rate_server: float | None = Field(default=None, ge=0)
    site_id: UUID = UUID("00000000-0000-0000-0000-000000000002")
    region: Literal["local"] = "local"


    @model_validator(mode="after")
    def validate_policy_scope(self) -> "Task":
        expected = self.policy_scope.probe_type if self.policy_scope else self.probe_type
        if self.policy_scope is None and self.probe_type not in {"dns_trace", "rdap_enrich"}:
            raise ValueError("This probe type requires an explicit policy scope")
        if self.policy_scope is not None and self.probe_type != expected:
            raise ValueError("Task probe type does not match policy scope")
        return self


class AXFRSummary(Model):
    bytes_received: int = Field(ge=0, le=1024 * 1024)
    messages_received: int = Field(ge=0, le=128)
    records_received: int = Field(ge=0, le=10_000)


class Attempt(Model):
    measurement_id: UUID = Field(default_factory=uuid4)
    parent_measurement_id: UUID | None = None
    branch: str
    qname: Name
    qtype: str
    endpoint: str
    port: int = Field(ge=1, le=65535)
    transport: Transport
    started_at: AwareDatetime
    finished_at: AwareDatetime
    duration_ms: float = Field(ge=0)
    outcome: Literal["response", "timeout", "error", "not_run"]
    rcode: int | None = Field(default=None, ge=0, le=4095)
    flags: int | None = None
    error: str | None = None
    request_wire: str
    response_wire: str | None = None
    nsid: str | None = Field(default=None, pattern=r"^[0-9a-f]{0,512}$")
    axfr_summary: AXFRSummary | None = None

    @model_validator(mode="after")
    def validate_time(self) -> "Attempt":
        if self.finished_at < self.started_at:
            raise ValueError("Attempt finished before it started")
        return self


class Record(Model):
    measurement_id: UUID
    zone: Name
    parent_zone: Name | None = None
    owner: Name
    rrtype: RRType
    value: str
    role: Role
    ttl: int = Field(ge=0, le=4294967295)
    endpoint: str
    observed_at: AwareDatetime

    @model_validator(mode="after")
    def validate_record(self) -> "Record":
        if self.rrtype in {"A", "AAAA"}:
            address = ipaddress.ip_address(self.value)
            if (self.rrtype == "A") != (address.version == 4):
                raise ValueError("Address family does not match RR type")
            self.value = str(address)
            if self.role not in {"glue", "resolved", "additional"}:
                raise ValueError("Invalid address evidence role")
        elif self.rrtype == "NS":
            self.value = canonical(self.value)
            if self.role not in {"parent_ns", "child_ns"}:
                raise ValueError("Invalid NS evidence role")
        elif self.role != "soa":
            raise ValueError("Invalid SOA evidence role")
        if self.role in {"parent_ns", "glue"} and self.parent_zone is None:
            raise ValueError("Referral evidence requires a supplying parent")
        ipaddress.ip_address(self.endpoint)
        return self

    def scope(self) -> str:
        if self.role == "resolved":
            return resolved_scope(self.owner, self.zone, self.endpoint)
        return scope_key(self.role, self.zone, self.parent_zone, self.endpoint)


class TraceResult(Model):
    result_id: UUID = Field(default_factory=uuid4)
    target: Name
    completeness: Literal["complete", "partial"]
    reason: str
    records: list[Record]
    attempt_count: int = Field(ge=0)
    scope_complete: list[str]
    started_at: AwareDatetime
    finished_at: AwareDatetime
    address_outcomes: dict[Name, AddressOutcome] = Field(default_factory=dict)
    ip_versions: list[IPVersion] = Field(default_factory=lambda: ["v4", "v6"], min_length=1)


class PolicyResult(Model):
    result_id: UUID = Field(default_factory=uuid4)
    target: Name
    endpoint: Endpoint
    completeness: Literal["complete", "partial"]
    reason: str
    attempt_count: int = Field(ge=0, le=128)
    measurement_ids: list[UUID] = Field(max_length=128)
    started_at: AwareDatetime
    finished_at: AwareDatetime

    @model_validator(mode="after")
    def validate_evidence(self) -> "PolicyResult":
        if self.attempt_count != len(set(self.measurement_ids)) or len(self.measurement_ids) != self.attempt_count:
            raise ValueError("Policy result must reference each measurement exactly once")
        if self.finished_at < self.started_at:
            raise ValueError("Result finished before it started")
        return self


class TransferResult(PolicyResult, AXFRSummary):
    probe_type: Literal["zone_transfer"] = "zone_transfer"
    verdict: Literal["transfer_allowed", "refused", "not_authoritative", "partial_transfer", "transport_failure", "protocol_failure", "not_run"]
    serial: int | None = Field(default=None, ge=0, le=4294967295)
    transfer_started: bool


class RecursionResult(PolicyResult):
    probe_type: Literal["resolver_behavior"] = "resolver_behavior"
    verdict: Literal["recursion_observed", "recursion_refused", "indeterminate", "not_run"]
    # "fixture" corroborates one query through an operator zone; "out_of_zone" asks for
    # random names under unrelated public domains (Zonemaster NAMESERVER01 style).
    method: Literal["fixture", "out_of_zone"] = "fixture"
    qname: Name | None
    query_names: list[Name] = Field(default_factory=list, max_length=3)
    recursion_available: bool | None
    observation_ref: str | None = Field(default=None, pattern=r"^[0-9a-f]{32}$")

    @model_validator(mode="after")
    def validate_method(self) -> "RecursionResult":
        if self.method == "fixture" and self.query_names:
            raise ValueError("Fixture recursion uses a single qname")
        if self.method == "out_of_zone" and (self.qname is not None or self.observation_ref is not None):
            raise ValueError("Out-of-zone recursion lists its query names and has no fixture observation")
        return self


class RateLimitResult(PolicyResult):
    """Bus-carried rate-limit outcome. Report and evidence travel as validated
    documents (kept as mappings to avoid a contracts import cycle)."""

    probe_type: Literal["ns_rate_limit"] = "ns_rate_limit"
    verdict: Literal["limiting_observed", "not_observed_within_tested_range", "inconclusive", "not_run"]
    report: dict[str, Any] | None = None
    evidence: dict[str, Any] | None = None

    @model_validator(mode="after")
    def validate_report(self) -> "RateLimitResult":
        from global_dns_observatory.contracts.rate_limit import ExperimentEvidence
        from global_dns_observatory.probes.rate_limit import RateLimitReport, evaluate

        present = self.report is not None and self.evidence is not None
        if (self.verdict == "not_run") == present:
            raise ValueError("Evidence and report are required unless the run did not execute")
        if present:
            evidence = ExperimentEvidence.model_validate(self.evidence)
            report = RateLimitReport.model_validate(self.report)
            actual = {kind: row.verdict for kind, row in evaluate(evidence).classes.items()}
            if {kind: row.verdict for kind, row in report.classes.items()} != actual:
                raise ValueError("Report does not match the embedded evidence")
            overall = set(actual.values())
            expected = ("limiting_observed" if "limiting_observed" in overall
                        else "inconclusive" if "inconclusive" in overall
                        else "not_observed_within_tested_range")
            if self.verdict != expected:
                raise ValueError("Overall verdict does not match per-class verdicts")
        return self


class RRsetEvidence(Model):
    measurement_id: UUID
    owner: Name
    rrtype: str = Field(pattern=r"^[A-Z][A-Z0-9-]{0,15}$")
    ttl: int = Field(ge=0, le=4294967295)
    rdata: list[str] = Field(min_length=1, max_length=1024)
    txt_chunks: list[list[str]] | None = None

    @model_validator(mode="after")
    def check_txt(self) -> "RRsetEvidence":
        if (self.rrtype == "TXT") != (self.txt_chunks is not None):
            raise ValueError("TXT RRsets must preserve character-string boundaries")
        if self.txt_chunks is not None and len(self.txt_chunks) != len(self.rdata):
            raise ValueError("TXT chunk data must match the RRset record count")
        return self


class DNSContentResult(PolicyResult):
    probe_type: Literal[
        "mx_lookup", "cname_lookup", "caa_policy", "spf_policy", "dmarc_policy", "dkim_key",
        "dnssec_inventory", "nameserver_content", "https_lookup",
    ]
    verdict: Literal["records_found", "no_data", "nxdomain", "partial", "not_run"]
    query_names: list[Name] = Field(min_length=1, max_length=128)
    query_types: list[str] = Field(min_length=1, max_length=128)
    rrsets: list[RRsetEvidence] = Field(max_length=1024)
    findings: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def validate_queries(self) -> "DNSContentResult":
        if len(self.query_names) != len(self.query_types):
            raise ValueError("Every content query name must have a query type")
        if self.verdict == "not_run" and self.attempt_count:
            raise ValueError("Unexecuted content probe cannot include attempts")
        return self


class RDAPHttpObservation(Model):
    stage: Literal["bootstrap", "registry", "registrar"]
    url: str
    status_code: int = Field(ge=100, le=599)
    content_type: str | None = None
    response_bytes: int = Field(ge=0, le=1024 * 1024)
    response_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    redirects: list[str] = Field(max_length=3)
    cache_control: str | None = None
    expires: str | None = None
    retry_after: str | None = None
    parsed_summary: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def safe_urls(self) -> "RDAPHttpObservation":
        for value in [self.url, *self.redirects]:
            parsed = urlsplit(value)
            if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
                raise ValueError("RDAP observations require credential-free HTTPS URLs")
        return self


class RDAPDSData(Model):
    key_tag: int = Field(ge=0, le=65535, strict=True)
    algorithm: int = Field(ge=0, le=255, strict=True)
    digest_type: int = Field(ge=0, le=255, strict=True)
    digest: str = Field(min_length=1, max_length=2048, strict=True)


class RDAPKeyData(Model):
    flags: int = Field(ge=0, le=65535, strict=True)
    protocol: int = Field(ge=0, le=255, strict=True)
    algorithm: int = Field(ge=0, le=255, strict=True)
    public_key: str = Field(min_length=1, max_length=16384, strict=True)


class RDAPDNSSEC(Model):
    zone_signed: bool | None = Field(default=None, strict=True)
    delegation_signed: bool | None = Field(default=None, strict=True)
    max_sig_life: int | None = Field(default=None, ge=0, strict=True)
    ds_data: list[RDAPDSData] = Field(default_factory=list, max_length=64)
    key_data: list[RDAPKeyData] = Field(default_factory=list, max_length=64)


class RDAPResult(Model):
    probe_type: Literal["rdap_enrich"] = "rdap_enrich"
    target: Name
    completeness: Literal["complete", "partial"]
    verdict: Literal["found", "not_found", "rate_limited", "unsupported_bootstrap", "partial", "error", "not_run"]
    reason: str
    lookup_subject: Name
    bootstrap_url: str | None = None
    bootstrap_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    bootstrap_fetched_at: AwareDatetime | None = None
    bootstrap_cached: bool = False
    registry_handle: str | None = None
    registry_status: list[str] = Field(default_factory=list)
    registry_events: list[dict[str, str]] = Field(default_factory=list)
    dns_nameservers: list[Name] = Field(default_factory=list)
    secure_dns: RDAPDNSSEC | None = None
    registrar_name: str | None = None
    registrar_handle: str | None = None
    registrar_iana_id: str | None = None
    registrar_status: list[str] = Field(default_factory=list)
    registrar_events: list[dict[str, str]] = Field(default_factory=list)
    observations: list[RDAPHttpObservation] = Field(max_length=12)
    attempt_count: int = Field(ge=0, le=12)
    started_at: AwareDatetime
    finished_at: AwareDatetime

    @model_validator(mode="after")
    def validate_result(self) -> "RDAPResult":
        if self.finished_at < self.started_at or self.attempt_count != len(self.observations):
            raise ValueError("RDAP result timing or HTTP evidence count is invalid")
        if self.bootstrap_url is not None:
            parsed = urlsplit(self.bootstrap_url)
            if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
                raise ValueError("RDAP bootstrap must be an HTTPS URL")
        if self.completeness == "complete" and self.verdict not in {"found", "not_found"}:
            raise ValueError("Only a found or not-found RDAP lookup can be complete")
        if self.bootstrap_cached and (
            self.bootstrap_fetched_at is None or any(item.stage == "bootstrap" for item in self.observations)
        ):
            raise ValueError("A cached RDAP bootstrap needs its fetch time and cannot carry a bootstrap request")
        return self


ProbeResult = TraceResult | TransferResult | RecursionResult | RateLimitResult | DNSContentResult | RDAPResult


class Manifest(Model):
    members: dict[str, Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]] = Field(min_length=1, max_length=129)
    result_event_id: UUID


class Event(Model):
    schema_version: Literal[1, 2] = 1
    policy_scope: PolicyScope | None = None
    event_id: UUID = Field(default_factory=uuid4)
    task_id: UUID
    execution_id: UUID
    target: Name
    site_id: UUID = UUID("00000000-0000-0000-0000-000000000002")
    region: Literal["local"] = "local"
    event_at: AwareDatetime = Field(default_factory=now)
    kind: Literal["attempt", "result", "finished"]
    attempt: Attempt | None = None
    result: ProbeResult | None = None
    manifest: Manifest | None = None

    @model_validator(mode="after")
    def validate_body(self) -> "Event":
        expected = {"attempt": self.attempt, "result": self.result, "finished": self.manifest}
        if expected[self.kind] is None or sum(v is not None for v in expected.values()) != 1:
            raise ValueError("Event must contain exactly the body matching its kind")
        if self.event_at.tzinfo is None:
            raise ValueError("Event timestamp must be timezone aware")
        scope = self.policy_scope
        if scope is None:
            if self.schema_version == 2 and self.kind == "finished":
                return self
            if isinstance(self.result, RDAPResult):
                if self.schema_version != 2 or self.kind != "result" or self.attempt is not None:
                    raise ValueError("RDAP observations require a schema-v2 result event")
                return self
            if self.schema_version != 1 or isinstance(self.result, PolicyResult) or (self.attempt and self.attempt.axfr_summary):
                raise ValueError("Trace event carries policy evidence")
            return self
        if self.schema_version != 2:
            raise ValueError("Policy evidence requires event schema version 2")
        if self.result is not None and (
            isinstance(self.result, (TraceResult, RDAPResult)) or self.result.probe_type != scope.probe_type
            or self.result.endpoint != scope.endpoint
        ):
            raise ValueError("Policy result does not match event scope")
        if self.attempt:
            a = self.attempt
            if canonical_endpoint(a.endpoint) != scope.endpoint:
                raise ValueError("Policy attempt does not match event endpoint")
            if scope.probe_type == "zone_transfer":
                if (a.axfr_summary is None or a.qtype != "AXFR" or a.qname != self.target
                        or a.transport != "tcp" or a.response_wire is not None or a.parent_measurement_id is not None):
                    raise ValueError("Invalid AXFR attempt evidence")
            elif a.axfr_summary is not None:
                raise ValueError("Only AXFR attempts may carry transfer summaries")
            else:
                from global_dns_observatory.probes.registry import definition

                allowed = definition(scope.probe_type).allowed_qtypes
                if a.qtype not in allowed:
                    raise ValueError("Attempt query type is not allowed for this probe")
                if scope.probe_type == "resolver_behavior" and a.qtype != "A":
                    raise ValueError("Resolver behavior attempts must query A records")
        return self

    @model_serializer(mode="wrap")
    def serialize_event(self, handler: SerializerFunctionWrapHandler) -> dict:
        body = handler(self)
        if self.schema_version == 1:
            body.pop("policy_scope", None)
            if body.get("attempt") is not None:
                body["attempt"].pop("axfr_summary", None)
        return body

    def encoded(self) -> bytes:
        return json.dumps(self.model_dump(mode="json"), sort_keys=True, separators=(",", ":")).encode()

    def digest(self) -> str:
        return hashlib.sha256(self.encoded()).hexdigest()

    @classmethod
    def for_task(
        cls, task: Task, *, kind: Literal["attempt", "result", "finished"],
        attempt: Attempt | None = None, result: ProbeResult | None = None,
        manifest: Manifest | None = None,
    ) -> "Event":
        return cls(
            schema_version=2 if task.policy_scope or task.probe_type == "rdap_enrich" else 1,
            policy_scope=task.policy_scope,
            task_id=task.task_id, execution_id=task.execution_id,
            target=task.target, site_id=task.site_id, kind=kind,
            attempt=attempt, result=result, manifest=manifest,
        )
