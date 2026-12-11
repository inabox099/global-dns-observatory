"""Console edits of the operator policy file; the worker, scheduler and CLI keep reading that file."""
import fcntl
import hashlib
import json
import os
import re
import secrets
import stat
import threading
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import get_args

import yaml
from pydantic import ValidationError

from global_dns_observatory.contracts.policy import PolicyProbeType
from global_dns_observatory.probes.policy_config import (
    MAX_POLICY_BYTES, Authorization, PolicyConfig, PolicyDenied, PolicyDocument, PolicyState, check_endpoint,
    compile_policy, describe_error, parse_policy, policy_config_path, read_policy_bytes, read_policy_state,
)
from global_dns_observatory.probes.rate_limit.collector import plan_budget, plan_seconds
from global_dns_observatory.probes.registry import PROTOCOL_PROBE_TYPES, is_protocol_probe
from global_dns_observatory.storage.postgres.admin import Conflict, NotFound
from global_dns_observatory.sweep.targets import PRIMARY_TARGET, SWEEP_LABEL, is_allowed_target

HISTORY = ".history"
AUDIT = "audit.jsonl"
KEEP_VERSIONS = 50
LIST_VERSIONS = 20
MAX_AUDIT_READ = 1024 * 1024
VERSION_ID = re.compile(r"[0-9]{8}T[0-9]{12}Z-[0-9a-f]{12}")
ACTIVE_PROBES = ("ns_rate_limit",)
HEADER = b"# Managed by the admin console; earlier versions are kept in .history/\n"
_lock = threading.Lock()


class PolicyConflict(Conflict):
    pass


def editing_enabled() -> bool:
    return (os.environ.get("GDO_ADMIN_POLICY_EDIT", "").lower() in {"1", "true", "yes"}
            and policy_config_path() is not None)


def grant_key(entry: Authorization) -> tuple[str, str, str, tuple[tuple[str, str], ...]]:
    return entry.zone, entry.probe_type, entry.endpoint, tuple(sorted(entry.parameters.items()))


def grant_json(entry: Authorization) -> dict:
    return {"zone": entry.zone, "probe_type": entry.probe_type, "endpoint": entry.endpoint,
            "parameters": dict(entry.parameters)}


def document_json(doc: PolicyDocument) -> dict:
    data = doc.model_dump(mode="json")
    data["authorized"] = [grant_json(entry) for entry in doc.authorized]
    return data


def serialize(doc: PolicyDocument) -> bytes:
    data = document_json(doc)
    for entry in data["authorized"]:
        if not entry["parameters"]:
            del entry["parameters"]
    data = {key: value for key, value in data.items() if value is not None}
    return HEADER + yaml.safe_dump(data, sort_keys=False, default_flow_style=None).encode()


def grant_issues(doc: PolicyDocument, config: PolicyConfig) -> list[str | None]:
    """Per-authorization reason the worker would deny it, aligned with doc.authorized."""
    issues: list[str | None] = []
    for entry in doc.authorized:
        try:
            config.authorize(entry.zone, entry)
            issues.append(None)
        except PolicyDenied as exc:
            issues.append(str(exc))
    return issues


def check_revision(state: PolicyState, revision: str | None) -> None:
    if state.revision != revision:
        raise PolicyConflict("The policy file changed since it was loaded. Reload before saving.")


def validate(raw: object, current: PolicyState) -> tuple[PolicyDocument, PolicyConfig, bytes]:
    """Apply the loader rules plus console rules: only usable, supported grants are written."""
    if current.path is None:
        raise ValueError("No policy file is configured for the admin service")
    try:
        doc = PolicyDocument.model_validate(raw)
    except ValidationError as exc:
        raise ValueError(describe_error(exc)) from None
    errors: list[str] = []
    seen: set[tuple] = set()
    existing = {grant_key(entry) for entry in (current.document.authorized if current.document else [])}
    for index, entry in enumerate(doc.authorized, 1):
        where = f"Authorization {index} ({entry.zone} {entry.probe_type} {entry.endpoint})"
        if grant_key(entry) in seen:
            errors.append(f"{where}: duplicate")
        seen.add(grant_key(entry))
        if is_protocol_probe(entry.probe_type) and grant_key(entry) not in existing:
            errors.append(f"{where}: {entry.probe_type} is a DNS protocol check and needs no authorization")
        if not is_allowed_target(entry.zone, PRIMARY_TARGET):
            errors.append(f"{where}: only {PRIMARY_TARGET} and {SWEEP_LABEL}.<tld>. zones can be authorized")
        try:
            check_endpoint(entry.endpoint)
        except ValueError as exc:
            errors.append(f"{where}: {exc}")
    fixture = doc.recursion_fixture
    previous = current.document.recursion_fixture if current.document else None
    if fixture and (previous is None or previous.observation_dir != fixture.observation_dir):
        relative = PurePosixPath(fixture.observation_dir)
        if relative.is_absolute() or ".." in relative.parts:
            errors.append("Recursion fixture: the observation directory must be inside the policy directory")
    config = PolicyConfig()
    if not errors:
        try:
            config = compile_policy(doc, current.path.parent)
        except ValueError as exc:
            errors.append(f"Recursion fixture: {exc}")
        else:
            for index, (entry, issue) in enumerate(zip(doc.authorized, grant_issues(doc, config)), 1):
                if issue and not is_protocol_probe(entry.probe_type):
                    errors.append(f"Authorization {index} ({entry.zone} {entry.probe_type} {entry.endpoint}): {issue}")
    data = serialize(doc)
    if len(data) > MAX_POLICY_BYTES:
        errors.append("The policy file would exceed 64 KiB")
    if errors:
        raise ValueError("; ".join(errors[:12]) + (f"; and {len(errors) - 12} more" if len(errors) > 12 else ""))
    if parse_policy(data) != doc:
        raise ValueError("The policy could not be written faithfully")
    return doc, config, data


def diff(old: PolicyDocument | None, new: PolicyDocument) -> dict:
    before = {grant_key(entry): entry for entry in (old.authorized if old else [])}
    after = {grant_key(entry): entry for entry in new.authorized}
    return {
        "added": [grant_json(after[key]) for key in sorted(after.keys() - before.keys())],
        "removed": [grant_json(before[key]) for key in sorted(before.keys() - after.keys())],
        "fixture_changed": (old.recursion_fixture if old else None) != new.recursion_fixture,
        "rate_limit_changed": (old.rate_limit if old else None) != new.rate_limit,
    }


def summary(changes: dict) -> str:
    parts = [f"{len(changes['added'])} authorization(s) added", f"{len(changes['removed'])} removed"]
    if changes["fixture_changed"]:
        parts.append("recursion fixture changed")
    if changes["rate_limit_changed"]:
        parts.append("rate-limit plan changed")
    return ", ".join(parts)


def budgets(doc: PolicyDocument, config: PolicyConfig) -> list[dict]:
    result = []
    for entry in doc.authorized:
        if entry.probe_type != "ns_rate_limit" or config.rate_limit_plan is None:
            continue
        try:
            plan = config.rate_limit_plan.plan_for(entry.endpoint, entry.zone)
        except ValueError:
            continue
        result.append({"zone": entry.zone, "endpoint": entry.endpoint,
                       "max_sends": plan_budget(plan), "max_seconds": plan_seconds(plan)})
    return result


def overview() -> dict:
    state = read_policy_state(policy_config_path())
    doc, config = state.document, state.config
    return {
        "status": state.status, "editable": editing_enabled(), "path": str(state.path) if state.path else None,
        "revision": state.revision, "error": state.error,
        "document": document_json(doc) if doc else None,
        "issues": grant_issues(doc, config) if doc and config else [],
        "budgets": budgets(doc, config) if doc and config else [],
        "history": list_history(state.path) if state.path else [],
        "probe_types": [p for p in get_args(PolicyProbeType) if not is_protocol_probe(p)],
        "active_probe_types": list(ACTIVE_PROBES),
        "protocol_probe_types": list(PROTOCOL_PROBE_TYPES),
    }


def _version_id(stamp: datetime, revision: str) -> str:
    return f"{stamp:%Y%m%dT%H%M%S%f}Z-{revision[:12]}"


def _write_new(path: Path, data: bytes, mode: int) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, "wb") as out:
        out.write(data)
        out.flush()
        os.fchmod(out.fileno(), mode)
        os.fsync(out.fileno())


def _fsync_dir(directory: Path) -> None:
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _append_audit(history: Path, record: dict) -> None:
    fd = os.open(history / AUDIT, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o644)
    with os.fdopen(fd, "a", encoding="utf-8") as out:
        out.write(json.dumps(record, sort_keys=True) + "\n")
        out.flush()
        os.fsync(out.fileno())


def save(path: Path, revision: str | None, data: bytes, change_summary: str) -> dict:
    """Atomically replace the policy file if it still has `revision`, keeping prior versions."""
    history = path.parent / HISTORY
    with _lock:
        try:
            history.mkdir(mode=0o755, exist_ok=True)
            lock_fd = os.open(history / ".lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        except OSError as exc:
            raise ValueError(f"Cannot write to the policy directory: {exc.strerror or exc}") from None
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
            try:
                current: bytes | None = read_policy_bytes(path)
            except FileNotFoundError:
                current = None
            current_revision = hashlib.sha256(current).hexdigest() if current is not None else None
            if current_revision != revision:
                raise PolicyConflict("The policy file changed since it was loaded. Reload before saving.")
            new_revision = hashlib.sha256(data).hexdigest()
            if new_revision == current_revision:
                raise ValueError("No changes to save")
            stamp = datetime.now(UTC)
            records = []
            if current is not None and current_revision and not any(history.glob(f"*-{current_revision[:12]}.yaml")):
                captured = _version_id(stamp, current_revision)
                _write_new(history / f"{captured}.yaml", current, 0o644)
                records.append({"id": captured, "kind": "captured", "saved_at": stamp.isoformat(),
                                "sha256": current_revision, "previous_sha256": None,
                                "summary": "Version on disk before this console save"})
            version = _version_id(stamp, new_revision)
            _write_new(history / f"{version}.yaml", data, 0o644)
            mode = stat.S_IMODE(os.stat(path).st_mode) if current is not None else 0o644
            temp = path.with_name(f".{path.name}.{secrets.token_hex(8)}.tmp")
            try:
                _write_new(temp, data, mode)
                os.replace(temp, path)
            except BaseException:
                temp.unlink(missing_ok=True)
                raise
            _fsync_dir(path.parent)
            records.append({"id": version, "kind": "saved", "saved_at": stamp.isoformat(), "sha256": new_revision,
                            "previous_sha256": current_revision, "summary": change_summary})
            for record in records:
                _append_audit(history, record)
            _prune(history)
            return {"revision": new_revision, "version": version}
        except OSError as exc:
            raise ValueError(f"Cannot update the policy file: {exc.strerror or exc}") from None
        finally:
            os.close(lock_fd)


def _prune(history: Path) -> None:
    versions = sorted(p for p in history.glob("*.yaml") if VERSION_ID.fullmatch(p.stem))
    for old in versions[:-KEEP_VERSIONS]:
        old.unlink(missing_ok=True)


def list_history(path: Path) -> list[dict]:
    history = path.parent / HISTORY
    try:
        with open(history / AUDIT, "rb") as source:
            size = os.fstat(source.fileno()).st_size
            source.seek(max(0, size - MAX_AUDIT_READ))
            lines = source.read(MAX_AUDIT_READ).splitlines()
    except OSError:
        return []
    if size > MAX_AUDIT_READ:
        lines = lines[1:]
    entries = []
    for line in reversed(lines):
        try:
            record = json.loads(line)
        except ValueError:
            continue
        if not isinstance(record, dict) or not VERSION_ID.fullmatch(str(record.get("id", ""))):
            continue
        if not (history / f"{record['id']}.yaml").is_file():
            continue
        entries.append({key: record.get(key) for key in ("id", "kind", "saved_at", "sha256", "summary")})
        if len(entries) >= LIST_VERSIONS:
            break
    return entries


def load_version(path: Path, version: str) -> dict:
    if not VERSION_ID.fullmatch(version):
        raise NotFound("Unknown policy version")
    try:
        data = read_policy_bytes(path.parent / HISTORY / f"{version}.yaml")
    except FileNotFoundError:
        raise NotFound("Unknown policy version") from None
    try:
        doc = parse_policy(data)
    except (ValueError, yaml.YAMLError) as exc:
        raise ValueError(f"This version is not a valid policy: {describe_error(exc)}") from None
    return {"id": version, "document": document_json(doc)}
