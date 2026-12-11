import argparse
import json
import os
import stat
import sys
import time
from pathlib import Path
from uuid import UUID, uuid4

import yaml
from pydantic import ValidationError

from global_dns_observatory.contracts.models import canonical
from global_dns_observatory.contracts.rate_limit import ExperimentEvidence
from global_dns_observatory.contracts.policy import PolicyScope
from global_dns_observatory.probes.policy_config import load_policy_config, policy_config_path
from global_dns_observatory.probes.registry import PROBE_TYPES, definition, is_protocol_probe
from global_dns_observatory.probes.rate_limit import evaluate
from global_dns_observatory.probes.rate_limit.collector import (
    MeasurePlan, MeasurementError, RateClassPlan,
)
from global_dns_observatory.probes.rate_limit.collector import measure as measure_rate_limit
from global_dns_observatory.probes.rate_limit.fixture import reference_evidence
from global_dns_observatory.settings import Settings
from global_dns_observatory.storage.clickhouse import history
from global_dns_observatory.storage.postgres import database as db
from global_dns_observatory.storage.postgres import sweep as sweep_db
from global_dns_observatory.sweep.targets import SWEEP_LABEL, is_allowed_target
from global_dns_observatory.sweep.tld_list import fetch_tld_list


MAX_RRL_EVIDENCE_BYTES = 4 * 1024 * 1024


def load_rate_limit_evidence(path: str) -> ExperimentEvidence:
    if "://" in path or path == "-":
        raise ValueError("Rate-limit evidence must be a local regular file")
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("Rate-limit evidence must be a local regular file")
        if info.st_size > MAX_RRL_EVIDENCE_BYTES:
            raise ValueError("Rate-limit evidence exceeds 4 MiB")
        data = source.read(MAX_RRL_EVIDENCE_BYTES + 1)
    if len(data) > MAX_RRL_EVIDENCE_BYTES:
        raise ValueError("Rate-limit evidence exceeds 4 MiB")
    try:
        return ExperimentEvidence.model_validate_json(data)
    except ValidationError as exc:
        first = exc.errors(include_url=False, include_context=False, include_input=False)[0]
        field = ".".join(map(str, first["loc"])) or "artifact"
        raise ValueError(f"Invalid rate-limit evidence ({field}): {first['msg']}") from exc


def run_tld_list(dsn: str, action: str) -> int:
    if action == "refresh":
        fetched = fetch_tld_list()
        version_id, stored = sweep_db.store_tld_list(dsn, fetched)
        print(json.dumps({
            "version_id": version_id, "iana_version": fetched.version, "entries": len(fetched.tlds),
            "last_updated": fetched.last_updated.isoformat(), "newly_stored": stored,
        }, indent=2))
        return 0
    latest = sweep_db.latest_tld_list(dsn)
    if latest is None:
        raise ValueError("No stored TLD list; run `observatory tld-list refresh` or request a sweep")
    print(json.dumps(latest, default=str, indent=2))
    return 0


def render_sweep(report: dict) -> str:
    sweep = report["sweep"]
    listing = (f"IANA list {sweep['iana_version']} ({sweep['entry_count']} TLDs)" if sweep["iana_version"]
               else "IANA list not stored yet")
    lines = [
        f"Sweep {sweep['sweep_id']} [{sweep['state']}] {listing}, "
        f"trace allowance {sweep['trace_allowance']}, window {sweep['window_size']}",
    ]
    if sweep["state"] == "pending":
        lines.append(f"The scheduler fetches the latest IANA list (attempt {sweep['refresh_attempts']} of "
                     f"{sweep_db.MAX_REFRESH_ATTEMPTS}, next try {sweep['next_refresh_at'] or '-'})")
    if sweep["last_error"]:
        lines.append(f"Last list error: {sweep['last_error']}")
    lines.append("Progress (items by state):")
    for probe_type, states in sorted(report["progress"].items()):
        lines.append(f"  {probe_type}: " + ", ".join(f"{state}={count}" for state, count in sorted(states.items())))
    lines.append("Trace outcomes: " + ", ".join(f"{k}={v}" for k, v in sorted(report["outcomes"].items())))
    lines.append("RDAP: " + ", ".join(f"{k}={v}" for k, v in sorted(report["rdap"].items())))
    lines.append(f"Attempts charged today: {report['attempts_charged_today']}")
    zones = report.get("zones")
    if zones is not None:
        lines.append(f"Existing {SWEEP_LABEL}.<tld>. zones ({len(zones)}):")
        for row in zones:
            registrar = row["registrar_name"] or "-"
            if row["registrar_iana_id"]:
                registrar += f" (IANA {row['registrar_iana_id']})"
            lines.append(f"  {row['zone']}  outcome={row['outcome']}  rdap={row['rdap_verdict'] or '-'}  "
                         f"ns={row['nameserver_count'] if row['nameserver_count'] is not None else '-'}  "
                         f"registrar={registrar}")
    return "\n".join(lines)


def run_sweep(dsn: str, args: argparse.Namespace) -> int:
    if args.action == "start":
        options = {"trace_allowance": args.trace_allowance, "window_size": args.window}
        if args.stored or args.list_version is not None:
            print(f"sweep_id={sweep_db.start_sweep(dsn, list_version_id=args.list_version, **options)}")
        else:
            print(f"sweep_id={sweep_db.request_sweep(dsn, **options)} state=pending "
                  "(the scheduler fetches the latest IANA list, stores it and starts the sweep)")
        return 0
    if args.action in {"pause", "resume", "cancel"}:
        print(f"sweep_id={sweep_db.set_sweep_state(dsn, args.action)} action={args.action}")
        return 0
    report = (sweep_db.sweep_report if args.action == "report" else sweep_db.sweep_status)(dsn, args.sweep_id)
    print(json.dumps(report, default=str, indent=2) if args.json else render_sweep(report))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="observatory")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("migrate")
    inventory = sub.add_parser("inventory").add_subparsers(dest="action", required=True)
    inventory.add_parser("apply").add_argument("file", type=Path)
    probe = sub.add_parser("probe").add_subparsers(dest="action", required=True)
    run = probe.add_parser("run")
    run.add_argument("target")
    run.add_argument("--type", choices=PROBE_TYPES, default="dns_trace")
    run.add_argument("--endpoint", help="Explicit authorized IP address for a policy probe")
    run.add_argument("--selector", help="Explicit DKIM selector (required for dkim_key)")
    run.add_argument("--wait", action="store_true")
    run.add_argument("--request-key")
    probe.add_parser("status").add_argument("run_id", type=UUID)
    rrl = probe.add_parser("rate-limit", help="Measure or analyze response-rate limiting")
    actions = rrl.add_subparsers(dest="rate_limit_action", required=True)
    analyze = actions.add_parser("analyze", help="Evaluate saved or synthetic evidence")
    source = analyze.add_mutually_exclusive_group(required=True)
    source.add_argument("--demo", action="store_true", help="Evaluate synthetic local evidence")
    source.add_argument("--evidence", metavar="PATH", help="Read a local lab evidence JSON file")
    live = actions.add_parser("measure", help="Bounded staircase against an endpoint you operate")
    live.add_argument("--endpoint", required=True, help="IP address of a nameserver you operate")
    live.add_argument("--zone", required=True, help="Zone the endpoint serves authoritatively")
    live.add_argument("--port", type=int, default=53)
    live.add_argument("--soa-rates", default="4,12,20,40", help="Comma-separated increasing qps stages for the SOA sweep")
    live.add_argument("--nx-rates", default="2,4,8,16,32", help="Comma-separated increasing qps stages for the NXDOMAIN sweep")
    live.add_argument("--stage-ms", type=int, default=1500)
    live.add_argument("--timeout-ms", type=int, default=400)
    live.add_argument(
        "--query-class", action="append", metavar="ID,QNAME,QTYPE,RCODE,RATES",
        help="Add a query class, e.g. txt,_policy.example.test.,TXT,0,2:4:8",
    )
    live.add_argument("--authorized", action="store_true",
                      help="Confirm you operate this endpoint and authorize the test")
    live.add_argument("--out", metavar="PATH", help="Also write raw evidence JSON to PATH")
    tld_list = sub.add_parser("tld-list", help="Maintain the stored IANA TLD list").add_subparsers(
        dest="action", required=True)
    tld_list.add_parser("refresh", help="Fetch the current IANA TLD list now and store it when newer")
    tld_list.add_parser("show", help="Show the latest stored TLD list version")
    sweep = sub.add_parser("sweep", help="Check the configured sweep label under every IANA TLD").add_subparsers(
        dest="action", required=True)
    sweep_start = sweep.add_parser(
        "start", help="Request a sweep: the scheduler fetches the latest IANA list, stores it and runs the checks")
    start_from = sweep_start.add_mutually_exclusive_group()
    start_from.add_argument("--stored", action="store_true",
                            help="Start now from the latest already stored list, without fetching")
    start_from.add_argument("--list-version", type=int, metavar="VERSION_ID",
                            help="Start now from this stored list version_id, without fetching")
    sweep_start.add_argument("--trace-allowance", type=int, default=64, help="Attempts reserved per trace (8-128)")
    sweep_start.add_argument("--window", type=int, default=4, help="Sweep tasks kept outstanding (1-16)")
    for name, text in (("status", "Show sweep progress"), ("report", "Summarize sweep results")):
        reporter = sweep.add_parser(name, help=text)
        reporter.add_argument("--sweep-id", type=UUID, help="Sweep to inspect (default: latest)")
        reporter.add_argument("--json", action="store_true", help="Print JSON instead of text")
    for name, text in (("pause", "Stop dispatching sweep tasks"), ("resume", "Resume a paused sweep"),
                       ("cancel", "End the sweep and withdraw queued tasks")):
        sweep.add_parser(name, help=text)
    args = parser.parse_args(argv)
    try:
        if args.command == "probe" and args.action == "rate-limit":
            if args.rate_limit_action == "analyze":
                evidence = reference_evidence() if args.demo else load_rate_limit_evidence(args.evidence)
            else:
                if not args.authorized:
                    raise ValueError("measure requires --authorized: only run against endpoints you operate")
                try:
                    classes = {}
                    for item in args.query_class or ():
                        class_id, qname, qtype, rcode, rates = item.split(",", 4)
                        classes[class_id] = RateClassPlan(
                            qname=qname, qtype=qtype.upper(), expected_rcode=int(rcode),
                            rates=tuple(int(rate) for rate in rates.split(":")),
                        )
                    if not classes:
                        classes = {
                            "apex_soa": RateClassPlan(
                                args.zone, "SOA", 0, tuple(int(rate) for rate in args.soa_rates.split(","))),
                            "absent_a": RateClassPlan(
                                f"_rrl-absent.{args.zone}", "A", 3,
                                tuple(int(rate) for rate in args.nx_rates.split(","))),
                        }
                except ValueError:
                    raise ValueError("Query classes must use ID,QNAME,QTYPE,RCODE,RATES format") from None
                plan = MeasurePlan(endpoint=args.endpoint, zone=args.zone, classes=classes, port=args.port,
                                   stage_ms=args.stage_ms, timeout_ms=args.timeout_ms)
                evidence = measure_rate_limit(plan)
                if args.out:
                    Path(args.out).write_text(evidence.model_dump_json(indent=2) + "\n")
            print(evaluate(evidence).model_dump_json(indent=2))
            return 0
        settings = Settings.load()
        if args.command == "migrate":
            db.migrate(settings.postgres_dsn, Path("deploy/postgres/migrations"))
            db.provision_runtime(settings.postgres_dsn, os.environ["POSTGRES_RUNTIME_PASSWORD"])
            if admin_password := os.environ.get("GDO_ADMIN_DB_PASSWORD"):
                db.provision_admin(settings.postgres_dsn, admin_password)
            if explorer_password := os.environ.get("GDO_EXPLORER_DB_PASSWORD"):
                db.provision_explorer(settings.postgres_dsn, explorer_password, os.environ["GDO_EXPLORER_WORKER_PASSWORD"])
            history.migrate(settings)
            print("PostgreSQL and ClickHouse migrations complete")
            return 0
        if args.command == "inventory":
            data = yaml.safe_load(args.file.read_text())
            if not isinstance(data, dict):
                raise ValueError("Inventory must be a mapping")
            print(db.apply_inventory(settings.postgres_dsn, data, settings.target))
            return 0
        if args.command == "tld-list":
            return run_tld_list(settings.postgres_dsn, args.action)
        if args.command == "sweep":
            return run_sweep(settings.postgres_dsn, args)
        if args.action == "status":
            print(json.dumps(db.status(settings.postgres_dsn, args.run_id), default=str, indent=2))
            return 0
        target = canonical(args.target)
        if not is_allowed_target(target, settings.target):
            raise ValueError(f"Only {settings.target} and {SWEEP_LABEL}.<tld>. targets are permitted")
        scope = None
        probe_definition = definition(args.type)
        if not probe_definition.requires_endpoint:
            if args.endpoint is not None or args.selector is not None:
                raise ValueError("--endpoint and --selector are only supported by policy probes")
        else:
            if args.endpoint is None:
                raise ValueError("--endpoint is required for policy probes")
            parameters = {"selector": args.selector} if args.selector is not None else {}
            scope = PolicyScope(probe_type=args.type, endpoint=args.endpoint, parameters=parameters)
            if is_protocol_probe(args.type):
                with db.connect(settings.postgres_dsn) as conn:
                    published = [row["endpoint"] for row in db.published_endpoints(conn, target)]
                if scope.endpoint not in published:
                    raise ValueError(
                        f"{scope.endpoint} is not a published nameserver address of {target}; "
                        f"known addresses: {', '.join(published) or 'none (run dns_trace first)'}"
                    )
            else:
                load_policy_config(policy_config_path()).authorize(target, scope)
        run_id = db.submit(settings.postgres_dsn, target, args.request_key or str(uuid4()),
                           policy_scope=scope, probe_type=args.type)
        print(f"run_id={run_id}", flush=True)
        if scope is None:
            print(f"{settings.grafana_url}/d/gdo-ns-glue?var-target={target}&var-run_id={run_id}", flush=True)
        if not args.wait:
            return 0
        deadline = time.monotonic() + 300
        while time.monotonic() < deadline:
            state = db.status(settings.postgres_dsn, run_id)
            if state["state"] in {"complete", "partial", "expired", "failed"} and not state["history_pending"]:
                print(json.dumps(state, default=str, indent=2))
                return 0 if state["state"] == "complete" else 3
            time.sleep(1)
        print(json.dumps(db.status(settings.postgres_dsn, run_id), default=str), file=sys.stderr)
        print("Wait deadline reached; inspect run status and pending export.", file=sys.stderr)
        return 4
    except (ValueError, KeyError, OSError, yaml.YAMLError, MeasurementError) as exc:
        print(f"observatory: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
