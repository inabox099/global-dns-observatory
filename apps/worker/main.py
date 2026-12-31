import asyncio
import json
import logging
import math
import os
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path
from collections.abc import Callable
from uuid import uuid4

from pydantic import ValidationError

from global_dns_observatory.contracts.models import (
    Attempt, DNSContentResult, Event, Manifest, ProbeResult, RateLimitResult, RecursionResult, Task, TransferResult, now,
)
from global_dns_observatory.probes.dns_trace.adapter import Adapter, reachable_versions
from global_dns_observatory.probes.pacing import pacer
from global_dns_observatory.probes.dns_trace.referral_cache import configure
from global_dns_observatory.probes.dns_trace.trace import Trace, root_addresses
from global_dns_observatory.probes.dns_content import run_dns_content
from global_dns_observatory.probes.policy_config import (
    PolicyConfig, PolicyDenied, check_endpoint, load_policy_config, policy_config_path,
)
from global_dns_observatory.probes.rate_limit.collector import (
    MeasurePlan, plan_budget, plan_seconds, run_rate_limit,
)
from global_dns_observatory.probes.resolver_behavior import run_resolver_behavior
from global_dns_observatory.probes.zone_transfer import run_transfer
from global_dns_observatory.probes.registry import POLICY_PROBE_TYPES, is_content_probe, is_protocol_probe
from global_dns_observatory.transport.rabbitmq.broker import open_channel, publish
from global_dns_observatory.settings import rabbitmq_url, worker_concurrency
from global_dns_observatory.sweep.targets import is_allowed_target


def rate_limit_plan(scope_endpoint: str, target: str, config: PolicyConfig) -> MeasurePlan:
    cfg = config.rate_limit_plan
    if cfg is None:
        raise PolicyDenied("Rate limiting requires a configured staircase plan")
    try:
        return cfg.plan_for(scope_endpoint, target)
    except ValueError as exc:
        raise PolicyDenied(f"Rate-limit plan does not fit {target}") from exc


def _run_zone_transfer(task: Task, adapter: Adapter, config: PolicyConfig) -> ProbeResult:
    return run_transfer(task, adapter)


def _run_resolver_behavior(task: Task, adapter: Adapter, config: PolicyConfig) -> ProbeResult:
    return run_resolver_behavior(task, adapter, config.recursion_fixture)


def _run_rate_limit(task: Task, adapter: Adapter, config: PolicyConfig) -> ProbeResult:
    scope = task.policy_scope
    if scope is None:
        raise ValueError("Rate-limit probe requires policy scope")
    return run_rate_limit(task, adapter, rate_limit_plan(scope.endpoint, task.target, config))


def _run_content(task: Task, adapter: Adapter, config: PolicyConfig) -> ProbeResult:
    return run_dns_content(task, adapter)


POLICY_RUNNERS: dict[str, Callable[[Task, Adapter, PolicyConfig], ProbeResult]] = {
    "zone_transfer": _run_zone_transfer,
    "resolver_behavior": _run_resolver_behavior,
    "ns_rate_limit": _run_rate_limit,
    **{probe_type: _run_content for probe_type in POLICY_PROBE_TYPES
       if probe_type in {"mx_lookup", "cname_lookup", "caa_policy", "spf_policy", "dmarc_policy",
                         "dkim_key", "dnssec_inventory", "nameserver_content", "https_lookup"}},
}


def _denied_transfer(task: Task, stamp: datetime) -> ProbeResult:
    scope = task.policy_scope
    assert scope is not None
    return TransferResult(target=task.target, endpoint=scope.endpoint, verdict="not_run", completeness="partial",
                          reason="authorization_denied", attempt_count=0, measurement_ids=[], started_at=stamp,
                          finished_at=stamp, transfer_started=False, bytes_received=0, messages_received=0,
                          records_received=0)


def _denied_recursion(task: Task, stamp: datetime) -> ProbeResult:
    scope = task.policy_scope
    assert scope is not None
    return RecursionResult(target=task.target, endpoint=scope.endpoint, verdict="not_run", completeness="partial",
                           reason="authorization_denied", attempt_count=0, measurement_ids=[], started_at=stamp,
                           finished_at=stamp, qname=None, recursion_available=None)


def _denied_rate_limit(task: Task, stamp: datetime) -> ProbeResult:
    scope = task.policy_scope
    assert scope is not None
    return RateLimitResult(target=task.target, endpoint=scope.endpoint, verdict="not_run", completeness="partial",
                           reason="authorization_denied", attempt_count=0, measurement_ids=[], started_at=stamp,
                           finished_at=stamp)


def _denied_content(task: Task, stamp: datetime) -> ProbeResult:
    scope = task.policy_scope
    assert scope is not None and is_content_probe(scope.probe_type)
    return DNSContentResult(
        target=task.target, endpoint=scope.endpoint, probe_type=scope.probe_type, verdict="not_run",
        completeness="partial", reason="authorization_denied", attempt_count=0, measurement_ids=[],
        started_at=stamp, finished_at=stamp, query_names=[task.target], query_types=["A"], rrsets=[], findings={},
    )


DENIED_RESULT_FACTORIES: dict[str, Callable[[Task, datetime], ProbeResult]] = {
    "zone_transfer": _denied_transfer,
    "resolver_behavior": _denied_recursion,
    "ns_rate_limit": _denied_rate_limit,
    **{probe_type: _denied_content for probe_type in POLICY_PROBE_TYPES
       if probe_type in {"mx_lookup", "cname_lookup", "caa_policy", "spf_policy", "dmarc_policy",
                         "dkim_key", "dnssec_inventory", "nameserver_content", "https_lookup"}},
}


def execute_probe(task: Task, adapter: Adapter, roots: list[str], config: PolicyConfig) -> ProbeResult:
    if task.probe_type == "rdap_enrich":
        from global_dns_observatory.probes.rdap import run_rdap

        return run_rdap(task)
    scope = task.policy_scope
    if scope is None:
        return Trace(adapter, roots, reachable_versions(), configure(task.referral_cache_seconds)).run(task.target)
    if is_protocol_probe(scope.probe_type):
        # DNS protocol checks need no grant; admission already limited them to published nameservers.
        try:
            check_endpoint(scope.endpoint)
        except ValueError as exc:
            raise PolicyDenied(str(exc)) from exc
    else:
        config.authorize(task.target, scope)
    try:
        runner = POLICY_RUNNERS[scope.probe_type]
    except KeyError as exc:
        raise ValueError(f"No worker runner registered for {scope.probe_type}") from exc
    return runner(task, adapter, config)


def execute_grant(task: Task, adapter: Adapter, roots: list[str], config: PolicyConfig | None) -> ProbeResult:
    return execute_probe(task, adapter, roots, config if config is not None else PolicyConfig())


def denied_result(task: Task) -> ProbeResult:
    scope = task.policy_scope
    if scope is None:
        raise ValueError("A denied policy result requires policy scope")
    stamp = now()
    try:
        factory = DENIED_RESULT_FACTORIES[scope.probe_type]
    except KeyError as exc:
        raise ValueError(f"No denied-result factory registered for {scope.probe_type}") from exc
    return factory(task, stamp)


async def serve() -> None:
    startup = uuid4()
    consumed = set()
    concurrency = worker_concurrency()
    asyncio.get_running_loop().set_default_executor(ThreadPoolExecutor(max_workers=concurrency + 4))
    connection, channel = await open_channel(rabbitmq_url(), prefetch=concurrency)
    roots = root_addresses(Path(os.environ.get("ROOT_HINTS", "config/root-hints.txt")))
    async with connection:
        async def heartbeat() -> None:
            while True:
                await publish(channel, "gdo.lifecycle", json.dumps({
                    "startup_id": str(startup), "sent_at": now().isoformat(),
                }).encode(), str(uuid4()))
                Path("/tmp/gdo-ready").touch()
                await asyncio.sleep(5)

        async def handle(message) -> None:
            try:
                if len(message.body) > 1024 * 1024:
                    raise ValueError("Task exceeds 1 MiB")
                task = Task.model_validate_json(message.body)
            except (ValidationError, ValueError) as exc:
                logging.error("Quarantined invalid task: %s", exc)
                await publish(channel, "gdo.quarantine", message.body[:1024 * 1024], str(uuid4()))
                await message.ack()
                return
            # Workers share the queue, so a grant addressed to another live worker is run here too.
            if task.expires_at <= now() or task.execution_id in consumed:
                logging.warning("Ignoring stale/consumed execution grant %s", task.execution_id)
                await message.ack()
                return
            if not is_allowed_target(task.target):
                logging.error("Quarantined disallowed target: %s", task.target)
                await publish(channel, "gdo.quarantine", message.body, str(task.execution_id))
                await message.ack()
                return
            consumed.add(task.execution_id)
            await publish(channel, "gdo.lifecycle", json.dumps({
                "startup_id": str(startup), "sent_at": now().isoformat(),
                "execution_id": str(task.execution_id),
            }).encode(), str(uuid4()))
            members = {}
            loop = asyncio.get_running_loop()

            async def send(event: Event) -> None:
                await publish(channel, "gdo.results", event.encoded(), str(event.event_id))
                members[str(event.event_id)] = event.digest()

            def on_attempt(attempt: Attempt) -> None:
                event = Event.for_task(task, kind="attempt", attempt=attempt)
                # No timeout: publish waits while the results queue is full, which paces the probe.
                asyncio.run_coroutine_threadsafe(send(event), loop).result()

            remaining = (task.expires_at - now()).total_seconds()
            config = None
            if task.policy_scope:
                try:
                    config = load_policy_config(policy_config_path())
                except PolicyDenied as exc:
                    logging.warning("Policy unavailable for %s: %s", task.execution_id, exc)
                    config = PolicyConfig()
            budget, emit_attempts = task.max_attempts, True
            if task.policy_scope and task.policy_scope.probe_type == "ns_rate_limit" and config:
                try:
                    plan = rate_limit_plan(task.policy_scope.endpoint, task.target, config)
                    budget = plan_budget(plan)
                    # Staircase sends are recorded in the embedded evidence, not as per-attempt bus events.
                    emit_attempts = False
                except PolicyDenied:
                    pass  # execute_probe denies with a not_run result
            # A trace runs until it finishes; the grant's expiry only bounds when it may start.
            deadline = math.inf if task.probe_type == "dns_trace" else time.monotonic() + max(0, remaining)
            if task.query_rate_total is not None:
                pacer("core").configure(task.query_rate_total, task.query_rate_server or 0)
            adapter = Adapter(deadline, budget,
                              callback=on_attempt if emit_attempts else None)
            try:
                result = await asyncio.to_thread(execute_grant, task, adapter, roots, config)
            except PolicyDenied as exc:
                logging.warning("Quarantined policy grant %s: %s", task.execution_id, exc)
                await publish(channel, "gdo.quarantine", message.body, str(task.execution_id))
                result = denied_result(task)
            finally:
                adapter.close()
            result_event = Event.for_task(task, kind="result", result=result)
            await send(result_event)
            finished = Event.for_task(task, kind="finished", manifest=Manifest(
                members=members, result_event_id=result_event.event_id,
            ))
            await publish(channel, "gdo.results", finished.encoded(), str(finished.event_id))
            await message.ack()

        async def consume(group: asyncio.TaskGroup) -> None:
            await asyncio.sleep(1)
            slots = asyncio.Semaphore(concurrency)
            queue = await channel.get_queue("gdo.tasks")

            async def run(message) -> None:
                try:
                    await handle(message)
                finally:
                    slots.release()

            async with queue.iterator() as messages:
                async for message in messages:
                    await slots.acquire()
                    group.create_task(run(message))
        async with asyncio.TaskGroup() as group:
            group.create_task(heartbeat())
            group.create_task(consume(group))


def main() -> int:
    logging.basicConfig(level=logging.INFO)
    asyncio.run(serve())
    return 0
