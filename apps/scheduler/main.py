import asyncio
import json
import logging
from collections.abc import Callable
from pathlib import Path

from global_dns_observatory.settings import Settings, worker_concurrency
from global_dns_observatory.storage.postgres import database as db
from global_dns_observatory.storage.postgres.recurrence import feed_recurring
from global_dns_observatory.storage.postgres.sweep import feed_sweeps, refresh_pending_sweep
from global_dns_observatory.sweep.tld_list import TldList, fetch_tld_list
from global_dns_observatory.transport.rabbitmq.broker import open_channel, publish

POLL_SECONDS = 1.0
READY_FILE = Path("/tmp/gdo-ready")


def dispatch_cycle(dsn: str) -> None:
    """Queue sweep and recurring tasks, then grant queued tasks up to the worker's concurrency."""
    feed_sweeps(dsn)
    feed_recurring(dsn)
    db.schedule(dsn, worker_concurrency())


async def refresh_loop(dsn: str, fetch: Callable[[], TldList] = fetch_tld_list, interval: float = POLL_SECONDS) -> None:
    """Run requested sweeps: fetch the latest IANA list, store it, activate the sweep.

    This is separate from dispatching so a slow IANA response can never delay task grants.
    """
    while True:
        await asyncio.to_thread(refresh_pending_sweep, dsn, fetch)
        await asyncio.sleep(interval)


async def dispatch_loop(channel, dsn: str, interval: float = POLL_SECONDS, ready: Path = READY_FILE) -> None:
    while True:
        await asyncio.to_thread(dispatch_cycle, dsn)
        with db.connect(dsn) as conn:
            rows = conn.execute("SELECT * FROM observatory.dispatch_outbox WHERE sent_at IS NULL").fetchall()
        for row in rows:
            await publish(channel, "gdo.tasks", json.dumps(row["payload"]).encode(), str(row["execution_id"]))
            with db.connect(dsn) as conn:
                conn.execute("UPDATE observatory.dispatch_outbox SET sent_at=now() WHERE execution_id=%s", (row["execution_id"],))
        ready.touch()
        await asyncio.sleep(interval)


async def run(channel, dsn: str, *, fetch: Callable[[], TldList] = fetch_tld_list, interval: float = POLL_SECONDS,
              ready: Path = READY_FILE) -> None:
    async with asyncio.TaskGroup() as group:
        group.create_task(refresh_loop(dsn, fetch, interval))
        group.create_task(dispatch_loop(channel, dsn, interval, ready))


async def serve() -> None:
    settings = Settings.load()
    connection, channel = await open_channel(settings.rabbitmq_url)
    async with connection:
        await run(channel, settings.postgres_dsn)


def main() -> int:
    logging.basicConfig(level=logging.INFO)
    asyncio.run(serve())
    return 0
