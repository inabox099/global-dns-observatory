import asyncio
import logging
from pathlib import Path

import psycopg
from clickhouse_connect.driver.exceptions import ClickHouseError
from psycopg.errors import DeadlockDetected, SerializationFailure
from psycopg.rows import dict_row
from pydantic import ValidationError

from global_dns_observatory.contracts.models import Event, Heartbeat
from global_dns_observatory.settings import Settings, ingestion_concurrency
from global_dns_observatory.storage.clickhouse.history import export_batch
from global_dns_observatory.storage.postgres import database as db
from global_dns_observatory.transport.rabbitmq.broker import open_channel


class Pool:
    """Reusable autocommit connections; each call runs in its own transaction on a worker thread."""

    def __init__(self, dsn: str, size: int) -> None:
        self.dsn = dsn
        self.free: asyncio.Queue[psycopg.Connection | None] = asyncio.Queue()
        for _ in range(size):
            self.free.put_nowait(None)

    @staticmethod
    def _transact(conn, fn, args) -> None:
        with conn.transaction():
            fn(conn, *args)

    async def run(self, fn, *args) -> None:
        conn = await self.free.get()
        try:
            # Concurrent executions can lock shared zone rows in different orders; retry when Postgres aborts one.
            for attempt in range(5):
                if conn is None or conn.closed:
                    conn = await asyncio.to_thread(psycopg.Connection.connect, self.dsn,
                                                   row_factory=dict_row, autocommit=True)
                try:
                    await asyncio.to_thread(self._transact, conn, fn, args)
                    return
                except (DeadlockDetected, SerializationFailure):
                    if attempt == 4:
                        raise
                    await asyncio.sleep(0.05 * 2 ** attempt)
        finally:
            self.free.put_nowait(None if conn is None or conn.closed else conn)


def quarantine(conn, reason: str, payload: bytes, task_id) -> None:
    conn.execute("INSERT INTO observatory.event_quarantine(reason,payload,task_id) VALUES(%s,%s,%s)",
                 (reason, payload, task_id))


async def serve() -> None:
    settings = Settings.load()
    concurrency = ingestion_concurrency()
    pool = Pool(settings.postgres_dsn, concurrency)
    connection, channel = await open_channel(settings.rabbitmq_url, prefetch=concurrency)
    async with connection:
        async def store(message) -> None:
            event = None
            try:
                if len(message.body) > 1024 * 1024:
                    raise ValueError("Event exceeds 1 MiB")
                event = Event.model_validate_json(message.body)
                await pool.run(db.ingest_event, event)
            except (ValueError, KeyError, ValidationError) as exc:
                logging.error("Quarantined event: %s", exc)
                await pool.run(quarantine, str(exc), message.body, event.task_id if event else None)
            await message.ack()

        async def results(group: asyncio.TaskGroup) -> None:
            slots = asyncio.Semaphore(concurrency)
            queue = await channel.get_queue("gdo.results")
            async with queue.iterator() as messages:
                async for message in messages:
                    await slots.acquire()
                    task = group.create_task(store(message))
                    task.add_done_callback(lambda _: slots.release())

        async def lifecycle() -> None:
            queue = await channel.get_queue("gdo.lifecycle")
            async with queue.iterator() as messages:
                async for message in messages:
                    try:
                        body = Heartbeat.model_validate_json(message.body)
                        await asyncio.to_thread(db.heartbeat, settings.postgres_dsn, body.startup_id,
                                                body.sent_at, body.execution_id)
                    except (ValueError, KeyError, ValidationError) as exc:
                        logging.error("Quarantined event: %s", exc)
                        await pool.run(quarantine, str(exc), message.body, None)
                    await message.ack()

        async def export() -> None:
            while True:
                try:
                    await asyncio.to_thread(export_batch, settings)
                    Path("/tmp/gdo-ready").touch()
                except (ClickHouseError, OSError, psycopg.OperationalError):
                    logging.exception("History export unavailable; uncommitted outbox entries remain pending")
                await asyncio.sleep(2)

        async with asyncio.TaskGroup() as group:
            group.create_task(results(group))
            group.create_task(lifecycle())
            group.create_task(export())


def main() -> int:
    logging.basicConfig(level=logging.INFO)
    asyncio.run(serve())
    return 0
