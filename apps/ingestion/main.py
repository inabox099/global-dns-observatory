import asyncio
import logging
from pathlib import Path

import psycopg
from clickhouse_connect.driver.exceptions import ClickHouseError
from pydantic import ValidationError

from global_dns_observatory.contracts.models import Event, Heartbeat
from global_dns_observatory.settings import Settings
from global_dns_observatory.storage.clickhouse.history import export_batch
from global_dns_observatory.storage.postgres import database as db
from global_dns_observatory.transport.rabbitmq.broker import open_channel


async def serve() -> None:
    settings = Settings.load()
    connection, channel = await open_channel(settings.rabbitmq_url)
    async with connection:
        async def consume(name: str) -> None:
            queue = await channel.get_queue(name)
            async with queue.iterator() as messages:
                async for message in messages:
                    event = None
                    try:
                        if name == "gdo.lifecycle":
                            body = Heartbeat.model_validate_json(message.body)
                            await asyncio.to_thread(db.heartbeat, settings.postgres_dsn, body.startup_id,
                                                    body.sent_at, body.execution_id)
                        else:
                            if len(message.body) > 1024 * 1024:
                                raise ValueError("Event exceeds 1 MiB")
                            event = Event.model_validate_json(message.body)
                            await asyncio.to_thread(db.ingest, settings.postgres_dsn, event)
                    except (ValueError, KeyError, ValidationError) as exc:
                        logging.error("Quarantined event: %s", exc)
                        with db.connect(settings.postgres_dsn) as conn:
                            conn.execute(
                                "INSERT INTO observatory.event_quarantine(reason,payload,task_id) VALUES(%s,%s,%s)",
                                (str(exc), message.body, event.task_id if event else None),
                            )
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
            group.create_task(consume("gdo.results"))
            group.create_task(consume("gdo.lifecycle"))
            group.create_task(export())


def main() -> int:
    logging.basicConfig(level=logging.INFO)
    asyncio.run(serve())
    return 0
