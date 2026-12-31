import asyncio
import logging

import aio_pika
from aiormq.exceptions import ChannelPreconditionFailed, DeliveryError, PublishError

from global_dns_observatory.settings import queue_max_length

QUEUES = ("gdo.tasks", "gdo.results", "gdo.lifecycle", "gdo.quarantine")


def queue_arguments(limit: int) -> dict:
    return {"x-max-length": limit, "x-overflow": "reject-publish"} if limit else {}


async def _declare(connection, name: str, arguments: dict) -> None:
    channel = await connection.channel()
    try:
        await channel.declare_queue(name, durable=True, arguments=arguments)
    except ChannelPreconditionFailed:
        # RabbitMQ cannot change queue arguments in place; an empty queue is recreated with the new limit.
        channel = await connection.channel()
        queue = await channel.declare_queue(name, passive=True)
        count = queue.declaration_result.message_count
        if count:
            raise RuntimeError(
                f"Queue {name} has {count} messages and a different length limit; drain it or delete it "
                "before changing GDO_QUEUE_MAX_LENGTH") from None
        logging.warning("Recreating empty queue %s with arguments %s", name, arguments)
        await channel.queue_delete(name)
        await channel.declare_queue(name, durable=True, arguments=arguments)
    finally:
        if not channel.is_closed:
            await channel.close()


async def open_channel(url: str, prefetch: int = 1):
    connection = await aio_pika.connect_robust(url, timeout=10)
    arguments = queue_arguments(queue_max_length())
    for name in QUEUES:
        await _declare(connection, name, arguments)
    channel = await connection.channel(publisher_confirms=True, on_return_raises=True)
    await channel.set_qos(prefetch_count=prefetch)
    return connection, channel


async def publish(channel, queue: str, body: bytes, identity: str) -> None:
    """Publish with confirms; while the queue is full (broker nack), wait and retry instead of failing."""
    if len(body) > 1024 * 1024:
        raise ValueError("Broker event exceeds 1 MiB")
    delay = 0.1
    while True:
        try:
            await channel.default_exchange.publish(
                aio_pika.Message(body, delivery_mode=aio_pika.DeliveryMode.PERSISTENT,
                                 content_type="application/json", message_id=identity),
                routing_key=queue, mandatory=True, timeout=20,
            )
            return
        except PublishError:
            raise
        except DeliveryError:
            if delay >= 5:
                logging.warning("Queue %s is full; retrying publish in %.0f s", queue, delay)
            await asyncio.sleep(delay)
            delay = min(delay * 2, 10)
