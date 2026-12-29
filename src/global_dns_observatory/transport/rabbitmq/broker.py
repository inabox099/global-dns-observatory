import aio_pika


QUEUES = ("gdo.tasks", "gdo.results", "gdo.lifecycle", "gdo.quarantine")


async def open_channel(url: str, prefetch: int = 1):
    connection = await aio_pika.connect_robust(url, timeout=10)
    channel = await connection.channel(publisher_confirms=True, on_return_raises=True)
    await channel.set_qos(prefetch_count=prefetch)
    for name in QUEUES:
        await channel.declare_queue(
            name, durable=True,
            arguments={"x-max-length": 10000, "x-overflow": "reject-publish"},
        )
    return connection, channel


async def publish(channel, queue: str, body: bytes, identity: str) -> None:
    if len(body) > 1024 * 1024:
        raise ValueError("Broker event exceeds 1 MiB")
    await channel.default_exchange.publish(
        aio_pika.Message(body, delivery_mode=aio_pika.DeliveryMode.PERSISTENT,
                         content_type="application/json", message_id=identity),
        routing_key=queue, mandatory=True, timeout=20,
    )
