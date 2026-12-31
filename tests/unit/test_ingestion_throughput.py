import asyncio
import os
import unittest
from unittest import mock

from aiormq.exceptions import DeliveryError
from psycopg.errors import DeadlockDetected

from apps.ingestion.main import Pool
from global_dns_observatory import settings
from global_dns_observatory.transport.rabbitmq import broker


class FakeExchange:
    def __init__(self, failures: int) -> None:
        self.failures = failures
        self.calls = 0

    async def publish(self, *args, **kwargs):
        self.calls += 1
        if self.calls <= self.failures:
            raise DeliveryError(None, None)


class PublishBackoffTest(unittest.TestCase):
    def test_full_queue_nack_is_retried_until_accepted(self):
        exchange = FakeExchange(failures=3)
        channel = mock.Mock(default_exchange=exchange)
        with mock.patch.object(broker.asyncio, "sleep", mock.AsyncMock()) as slept:
            asyncio.run(broker.publish(channel, "gdo.results", b"{}", "id"))
        self.assertEqual(exchange.calls, 4)
        self.assertEqual(slept.await_count, 3)


class QueueSettingsTest(unittest.TestCase):
    def test_queue_length_is_configurable_and_zero_is_unlimited(self):
        with mock.patch.dict(os.environ, {"GDO_QUEUE_MAX_LENGTH": "250"}):
            self.assertEqual(broker.queue_arguments(settings.queue_max_length()),
                             {"x-max-length": 250, "x-overflow": "reject-publish"})
        with mock.patch.dict(os.environ, {"GDO_QUEUE_MAX_LENGTH": "0"}):
            self.assertEqual(broker.queue_arguments(settings.queue_max_length()), {})
        with mock.patch.dict(os.environ, {"GDO_QUEUE_MAX_LENGTH": "-1"}), self.assertRaises(ValueError):
            settings.queue_max_length()

    def test_ingestion_concurrency_must_be_positive(self):
        with mock.patch.dict(os.environ, {"GDO_INGESTION_CONCURRENCY": "0"}), self.assertRaises(ValueError):
            settings.ingestion_concurrency()


class FakeConnection:
    closed = False

    def transaction(self):
        return mock.MagicMock()


class PoolTest(unittest.TestCase):
    def test_deadlock_is_retried_on_the_same_connection(self):
        conn = FakeConnection()
        calls = []

        def work(c, value):
            calls.append((c, value))
            if len(calls) == 1:
                raise DeadlockDetected()

        async def run():
            pool = Pool("dsn", 2)
            with mock.patch("apps.ingestion.main.psycopg.Connection.connect", return_value=conn) as connect:
                await pool.run(work, 7)
                await pool.run(work, 8)
            return connect.call_count

        self.assertEqual(asyncio.run(run()), 2)  # one per pool slot used, none for the retry
        self.assertEqual([v for _, v in calls], [7, 7, 8])
        self.assertTrue(all(c is conn for c, _ in calls))

    def test_validation_error_keeps_the_connection_for_reuse(self):
        conn = FakeConnection()

        def bad(c):
            raise ValueError("invalid")

        async def run():
            pool = Pool("dsn", 1)
            with mock.patch("apps.ingestion.main.psycopg.Connection.connect", return_value=conn) as connect:
                with self.assertRaises(ValueError):
                    await pool.run(bad)
                await pool.run(lambda c: None)
            return connect.call_count

        self.assertEqual(asyncio.run(run()), 1)


if __name__ == "__main__":
    unittest.main()
