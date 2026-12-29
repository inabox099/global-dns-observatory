import asyncio
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from apps.scheduler import main as scheduler


class Connection:
    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


class EnoughPolls(Exception):
    pass


class SchedulerWiringTests(unittest.IsolatedAsyncioTestCase):
    def test_each_cycle_feeds_the_sweep_before_granting_a_task(self):
        calls = []
        with mock.patch.object(scheduler, "feed_sweeps", lambda dsn: calls.append(("feed", dsn))), \
                mock.patch.object(scheduler, "feed_recurring", lambda dsn: calls.append(("recurring", dsn))), \
                mock.patch.object(scheduler.db, "schedule", lambda dsn, n: calls.append(("schedule", dsn, n))), \
                mock.patch.dict("os.environ", {"GDO_WORKER_CONCURRENCY": "3"}):
            scheduler.dispatch_cycle("dsn")
        self.assertEqual(calls, [("feed", "dsn"), ("recurring", "dsn"), ("schedule", "dsn", 3)])

    async def test_run_registers_the_list_refresh_and_the_dispatch_loops(self):
        seen = {}

        async def refresh(*args):
            seen["refresh"] = args

        async def dispatch(*args):
            seen["dispatch"] = args

        channel, fetch, ready = object(), object(), Path("ready")
        with mock.patch.object(scheduler, "refresh_loop", refresh), mock.patch.object(scheduler, "dispatch_loop", dispatch):
            await scheduler.run(channel, "dsn", fetch=fetch, interval=0.5, ready=ready)
        self.assertEqual(seen, {"refresh": ("dsn", fetch, 0.5), "dispatch": (channel, "dsn", 0.5, ready)})

    async def test_run_stops_when_either_loop_fails(self):
        async def refresh(*args):
            raise RuntimeError("refresh crashed")

        async def dispatch(*args):
            await asyncio.sleep(3600)

        with mock.patch.object(scheduler, "refresh_loop", refresh), mock.patch.object(scheduler, "dispatch_loop", dispatch):
            with self.assertRaises(ExceptionGroup) as raised:
                await scheduler.run(object(), "dsn")
        self.assertEqual([str(exc) for exc in raised.exception.exceptions], ["refresh crashed"])

    async def test_serve_connects_the_broker_and_runs_the_scheduler_on_the_settings_database(self):
        channel = object()
        settings = SimpleNamespace(rabbitmq_url="amqp://broker", postgres_dsn="postgresql://db")
        with mock.patch.object(scheduler.Settings, "load", return_value=settings), \
                mock.patch.object(scheduler, "open_channel", mock.AsyncMock(return_value=(Connection(), channel))) as opened, \
                mock.patch.object(scheduler, "run", mock.AsyncMock()) as run:
            await scheduler.serve()
        opened.assert_awaited_once_with("amqp://broker")
        run.assert_awaited_once_with(channel, "postgresql://db")

    async def test_refresh_loop_hands_each_poll_to_the_pending_sweep_step(self):
        polls = []

        def step(dsn, fetch):
            polls.append((dsn, fetch))
            if len(polls) == 3:
                raise EnoughPolls

        fetch = object()
        with mock.patch.object(scheduler, "refresh_pending_sweep", step), self.assertRaises(EnoughPolls):
            await scheduler.refresh_loop("dsn", fetch, interval=0)
        self.assertEqual(polls, [("dsn", fetch)] * 3)


if __name__ == "__main__":
    unittest.main()
