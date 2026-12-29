"""Hand Explorer responses that evidence a zone apex to the observatory discovery queue.

Queueing is best effort: a rejected or failed enqueue is logged and never fails the Explorer job.
"""

import logging
from collections.abc import Iterable

import psycopg
from psycopg.types.json import Jsonb

from global_dns_observatory.contracts.models import Attempt
from global_dns_observatory.discovery.response_apex import attempt_observations
from global_dns_observatory.storage.postgres.database import Row

log = logging.getLogger(__name__)
TRACE = "explorer_trace"
USER = "explorer_user"
MAX_BATCH = 500


def from_attempts(attempts: Iterable[Attempt], mode: str = TRACE, limit: int | None = None) -> list[dict]:
    """Queue entries keyed by measurement; ``enqueue`` prefixes them with the job ID."""
    return [{"key": str(attempt.measurement_id), "source_mode": mode,
             "observed_at": attempt.finished_at.isoformat(), "observation": observation}
            for attempt, observation in attempt_observations(attempts, limit)]


def enqueue(conn: psycopg.Connection[Row], job_id, entries: list[dict]) -> int:
    """Queue entries inside a savepoint of the caller's transaction."""
    added = 0
    for start in range(0, len(entries), MAX_BATCH):
        rows = [{"source_key": f"explorer:{job_id}:{e['key']}", "source_mode": e["source_mode"],
                 "observed_at": e["observed_at"], "observation": e["observation"]}
                for e in entries[start:start + MAX_BATCH]]
        try:
            with conn.transaction():
                row = conn.execute("SELECT gdo_explorer.enqueue_discovery(%s) AS added", (Jsonb(rows),)).fetchone()
        except psycopg.Error:
            log.warning("Discovery queueing failed for job %s", job_id, exc_info=True)
            return added
        added += row["added"] if row else 0
    return added


def lookup_mode(server_mode: str) -> str | None:
    """Lane of a lookup query: walk-found servers are trusted, user-entered ones are not, resolvers are skipped."""
    return {"iterative": TRACE, "authoritative": TRACE, "parent": TRACE, "custom": USER}.get(server_mode)
