import os
from typing import Any
from uuid import UUID

from psycopg.conninfo import make_conninfo

from global_dns_observatory.storage.postgres.database import connect


def connection():
    return connect(os.environ.get("EXPLORER_DSN") or make_conninfo(
        host=os.environ.get("POSTGRES_HOST", "postgres"), dbname="observatory",
        user=os.environ["POSTGRES_USER"], password=os.environ["POSTGRES_PASSWORD"],
        connect_timeout=3, options="-c statement_timeout=5000",
    ))


def snapshot(row: dict[str, Any], kind: str, name: str) -> dict:
    return {"run_id": str(row["id"]), "entity": {"kind": kind, "name": name},
            "observed_at": row["observed_at"], "region": "local", "completeness": row["state"],
            "reason": row["reason"]}


def search(q: str, kind: str | None, offset: int) -> list:
    with connection() as conn:
        return conn.execute(
            "SELECT DISTINCT kind,name,name=%s AS exact FROM gdo_explorer.members "
            "WHERE (%s::text IS NULL OR kind=%s) AND starts_with(name,%s) "
            "ORDER BY exact DESC,name,kind LIMIT 51 OFFSET %s", (q, kind, kind, q.rstrip(".") or ".", offset)
        ).fetchall()


def runs(kind: str, name: str, run_id: UUID | None, offset: int, detail: bool) -> list:
    columns = "r.payload" if detail else "r.kind"
    # A newer run that merely passes through this entity (e.g. a nameserver trace crossing its zone)
    # must not hide the latest run that targeted it, which carries validation and server checks.
    targeted = "(r.kind=%s AND r.name=%s) DESC," if detail else ""
    order = (kind, name) if detail else ()
    with connection() as conn:
        return conn.execute(
            f"SELECT r.id,r.observed_at,r.state,r.payload->'result'->>'reason' AS reason,{columns},"
            "r.name AS trace_name,r.kind AS trace_kind FROM gdo_explorer.runs r "
            "WHERE (%s::uuid IS NULL OR r.id=%s) AND EXISTS "
            "(SELECT FROM gdo_explorer.members m WHERE m.kind=%s AND m.name=%s AND m.run_id=r.id) "
            f"ORDER BY {targeted}r.observed_at DESC,r.id LIMIT %s OFFSET %s",
            (run_id, run_id, kind, name, *order, 1 if detail else 51, offset)
        ).fetchall()


def raw_run(run_id: UUID):
    with connection() as conn:
        return conn.execute("SELECT * FROM gdo_explorer.runs WHERE id=%s", (run_id,)).fetchone()


def legacy_samples(run_id: UUID) -> list:
    with connection() as conn:
        return [r["sample"] for r in conn.execute(
            "SELECT sample FROM gdo_explorer.legacy_samples WHERE run_id=%s ORDER BY sample->>'finished_at'",
            (run_id,))]


def observed_listings(name: str, as_of) -> list:
    """Most recent known listing per zone/source as of the selected observation."""
    with connection() as conn:
        return conn.execute(
            "WITH selected AS MATERIALIZED (SELECT DISTINCT r.id,r.observed_at,r.payload "
            "FROM gdo_explorer.runs r WHERE r.observed_at<=%s AND EXISTS (SELECT FROM gdo_explorer.members m "
            "WHERE m.run_id=r.id AND m.name=%s AND m.kind='nameserver') "
            "ORDER BY r.observed_at DESC,r.id LIMIT 100) "
            "SELECT DISTINCT ON (rr->>'zone',rr->>'role') rr->>'zone' AS zone,rr->>'value' AS nameserver,"
            "rr->>'role' AS source,id AS run_id,observed_at FROM selected "
            "CROSS JOIN LATERAL jsonb_array_elements(payload->'result'->'records') rr "
            "WHERE rr->>'role' IN ('parent_ns','child_ns') AND rr->>'value'=%s "
            "ORDER BY rr->>'zone',rr->>'role',observed_at DESC,id LIMIT 200", (as_of, name, name)
        ).fetchall()


def job(job_id: UUID):
    with connection() as conn:
        return conn.execute("SELECT * FROM gdo_explorer.jobs WHERE id=%s", (job_id,)).fetchone()


def rdap_run(*, name: str | None = None, run_id: UUID | None = None):
    with connection() as conn:
        return conn.execute(
            "SELECT id,name,observed_at,state,source,result FROM gdo_explorer.rdap_runs "
            "WHERE (%s::text IS NULL OR name=%s) AND (%s::uuid IS NULL OR id=%s) "
            "ORDER BY observed_at DESC,id DESC LIMIT 1", (name, name, run_id, run_id)
        ).fetchone()


def submit(kind: str, name: str, client_key: str):
    with connection() as conn:
        row = conn.execute("SELECT * FROM gdo_explorer.submit(%s,%s,%s)", (kind, name, client_key)).fetchone()
        assert row
        return row
