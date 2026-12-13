"""DNS lookup API: validates and queues lookups; the worker sends every query."""

import csv
import io
import json
from collections.abc import Iterator
from typing import Annotated, Literal, LiteralString
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request, Response
from fastapi.responses import StreamingResponse
from psycopg.types.json import Jsonb

from . import accounts, store
from .admission import client_key
from .lookup_contract import (CUSTOM_LIMIT, LINE_LIMIT, MODES, QUICK_TYPES, TYPES, ContractError, LookupBody, NoNames,
                              Options, digest, normalize)

router = APIRouter(prefix="/api/v1", dependencies=[Depends(accounts.csrf)])

RECORDS_INLINE = 100
RESULT_COLUMNS: tuple[LiteralString, ...] = ("item", "ord", "step", "name", "qtype", "qclass", "server_mode", "server_label", "server_host",
                  "zone", "address", "transport", "rcode", "flags", "edns", "nsid", "size", "messages", "elapsed_ms",
                  "truncated_retry", "error", "record_count", "answer_digest", "observed_at")
EXPORT_COLUMNS: tuple[LiteralString, ...] = ("item", "ord", "step", "name", "qtype", "qclass", "server_mode", "server_label", "server_host",
                  "zone", "address", "transport", "rcode", "flags", "nsid", "size", "messages", "elapsed_ms",
                  "truncated_retry", "error", "record_count", "observed_at", "section", "owner", "ttl", "class",
                  "type", "rdata")
SECTIONS = ("answer", "authority", "additional")
Cursor = Annotated[str | None, Query(max_length=40, pattern=r"^\d{1,10}\.\d{1,19}$")]


def resolvers() -> list[dict]:
    with store.connection() as conn:
        return conn.execute("SELECT id,label,addresses FROM gdo_explorer.resolvers ORDER BY position,id").fetchall()


@router.get("/lookup/options")
def options():
    return {"types": TYPES, "quick_types": QUICK_TYPES, "modes": MODES, "defaults": Options().model_dump(),
            "limits": {"custom_servers": CUSTOM_LIMIT, "line_length": LINE_LIMIT},
            "resolvers": [{"id": r["id"], "label": r["label"], "addresses": [str(a) for a in r["addresses"]]}
                          for r in resolvers()]}


def lookup_row(lookup_id: UUID, names: bool = False):
    request = "payload->'request'" if names else "(payload->'request')-'names'"
    with store.connection() as conn:
        row = conn.execute(
            f"SELECT id,state,created_at,updated_at,cancel_requested,{request} AS request,"
            "jsonb_array_length(payload->'request'->'names') AS name_count,payload->'progress' AS progress,"
            "payload->'summary' AS summary FROM gdo_explorer.lookups WHERE id=%s", (lookup_id,)).fetchone()
    if not row:
        raise HTTPException(404, "Lookup not found; results are kept for 30 days")
    return row


@router.post("/lookups", status_code=202)
def submit(body: LookupBody, request: Request, response: Response):
    key = client_key(request, "Lookup")
    try:
        normalized, rejected = normalize(body, resolvers())
    except NoNames as exc:
        raise HTTPException(422, {"message": str(exc), "rejected": exc.rejected[:1000]}) from exc
    except ContractError as exc:
        raise HTTPException(422, {"message": str(exc), "rejected": []}) from exc
    with store.connection() as conn:
        row = conn.execute("SELECT * FROM gdo_explorer.submit_lookup(%s,%s,%s)",
                           (Jsonb(normalized), digest(normalized), key)).fetchone()
    assert row
    response.headers["Location"] = f"/api/v1/lookups/{row['job_id']}"
    status = lookup_row(row["job_id"])
    return {"id": row["job_id"], "state": status["state"], "total": normalized["total"],
            "names": len(normalized["names"]), "rejected": rejected[:1000], "rejected_count": len(rejected),
            "joined": row["joined"]}


@router.get("/lookups/{lookup_id}")
def read(lookup_id: UUID, names: bool = False):
    return lookup_row(lookup_id, names)


@router.post("/lookups/{lookup_id}/cancel")
def cancel(lookup_id: UUID, request: Request):
    key = client_key(request, "Lookup")
    with store.connection() as conn:
        row = conn.execute("SELECT * FROM gdo_explorer.cancel_lookup(%s,%s)", (lookup_id, key)).fetchone()
    if row:
        return {"id": lookup_id, "state": row["state"], "cancel_requested": True}
    current = lookup_row(lookup_id)
    if current["cancel_requested"]:
        return {"id": lookup_id, "state": current["state"], "cancel_requested": True}
    if current["state"] not in ("queued", "running"):
        raise HTTPException(409, "Lookup has already finished")
    raise HTTPException(403, "Only the client that started a lookup can cancel it")


def split(cursor: str | None) -> tuple[int, int]:
    if not cursor:
        return -1, -1
    first, second = cursor.split(".")
    return int(first), int(second)


def result_filters(lookup_id: UUID, q: str | None, rcode: str | None, differs: bool, step: str | None):
    clauses: list[LiteralString] = ["q.job_id=%s"]
    params: list[object] = [lookup_id]
    if q:
        clauses.append("(q.name ILIKE %s OR q.server_label ILIKE %s OR host(q.address) LIKE %s "
                       "OR EXISTS (SELECT FROM gdo_explorer.lookup_record x WHERE x.job_id=q.job_id AND "
                       "x.item=q.item AND x.ord=q.ord AND x.rdata ILIKE %s))")
        pattern = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        params += [pattern, pattern, pattern, pattern]
    if rcode == "ERROR":
        clauses.append("(q.error IS NOT NULL OR q.rcode IS NULL)")
    elif rcode:
        clauses.append("q.rcode=%s AND q.error IS NULL")
        params.append(rcode)
    if differs:
        clauses.append("q.step='query' AND q.item IN (SELECT item FROM gdo_explorer.lookup_query WHERE job_id=%s "
                       "AND step='query' GROUP BY item HAVING count(DISTINCT coalesce(answer_digest,error))>1)")
        params.append(lookup_id)
    if step:
        clauses.append("q.step=%s")
        params.append(step)
    return clauses, params


def jsonable(row: dict) -> dict:
    out = dict(row)
    if out.get("address") is not None:
        out["address"] = str(out["address"])
    return out


@router.get("/lookups/{lookup_id}/results")
def results(lookup_id: UUID, cursor: Cursor = None, limit: Annotated[int, Query(ge=1, le=1000)] = 200,
            q: Annotated[str | None, Query(max_length=255)] = None,
            rcode: Annotated[str | None, Query(max_length=20, pattern=r"^[A-Z0-9]+$")] = None,
            differs: bool = False, step: Literal["query", "trace"] | None = None):
    lookup_row(lookup_id)
    clauses, params = result_filters(lookup_id, q, rcode, differs, step)
    item, ord_ = split(cursor)
    columns = ",".join(f"q.{c}" for c in RESULT_COLUMNS)
    with store.connection() as conn:
        rows = conn.execute(
            f"SELECT {columns},coalesce(r.records,'[]'::jsonb) AS records FROM gdo_explorer.lookup_query q "
            "LEFT JOIN LATERAL (SELECT jsonb_agg(jsonb_build_object('section',x.section,'idx',x.idx,'owner',x.owner,'ttl',x.ttl,"
            "'class',x.class,'type',x.type,'rdata',x.rdata) ORDER BY x.section,x.idx) AS records FROM "
            "(SELECT * FROM gdo_explorer.lookup_record y WHERE y.job_id=q.job_id AND y.item=q.item AND y.ord=q.ord "
            "ORDER BY y.section,y.idx LIMIT %s) x) r ON true "
            f"WHERE {' AND '.join(clauses)} AND (q.item,q.ord)>(%s,%s) ORDER BY q.item,q.ord LIMIT %s",
            (RECORDS_INLINE + 1, *params, item, ord_, limit + 1)).fetchall()
    page = []
    for row in rows[:limit]:
        records = row["records"]
        page.append(jsonable(dict(row, records=records[:RECORDS_INLINE],
                                  records_truncated=len(records) > RECORDS_INLINE)))
    last = rows[limit - 1] if len(rows) > limit else None
    return {"items": page, "next_cursor": f"{last['item']}.{last['ord']}" if last else None}


@router.get("/lookups/{lookup_id}/results/{item}/{ord_}/records")
def records(lookup_id: UUID, item: Annotated[int, Path(ge=0)], ord_: Annotated[int, Path(ge=0)],
            cursor: Cursor = None, limit: Annotated[int, Query(ge=1, le=5000)] = 1000):
    lookup_row(lookup_id)
    section, idx = split(cursor)
    with store.connection() as conn:
        rows = conn.execute(
            "SELECT section,idx,owner,ttl,class,type,rdata FROM gdo_explorer.lookup_record "
            "WHERE job_id=%s AND item=%s AND ord=%s AND (section,idx)>(%s,%s) ORDER BY section,idx LIMIT %s",
            (lookup_id, item, ord_, section, idx, limit + 1)).fetchall()
    last = rows[limit - 1] if len(rows) > limit else None
    return {"items": rows[:limit], "next_cursor": f"{last['section']}.{last['idx']}" if last else None}


def _cell(value) -> str:
    if value is None:
        return ""
    text = str(value)
    # Spreadsheets run cells that start with these characters as formulas.
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def export_rows(lookup_id: UUID) -> Iterator[dict]:
    columns = ",".join(f"q.{c}" for c in EXPORT_COLUMNS[:22])
    with store.connection() as conn, conn.transaction():
        with conn.cursor(name="lookup_export") as cur:
            cur.itersize = 2000
            cur.execute(
                f"SELECT {columns},r.section,r.owner,r.ttl,r.class,r.type,r.rdata FROM gdo_explorer.lookup_query q "
                "LEFT JOIN gdo_explorer.lookup_record r ON r.job_id=q.job_id AND r.item=q.item AND r.ord=q.ord "
                "WHERE q.job_id=%s ORDER BY q.item,q.ord,r.section,r.idx", (lookup_id,))
            for row in cur:
                row = jsonable(row)
                if row["section"] is not None:
                    row["section"] = SECTIONS[row["section"]]
                if row["observed_at"] is not None:
                    row["observed_at"] = row["observed_at"].isoformat()
                yield row


def csv_stream(lookup_id: UUID) -> Iterator[str]:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(EXPORT_COLUMNS)
    for count, row in enumerate(export_rows(lookup_id), 1):
        writer.writerow([_cell(row[c]) for c in EXPORT_COLUMNS])
        if count % 1000 == 0:
            yield buffer.getvalue()
            buffer.seek(0)
            buffer.truncate()
    yield buffer.getvalue()


def json_stream(lookup_id: UUID) -> Iterator[str]:
    yield "["
    for count, row in enumerate(export_rows(lookup_id)):
        yield ("," if count else "") + json.dumps(row, separators=(",", ":"))
    yield "]\n"


@router.get("/lookups/{lookup_id}/export")
def export(lookup_id: UUID, format: Literal["csv", "json"] = "csv"):
    lookup_row(lookup_id)
    media = "text/csv; charset=utf-8" if format == "csv" else "application/json"
    stream = csv_stream(lookup_id) if format == "csv" else json_stream(lookup_id)
    return StreamingResponse(stream, media_type=media, headers={
        "Content-Disposition": f'attachment; filename="lookup-{lookup_id}.{format}"'})
