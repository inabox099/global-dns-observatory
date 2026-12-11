"""Organization-scoped managed zones, nameserver groups, CSV export and CSV import."""
import ipaddress
import os
from datetime import datetime, timezone
from typing import Any, Literal
from uuid import UUID

import psycopg
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import Response
from psycopg.types.json import Jsonb
from pydantic import BaseModel, ConfigDict, Field

from . import store
from .accounts import User, csrf, membership
from .names import canonical_name
from .nsgroup import conformance
from .zone_csv import MAX_NOTES, managed_zone_name, parse_import, split_tags, write_csv

ZONE_LIMIT = int(os.environ.get("GDO_EXPLORER_ORG_ZONE_LIMIT", "1000"))
IMPORT_MAX_BYTES = int(os.environ.get("GDO_EXPLORER_IMPORT_MAX_BYTES", str(2 * 1024 * 1024)))
MANAGED_INTERVAL = float(os.environ.get("GDO_EXPLORER_MANAGED_INTERVAL", "24"))
PAGE = 200
BULK_RECENT_MINUTES = int(os.environ.get("GDO_EXPLORER_BULK_RECENT_MINUTES", "10"))

router = APIRouter(prefix="/api/v1/orgs/{org_id}", dependencies=[Depends(csrf)], tags=["managed zones"])


class Body(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Server(Body):
    host: str = Field(min_length=1, max_length=255)
    addresses: list[str] = Field(default_factory=list, max_length=16)


class Group(Body):
    name: str = Field(min_length=1, max_length=100)
    servers: list[Server] = Field(min_length=1, max_length=50)
    expect_ds: bool | None = None
    soa_mname: str | None = Field(default=None, max_length=255)
    soa_rname: str | None = Field(default=None, max_length=255)


class NewZone(Body):
    zone: str = Field(min_length=1, max_length=255)
    tags: list[str] = Field(default_factory=list, max_length=20)
    notes: str = Field(default="", max_length=MAX_NOTES)
    ns_group_id: UUID | None = None


class ZoneChange(Body):
    tags: list[str] | None = Field(default=None, max_length=20)
    notes: str | None = Field(default=None, max_length=MAX_NOTES)
    ns_group_id: UUID | None = None


class BulkDiscovery(Body):
    scope: Literal["org", "tag", "group", "zones"]
    tag: str | None = Field(default=None, max_length=64)
    ns_group_id: UUID | None = None
    zones: list[str] | None = Field(default=None, max_length=ZONE_LIMIT)


def tags_of(values: list[str]) -> list[str]:
    try:
        return split_tags(";".join(v.replace(";", " ") for v in values))
    except ValueError as exc:
        raise HTTPException(422, f"Tags: {exc}") from exc


def zone_of(value: str) -> str:
    try:
        return managed_zone_name(value)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


def load_groups(conn, org_id: UUID) -> dict[UUID, dict]:
    groups = {g["id"]: dict(g, servers=[]) for g in conn.execute(
        "SELECT g.id,g.name,g.expect_ds,g.soa_mname,g.soa_rname,g.updated_at,"
        "(SELECT count(*) FROM gdo_explorer.managed_zone z WHERE z.ns_group_id=g.id) AS zone_count "
        "FROM gdo_explorer.ns_group g WHERE g.org_id=%s ORDER BY lower(g.name)", (org_id,))}
    for s in conn.execute("SELECT s.group_id,s.host,s.addresses FROM gdo_explorer.ns_group_server s "
                          "JOIN gdo_explorer.ns_group g ON g.id=s.group_id WHERE g.org_id=%s ORDER BY s.host",
                          (org_id,)):
        groups[s["group_id"]]["servers"].append({"host": s["host"], "addresses": s["addresses"]})
    return groups


def zone_rows(conn, org_id: UUID, zone: str | None = None) -> list[dict]:
    groups = load_groups(conn, org_id)
    rows = conn.execute(
        "SELECT z.zone,z.tags,z.notes,z.ns_group_id,z.created_at AS added_at,z.updated_at,"
        "h.run_id,h.observed_at,h.state,h.summary,h.facts,"
        "EXISTS (SELECT FROM gdo_explorer.jobs j WHERE j.kind='zone' AND j.name=z.zone "
        "AND j.state IN ('queued','running')) AS pending "
        "FROM gdo_explorer.managed_zone z LEFT JOIN LATERAL (SELECT * FROM gdo_explorer.run_health h "
        "WHERE h.zone=z.zone ORDER BY h.observed_at DESC LIMIT 1) h ON true "
        "WHERE z.org_id=%s AND (%s::text IS NULL OR z.zone=%s) ORDER BY z.zone", (org_id, zone, zone)).fetchall()
    items = []
    for r in rows:
        group = groups.get(r["ns_group_id"]) if r["ns_group_id"] else None
        items.append({
            "zone": r["zone"], "tags": r["tags"], "notes": r["notes"], "added_at": r["added_at"],
            "updated_at": r["updated_at"], "pending": r["pending"],
            "ns_group": {"id": group["id"], "name": group["name"]} if group else None,
            "run_id": r["run_id"], "observed_at": r["observed_at"], "state": r["state"],
            "health": r["summary"], "facts": r["facts"], "conformance": conformance(group, r["facts"]),
        })
    return items


def kick_scheduler(conn, batch: int) -> None:
    """Start discovery of newly managed zones now instead of at the worker's next scheduling cycle."""
    conn.execute("SELECT gdo_explorer.schedule_managed(make_interval(secs => %s),%s)",
                 (MANAGED_INTERVAL * 3600, batch))


def check_capacity(conn, org_id: UUID, adding: int) -> None:
    row = conn.execute("SELECT count(*) AS n FROM gdo_explorer.managed_zone WHERE org_id=%s", (org_id,)).fetchone()
    if row and row["n"] + adding > ZONE_LIMIT:
        raise HTTPException(409, f"An organization can manage at most {ZONE_LIMIT} zones")


@router.get("/zones")
def list_zones(org_id: UUID, user: User):
    with store.connection() as conn:
        membership(conn, org_id, user)
        return {"items": zone_rows(conn, org_id), "managed_interval_hours": MANAGED_INTERVAL}


EXPORT_HEADER = ("zone", "health_score", "health_grade", "failed", "warnings", "inconclusive", "dnssec",
                 "nameservers", "soa_serial", "median_ms", "registrar", "registration_expires", "last_discovery",
                 "nameserver_group", "ns_conformance", "ns_drift", "tags", "notes")


def export_row(z: dict) -> list[Any]:
    h, f, c = z["health"] or {}, z["facts"] or {}, z["conformance"] or {}
    return [z["zone"], h.get("score"), h.get("grade"), h.get("fail"), h.get("warning"), h.get("inconclusive"),
            f.get("dnssec_status"), f.get("ns_count"), ";".join(str(s) for s in f.get("soa_serials") or []),
            None if f.get("median_ms") is None else round(f["median_ms"], 1), f.get("registrar"), f.get("expires_at"),
            z["observed_at"].isoformat() if z["observed_at"] else None,
            z["ns_group"]["name"] if z["ns_group"] else None, c.get("score"),
            c.get("reason") if c.get("status") == "drift" else None, ";".join(z["tags"]), z["notes"]]


@router.get("/zones.csv")
def export_zones(org_id: UUID, user: User):
    with store.connection() as conn:
        membership(conn, org_id, user)
        org = conn.execute("SELECT name FROM gdo_explorer.organization WHERE id=%s", (org_id,)).fetchone()
        items = zone_rows(conn, org_id)
    slug = "".join(ch if ch.isalnum() else "-" for ch in (org["name"] if org else "zones").lower()).strip("-")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d")
    return Response(write_csv(EXPORT_HEADER, map(export_row, items)), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{slug or "zones"}-managed-zones-{stamp}.csv"',
                             "Cache-Control": "no-store"})


@router.post("/zones", status_code=201)
def add_zone(org_id: UUID, body: NewZone, user: User):
    zone = zone_of(body.zone)
    with store.connection() as conn:
        membership(conn, org_id, user)
        check_capacity(conn, org_id, 1)
        try:
            conn.execute("INSERT INTO gdo_explorer.managed_zone(org_id,zone,tags,notes,ns_group_id,added_by) "
                         "VALUES (%s,%s,%s,%s,%s,%s)",
                         (org_id, zone, tags_of(body.tags), body.notes.strip(), body.ns_group_id, user["id"]))
        except psycopg.errors.UniqueViolation as exc:
            raise HTTPException(409, f"{zone} is already managed by this organization") from exc
        except psycopg.errors.ForeignKeyViolation as exc:
            raise HTTPException(422, "Unknown nameserver group") from exc
        kick_scheduler(conn, 5)
        return zone_rows(conn, org_id, zone)[0]


@router.patch("/zones/{zone}")
def change_zone(org_id: UUID, zone: str, body: ZoneChange, user: User):
    zone = zone_of(zone)
    fields = body.model_fields_set
    values = {"set_tags": "tags" in fields, "tags": tags_of(body.tags or []),
              "set_notes": "notes" in fields, "notes": (body.notes or "").strip(),
              "set_group": "ns_group_id" in fields, "group": body.ns_group_id, "org": org_id, "zone": zone}
    with store.connection() as conn:
        membership(conn, org_id, user)
        try:
            found = conn.execute(
                "UPDATE gdo_explorer.managed_zone SET "
                "tags=CASE WHEN %(set_tags)s THEN %(tags)s ELSE tags END,"
                "notes=CASE WHEN %(set_notes)s THEN %(notes)s ELSE notes END,"
                "ns_group_id=CASE WHEN %(set_group)s THEN %(group)s::uuid ELSE ns_group_id END,updated_at=now() "
                "WHERE org_id=%(org)s AND zone=%(zone)s RETURNING zone", values).fetchone()
        except psycopg.errors.ForeignKeyViolation as exc:
            raise HTTPException(422, "Unknown nameserver group") from exc
        if not found:
            raise HTTPException(404, "Zone is not managed by this organization")
        rows = zone_rows(conn, org_id, zone)
        if not rows:
            raise HTTPException(404, "Zone is not managed by this organization")
        return rows[0]


@router.delete("/zones/{zone}", status_code=204)
def remove_zone(org_id: UUID, zone: str, user: User):
    zone = zone_of(zone)
    with store.connection() as conn:
        membership(conn, org_id, user)
        if not conn.execute("DELETE FROM gdo_explorer.managed_zone WHERE org_id=%s AND zone=%s RETURNING zone",
                            (org_id, zone)).fetchone():
            raise HTTPException(404, "Zone is not managed by this organization")


@router.post("/discoveries", status_code=202)
def bulk_discover(org_id: UUID, body: BulkDiscovery, user: User):
    """Queue background rediscovery for all zones of the organization, one tag, one nameserver group or a list."""
    with store.connection() as conn:
        membership(conn, org_id, user)
        if body.scope == "org":
            where, args = "", ()
        elif body.scope == "tag":
            tag = tags_of([body.tag or ""])
            if len(tag) != 1:
                raise HTTPException(422, "Bulk discovery by tag needs exactly one tag")
            where, args = " AND EXISTS (SELECT FROM unnest(tags) t WHERE lower(t) = lower(%s))", (tag[0],)
        elif body.scope == "group":
            if not body.ns_group_id or not conn.execute(
                    "SELECT 1 FROM gdo_explorer.ns_group WHERE org_id=%s AND id=%s",
                    (org_id, body.ns_group_id)).fetchone():
                raise HTTPException(404, "Nameserver group not found")
            where, args = " AND ns_group_id = %s", (body.ns_group_id,)
        else:
            if not body.zones:
                raise HTTPException(422, "Bulk discovery by list needs at least one zone")
            where, args = " AND zone = ANY(%s)", ([zone_of(z) for z in body.zones],)
        zones = [r["zone"] for r in conn.execute(
            f"SELECT zone FROM gdo_explorer.managed_zone WHERE org_id=%s{where}", (org_id, *args))]
        if not zones:
            raise HTTPException(404, "No managed zones match this selection")
        rows = conn.execute("SELECT zone,outcome FROM gdo_explorer.enqueue_managed(%s,%s,make_interval(mins => %s))",
                            (org_id, zones, BULK_RECENT_MINUTES)).fetchall()
    counts = {k: [r["zone"] for r in rows if r["outcome"] == k] for k in ("queued", "pending", "recent")}
    return {"matched": len(rows), "queued": len(counts["queued"]), "pending": len(counts["pending"]),
            "recent": len(counts["recent"]), "recent_minutes": BULK_RECENT_MINUTES, "queued_zones": counts["queued"]}


def group_values(body: Group) -> tuple[str, list[tuple[str, list[str]]], str | None, str | None]:
    servers: dict[str, list[str]] = {}
    for s in body.servers:
        host = canonical_name(s.host)
        if host == "." or host in servers:
            raise HTTPException(422, f"Nameserver {host} is invalid or listed twice")
        try:
            servers[host] = sorted({ipaddress.ip_address(a.strip()).compressed for a in s.addresses},
                                   key=lambda a: (":" in a, a))
        except ValueError as exc:
            raise HTTPException(422, f"Invalid address for {host}: {exc}") from exc
    mname = canonical_name(body.soa_mname) if body.soa_mname and body.soa_mname.strip() else None
    rname = canonical_name(body.soa_rname) if body.soa_rname and body.soa_rname.strip() else None
    return body.name.strip(), list(servers.items()), mname, rname


def save_servers(conn, group_id: UUID, servers: list[tuple[str, list[str]]]) -> None:
    conn.execute("DELETE FROM gdo_explorer.ns_group_server WHERE group_id=%s", (group_id,))
    with conn.cursor() as cur:
        cur.executemany("INSERT INTO gdo_explorer.ns_group_server(group_id,host,addresses) VALUES (%s,%s,%s)",
                        [(group_id, h, a) for h, a in servers])


@router.get("/ns-groups")
def list_groups(org_id: UUID, user: User):
    with store.connection() as conn:
        membership(conn, org_id, user)
        return {"items": list(load_groups(conn, org_id).values())}


@router.get("/ns-groups/discover")
def discover_group(org_id: UUID, user: User, zone: str = Query(min_length=1, max_length=255)):
    """Nameserver-group template from the latest discovery of a zone: apex NS, their addresses, DS and SOA names."""
    name = zone_of(zone)
    with store.connection() as conn:
        membership(conn, org_id, user)
        row = conn.execute(
            "SELECT h.run_id,h.observed_at,h.state,h.facts FROM gdo_explorer.run_health h WHERE h.zone=%s "
            "ORDER BY h.observed_at DESC LIMIT 1", (name,)).fetchone()
        pending = conn.execute(
            "SELECT EXISTS (SELECT FROM gdo_explorer.jobs WHERE kind='zone' AND name=%s "
            "AND state IN ('queued','running')) AS p", (name,)).fetchone()
    facts = (row or {}).get("facts") or {}
    if not row or not facts.get("child_ns"):
        if pending and pending["p"]:
            return {"zone": name, "pending": True, "observed_at": None, "run_id": None, "state": None,
                    "servers": [], "expect_ds": None, "soa_mname": None, "soa_rname": None}
        raise HTTPException(404, "This zone has no discovery with apex nameservers yet")
    addresses = facts.get("ns_addresses") or {}
    return {"zone": name, "pending": bool(pending and pending["p"]), "observed_at": row["observed_at"],
            "run_id": row["run_id"], "state": row["state"],
            "servers": [{"host": h, "addresses": addresses.get(h, [])} for h in facts["child_ns"]],
            "expect_ds": facts.get("ds_present"), "soa_mname": facts.get("soa_mname"), "soa_rname": facts.get("soa_rname")}


@router.post("/ns-groups", status_code=201)
def create_group(org_id: UUID, body: Group, user: User):
    name, servers, mname, rname = group_values(body)
    with store.connection() as conn:
        membership(conn, org_id, user)
        try:
            row = conn.execute("INSERT INTO gdo_explorer.ns_group(org_id,name,expect_ds,soa_mname,soa_rname) "
                               "VALUES (%s,%s,%s,%s,%s) RETURNING id",
                               (org_id, name, body.expect_ds, mname, rname)).fetchone()
        except psycopg.errors.UniqueViolation as exc:
            raise HTTPException(409, f"A nameserver group named {name} already exists") from exc
        assert row
        save_servers(conn, row["id"], servers)
        return load_groups(conn, org_id)[row["id"]]


@router.put("/ns-groups/{group_id}")
def replace_group(org_id: UUID, group_id: UUID, body: Group, user: User):
    name, servers, mname, rname = group_values(body)
    with store.connection() as conn:
        membership(conn, org_id, user)
        try:
            found = conn.execute("UPDATE gdo_explorer.ns_group SET name=%s,expect_ds=%s,soa_mname=%s,soa_rname=%s,"
                                 "updated_at=now() WHERE id=%s AND org_id=%s RETURNING id",
                                 (name, body.expect_ds, mname, rname, group_id, org_id)).fetchone()
        except psycopg.errors.UniqueViolation as exc:
            raise HTTPException(409, f"A nameserver group named {name} already exists") from exc
        if not found:
            raise HTTPException(404, "Nameserver group not found")
        save_servers(conn, group_id, servers)
        return load_groups(conn, org_id)[group_id]


@router.delete("/ns-groups/{group_id}", status_code=204)
def delete_group(org_id: UUID, group_id: UUID, user: User):
    with store.connection() as conn:
        membership(conn, org_id, user)
        if not conn.execute("DELETE FROM gdo_explorer.ns_group WHERE id=%s AND org_id=%s RETURNING id",
                            (group_id, org_id)).fetchone():
            raise HTTPException(404, "Nameserver group not found")


async def capped_body(request: Request) -> bytes:
    length = request.headers.get("content-length")
    if length and (not length.isdigit() or int(length) > IMPORT_MAX_BYTES):
        raise HTTPException(413, f"CSV files are limited to {IMPORT_MAX_BYTES} bytes")
    data = bytearray()
    async for chunk in request.stream():
        data += chunk
        if len(data) > IMPORT_MAX_BYTES:
            raise HTTPException(413, f"CSV files are limited to {IMPORT_MAX_BYTES} bytes")
    return bytes(data)


def classify(rows: list[dict], existing: dict[str, dict], groups: dict[str, dict]) -> list[dict]:
    """Decide per row whether applying it creates, updates or leaves a managed zone unchanged."""
    for row in rows:
        row["changes"], row["ns_group_id"] = [], None
        if row["error"]:
            row["action"] = "error"
            continue
        if row["nameserver_group"]:
            group = groups.get(row["nameserver_group"].lower())
            if not group:
                row.update(action="error", error=f"unknown nameserver group {row['nameserver_group']}")
                continue
            row["ns_group_id"], row["nameserver_group"] = str(group["id"]), group["name"]
        current = existing.get(row["zone"])
        if current is None:
            row["action"] = "create"
            continue
        if row["tags"] is not None and row["tags"] != current["tags"]:
            row["changes"].append("tags")
        if row["notes"] is not None and row["notes"] != current["notes"]:
            row["changes"].append("notes")
        if row["ns_group_id"] and row["ns_group_id"] != str(current["ns_group_id"]):
            row["changes"].append("nameserver_group")
        row["action"] = "update" if row["changes"] else "unchanged"
    return rows


def import_view(row: dict, offset: int = 0, action: str | None = None, q: str = "") -> dict:
    rows = row["rows"]
    summary = {a: sum(r["action"] == a for r in rows) for a in ("create", "update", "unchanged", "error")}
    query = q.strip().casefold()
    labels = {"create": "new", "update": "update", "unchanged": "unchanged", "error": "error"}

    def matches(r: dict) -> bool:
        values = [str(r["line"]), r["zone"], r["action"], labels[r["action"]], r["notes"],
                  r["nameserver_group"], r["error"], *(r["tags"] or []), *r["changes"]]
        if any(r[k] is None for k in ("tags", "notes", "nameserver_group")):
            values.append("keep")
        return not query or any(query in str(v).casefold() for v in values if v is not None)

    selected = [r for r in rows if (action is None or r["action"] == action) and matches(r)]
    page = [{k: r[k] for k in ("line", "zone", "action", "changes", "tags", "notes", "nameserver_group", "error")}
            for r in selected[offset:offset + PAGE]]
    return {"id": row["id"], "created_at": row["created_at"], "expires_at": row["expires_at"],
            "applied_at": row["applied_at"], "outcome": row["outcome"], "ignored_columns": row["ignored"],
            "summary": dict(summary, total=len(rows)), "rows": page, "offset": offset, "matching": len(selected),
            "next_offset": offset + PAGE if offset + PAGE < len(selected) else None}


def load_import(conn, org_id: UUID, import_id: UUID, lock: bool = False) -> dict:
    row = conn.execute("SELECT id,created_at,expires_at,applied_at,outcome,rows->'rows' AS rows,"
                       "rows->'ignored' AS ignored FROM gdo_explorer.zone_import WHERE id=%s AND org_id=%s"
                       + (" FOR UPDATE" if lock else ""), (import_id, org_id)).fetchone()
    if not row:
        raise HTTPException(404, "Import not found")
    if row["applied_at"] is None and row["expires_at"] <= datetime.now(timezone.utc):
        raise HTTPException(410, "This import preview expired; upload the file again")
    return row


@router.post("/imports", status_code=201)
async def preview_import(org_id: UUID, user: User, request: Request):
    data = await capped_body(request)
    try:
        rows, ignored = parse_import(data)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    with store.connection() as conn:
        membership(conn, org_id, user)
        existing = {r["zone"]: r for r in conn.execute(
            "SELECT zone,tags,notes,ns_group_id FROM gdo_explorer.managed_zone WHERE org_id=%s", (org_id,))}
        groups = {g["name"].lower(): g for g in load_groups(conn, org_id).values()}
        classify(rows, existing, groups)
        conn.execute("DELETE FROM gdo_explorer.zone_import WHERE expires_at<now()-interval '1 day'")
        stored = conn.execute("INSERT INTO gdo_explorer.zone_import(org_id,user_id,rows) VALUES (%s,%s,%s) "
                              "RETURNING id,created_at,expires_at,applied_at,outcome,rows->'rows' AS rows,"
                              "rows->'ignored' AS ignored",
                              (org_id, user["id"], Jsonb({"rows": rows, "ignored": ignored}))).fetchone()
    assert stored
    return import_view(stored)


@router.get("/imports/{import_id}")
def read_import(org_id: UUID, import_id: UUID, user: User, offset: int = Query(0, ge=0),
                action: str | None = Query(None, pattern="^(create|update|unchanged|error)$"),
                q: str = Query("", max_length=200)):
    with store.connection() as conn:
        membership(conn, org_id, user)
        return import_view(load_import(conn, org_id, import_id), offset, action, q)


@router.post("/imports/{import_id}/apply")
def apply_import(org_id: UUID, import_id: UUID, user: User):
    with store.connection() as conn:
        membership(conn, org_id, user)
        stored = load_import(conn, org_id, import_id, lock=True)
        if stored["applied_at"] is not None:
            return import_view(stored)
        # Groups may have been deleted since the preview; such rows are skipped rather than silently ungrouped.
        live_groups = {str(g["id"]) for g in conn.execute(
            "SELECT id FROM gdo_explorer.ns_group WHERE org_id=%s", (org_id,))}
        todo = [r for r in stored["rows"] if r["action"] in ("create", "update")]
        skipped = [r for r in todo if r["ns_group_id"] and r["ns_group_id"] not in live_groups]
        todo = [r for r in todo if r not in skipped]
        existing = {r["zone"] for r in conn.execute(
            "SELECT zone FROM gdo_explorer.managed_zone WHERE org_id=%s", (org_id,))}
        check_capacity(conn, org_id, sum(r["zone"] not in existing for r in todo))
        with conn.cursor() as cur:
            cur.executemany(
                "INSERT INTO gdo_explorer.managed_zone AS z(org_id,zone,tags,notes,ns_group_id,added_by) "
                "VALUES (%(org)s,%(zone)s,COALESCE(%(tags)s,'{}'::text[]),COALESCE(%(notes)s,''),%(group)s,%(user)s) "
                "ON CONFLICT (org_id,zone) DO UPDATE SET tags=COALESCE(%(tags)s,z.tags),"
                "notes=COALESCE(%(notes)s,z.notes),ns_group_id=COALESCE(%(group)s::uuid,z.ns_group_id),updated_at=now()",
                [{"org": org_id, "zone": r["zone"], "tags": r["tags"], "notes": r["notes"],
                  "group": r["ns_group_id"], "user": user["id"]} for r in todo])
        outcome = {"created": sum(r["zone"] not in existing for r in todo),
                   "updated": sum(r["zone"] in existing for r in todo),
                   "skipped": [{"line": r["line"], "zone": r["zone"], "reason": "nameserver group was deleted"}
                               for r in skipped]}
        conn.execute("UPDATE gdo_explorer.zone_import SET applied_at=now(),outcome=%s WHERE id=%s",
                     (Jsonb(outcome), import_id))
        if outcome["created"]:
            kick_scheduler(conn, 20)
        return import_view(load_import(conn, org_id, import_id))
