"""Public explorer; all network measurement is performed by a separate worker."""
import logging
import os
from datetime import datetime
from pathlib import Path
from typing import Annotated, Literal
from uuid import UUID

import psycopg
from fastapi import FastAPI, HTTPException, Query, Request, Response
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field

from . import accounts, analytics, lookups, managed, ratelimit, store
from .admission import client_key
from .discovery_policy import public_name
from .health import zone_health
from .names import canonical_name
from global_dns_observatory.contracts.models import RDAPDNSSEC

Kind = Literal["zone", "nameserver"]
Cursor = Annotated[int, Query(ge=0, le=1_000_000)]
Name = Annotated[str, Field(min_length=1, max_length=255)]
app = FastAPI(title="Global DNS Observatory Explorer", version="1", docs_url="/api/docs",
              openapi_url="/api/openapi.json", redoc_url=None)


class Discovery(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: Kind
    name: Name


class RegistrationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: Name


class RegistrationEvent(BaseModel):
    action: str | None = None
    date: str | None = None


class RegistrationHTTPObservation(BaseModel):
    stage: str
    status_code: int
    retry_after: str | None = None


class RegistrationResult(BaseModel):
    lookup_subject: str
    completeness: Literal["complete", "partial"]
    verdict: Literal["found", "not_found", "rate_limited", "unsupported_bootstrap", "partial", "error", "not_run"]
    reason: str
    started_at: datetime
    finished_at: datetime
    registry_handle: str | None = None
    registry_status: list[str]
    registry_events: list[RegistrationEvent]
    dns_nameservers: list[str]
    secure_dns: RDAPDNSSEC | None = None
    registrar_name: str | None = None
    registrar_handle: str | None = None
    registrar_iana_id: str | None = None
    registrar_status: list[str]
    registrar_events: list[RegistrationEvent]
    bootstrap_cached: bool
    bootstrap_fetched_at: datetime | None = None
    bootstrap_sha256: str | None = None
    attempt_count: int
    http_observations: list[RegistrationHTTPObservation]


class RegistrationObservation(BaseModel):
    run_id: UUID
    name: str
    observed_at: datetime
    state: Literal["complete", "partial"]
    source: Literal["explorer", "operator"]
    result: RegistrationResult


class RegistrationLatest(BaseModel):
    item: RegistrationObservation | None


class RegistrationJob(BaseModel):
    id: UUID
    name: str
    state: Literal["queued", "running", "complete", "partial", "failed"]
    submitted_at: datetime
    observation: RegistrationObservation | None = None
    failure: dict[str, str] | None = None


@app.exception_handler(psycopg.Error)
def database_error(_request, exc):
    logging.getLogger(__name__).error("Explorer database operation failed (%s)", type(exc).__name__)
    return JSONResponse({"detail": "Observation store temporarily unavailable"}, status_code=503)


@app.get("/api/v1/search")
def search(q: Name, kind: Kind | None = None, cursor: Cursor = 0):
    rows = store.search(canonical_name(q), kind, cursor)
    return {"items": [{"kind": r["kind"], "name": r["name"]} for r in rows[:50]],
            "next_cursor": str(cursor + 50) if len(rows) > 50 else None}


def job_status(row):
    if not row:
        raise HTTPException(404, "Discovery job not found")
    state = row["state"]
    if state == "expired":
        raise HTTPException(410, "Discovery evidence expired")
    return {"id": row["id"], "entity": {"kind": row["kind"], "name": row["name"]}, "state": state,
            "submitted_at": row["created_at"], "run_id": row["id"] if state in ("complete", "partial") else None,
            "failure": {"code": "worker_failure", "message": "Discovery did not finish"} if state == "failed" else None}


def submit_job(kind: str, name: str, request: Request):
    receipt = store.submit(kind, name, client_key(request))
    if receipt["retry_after"]:
        raise HTTPException(429, "Discovery limit reached; try again later",
                            headers={"Retry-After": str(receipt["retry_after"])})
    return receipt["job_id"]


@app.post("/api/v1/discoveries", status_code=202)
def request_discovery(body: Discovery, request: Request, response: Response):
    name = canonical_name(body.name, public=True)
    job_id = submit_job(body.kind, name, request)
    row = store.job(job_id)
    response.headers["Location"] = f"/api/v1/discoveries/{job_id}"
    return job_status(row)


@app.get("/api/v1/discoveries/{job_id}")
def read_job(job_id: UUID):
    row = store.job(job_id)
    if row and row["kind"] in ("rdap", "lookup"):
        raise HTTPException(404, "Discovery job not found")
    return job_status(row)


def registration_name(value: str) -> str:
    name = canonical_name(value, public=True)
    if name == ".":
        raise HTTPException(422, "RDAP requires a public domain name")
    try:
        return public_name(name)
    except ValueError as exc:
        raise HTTPException(422, "RDAP requires a public domain name") from exc


def registration_observation(row):
    return {"run_id": row["id"], "name": row["name"], "observed_at": row["observed_at"],
            "state": row["state"], "source": row["source"], "result": row["result"]}


def registration_job(row):
    if not row or row["kind"] != "rdap":
        raise HTTPException(404, "RDAP discovery job not found")
    state = row["state"]
    if state == "expired":
        raise HTTPException(410, "RDAP observation expired")
    observation = None
    if state in ("complete", "partial"):
        result = store.rdap_run(run_id=row["id"])
        if result is None:
            raise HTTPException(503, "RDAP observation temporarily unavailable")
        observation = registration_observation(result)
    return {"id": row["id"], "name": row["name"], "state": state, "submitted_at": row["created_at"],
            "observation": observation,
            "failure": {"code": "worker_failure", "message": "RDAP discovery did not finish"}
            if state == "failed" else None}


@app.post("/api/v1/rdap/discoveries", status_code=202, response_model=RegistrationJob)
def request_registration(body: RegistrationRequest, request: Request, response: Response):
    """Queue an RDAP lookup of the exact public domain name."""
    name = registration_name(body.name)
    job_id = submit_job("rdap", name, request)
    response.headers["Location"] = f"/api/v1/rdap/discoveries/{job_id}"
    return registration_job(store.job(job_id))


@app.get("/api/v1/rdap/discoveries/{job_id}", response_model=RegistrationJob)
def read_registration_job(job_id: UUID):
    """Read the status and, when available, the minimized RDAP result."""
    return registration_job(store.job(job_id))


@app.get("/api/v1/rdap", response_model=RegistrationLatest)
def read_registration(name: Name):
    """Read the latest stored exact-name RDAP observation without starting a lookup."""
    row = store.rdap_run(name=registration_name(name))
    return {"item": registration_observation(row) if row else None}


@app.get("/api/v1/history")
def history(kind: Kind, name: Name, cursor: Cursor = 0):
    target = canonical_name(name)
    rows = store.runs(kind, target, None, cursor, False)
    return {"items": [store.snapshot(row, kind, target) for row in rows[:50]],
            "next_cursor": str(cursor + 50) if len(rows) > 50 else None}


def missing(run_id):
    if run_id:
        row = store.job(run_id)
        if row and row["kind"] in ("zone", "nameserver") and row["state"] == "expired":
            raise HTTPException(410, "Discovery evidence expired")
    raise HTTPException(404, "No stored observation for this selector")


def detail(kind: Kind, name: str, run_id: UUID | None):
    name = canonical_name(name)
    rows = store.runs(kind, name, run_id, 0, True)
    if not rows:
        missing(run_id)
    row = rows[0]
    payload = row["payload"]
    result = payload["result"]
    records = result["records"]
    attempts = payload["attempts"] if "attempts" in payload else store.legacy_samples(row["id"])
    same = kind == row["trace_kind"] and name == row["trace_name"]
    validation = payload["dnssec"] if same else {"status": "not_validated", "reason": "Not the validation target"}
    zones = [{"zone": z, "nameserver": h, "source": s} for z, h, s in sorted({
        (r["zone"], r["value"], r["role"]) for r in records if r["role"] in ("parent_ns", "child_ns")
        and (kind == "zone" or r["value"] == name)})]
    data = {"snapshot": store.snapshot(row, kind, name), "result": result, "dnssec": validation,
            "attempts": attempts, "zones": zones}
    if kind == "zone":
        registration = store.rdap_run(name=name, run_id=row["id"]) if same else None
        data["rdap"] = registration_observation(registration) if registration else None
        data["conformance"] = payload.get("conformance") if same else None
        data["nameservers"] = [z for z in zones if z["zone"] == name]
        data["apex"] = ("established" if any(r["zone"] == name and r["role"] in ("soa", "child_ns") for r in records)
                        else "nxdomain" if same and result["reason"] == "authoritative_negative:rcode=3"
                        else "below_apex" if same and result["reason"] == "target_apex_not_established"
                        else "indeterminate")
        # Scores are computed by the server so the UI, managed-zone table and CSV export agree.
        try:
            data["health"] = zone_health(data)
        except Exception:
            # Evidence stays viewable even if an unusual observation cannot be scored.
            logging.getLogger(__name__).exception("Health scoring failed for run %s", row["id"])
            data["health"] = None
    else:
        data["zones"] = store.observed_listings(name, row["observed_at"])
        data["addresses"] = [r for r in records if r["owner"] == name and r["role"] in ("glue", "resolved")]
        data["timings"] = [a for a in attempts if a["branch"] == "server-check:" + name]
        data["configuration"] = [{"endpoint": a["endpoint"], "measurement_id": a["measurement_id"],
                                  "flags": a.get("flags"), "nsid": a.get("nsid"), "transport": a["transport"],
                                  "qname": a["qname"], "qtype": a["qtype"]}
                                 for a in data["timings"] if a["outcome"] == "response"]
    return data


@app.get("/api/v1/zones")
def zone(name: Name, run_id: UUID | None = None):
    return detail("zone", name, run_id)


@app.get("/api/v1/nameservers")
def nameserver(name: Name, run_id: UUID | None = None):
    return detail("nameserver", name, run_id)


@app.get("/api/v1/graph")
def graph(run_id: UUID):
    row = store.raw_run(run_id)
    if not row:
        missing(run_id)
    assert row is not None
    result = row["payload"]["result"]
    nodes, edges = {}, []

    def node(kind, label):
        key = f"{kind}:{label}"
        nodes[key] = {"id": key, "kind": kind, "label": label}
        return key

    for r in result["records"]:
        role = r["role"]
        z = node("zone", r["zone"])
        ev = {k: r[k] for k in ("measurement_id", "endpoint", "observed_at")}
        ev["run_id"] = str(row["id"])
        if role in ("parent_ns", "child_ns"):
            if role == "parent_ns":
                edges.append({"source": node("zone", r["parent_zone"]), "target": z, "relation": "refers_to",
                              "evidence": ev})
            src, dst, rel = z, node("nameserver", r["value"]), "parent_lists" if role == "parent_ns" else "child_lists"
        elif role in ("glue", "resolved"):
            src, dst = node("nameserver", r["owner"]), node("address", r["value"])
            rel = "supplies_glue" if role == "glue" else "resolves_to"
        else:
            continue
        edges.append({"source": src, "target": dst, "relation": rel, "zone": r["zone"],
                      "parent_zone": r.get("parent_zone"), "evidence": ev})
    return {"snapshot": store.snapshot(dict(row, reason=result["reason"]), row["kind"], row["name"]),
            "nodes": list(nodes.values()), "edges": edges, "dnssec": row["payload"]["dnssec"]}


@app.middleware("http")
async def rate_limit(request: Request, call_next):
    if request.url.path.startswith("/api/"):
        denied = await run_in_threadpool(ratelimit.check, request)
        if denied is not None:
            return denied
    return await call_next(request)


app.include_router(accounts.router)
app.include_router(managed.router)
app.include_router(lookups.router)
app.include_router(analytics.router)

static = Path(os.environ.get("EXPLORER_STATIC_DIR", "web/explorer/dist"))
if static.is_dir():
    app.mount("/", StaticFiles(directory=static, html=True), name="explorer")
