import hashlib
import os
import re
import secrets
import stat
import time
from collections import deque
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, Any, Literal
from uuid import UUID

from fastapi import FastAPI, Query, Request, Response
from fastapi import Body as RequestBody
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from psycopg.conninfo import make_conninfo
from pydantic import BaseModel, ConfigDict, Field, StrictInt

from apps.admin_api import policy_editor
from apps.admin_api.password import matches, parse_hash
from apps.admin_api.zone_csv import parse_zone_csv
from global_dns_observatory.contracts.models import InventoryEntry
from global_dns_observatory.contracts.policy import InitialProbeType, PolicyScope
from global_dns_observatory.probes.policy_config import policy_config_path, read_policy_state
from global_dns_observatory.storage.postgres import admin

API = "/api/v1"
COOKIE = "gdo_admin_session"
SESSION_SECONDS = 8 * 3600


class Body(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Login(Body):
    password: str = Field(min_length=1, max_length=256)


class Revision(Body):
    revision: StrictInt = Field(ge=0)


class NewGroup(Revision):
    name: str = Field(min_length=1, max_length=100)


class Group(NewGroup):
    defaults: dict[str, StrictInt]


class Preview(Group):
    pass


class Membership(Revision):
    group_id: UUID | None


class Resolver(Revision):
    label: str = Field(min_length=1, max_length=80)
    addresses: list[str] = Field(min_length=1, max_length=16)
    enabled: bool = True
    position: StrictInt = Field(default=0, ge=0, le=100_000)


class NewResolver(Resolver):
    id: str = Field(min_length=1, max_length=32)


class Scope(Body):
    endpoint: str
    parameters: dict[str, str] = Field(default_factory=dict)


class InitialProbe(Revision):
    scope: Scope


class RunNow(Body):
    scope: Scope | None = None


class Schedule(Revision):
    mode: Literal["off", "inherit", "interval"]
    interval_minutes: StrictInt | None = None
    scope: Scope | None = None


class Pause(Revision):
    paused: bool


class ReferralCache(Revision):
    # -1: never expires, 0: off, otherwise a cap in seconds (at most one year).
    seconds: StrictInt = Field(ge=-1, le=31_536_000)


QPS = Annotated[float, Field(ge=0, le=1_000_000, allow_inf_nan=False)]
RPM = Annotated[StrictInt, Field(ge=0, le=1_000_000)]


class QueryRate(Body):
    # Queries per second; 0 is unlimited.
    total_qps: QPS
    server_qps: QPS


class QueryRates(Revision):
    core: QueryRate
    discovery: QueryRate
    lookup: QueryRate


class ApiLimits(Revision):
    # Requests per minute; 0 is unlimited.
    anonymous_rpm: RPM
    user_rpm: RPM


class ApiGroup(Revision):
    name: str = Field(min_length=1, max_length=100)
    user_rpm: RPM | None = None
    group_rpm: RPM = 0


class UserLimit(Revision):
    group_id: UUID | None = None
    user_rpm: RPM | None = None


class NewKey(Revision):
    label: str = Field(min_length=1, max_length=100)


class Entry(Body):
    head: UUID | None
    entry: InventoryEntry


class Withdraw(Body):
    head: UUID
    zone: str


class PolicyDraft(Body):
    revision: str | None = Field(pattern=r"^[0-9a-f]{64}$")
    document: dict[str, Any]


class PolicySave(PolicyDraft):
    password: str = Field(min_length=1, max_length=256)
    confirm: Literal[True]


def create_app() -> FastAPI:
    sessions: dict[str, tuple[str, float]] = {}
    attempts: deque[float] = deque()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        path = Path(os.environ["GDO_ADMIN_PASSWORD_HASH_FILE"])
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as source:
            info = os.fstat(source.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > 512:
                raise ValueError("Admin password hash must be a regular file no larger than 512 bytes")
            app.state.verifier = parse_hash(source.read(513).decode("ascii"))
        app.state.dsn = make_conninfo(host=os.getenv("POSTGRES_HOST", "postgres"),
                                      port=os.getenv("POSTGRES_PORT", "5432"), dbname="observatory",
                                      user="observatory_admin", password=os.environ["POSTGRES_PASSWORD"], connect_timeout=5)
        yield
        sessions.clear()
        attempts.clear()

    app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)

    def error(code: int, detail: str):
        return JSONResponse({"detail": detail}, status_code=code, headers={"Cache-Control": "no-store"})

    @app.middleware("http")
    async def guard(req: Request, call_next):
        host = req.headers.get("host", "")
        if not re.fullmatch(r"(?:localhost|127\.0\.0\.1)(?::[0-9]{1,5})?", host):
            return error(400, "Local host required")
        unsafe = req.method not in {"GET", "HEAD"}
        if unsafe:
            if req.headers.get("origin") != f"{req.url.scheme}://{host}":
                return error(403, "Same-origin requests only")
            length = req.headers.get("content-length", "")
            if not length.isascii() or not length.isdigit() or len(length) > 6 or int(length) > 65536 or "transfer-encoding" in req.headers:
                return error(413, "Request body must not exceed 64 KiB")
        if req.url.path.startswith(API + "/") and req.url.path != API + "/login":
            key = req.cookies.get(COOKIE, "")
            session = sessions.get(key)
            if not session or session[1] <= time.monotonic():
                sessions.pop(key, None)
                return error(401, "Please log in")
            if unsafe and not secrets.compare_digest(session[0].encode(), req.headers.get("x-csrf-token", "").encode()):
                return error(403, "Invalid CSRF token")
            req.state.csrf = session[0]
        res = await call_next(req)
        res.headers.update({"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
                            "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'",
                            "Referrer-Policy": "no-referrer"})
        return res

    @app.exception_handler(ValueError)
    async def input_error(req: Request, exc: ValueError):
        return error(409 if isinstance(exc, admin.Conflict) else 404 if isinstance(exc, admin.NotFound) else 422, str(exc))

    def throttled() -> bool:
        stamp = time.monotonic()
        while attempts and attempts[0] <= stamp - 60:
            attempts.popleft()
        return len(attempts) >= 5

    def verified(req: Request, password: str) -> bool:
        if matches(password, req.app.state.verifier):
            attempts.clear()
            return True
        attempts.append(time.monotonic())
        return False

    @app.post(API + "/login")
    async def login(data: Login, req: Request, response: Response):
        if throttled():
            return error(429, "Too many login attempts; try again in one minute")
        if not verified(req, data.password):
            return error(401, "Invalid login")
        stamp = time.monotonic()
        for key in list(sessions):
            if sessions[key][1] <= stamp:
                del sessions[key]
        if len(sessions) >= 16:
            del sessions[next(iter(sessions))]
        key, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        sessions[key] = (csrf, stamp + SESSION_SECONDS)
        response.set_cookie(COOKIE, key, max_age=SESSION_SECONDS, path=API, httponly=True,
                            samesite="strict", secure=req.url.scheme == "https")
        return {"csrf_token": csrf}

    @app.get(API + "/session")
    def session(req: Request):
        return {"csrf_token": req.state.csrf}

    @app.post(API + "/logout")
    async def logout(req: Request, response: Response):
        sessions.pop(req.cookies.get(COOKIE, ""), None)
        response.delete_cookie(COOKIE, path=API)
        return {}

    @app.get(API + "/config")
    def config(req: Request, search: Annotated[str, Query(max_length=255)] = "",
               offset: Annotated[int, Query(ge=0)] = 0, limit: Annotated[int, Query(ge=1, le=100)] = 50):
        return admin.config(req.app.state.dsn, search, offset, limit)

    @app.get(API + "/zones/{zone}")
    def detail(req: Request, zone: str):
        return admin.zone_detail(req.app.state.dsn, zone)

    @app.post(API + "/zones/{zone}/probes/{probe}/run-now", status_code=202)
    def run_now(req: Request, zone: str, probe: str, data: RunNow):
        return admin.run_now(req.app.state.dsn, zone, probe, data.scope.model_dump() if data.scope else None)

    @app.post(API + "/zones/{zone}/initial-probes/{probe}")
    def initial_probe(req: Request, zone: str, probe: InitialProbeType, data: InitialProbe):
        scope = PolicyScope(probe_type=probe, endpoint=data.scope.endpoint, parameters=data.scope.parameters)
        task_id = admin.submit_initial_probe(req.app.state.dsn, zone, data.revision, probe, scope)
        return {"task_id": task_id, "zone": zone, "probe_type": probe}

    @app.put(API + "/inventory/{source}")
    def inventory(req: Request, source: str, data: Entry):
        admin.edit_entry(req.app.state.dsn, source, data.head, data.entry.zone, data.entry)
        return {}

    @app.post(API + "/inventory/{source}/import")
    def import_zones(req: Request, source: str, data: Annotated[bytes, RequestBody(media_type="text/csv")],
                     head: UUID | None = None):
        if req.headers.get("content-type", "").partition(";")[0].strip().lower() != "text/csv":
            return error(415, "Expected a text/csv upload")
        return admin.import_entries(req.app.state.dsn, source, head, parse_zone_csv(data))

    @app.post(API + "/inventory/{source}/withdraw")
    def withdraw(req: Request, source: str, data: Withdraw):
        admin.edit_entry(req.app.state.dsn, source, data.head, data.zone, None)
        return {}

    @app.post(API + "/groups")
    def new_group(req: Request, data: NewGroup):
        admin.create_group(req.app.state.dsn, data.revision, data.name)
        return {}

    @app.put(API + "/groups/{group}")
    def group_edit(req: Request, group: UUID, data: Group):
        admin.edit_group(req.app.state.dsn, group, data.revision, data.name, data.defaults)
        return {}

    @app.post(API + "/groups/{group}/preview")
    def group_preview(req: Request, group: UUID, data: Preview):
        return admin.preview_group(req.app.state.dsn, group, data.name, data.defaults)

    @app.delete(API + "/groups/{group}")
    def group_delete(req: Request, group: UUID, revision: Annotated[int, Query(ge=0)]):
        admin.edit_group(req.app.state.dsn, group, revision, None, {})
        return {}

    @app.post(API + "/zones/{zone}/group/preview")
    def membership_preview(req: Request, zone: str, data: Membership):
        return admin.preview_membership(req.app.state.dsn, zone, data.revision, data.group_id)

    @app.put(API + "/zones/{zone}/group")
    def membership(req: Request, zone: str, data: Membership):
        admin.set_group(req.app.state.dsn, zone, data.revision, data.group_id)
        return {}

    @app.put(API + "/zones/{zone}/schedules/{probe}")
    def rule(req: Request, zone: str, probe: str, data: Schedule):
        admin.set_schedule(req.app.state.dsn, zone, probe, data.revision, data.mode, data.interval_minutes,
                           data.scope.model_dump() if data.scope else None)
        return {}

    @app.put(API + "/recurrence")
    def pause(req: Request, data: Pause):
        admin.set_paused(req.app.state.dsn, data.revision, data.paused)
        return {}

    @app.put(API + "/referral-cache")
    def referral_cache(req: Request, data: ReferralCache):
        admin.set_referral_cache(req.app.state.dsn, data.revision, data.seconds)
        return {}

    @app.get(API + "/rate-limits")
    def rate_limits(req: Request):
        return admin.rate_limits(req.app.state.dsn)

    @app.put(API + "/rate-limits/queries")
    def query_rates(req: Request, data: QueryRates):
        admin.set_query_rates(req.app.state.dsn, data.revision,
                              {k: getattr(data, k).model_dump() for k in admin.QUERY_RATE_CATEGORIES})
        return {}

    @app.put(API + "/rate-limits/api")
    def api_limits(req: Request, data: ApiLimits):
        admin.set_api_limits(req.app.state.dsn, data.revision, data.anonymous_rpm, data.user_rpm)
        return {}

    @app.post(API + "/api-groups")
    def api_group_add(req: Request, data: ApiGroup):
        admin.save_api_group(req.app.state.dsn, data.revision, None, data.name, data.user_rpm, data.group_rpm)
        return {}

    @app.put(API + "/api-groups/{group_id}")
    def api_group_edit(req: Request, group_id: UUID, data: ApiGroup):
        admin.save_api_group(req.app.state.dsn, data.revision, group_id, data.name, data.user_rpm, data.group_rpm)
        return {}

    @app.delete(API + "/api-groups/{group_id}")
    def api_group_delete(req: Request, group_id: UUID, revision: Annotated[int, Query(ge=0)]):
        admin.delete_api_group(req.app.state.dsn, revision, group_id)
        return {}

    @app.get(API + "/api-users")
    def api_user_list(req: Request, search: Annotated[str, Query(max_length=254)] = "",
                      offset: Annotated[int, Query(ge=0)] = 0, limit: Annotated[int, Query(ge=1, le=200)] = 50):
        return admin.api_users(req.app.state.dsn, search, offset, limit)

    @app.put(API + "/api-users/{user_id}")
    def api_user_limit(req: Request, user_id: UUID, data: UserLimit):
        admin.set_user_limit(req.app.state.dsn, data.revision, user_id, data.group_id, data.user_rpm)
        return {}

    @app.post(API + "/api-users/{user_id}/keys")
    def api_key_create(req: Request, user_id: UUID, data: NewKey):
        return admin.create_api_key(req.app.state.dsn, data.revision, user_id, data.label)

    @app.delete(API + "/api-keys/{key_id}")
    def api_key_revoke(req: Request, key_id: UUID, revision: Annotated[int, Query(ge=0)]):
        admin.revoke_api_key(req.app.state.dsn, revision, key_id)
        return {}

    @app.get(API + "/resolvers")
    def resolver_list(req: Request):
        return admin.resolvers(req.app.state.dsn)

    @app.post(API + "/resolvers")
    def resolver_add(req: Request, data: NewResolver):
        admin.save_resolver(req.app.state.dsn, data.revision, data.id, data.label, data.addresses, data.enabled,
                            data.position, create=True)
        return {}

    @app.put(API + "/resolvers/{resolver}")
    def resolver_edit(req: Request, resolver: str, data: Resolver):
        admin.save_resolver(req.app.state.dsn, data.revision, resolver, data.label, data.addresses, data.enabled,
                            data.position, create=False)
        return {}

    @app.delete(API + "/resolvers/{resolver}")
    def resolver_delete(req: Request, resolver: str, revision: Annotated[int, Query(ge=0)]):
        admin.delete_resolver(req.app.state.dsn, revision, resolver)
        return {}

    @app.get(API + "/policy")
    def policy():
        return policy_editor.overview()

    @app.post(API + "/policy/preview")
    def policy_preview(req: Request, data: PolicyDraft):
        state = read_policy_state(policy_config_path())
        policy_editor.check_revision(state, data.revision)
        doc, config, payload = policy_editor.validate(data.document, state)
        changes = policy_editor.diff(state.document, doc)
        return {"changes": changes, "impact": admin.policy_impact(req.app.state.dsn, changes["removed"]),
                "budgets": policy_editor.budgets(doc, config),
                "unchanged": hashlib.sha256(payload).hexdigest() == state.revision}

    @app.put(API + "/policy")
    def policy_save(req: Request, data: PolicySave):
        if not policy_editor.editing_enabled():
            return error(403, "Policy editing is disabled for this admin service")
        if throttled():
            return error(429, "Too many password attempts; try again in one minute")
        if not verified(req, data.password):
            return error(403, "Password confirmation failed")
        state = read_policy_state(policy_config_path())
        policy_editor.check_revision(state, data.revision)
        doc, _, payload = policy_editor.validate(data.document, state)
        assert state.path is not None
        return policy_editor.save(state.path, data.revision, payload,
                                  policy_editor.summary(policy_editor.diff(state.document, doc)))

    @app.get(API + "/policy/history/{version}")
    def policy_version(version: str):
        path = policy_config_path()
        if path is None:
            raise admin.NotFound("No policy file is configured for the admin service")
        return policy_editor.load_version(path, version)

    if directory := os.getenv("GDO_ADMIN_STATIC_DIR"):
        app.mount("/", StaticFiles(directory=directory, html=True), name="ui")
    return app


app = create_app()
