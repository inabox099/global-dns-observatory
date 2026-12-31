"""Local explorer accounts, sessions, organizations, memberships and invitations."""
import hashlib
import os
import re
import secrets
import threading
import time
from collections import defaultdict, deque
from typing import Annotated, Literal
from uuid import UUID

import psycopg
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field

from apps.admin_api.password import hash_password, matches, parse_hash

from . import store

COOKIE = "gdo_explorer_session"
SESSION_SECONDS = 14 * 24 * 3600
ORG_LIMIT = int(os.environ.get("GDO_EXPLORER_ORG_LIMIT", "20"))
EMAIL = re.compile(r"[^@\s]{1,64}@[^@\s]+\.[^@\s]+")
# Unknown accounts still pay the hashing cost, so response time does not reveal registered emails.
DUMMY = parse_hash(hash_password(secrets.token_urlsafe(16)))


class Limiter:
    def __init__(self, limit: int, window: float):
        self.limit, self.window = limit, window
        self.hits: dict[str, deque] = defaultdict(deque)
        self.lock = threading.Lock()

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        with self.lock:
            hits = self.hits[key]
            while hits and hits[0] <= now - self.window:
                hits.popleft()
            if len(hits) >= self.limit:
                return False
            hits.append(now)
            if len(self.hits) > 10_000:
                for stale in [k for k, v in self.hits.items() if not v or v[-1] <= now - self.window]:
                    del self.hits[stale]
            return True


login_limit = Limiter(10, 60)
account_limit = Limiter(20, 900)
register_limit = Limiter(5, 3600)


def csrf(request: Request) -> None:
    """Cookie-authenticated writes need a custom header, which a cross-site form or image cannot send."""
    if request.method in ("GET", "HEAD", "OPTIONS"):
        return
    if request.headers.get("x-gdo-csrf") != "1":
        raise HTTPException(403, "Missing X-GDO-CSRF header")
    origin = request.headers.get("origin")
    if origin and origin.split("://", 1)[-1] != request.headers.get("host"):
        raise HTTPException(403, "Cross-origin request rejected")


def digest(token: str) -> bytes:
    return hashlib.sha256(token.encode()).digest()


def peer(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def api_key(request: Request) -> str | None:
    """An admin-issued API key from `Authorization: Bearer <key>` or `X-API-Key`."""
    auth = request.headers.get("authorization", "")
    if auth[:7].lower() == "bearer ":
        return auth[7:].strip()
    return request.headers.get("x-api-key")


def current_user(request: Request) -> dict | None:
    key = api_key(request)
    if key is not None:
        if not key or len(key) > 128:
            return None
        with store.connection() as conn:
            return conn.execute(
                "SELECT u.id,u.email FROM gdo_explorer.api_key_owner k JOIN gdo_explorer.app_user u ON u.id=k.user_id "
                "WHERE k.key_hash=%s", (digest(key),)).fetchone()
    token = request.cookies.get(COOKIE)
    if not token or len(token) > 128:
        return None
    with store.connection() as conn:
        return conn.execute(
            "SELECT u.id,u.email FROM gdo_explorer.user_session s JOIN gdo_explorer.app_user u ON u.id=s.user_id "
            "WHERE s.token_hash=%s AND s.expires_at>now()", (digest(token),)).fetchone()


def require_user(request: Request) -> dict:
    user = current_user(request)
    if not user:
        raise HTTPException(401, "Please sign in")
    return user


User = Annotated[dict, Depends(require_user)]


def membership(conn, org_id: UUID, user: dict, owner: bool = False) -> str:
    row = conn.execute("SELECT role FROM gdo_explorer.membership WHERE org_id=%s AND user_id=%s",
                       (org_id, user["id"])).fetchone()
    # Organizations the user does not belong to are indistinguishable from missing ones.
    if not row:
        raise HTTPException(404, "Organization not found")
    if owner and row["role"] != "owner":
        raise HTTPException(403, "Only organization owners can do this")
    return row["role"]


class Body(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Credentials(Body):
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1, max_length=256)


class PasswordChange(Body):
    current_password: str = Field(min_length=1, max_length=256)
    new_password: str = Field(min_length=12, max_length=256)


class OrgName(Body):
    name: str = Field(min_length=1, max_length=100)


class RoleChange(Body):
    role: Literal["owner", "member"]


class NewInvitation(Body):
    role: Literal["owner", "member"] = "member"
    days: int = Field(default=7, ge=1, le=30)


class InvitationToken(Body):
    token: str = Field(min_length=16, max_length=128)


def normalized_email(value: str) -> str:
    email = value.strip().lower()
    if not EMAIL.fullmatch(email):
        raise HTTPException(422, "Enter a valid email address")
    return email


def start_session(conn, user_id: UUID, request: Request, response: Response) -> None:
    token = secrets.token_urlsafe(32)
    conn.execute("DELETE FROM gdo_explorer.user_session WHERE expires_at<now()")
    conn.execute("INSERT INTO gdo_explorer.user_session(token_hash,user_id,expires_at) "
                 "VALUES (%s,%s,now()+make_interval(secs => %s))", (digest(token), user_id, SESSION_SECONDS))
    secure = os.environ.get("GDO_EXPLORER_COOKIE_SECURE", "").lower()
    response.set_cookie(COOKIE, token, max_age=SESSION_SECONDS, path="/api/", httponly=True, samesite="strict",
                        secure=secure in ("1", "true", "yes") or (secure == "" and request.url.scheme == "https"))


def profile(user: dict | None) -> dict:
    if not user:
        return {"user": None, "organizations": []}
    with store.connection() as conn:
        orgs = conn.execute(
            "SELECT o.id,o.name,m.role,(SELECT count(*) FROM gdo_explorer.managed_zone z WHERE z.org_id=o.id) "
            "AS zone_count FROM gdo_explorer.membership m JOIN gdo_explorer.organization o ON o.id=m.org_id "
            "WHERE m.user_id=%s ORDER BY lower(o.name),o.id", (user["id"],)).fetchall()
    return {"user": {"id": user["id"], "email": user["email"]}, "organizations": orgs}


router = APIRouter(prefix="/api/v1", dependencies=[Depends(csrf)], tags=["accounts"])


@router.get("/auth/me")
def me(request: Request):
    return profile(current_user(request))


@router.post("/auth/register", status_code=201)
def register(body: Credentials, request: Request, response: Response):
    if not register_limit.allow(peer(request)):
        raise HTTPException(429, "Too many registrations from this address; try again later")
    email = normalized_email(body.email)
    try:
        encoded = hash_password(body.password)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    try:
        with store.connection() as conn:
            user = conn.execute("INSERT INTO gdo_explorer.app_user(email,password_hash,last_login_at) "
                                "VALUES (%s,%s,now()) RETURNING id,email", (email, encoded)).fetchone()
            assert user
            start_session(conn, user["id"], request, response)
    except psycopg.errors.UniqueViolation as exc:
        raise HTTPException(409, "An account with this email already exists") from exc
    return profile(user)


@router.post("/auth/login")
def login(body: Credentials, request: Request, response: Response):
    email = body.email.strip().lower()
    if not login_limit.allow(peer(request)) or not account_limit.allow(email):
        raise HTTPException(429, "Too many sign-in attempts; try again later")
    with store.connection() as conn:
        user = conn.execute("SELECT id,email,password_hash FROM gdo_explorer.app_user WHERE email=%s",
                            (email,)).fetchone()
        verifier = parse_hash(user["password_hash"]) if user else DUMMY
        if not matches(body.password, verifier) or not user:
            raise HTTPException(401, "Invalid email or password")
        conn.execute("UPDATE gdo_explorer.app_user SET last_login_at=now() WHERE id=%s", (user["id"],))
        start_session(conn, user["id"], request, response)
    return profile(user)


@router.post("/auth/logout", status_code=204)
def logout(request: Request, response: Response):
    token = request.cookies.get(COOKIE)
    if token and len(token) <= 128:
        with store.connection() as conn:
            conn.execute("DELETE FROM gdo_explorer.user_session WHERE token_hash=%s", (digest(token),))
    response.delete_cookie(COOKIE, path="/api/")


@router.post("/auth/password", status_code=204)
def change_password(body: PasswordChange, user: User, request: Request):
    if not account_limit.allow(user["email"]):
        raise HTTPException(429, "Too many attempts; try again later")
    with store.connection() as conn:
        row = conn.execute("SELECT password_hash FROM gdo_explorer.app_user WHERE id=%s", (user["id"],)).fetchone()
        if not row or not matches(body.current_password, parse_hash(row["password_hash"])):
            raise HTTPException(403, "Current password is incorrect")
        conn.execute("UPDATE gdo_explorer.app_user SET password_hash=%s WHERE id=%s",
                     (hash_password(body.new_password), user["id"]))
        # Other devices must sign in again with the new password.
        token = request.cookies.get(COOKIE, "")
        conn.execute("DELETE FROM gdo_explorer.user_session WHERE user_id=%s AND token_hash<>%s",
                     (user["id"], digest(token)))


@router.post("/orgs", status_code=201)
def create_org(body: OrgName, user: User):
    with store.connection() as conn:
        count = conn.execute("SELECT count(*) AS n FROM gdo_explorer.membership WHERE user_id=%s",
                             (user["id"],)).fetchone()
        if count and count["n"] >= ORG_LIMIT:
            raise HTTPException(409, f"You can belong to at most {ORG_LIMIT} organizations")
        org = conn.execute("INSERT INTO gdo_explorer.organization(name,created_by) VALUES (%s,%s) "
                           "RETURNING id,name", (body.name.strip(), user["id"])).fetchone()
        assert org
        conn.execute("INSERT INTO gdo_explorer.membership(org_id,user_id,role) VALUES (%s,%s,'owner')",
                     (org["id"], user["id"]))
    return dict(org, role="owner", zone_count=0)


@router.get("/orgs/{org_id}")
def read_org(org_id: UUID, user: User):
    with store.connection() as conn:
        role = membership(conn, org_id, user)
        org = conn.execute("SELECT id,name,created_at FROM gdo_explorer.organization WHERE id=%s",
                           (org_id,)).fetchone()
        members = conn.execute(
            "SELECT u.id AS user_id,u.email,m.role,m.created_at AS joined_at FROM gdo_explorer.membership m "
            "JOIN gdo_explorer.app_user u ON u.id=m.user_id WHERE m.org_id=%s ORDER BY m.role='owner' DESC,u.email",
            (org_id,)).fetchall()
        invitations = conn.execute(
            "SELECT i.id,i.role,i.created_at,i.expires_at,i.used_at,u.email AS used_by FROM gdo_explorer.invitation i "
            "LEFT JOIN gdo_explorer.app_user u ON u.id=i.used_by WHERE i.org_id=%s "
            "AND (i.used_at IS NOT NULL OR i.expires_at>now()) ORDER BY i.created_at DESC LIMIT 100",
            (org_id,)).fetchall() if role == "owner" else []
    return dict(org or {}, role=role, members=members, invitations=invitations)


@router.patch("/orgs/{org_id}")
def rename_org(org_id: UUID, body: OrgName, user: User):
    with store.connection() as conn:
        membership(conn, org_id, user, owner=True)
        conn.execute("UPDATE gdo_explorer.organization SET name=%s WHERE id=%s", (body.name.strip(), org_id))
    return read_org(org_id, user)


@router.delete("/orgs/{org_id}", status_code=204)
def delete_org(org_id: UUID, user: User):
    with store.connection() as conn:
        membership(conn, org_id, user, owner=True)
        conn.execute("DELETE FROM gdo_explorer.organization WHERE id=%s", (org_id,))


def keep_an_owner(conn, org_id: UUID) -> None:
    owners = conn.execute("SELECT count(*) AS n FROM gdo_explorer.membership WHERE org_id=%s AND role='owner'",
                          (org_id,)).fetchone()
    if not owners or owners["n"] < 1:
        raise HTTPException(409, "An organization needs at least one owner")


@router.patch("/orgs/{org_id}/members/{user_id}")
def change_role(org_id: UUID, user_id: UUID, body: RoleChange, user: User):
    with store.connection() as conn:
        membership(conn, org_id, user, owner=True)
        conn.execute("SELECT pg_advisory_xact_lock(830016, hashtext(%s))", (str(org_id),))
        if not conn.execute("UPDATE gdo_explorer.membership SET role=%s WHERE org_id=%s AND user_id=%s "
                            "RETURNING user_id", (body.role, org_id, user_id)).fetchone():
            raise HTTPException(404, "Member not found")
        keep_an_owner(conn, org_id)
    return read_org(org_id, user)


@router.delete("/orgs/{org_id}/members/{user_id}", status_code=204)
def remove_member(org_id: UUID, user_id: UUID, user: User):
    with store.connection() as conn:
        membership(conn, org_id, user, owner=user_id != user["id"])
        conn.execute("SELECT pg_advisory_xact_lock(830016, hashtext(%s))", (str(org_id),))
        if not conn.execute("DELETE FROM gdo_explorer.membership WHERE org_id=%s AND user_id=%s RETURNING user_id",
                            (org_id, user_id)).fetchone():
            raise HTTPException(404, "Member not found")
        keep_an_owner(conn, org_id)


@router.post("/orgs/{org_id}/invitations", status_code=201)
def invite(org_id: UUID, body: NewInvitation, user: User):
    token = secrets.token_urlsafe(24)
    with store.connection() as conn:
        membership(conn, org_id, user, owner=True)
        row = conn.execute(
            "INSERT INTO gdo_explorer.invitation(token_hash,org_id,role,created_by,expires_at) "
            "VALUES (%s,%s,%s,%s,now()+make_interval(days => %s)) RETURNING id,role,created_at,expires_at",
            (digest(token), org_id, body.role, user["id"], body.days)).fetchone()
    # The token is shown once; only its hash is stored.
    return dict(row or {}, token=token)


@router.delete("/orgs/{org_id}/invitations/{invitation_id}", status_code=204)
def revoke_invitation(org_id: UUID, invitation_id: UUID, user: User):
    with store.connection() as conn:
        membership(conn, org_id, user, owner=True)
        conn.execute("DELETE FROM gdo_explorer.invitation WHERE id=%s AND org_id=%s AND used_at IS NULL",
                     (invitation_id, org_id))


def pending_invitation(conn, token: str, lock: bool = False):
    return conn.execute(
        "SELECT i.id,i.org_id,i.role,i.expires_at,o.name AS organization FROM gdo_explorer.invitation i "
        "JOIN gdo_explorer.organization o ON o.id=i.org_id WHERE i.token_hash=%s AND i.used_at IS NULL "
        "AND i.expires_at>now()" + (" FOR UPDATE OF i" if lock else ""), (digest(token),)).fetchone()


@router.post("/invitations/preview")
def preview_invitation(body: InvitationToken, request: Request):
    if not login_limit.allow(peer(request)):
        raise HTTPException(429, "Too many attempts; try again later")
    with store.connection() as conn:
        row = pending_invitation(conn, body.token)
    if not row:
        raise HTTPException(404, "This invitation is invalid, used or expired")
    return {"organization": row["organization"], "role": row["role"], "expires_at": row["expires_at"]}


@router.post("/invitations/accept")
def accept_invitation(body: InvitationToken, user: User):
    with store.connection() as conn:
        row = pending_invitation(conn, body.token, lock=True)
        if not row:
            raise HTTPException(404, "This invitation is invalid, used or expired")
        conn.execute("INSERT INTO gdo_explorer.membership(org_id,user_id,role) VALUES (%s,%s,%s) "
                     "ON CONFLICT (org_id,user_id) DO UPDATE SET role=CASE WHEN excluded.role='owner' "
                     "THEN 'owner' ELSE gdo_explorer.membership.role END", (row["org_id"], user["id"], row["role"]))
        conn.execute("UPDATE gdo_explorer.invitation SET used_at=now(),used_by=%s WHERE id=%s",
                     (user["id"], row["id"]))
    return {"org_id": row["org_id"], "organization": row["organization"]}


def reset_password(email: str) -> None:
    """Operator recovery: set a new password and revoke all sessions of one account."""
    import getpass
    password = getpass.getpass("New password: ")
    if len(password) < 12:
        raise SystemExit("Passwords need at least 12 characters")
    if password != getpass.getpass("Confirm password: "):
        raise SystemExit("Passwords do not match")
    with store.connection() as conn:
        row = conn.execute("UPDATE gdo_explorer.app_user SET password_hash=%s WHERE email=%s RETURNING id",
                           (hash_password(password), email.strip().lower())).fetchone()
        if not row:
            raise SystemExit("No such account")
        conn.execute("DELETE FROM gdo_explorer.user_session WHERE user_id=%s", (row["id"],))
    print("Password changed; existing sessions were revoked.")


if __name__ == "__main__":
    import sys
    if len(sys.argv) != 3 or sys.argv[1] != "reset-password":
        raise SystemExit("usage: python -m apps.explorer_api.accounts reset-password EMAIL")
    reset_password(sys.argv[2])
