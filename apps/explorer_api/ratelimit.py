"""Explorer API request limits (requests per minute), set by the operator in the admin console.

Unauthenticated callers are limited per client IP. Signed-in users (session cookie or API key) are
limited per user, and optionally by a pool shared by every member of their group. 0 is unlimited.
"""
import logging
import math
import threading
import time
from collections.abc import Callable
from typing import Any

import psycopg
from fastapi import Request
from fastapi.responses import JSONResponse

from .accounts import COOKIE, api_key, digest, peer
from .store import connection

log = logging.getLogger(__name__)

CACHE_SECONDS = 30.0
_MAX_ENTRIES = 100_000


class Buckets:
    """Token buckets holding up to one minute of requests, refilled continuously."""

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self.clock = clock
        self._lock = threading.Lock()
        self._state: dict[str, tuple[float, float]] = {}

    def take(self, limits: list[tuple[str, int]]) -> float:
        """Take one request from every limited bucket, or from none. Returns seconds to wait; 0 means admitted."""
        now = self.clock()
        with self._lock:
            refreshed, wait = [], 0.0
            for key, rpm in limits:
                if rpm <= 0:
                    continue
                tokens, stamp = self._state.get(key, (float(rpm), now))
                tokens = min(float(rpm), tokens + (now - stamp) * rpm / 60)
                refreshed.append((key, tokens))
                if tokens < 1:
                    wait = max(wait, (1 - tokens) * 60 / rpm)
            for key, tokens in refreshed:
                self._state[key] = (tokens if wait else tokens - 1, now)
            if len(self._state) > _MAX_ENTRIES:
                for key in [k for k, (_, at) in self._state.items() if at < now - 60]:
                    del self._state[key]
            return wait


class Cache:
    def __init__(self, seconds: float = CACHE_SECONDS) -> None:
        self.seconds = seconds
        self._lock = threading.Lock()
        self._items: dict[Any, tuple[Any, float]] = {}

    def get(self, key: Any, load: Callable[[], Any]) -> Any:
        now = time.monotonic()
        with self._lock:
            hit = self._items.get(key)
            if hit and hit[1] > now:
                return hit[0]
        value = load()
        with self._lock:
            if len(self._items) > _MAX_ENTRIES:
                self._items.clear()
            self._items[key] = (value, now + self.seconds)
        return value


buckets = Buckets()
cache = Cache()


def _one(query: str, params: tuple) -> dict | None:
    with connection() as conn:
        return conn.execute(query, params).fetchone()


def _lenient(query: str, params: tuple) -> dict | None:
    """Settings and sessions fail open: without the database the caller is unlimited or anonymous."""
    try:
        return _one(query, params)
    except Exception:
        log.warning("Rate limit lookup failed; treating as unlimited", exc_info=True)
        return None


def anonymous_rpm() -> int:
    row = cache.get("anonymous", lambda: _lenient("SELECT api_anonymous_rpm FROM gdo_explorer.api_limits", ()))
    return row["api_anonymous_rpm"] if row else 0


def identity(request: Request) -> dict | None:
    """The signed-in caller's limits, None if unauthenticated. Raises PermissionError for an unknown API key."""
    key = api_key(request)
    if key is not None:
        hashed = digest(key[:128])
        owner = cache.get(("key", hashed), lambda: _one(
            "SELECT user_id FROM gdo_explorer.api_key_owner WHERE key_hash=%s", (hashed,)))
        if not owner:
            raise PermissionError
        user_id = owner["user_id"]
    else:
        token = request.cookies.get(COOKIE)
        if not token or len(token) > 128:
            return None
        hashed = digest(token)
        session = cache.get(("session", hashed), lambda: _lenient(
            "SELECT user_id FROM gdo_explorer.user_session WHERE token_hash=%s AND expires_at>now()", (hashed,)))
        if not session:
            return None
        user_id = session["user_id"]
    return cache.get(("user", user_id), lambda: _lenient(
        "SELECT user_id,group_id,user_rpm,group_rpm FROM gdo_explorer.api_identity WHERE user_id=%s", (user_id,)))


def check(request: Request) -> JSONResponse | None:
    """None admits the request; otherwise the response to send instead."""
    try:
        caller = identity(request)
        if caller:
            limits = [(f"user:{caller['user_id']}", caller["user_rpm"])]
            if caller["group_id"]:
                limits.append((f"group:{caller['group_id']}", caller["group_rpm"]))
        else:
            limits = [(f"ip:{peer(request)}", anonymous_rpm())]
    except PermissionError:
        return JSONResponse({"detail": "Invalid or revoked API key"}, status_code=401)
    except (psycopg.Error, KeyError):
        return JSONResponse({"detail": "Rate limits unavailable; try again shortly"}, status_code=503,
                            headers={"Retry-After": "5"})
    wait = buckets.take(limits)
    if not wait:
        return None
    return JSONResponse({"detail": "Rate limit exceeded; try again later"}, status_code=429,
                        headers={"Retry-After": str(max(1, math.ceil(wait)))})
