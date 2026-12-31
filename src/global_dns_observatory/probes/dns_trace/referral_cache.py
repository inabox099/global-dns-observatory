"""Process-wide cache of root and TLD referrals, so repeated walks need not re-ask the same parents.

Only referrals are cached, never answers. A cached hop sends no query and records no evidence; the
walk continues at the cached servers and falls back to a live walk if none of them answers.
"""

import math
import threading
import time
from dataclasses import dataclass

import dns.name

DEFAULT_SECONDS = 3600
NEVER = -1
MAX_ENTRIES = 100_000


@dataclass(frozen=True)
class Referral:
    cut: str
    hosts: tuple[str, ...]
    endpoints: tuple[str, ...]
    expires: float


class ReferralCache:
    def __init__(self, seconds: float = DEFAULT_SECONDS, clock=time.monotonic) -> None:
        if seconds == 0 or seconds < NEVER:
            raise ValueError("Cache lifetime must be -1 (never expires) or positive")
        self.seconds = seconds
        self.clock = clock
        self.lock = threading.Lock()
        # Parent zone -> cut -> referral its servers returned.
        self.entries: dict[str, dict[str, Referral]] = {}
        self.size = 0
        self.root_until = 0.0

    def get(self, parent: str, name: str) -> Referral | None:
        """The deepest unexpired referral from `parent` at or above `name`.

        Reads take no lock: single dict lookups are atomic, writers hold the lock, and expired entries are
        skipped here and removed by `put`/`_prune`.
        """
        cuts = self.entries.get(parent)
        if not cuts:
            return None
        now = self.clock()
        for cut in _ancestors(name):
            if cut == parent:
                break
            entry = cuts.get(cut)
            if entry is not None and entry.expires > now:
                return entry
        return None

    def lifetime(self, ttl: int) -> float:
        """Seconds an entry stays: the record TTL capped by the setting, or forever when it is -1."""
        return math.inf if self.seconds == NEVER else min(ttl, self.seconds)

    def put(self, parent: str, cut: str, hosts: list[str], endpoints: list[str], ttl: int) -> None:
        seconds = self.lifetime(ttl)
        if seconds <= 0 or not endpoints:
            return
        entry = Referral(cut, tuple(hosts), tuple(dict.fromkeys(endpoints)), self.clock() + seconds)
        current = self.entries.get(parent, {}).get(cut)
        # Concurrent walks re-learn the same referral; keep the stored one while it is still fresh.
        if (current is not None and current.hosts == entry.hosts and current.endpoints == entry.endpoints
                and current.expires - self.clock() >= seconds / 2):
            return
        with self.lock:
            if self.size >= MAX_ENTRIES:
                self._prune()
            cuts = self.entries.setdefault(parent, {})
            if cut not in cuts:
                self.size += 1
            cuts[cut] = entry

    def drop(self, parent: str, cut: str) -> None:
        if cut not in self.entries.get(parent, {}):
            return
        with self.lock:
            if self.entries.get(parent, {}).pop(cut, None) is not None:
                self.size -= 1

    def root_verified(self) -> bool:
        with self.lock:
            return self.root_until > self.clock()

    def verify_root(self, ttl: int) -> None:
        seconds = self.lifetime(ttl)
        if seconds > 0:
            with self.lock:
                self.root_until = self.clock() + seconds

    def _prune(self) -> None:
        now = self.clock()
        for parent, cuts in list(self.entries.items()):
            for cut in [c for c, e in cuts.items() if e.expires <= now]:
                del cuts[cut]
            if not cuts:
                del self.entries[parent]
        self.size = sum(len(c) for c in self.entries.values())
        if self.size >= MAX_ENTRIES:
            self.entries.clear()
            self.size = 0


def _ancestors(name: str) -> list[str]:
    """`name` and its ancestors, deepest first, as canonical text (the root excluded)."""
    if "\\" in name:
        labels = dns.name.from_text(name).labels
        return [dns.name.Name(labels[i:]).to_text() for i in range(len(labels) - 1)]
    labels = name.rstrip(".").split(".")
    return [".".join(labels[i:]) + "." for i in range(len(labels))] if labels != [""] else []


_shared: ReferralCache | None = None
_shared_lock = threading.Lock()


def configure(seconds: int | None) -> ReferralCache | None:
    """This process's cache for the operator setting: -1 never expires, 0 or None disables it.

    Changing the setting starts an empty cache, so a shorter lifetime applies to every entry at once.
    """
    global _shared
    with _shared_lock:
        if not seconds:
            _shared = None
        elif _shared is None or _shared.seconds != seconds:
            _shared = ReferralCache(seconds)
        return _shared


def shared_cache() -> ReferralCache | None:
    """The cache last chosen by `configure`."""
    return _shared
