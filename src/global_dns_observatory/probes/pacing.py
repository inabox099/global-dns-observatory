"""Operator-set DNS query pacing, one pacer per worker category (core, discovery, lookup).

A pacer spaces sends evenly: at most `total_qps` queries per second overall and `server_qps` per
nameserver IP. 0 means unlimited. Callers block in `wait` until their send slot arrives.
"""
import threading
import time

_STALE_SECONDS = 60.0
_MAX_SERVERS = 50_000


class Pacer:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.total_qps = 0.0
        self.server_qps = 0.0
        self._next_total = 0.0
        self._next_server: dict[str, float] = {}

    def configure(self, total_qps: float, server_qps: float) -> None:
        with self._lock:
            self.total_qps, self.server_qps = max(0.0, total_qps), max(0.0, server_qps)
            if not self.server_qps:
                self._next_server.clear()

    def reserve(self, endpoint: str) -> float:
        """Claim the next send slot for `endpoint`; returns seconds to wait before sending."""
        with self._lock:
            total, server = self.total_qps, self.server_qps
            if not total and not server:
                return 0.0
            now = time.monotonic()
            slot = max(now, self._next_total if total else now, self._next_server.get(endpoint, now) if server else now)
            if total:
                self._next_total = slot + 1 / total
            if server:
                self._next_server[endpoint] = slot + 1 / server
                if len(self._next_server) > _MAX_SERVERS:
                    for ip in [ip for ip, at in self._next_server.items() if at < now - _STALE_SECONDS]:
                        del self._next_server[ip]
            return slot - now

    def wait(self, endpoint: str) -> None:
        delay = self.reserve(endpoint)
        if delay > 0:
            time.sleep(delay)


_pacers: dict[str, Pacer] = {}
_pacers_lock = threading.Lock()


def pacer(category: str) -> Pacer:
    with _pacers_lock:
        return _pacers.setdefault(category, Pacer())
