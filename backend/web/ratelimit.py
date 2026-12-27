"""Simple in-memory rate limiter (sliding window, per key such as an IP address).

Limits are kept per server process. If the app runs with several workers, each worker
keeps its own count, so the real limit is workers x limit. Use a host-level limit
(or Redis, if the project ever needs it) for a hard guarantee.
"""
import threading
import time
from collections import deque

MAX_TRACKED_KEYS = 10_000


class RateLimiter:
    def __init__(self, limit: int, window_seconds: int):
        self.limit = limit
        self.window = window_seconds
        self._hits: dict[str, deque] = {}
        self._lock = threading.Lock()

    def hit(self, key: str) -> bool:
        """Record one request. Returns False if the key is over its limit."""
        now = time.monotonic()
        with self._lock:
            if len(self._hits) > MAX_TRACKED_KEYS:
                self._prune(now)
            q = self._hits.setdefault(key, deque())
            while q and now - q[0] > self.window:
                q.popleft()
            if len(q) >= self.limit:
                return False
            q.append(now)
            return True

    def _prune(self, now: float) -> None:
        for key in list(self._hits):
            q = self._hits[key]
            while q and now - q[0] > self.window:
                q.popleft()
            if not q:
                del self._hits[key]
