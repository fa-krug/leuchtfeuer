"""Small in-process sliding-window rate limiter (per web process).

It throttles bursts per key (a CI token's uploads); limits are per process.
"""

from __future__ import annotations

import threading
import time
from collections import defaultdict, deque


class RateLimiter:
    def __init__(self, limit: int, window_seconds: float):
        self.limit = limit
        self.window = window_seconds
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        with self._lock:
            q = self._hits[key]
            while q and now - q[0] > self.window:
                q.popleft()
            if len(q) >= self.limit:
                return False
            q.append(now)
            if len(self._hits) > 10000:  # bound memory
                for k in list(self._hits)[:1000]:
                    if not self._hits[k]:
                        del self._hits[k]
            return True

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


ci_limiter = RateLimiter(limit=120, window_seconds=60)
#: Login attempts (web form, JSON, CLI token) per client address.
login_limiter = RateLimiter(limit=10, window_seconds=60)
#: Browser-approved CLI logins per client address: starting a device login and exchanging a code.
cli_login_limiter = RateLimiter(limit=20, window_seconds=60)
#: Device-code polls per client address (a client polls every 5 seconds).
device_poll_limiter = RateLimiter(limit=60, window_seconds=60)
