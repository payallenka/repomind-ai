"""In-memory rate limiting and client identification.

Limits live in this process, which matches the single-process deployment (see
"Known gaps" in the README); several replicas would need a shared store.
"""

from __future__ import annotations

import ipaddress
import threading
import time
from collections import deque

from fastapi import Request


class SlidingWindow:
    """Allows `limit` events per key within `window_s` seconds."""

    def __init__(self, limit: int, window_s: int, max_keys: int = 10_000):
        self.limit, self.window_s, self.max_keys = limit, window_s, max_keys
        self._events: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def _recent(self, key: str, now: float) -> deque[float]:
        events = self._events.get(key, deque())
        while events and events[0] <= now - self.window_s:
            events.popleft()
        return events

    def exceeded(self, key: str) -> bool:
        with self._lock:
            return len(self._recent(key, time.monotonic())) >= self.limit

    def record(self, key: str) -> None:
        with self._lock:
            now = time.monotonic()
            events = self._recent(key, now)
            events.append(now)
            self._events.pop(key, None)
            self._events[key] = events  # re-inserted last, so the first key is the least recently used
            if len(self._events) > self.max_keys:
                del self._events[next(iter(self._events))]

    def clear(self, key: str) -> None:
        with self._lock:
            self._events.pop(key, None)


def client_network(request: Request, proxy_hops: int) -> str | None:
    """The caller's address for rate limiting, or None when callers cannot be told apart.

    Behind a reverse proxy every request arrives from the proxy's address, so
    limiting on it would lock out all users together. `proxy_hops` is how many
    trusted proxies add to X-Forwarded-For; entries further left are supplied by
    the caller and can be forged. With no proxy configured, a private peer address
    is taken to be an undeclared proxy.
    """
    if proxy_hops > 0:
        chain = [part.strip() for part in ",".join(request.headers.getlist("x-forwarded-for")).split(",")]
        candidate = chain[-proxy_hops] if len(chain) >= proxy_hops else ""
    else:
        candidate = request.client.host if request.client else ""
    try:
        ip = ipaddress.ip_address(candidate)
    except ValueError:
        return None
    if proxy_hops <= 0 and not ip.is_global:
        return None
    # One IPv6 customer usually controls a whole /64.
    return str(ipaddress.ip_network((ip, 64), strict=False)) if ip.version == 6 else str(ip)
