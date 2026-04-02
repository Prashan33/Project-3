from __future__ import annotations

from collections import defaultdict, deque
from time import monotonic


class AuthRateLimiter:
    def __init__(self, requests_per_second: int = 10, window_seconds: float = 1.0) -> None:
        self._limit = requests_per_second
        self._window = window_seconds
        self._requests: dict[str, deque[float]] = defaultdict(deque)

    def allow(self, key: str) -> bool:
        now = monotonic()
        window_start = now - self._window
        entries = self._requests[key]

        while entries and entries[0] <= window_start:
            entries.popleft()

        if len(entries) >= self._limit:
            return False

        entries.append(now)
        return True
