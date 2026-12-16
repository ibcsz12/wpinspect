"""Per-host pacing: fixed interval plus jitter, with a penalty window (ban guard)."""

from __future__ import annotations

import asyncio
import random
import time
from collections import defaultdict


class RateLimiter:
    def __init__(self, min_interval_s: float, jitter_s: float = 0.0) -> None:
        self.min_interval_s = max(0.0, min_interval_s)
        self.jitter_s = max(0.0, jitter_s)
        self._locks: dict[str, asyncio.Lock] = defaultdict(asyncio.Lock)
        self._next_time: dict[str, float] = {}
        self._last_penalty: dict[str, float] = {}
        self._sleep = asyncio.sleep
        self.total_sleep_s = 0.0

    def _delay(self) -> float:
        return self.min_interval_s + (random.uniform(0.0, self.jitter_s) if self.jitter_s else 0.0)

    async def acquire(self, host: str) -> float:
        """Wait for the host's next pacing slot; returns the seconds slept."""
        if self.min_interval_s <= 0 and self.jitter_s <= 0 and host not in self._next_time:
            return 0.0
        lock = self._locks[host]
        async with lock:
            now = time.monotonic()
            wait = self._next_time.get(host, 0.0) - now
            if wait > 0:
                self.total_sleep_s += wait
                await self._sleep(wait)
            self._next_time[host] = time.monotonic() + self._delay()
            return wait if wait > 0 else 0.0

    def penalize(self, host: str, seconds: float = 60.0, cooldown_s: float = 300.0) -> bool:
        """Push the next slot for a host forward. Returns True if the penalty was applied."""
        now = time.monotonic()
        if now - self._last_penalty.get(host, -1e9) < cooldown_s:
            return False
        self._last_penalty[host] = now
        self._next_time[host] = max(self._next_time.get(host, 0.0), now + seconds)
        return True
