"""Async token-bucket rate limiter combined with a concurrency cap."""
from __future__ import annotations

import asyncio
import time
from contextlib import asynccontextmanager


class RateLimiter:
    def __init__(self, rate: float, concurrency: int, burst: float | None = None):
        self.rate = rate
        self.capacity = burst or max(1.0, min(rate, 50.0))
        self._tokens = self.capacity
        self._last = time.monotonic()
        self._lock = asyncio.Lock()
        self._sem = asyncio.Semaphore(concurrency)

    async def _acquire_token(self) -> None:
        async with self._lock:
            while True:
                now = time.monotonic()
                self._tokens = min(self.capacity, self._tokens + (now - self._last) * self.rate)
                self._last = now
                if self._tokens >= 1:
                    self._tokens -= 1
                    return
                await asyncio.sleep((1 - self._tokens) / self.rate)

    @asynccontextmanager
    async def slot(self):
        """Use as: `async with limiter.slot(): ...` - one rate token + one concurrency slot."""
        async with self._sem:
            await self._acquire_token()
            yield
