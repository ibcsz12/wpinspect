"""Retry helpers: exponential backoff with jitter and Retry-After parsing."""

from __future__ import annotations

import random
import time
from email.utils import parsedate_to_datetime


def compute_backoff(attempt: int, base: float = 0.5, cap: float = 30.0, rng: random.Random | None = None) -> float:
    r = rng or random
    return min(cap, base * (2 ** max(0, attempt))) + r.uniform(0.0, base)


def parse_retry_after(value: str | None, now: float | None = None) -> float | None:
    """Return seconds to wait from a Retry-After header (delta-seconds or HTTP-date)."""
    if not value:
        return None
    value = value.strip()
    try:
        seconds = float(value)
        return max(0.0, seconds)
    except ValueError:
        pass
    try:
        dt = parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None
    if dt is None:
        return None
    now = time.time() if now is None else now
    return max(0.0, dt.timestamp() - now)
