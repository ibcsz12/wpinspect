"""HTTP response cache on top of the shared SQLite database."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass

from ..cache.db import CacheDB
from ..utils import sha256_hex


@dataclass
class CachedHttpResponse:
    status: int
    headers: dict[str, str]
    body: bytes
    fetched_at: float


class HttpCache:
    def __init__(self, db: CacheDB, enabled: bool = True) -> None:
        self.db = db
        self.enabled = enabled

    @staticmethod
    def make_key(url: str, method: str = "GET", variant: str = "") -> str:
        return sha256_hex(f"{method.upper()}|{url}|{variant}")

    def get(self, url: str, method: str = "GET", variant: str = "", now: float | None = None) -> CachedHttpResponse | None:
        if not self.enabled:
            return None
        now = time.time() if now is None else now
        key = self.make_key(url, method, variant)
        row = self.db.conn.execute(
            "SELECT status, headers_json, body, fetched_at, expires_at FROM http_cache WHERE key = ?",
            (key,),
        ).fetchone()
        if row is None:
            return None
        status, headers_json, body, fetched_at, expires_at = row
        if expires_at < now:
            return None
        return CachedHttpResponse(
            status=int(status),
            headers=json.loads(headers_json),
            body=bytes(body),
            fetched_at=float(fetched_at),
        )

    def put(
        self,
        url: str,
        method: str,
        status: int,
        headers: dict[str, str],
        body: bytes,
        ttl_s: float,
        variant: str = "",
    ) -> None:
        if not self.enabled or ttl_s <= 0:
            return
        now = time.time()
        key = self.make_key(url, method, variant)
        self.db.conn.execute(
            "INSERT INTO http_cache(key, url, method, status, headers_json, body, fetched_at, expires_at) "
            "VALUES(?, ?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(key) DO UPDATE SET status=excluded.status, headers_json=excluded.headers_json, "
            "body=excluded.body, fetched_at=excluded.fetched_at, expires_at=excluded.expires_at",
            (key, url, method.upper(), status, json.dumps(headers), body, now, now + ttl_s),
        )
        self.db.conn.commit()
