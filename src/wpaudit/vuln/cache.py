"""Online vulnerability lookup cache on top of the shared SQLite database."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from typing import Any

from ..cache.db import CacheDB
from ..utils import sha256_hex


@dataclass
class CachedVulnPayload:
    payload: Any
    fetched_at: float


class VulnCache:
    def __init__(self, db: CacheDB, enabled: bool = True, ttl_s: float = 43_200.0) -> None:
        self.db = db
        self.enabled = enabled
        self.ttl_s = ttl_s

    @staticmethod
    def make_key(source: str, kind: str, slug: str, version: str | None, extra: str = "") -> str:
        return sha256_hex(f"{source}|{kind}|{slug}|{version or ''}|{extra}")

    def get(self, source: str, kind: str, slug: str, version: str | None, extra: str = "", now: float | None = None) -> Any | None:
        if not self.enabled:
            return None
        now = time.time() if now is None else now
        key = self.make_key(source, kind, slug, version, extra)
        row = self.db.conn.execute(
            "SELECT payload_json, expires_at FROM vuln_cache WHERE key = ?", (key,)
        ).fetchone()
        if row is None:
            return None
        payload_json, expires_at = row
        if float(expires_at) < now:
            return None
        try:
            return json.loads(payload_json)
        except ValueError:
            return None

    def put(self, source: str, kind: str, slug: str, version: str | None, payload: Any, extra: str = "", ttl_s: float | None = None) -> None:
        if not self.enabled:
            return
        ttl = self.ttl_s if ttl_s is None else ttl_s
        if ttl <= 0:
            return
        now = time.time()
        key = self.make_key(source, kind, slug, version, extra)
        self.db.conn.execute(
            "INSERT INTO vuln_cache(key, source, component_kind, slug, payload_json, fetched_at, expires_at) "
            "VALUES(?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(key) DO UPDATE SET payload_json=excluded.payload_json, "
            "fetched_at=excluded.fetched_at, expires_at=excluded.expires_at",
            (key, source, kind, slug, json.dumps(payload), now, now + ttl),
        )
        self.db.conn.commit()
