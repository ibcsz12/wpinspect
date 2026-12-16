"""Small pure helpers."""

from __future__ import annotations

import hashlib
import secrets
from urllib.parse import urljoin, urlparse, urlunparse

from .models.report import Target


def normalize_target_url(raw: str) -> str:
    raw = raw.strip()
    if not raw:
        raise ValueError("target URL is empty")
    if "://" not in raw:
        raw = "https://" + raw
    parsed = urlparse(raw)
    if parsed.scheme not in ("http", "https"):
        raise ValueError("target URL must use http or https")
    if not parsed.netloc:
        raise ValueError("target URL has no host")
    path = parsed.path.rstrip("/")
    return urlunparse((parsed.scheme, parsed.netloc, path, "", "", ""))


def build_target(raw: str) -> Target:
    normalized = normalize_target_url(raw)
    parsed = urlparse(normalized)
    return Target(
        url=normalized,
        scheme=parsed.scheme,
        host=parsed.hostname or "",
        port=parsed.port,
        base_path=parsed.path or "",
    )


def join_url(base_url: str, path: str) -> str:
    if path.startswith(("http://", "https://")):
        return path
    return urljoin(base_url.rstrip("/") + "/", path.lstrip("/"))


def random_token(n: int = 8) -> str:
    return secrets.token_hex(n)


def sha256_hex(data: str) -> str:
    return hashlib.sha256(data.encode("utf-8", errors="replace")).hexdigest()


def md5_hex(data: bytes) -> str:
    return hashlib.md5(data).hexdigest()
