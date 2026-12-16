"""HTTP client: retries, caching, WAF ban guard (mocked with httpx transport)."""

from __future__ import annotations

import httpx
import pytest

from wpaudit.cache.db import CacheDB
from wpaudit.errors import HttpRequestError
from wpaudit.http.cache import HttpCache
from wpaudit.http.client import AsyncHttpClient
from wpaudit.models.report import ScanOptions, ScanStats


def _opts(**kw):
    base = dict(threads=2, throttle_ms=0, jitter_ms=0, retries=2, timeout_s=5.0)
    base.update(kw)
    return ScanOptions(**base)


@pytest.mark.asyncio
async def test_retries_then_succeeds():
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        if calls["n"] < 3:
            return httpx.Response(503, text="busy")
        return httpx.Response(200, text="ok")

    transport = httpx.MockTransport(handler)
    client = AsyncHttpClient(_opts(), stats=ScanStats(), transport=transport)
    try:
        resp = await client.get("https://example.test/")
    finally:
        await client.close()
    assert resp.status == 200
    assert calls["n"] == 3


@pytest.mark.asyncio
async def test_transport_error_raises_after_retries():
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    client = AsyncHttpClient(_opts(retries=1), stats=ScanStats(), transport=httpx.MockTransport(handler))
    try:
        with pytest.raises(HttpRequestError):
            await client.get("https://example.test/")
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_cache_roundtrip():
    db = CacheDB(":memory:")
    cache = HttpCache(db)
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        return httpx.Response(200, text="cached-body")

    client = AsyncHttpClient(_opts(), cache=cache, stats=ScanStats(), transport=httpx.MockTransport(handler))
    try:
        r1 = await client.get("https://example.test/page")
        r2 = await client.get("https://example.test/page")
    finally:
        await client.close()
        db.close()
    assert r1.body == b"cached-body"
    assert r2.from_cache is True
    assert calls["n"] == 1


@pytest.mark.asyncio
async def test_block_response_records_url():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(403, headers={"server": "cloudflare", "cf-ray": "abc"}, text="Attention Required! | Cloudflare")

    client = AsyncHttpClient(_opts(), stats=ScanStats(), transport=httpx.MockTransport(handler))
    try:
        resp = await client.get("https://example.test/x")
        resp2 = await client.get("https://example.test/y")
    finally:
        await client.close()
    assert resp.status == 403 and resp2.status == 403
    assert client.stats.blocked == 2
    assert "https://example.test/x" in client.blocked_urls


@pytest.mark.asyncio
async def test_body_truncation():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"a" * 5000)

    client = AsyncHttpClient(_opts(), stats=ScanStats(), transport=httpx.MockTransport(handler))
    try:
        resp = await client.get("https://example.test/big", max_body_bytes=100)
    finally:
        await client.close()
    assert len(resp.body) == 100
    assert resp.truncated is True


@pytest.mark.asyncio
async def test_cert_error_trips_host_breaker_immediately():
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        raise httpx.ConnectError("[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed", request=request)

    client = AsyncHttpClient(_opts(retries=3), stats=ScanStats(), transport=httpx.MockTransport(handler))
    try:
        with pytest.raises(HttpRequestError) as first:
            await client.get("https://expired.test/")
        with pytest.raises(HttpRequestError) as second:
            await client.get("https://expired.test/other")
    finally:
        await client.close()
    assert calls["n"] == 1  # no retries and no further network calls
    assert "unreachable" in first.value.message or "CERTIFICATE" in first.value.message
    assert "unreachable" in second.value.message


@pytest.mark.asyncio
async def test_repeated_transport_failures_skip_host():
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        raise httpx.ConnectTimeout("timed out", request=request)

    client = AsyncHttpClient(_opts(retries=0), stats=ScanStats(), transport=httpx.MockTransport(handler))
    try:
        for _ in range(3):
            with pytest.raises(HttpRequestError):
                await client.get("https://dead.test/")
        with pytest.raises(HttpRequestError) as skipped:
            await client.get("https://dead.test/after")
    finally:
        await client.close()
    assert calls["n"] == 3
    assert "unreachable" in skipped.value.message


def test_insecure_option_roundtrip():
    from wpaudit.config import load_config

    cfg = load_config(cli_overrides={"insecure": True}, environ={}, config_file=None)
    assert cfg.to_scan_options().insecure is True
    default = load_config(cli_overrides={}, environ={}, config_file=None)
    assert default.to_scan_options().insecure is False
