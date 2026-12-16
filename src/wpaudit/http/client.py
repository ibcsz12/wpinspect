"""Async HTTP client: worker pool, pacing, retries, WAF/ban guard and cache."""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

import httpx

from ..errors import HttpRequestError
from ..logging_setup import get_logger, mask_url
from ..models.report import ScanOptions, ScanStats
from ..progress import ScanProgress
from .cache import HttpCache
from .rate_limiter import RateLimiter
from .retry import compute_backoff, parse_retry_after
from .user_agents import UserAgentPool
from .waf import is_block_response

_RETRY_STATUSES = {429, 500, 502, 503, 504}
# Certificate problems will not fix themselves on retry; trip the breaker immediately.
_CERT_ERROR_MARKERS = (
    "CERTIFICATE_VERIFY_FAILED",
    "certificate verify failed",
    "certificate has expired",
    "self-signed certificate",
    "Hostname mismatch",
)
# Consecutive transport failures per host before the rest of the scan short-circuits.
_DEAD_HOST_FAILURES = 3
_log = get_logger("http")


def _is_cert_error(exc: Exception) -> bool:
    text = f"{exc} {getattr(exc, '__cause__', '')}"
    return any(marker in text for marker in _CERT_ERROR_MARKERS)


@dataclass
class HttpResponse:
    url: str
    status: int
    headers: dict[str, str]
    body: bytes
    elapsed_ms: float = 0.0
    from_cache: bool = False
    redirect_chain: list[str] = field(default_factory=list)
    truncated: bool = False

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")

    def header(self, name: str, default: str = "") -> str:
        return self.headers.get(name.lower(), default)

    @property
    def content_type(self) -> str:
        return self.header("content-type").lower()


class AsyncHttpClient:
    def __init__(
        self,
        options: ScanOptions,
        cache: HttpCache | None = None,
        stats: ScanStats | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        progress: ScanProgress | None = None,
    ) -> None:
        self.options = options
        self.cache = cache
        self.stats = stats or ScanStats()
        self.progress = progress
        self._inflight = 0
        self.semaphore = asyncio.Semaphore(options.threads)
        self.limiter = RateLimiter(options.throttle_ms / 1000.0, options.jitter_ms / 1000.0)
        self.ua = UserAgentPool(options.user_agent, options.rotate_ua)
        self.blocked_urls: list[str] = []
        self._block_streak: dict[str, int] = {}
        self._transport_failures: dict[str, int] = {}
        self._dead_hosts: dict[str, tuple[str, str]] = {}
        timeout = httpx.Timeout(options.timeout_s, connect=min(5.0, options.timeout_s), pool=min(5.0, options.timeout_s))
        client_kwargs: dict[str, Any] = {
            "timeout": timeout,
            "trust_env": True,
            "follow_redirects": False,
            "verify": not options.insecure,
        }
        if options.proxy:
            client_kwargs["proxy"] = options.proxy
        if transport is not None:
            client_kwargs["transport"] = transport
        self._client = httpx.AsyncClient(**client_kwargs)

    @property
    def host(self) -> str:
        return ""

    async def close(self) -> None:
        await self._client.aclose()

    async def __aenter__(self) -> "AsyncHttpClient":
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.close()

    def _headers(self, extra: dict[str, str] | None) -> dict[str, str]:
        headers = {"User-Agent": self.ua.next(), "Accept": "*/*", "Accept-Language": "en-US,en;q=0.9"}
        if extra:
            headers.update(extra)
        return headers

    def _record_block(self, host: str, url: str) -> None:
        self.stats.blocked += 1
        self.blocked_urls.append(url)
        streak = self._block_streak.get(host, 0) + 1
        self._block_streak[host] = streak
        if streak >= 2 and self.limiter.penalize(host, seconds=60.0):
            _log.warning("repeated block responses from %s; pausing requests for 60s", host)

    def _reset_block(self, host: str) -> None:
        self._block_streak[host] = 0

    def _record_transport_failure(self, host: str, kind: str, message: str, *, fatal: bool = False) -> None:
        failures = self._transport_failures.get(host, 0) + 1
        self._transport_failures[host] = failures
        if fatal or failures >= _DEAD_HOST_FAILURES:
            if host not in self._dead_hosts:
                self._dead_hosts[host] = (kind, message)
                _log.warning("host %s unreachable (%s); skipping further requests", host, kind)

    def _reset_transport_failures(self, host: str) -> None:
        self._transport_failures.pop(host, None)
        self._dead_hosts.pop(host, None)

    async def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        follow_redirects: bool = True,
        max_body_bytes: int | None = None,
        cache_ttl_s: float | None = None,
        variant: str = "",
        body: bytes | None = None,
    ) -> HttpResponse:
        method_u = method.upper()
        limit = self.options.max_body_bytes if max_body_bytes is None else max_body_bytes
        host = urlparse(url).netloc.lower()
        use_cache = (
            self.cache is not None
            and self.cache.enabled
            and not self.options.no_cache
            and method_u in ("GET", "HEAD")
            and body is None
        )
        ttl = (3600.0 if cache_ttl_s is None else cache_ttl_s)
        progress = self.progress
        if use_cache:
            cached = self.cache.get(url, method_u, variant)  # type: ignore[union-attr]
            if cached is not None:
                self.stats.cached += 1
                if progress is not None:
                    progress.request_finished(method_u, url, status=cached.status, elapsed_ms=0.0, cached=True)
                return HttpResponse(
                    url=url,
                    status=cached.status,
                    headers=cached.headers,
                    body=cached.body,
                    elapsed_ms=0.0,
                    from_cache=True,
                )

        dead = self._dead_hosts.get(host)
        if dead is not None:
            raise HttpRequestError(url, dead[0], f"host unreachable, request skipped ({dead[1]})")

        attempts = self.options.retries + 1
        last_error: Exception | None = None
        for attempt in range(attempts):
            waited_s = await self.limiter.acquire(host)
            if waited_s > 0.0:
                self.stats.limiter_wait_ms += waited_s * 1000.0

            status: int | None = None
            resp_headers: dict[str, str] = {}
            resp_body = b""
            chain: list[str] = []
            truncated = False
            elapsed = 0.0
            retry_delay: float | None = None
            error_to_raise: HttpRequestError | None = None

            async with self.semaphore:
                self._inflight += 1
                self.stats.max_concurrency = max(self.stats.max_concurrency, self._inflight)
                started = time.monotonic()
                try:
                    req_headers = self._headers(headers)
                    self.stats.requests += 1
                    async with self._client.stream(
                        method_u,
                        url,
                        headers=req_headers,
                        follow_redirects=follow_redirects,
                        content=body,
                    ) as resp:
                        chunks: list[bytes] = []
                        total = 0
                        async for chunk in resp.aiter_bytes():
                            if total + len(chunk) > limit:
                                chunks.append(chunk[: limit - total])
                                total = limit
                                truncated = True
                                break
                            chunks.append(chunk)
                            total += len(chunk)
                        resp_body = b"".join(chunks)
                        status = resp.status_code
                        resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                        chain = [str(r.url) for r in resp.history]
                        elapsed = (time.monotonic() - started) * 1000.0
                except (httpx.TimeoutException, httpx.TransportError, httpx.TooManyRedirects) as exc:
                    elapsed = (time.monotonic() - started) * 1000.0
                    self.stats.request_wall_ms += elapsed
                    last_error = exc
                    fatal = _is_cert_error(exc)
                    message = str(exc) or exc.__class__.__name__
                    if isinstance(exc, httpx.TimeoutException):
                        self.stats.timeouts += 1
                    elif isinstance(exc, httpx.TransportError):
                        self.stats.transport_errors += 1
                    self._record_transport_failure(host, exc.__class__.__name__, message, fatal=fatal)
                    if progress is not None:
                        progress.request_finished(
                            method_u, url, error=exc.__class__.__name__, elapsed_ms=elapsed
                        )
                    if attempt < attempts - 1 and not fatal and host not in self._dead_hosts:
                        self.stats.retries += 1
                        retry_delay = compute_backoff(attempt)
                        _log.debug("retry %s %s after %s: %s", method_u, mask_url(url), exc.__class__.__name__, exc)
                    else:
                        error_to_raise = HttpRequestError(url, exc.__class__.__name__, message)
                finally:
                    self._inflight -= 1

            if error_to_raise is not None:
                raise error_to_raise from last_error
            if retry_delay is not None:
                self.stats.retry_sleep_ms += retry_delay * 1000.0
                if progress is not None:
                    progress.retry_scheduled(url, attempt + 1, retry_delay)
                await asyncio.sleep(retry_delay)
                continue

            self.stats.request_wall_ms += elapsed
            self._reset_transport_failures(host)
            if progress is not None:
                progress.request_finished(method_u, url, status=status, elapsed_ms=elapsed)
            assert status is not None

            if status in _RETRY_STATUSES and attempt < attempts - 1:
                self.stats.retries += 1
                retry_after = parse_retry_after(resp_headers.get("retry-after"))
                delay = retry_after if retry_after is not None else compute_backoff(attempt)
                delay = min(delay, 30.0)
                self.stats.retry_sleep_ms += delay * 1000.0
                if progress is not None:
                    progress.retry_scheduled(url, attempt + 1, delay)
                _log.debug("status %d for %s; retrying in %.2fs", status, mask_url(url), delay)
                await asyncio.sleep(delay)
                continue

            if is_block_response(status, resp_headers, resp_body):
                self._record_block(host, url)
            else:
                self._reset_block(host)

            if use_cache and self.cache is not None:
                if status == 200:
                    self.cache.put(url, method_u, status, resp_headers, resp_body, ttl, variant)
                elif status == 404:
                    self.cache.put(url, method_u, status, resp_headers, resp_body, min(600.0, ttl), variant)

            return HttpResponse(
                url=url,
                status=status,
                headers=resp_headers,
                body=resp_body,
                elapsed_ms=elapsed,
                from_cache=False,
                redirect_chain=chain,
                truncated=truncated,
            )

        raise HttpRequestError(url, last_error.__class__.__name__ if last_error else "Error", str(last_error))

    async def get(self, url: str, **kwargs: Any) -> HttpResponse:
        return await self.request("GET", url, **kwargs)
