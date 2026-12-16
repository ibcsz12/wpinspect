"""Shared HTTP helper for online vulnerability providers.

Uses its own small client (no target hitting, no WAF logic) so the vulnerability
layer stays completely independent from the enumeration HTTP layer.
"""

from __future__ import annotations

import json
from typing import Any

import httpx

from ..errors import ProviderError
from ..logging_setup import get_logger, mask_url

_log = get_logger("vuln.feeds")
_DEFAULT_TIMEOUT = 20.0
_DEFAULT_UA = "wpaudit/0.1 vulnerability-lookup"


class FeedClient:
    def __init__(
        self,
        timeout_s: float = _DEFAULT_TIMEOUT,
        headers: dict[str, str] | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.timeout_s = timeout_s
        self.headers = {"User-Agent": _DEFAULT_UA, "Accept": "application/json"}
        if headers:
            self.headers.update(headers)
        self._transport = transport
        self._client: httpx.AsyncClient | None = None

    async def _get_client(self) -> httpx.AsyncClient:
        if self._client is None:
            kwargs: dict[str, Any] = {
                "timeout": self.timeout_s,
                "follow_redirects": True,
                "headers": self.headers,
            }
            if self._transport is not None:
                kwargs["transport"] = self._transport
            self._client = httpx.AsyncClient(**kwargs)
        return self._client

    async def close(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    async def get_json(
        self,
        url: str,
        params: dict[str, str] | None = None,
        headers: dict[str, str] | None = None,
    ) -> Any:
        client = await self._get_client()
        try:
            resp = await client.get(url, params=params, headers=headers)
        except httpx.HTTPError as exc:
            raise ProviderError(f"{exc.__class__.__name__}: {exc} ({mask_url(url)})") from exc
        if resp.status_code >= 400:
            raise ProviderError(f"HTTP {resp.status_code} from {mask_url(url)}")
        try:
            return resp.json()
        except ValueError as exc:
            raise ProviderError(f"invalid JSON from {mask_url(url)}") from exc

    async def post_json(self, url: str, payload: dict[str, Any], headers: dict[str, str] | None = None) -> Any:
        client = await self._get_client()
        try:
            resp = await client.post(url, json=payload, headers=headers)
        except httpx.HTTPError as exc:
            raise ProviderError(f"{exc.__class__.__name__}: {exc} ({mask_url(url)})") from exc
        if resp.status_code >= 400:
            raise ProviderError(f"HTTP {resp.status_code} from {mask_url(url)}")
        try:
            return json.loads(resp.text) if resp.text else {}
        except ValueError as exc:
            raise ProviderError(f"invalid JSON from {mask_url(url)}") from exc
