"""Provider protocol: turns a component (kind, slug, version) into Vulnerability list."""

from __future__ import annotations

from typing import Protocol

from ...models.component import Component
from ...models.vulnerability import Vulnerability


class VulnProvider(Protocol):
    name: str

    async def fetch(self, component: Component) -> list[Vulnerability]: ...
