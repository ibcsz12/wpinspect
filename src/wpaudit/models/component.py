"""Component models: one thing detected on the target (core, plugin or theme)."""

from __future__ import annotations

from pydantic import BaseModel, Field

from ..versioning import Version
from .common import ComponentKind, DetectionMode, Evidence


class Component(BaseModel):
    kind: ComponentKind
    slug: str
    display_name: str | None = None
    version: Version | None = None
    version_source: str | None = None
    confidence: float = 0.0
    evidence: list[Evidence] = Field(default_factory=list)
    detection: DetectionMode = DetectionMode.passive
    locations: list[str] = Field(default_factory=list)
    latest_version: str | None = None

    def add_evidence(self, ev: Evidence) -> None:
        if not any(e.url == ev.url and e.method == ev.method and e.pattern == ev.pattern for e in self.evidence):
            self.evidence.append(ev)

    def add_location(self, url: str) -> None:
        if url not in self.locations:
            self.locations.append(url)


class ComponentInventory(BaseModel):
    """Frozen snapshot handed from enumeration to the vulnerability layer."""

    model_config = {"frozen": True}

    core: Component | None = None
    plugins: list[Component] = Field(default_factory=list)
    themes: list[Component] = Field(default_factory=list)
