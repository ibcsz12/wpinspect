"""Shared enums and small value objects."""

from __future__ import annotations

from enum import Enum

from pydantic import BaseModel, Field


class Severity(str, Enum):
    info = "info"
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self]

    def __ge__(self, other: object) -> bool:
        if isinstance(other, Severity):
            return self.rank >= other.rank
        return NotImplemented

    def __gt__(self, other: object) -> bool:
        if isinstance(other, Severity):
            return self.rank > other.rank
        return NotImplemented

    def __le__(self, other: object) -> bool:
        if isinstance(other, Severity):
            return self.rank <= other.rank
        return NotImplemented

    def __lt__(self, other: object) -> bool:
        if isinstance(other, Severity):
            return self.rank < other.rank
        return NotImplemented


_SEVERITY_RANK: dict[Severity, int] = {
    Severity.info: 0,
    Severity.low: 1,
    Severity.medium: 2,
    Severity.high: 3,
    Severity.critical: 4,
}


def severity_from_cvss(score: float | None) -> Severity:
    if score is None:
        return Severity.medium
    if score >= 9.0:
        return Severity.critical
    if score >= 7.0:
        return Severity.high
    if score >= 4.0:
        return Severity.medium
    if score > 0.0:
        return Severity.low
    return Severity.info


class DetectionMode(str, Enum):
    passive = "passive"
    mixed = "mixed"
    aggressive = "aggressive"

    @property
    def rank(self) -> int:
        return _MODE_RANK[self]

    def __ge__(self, other: object) -> bool:
        if isinstance(other, DetectionMode):
            return self.rank >= other.rank
        return NotImplemented

    def __gt__(self, other: object) -> bool:
        if isinstance(other, DetectionMode):
            return self.rank > other.rank
        return NotImplemented


_MODE_RANK: dict[DetectionMode, int] = {
    DetectionMode.passive: 0,
    DetectionMode.mixed: 1,
    DetectionMode.aggressive: 2,
}


class ComponentKind(str, Enum):
    core = "core"
    plugin = "plugin"
    theme = "theme"


class Evidence(BaseModel):
    """One concrete observation that supports a component being present or versioned."""

    url: str
    method: str
    pattern: str | None = None
    snippet: str | None = Field(default=None, max_length=300)


class WafInfo(BaseModel):
    name: str | None = None
    confidence: float = 0.0
    signals: list[str] = Field(default_factory=list)
    blocked_urls: list[str] = Field(default_factory=list)
