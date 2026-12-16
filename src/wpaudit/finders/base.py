"""Finder protocol and shared helpers."""

from __future__ import annotations

from typing import Protocol

from ..models.common import Evidence


class VersionCandidate(Protocol):
    version: object
    source: str
    evidence: Evidence
