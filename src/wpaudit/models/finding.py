"""Non-version findings: sensitive files, config issues, WAF, informational notes."""

from __future__ import annotations

from pydantic import BaseModel, Field

from .common import Severity


class Finding(BaseModel):
    id: str
    title: str
    severity: Severity
    kind: str
    url: str
    method: str = "GET"
    evidence: str = ""
    references: list[str] = Field(default_factory=list)
    description: str = ""
    template_id: str | None = None
