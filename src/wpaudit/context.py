"""Shared scan context passed to stages and finders."""

from __future__ import annotations

import logging
from dataclasses import dataclass, field

from .config import AppConfig
from .errors import HttpRequestError
from .http.client import AsyncHttpClient, HttpResponse
from .models.finding import Finding
from .models.report import ScanError, ScanStats, Target
from .progress import ScanProgress
from .templates.engine import TemplateEngine
from .utils import join_url


@dataclass
class ScanContext:
    target: Target
    config: AppConfig
    http: AsyncHttpClient
    engine: TemplateEngine
    logger: logging.Logger
    stats: ScanStats
    progress: ScanProgress = field(default_factory=ScanProgress)
    findings: list[Finding] = field(default_factory=list)
    errors: list[ScanError] = field(default_factory=list)
    homepage: HttpResponse | None = None
    not_found: HttpResponse | None = None
    robots: HttpResponse | None = None
    rest_index: HttpResponse | None = None
    wp_login: HttpResponse | None = None
    core_present: bool = False
    waf_signals: list[tuple[str, float, str]] = field(default_factory=list)

    @property
    def base_url(self) -> str:
        return self.target.base_url

    def url(self, path: str) -> str:
        if path.startswith(("http://", "https://")):
            return path
        return join_url(self.base_url, path)

    def enabled(self, name: str) -> bool:
        return name in self.config.enumerate

    def add_finding(self, finding: Finding) -> None:
        for existing in self.findings:
            if existing.id == finding.id and existing.url == finding.url:
                return
        self.findings.append(finding)
        self.progress.finding_added(finding.id, finding.severity.value, finding.title, finding.url)

    def add_error(self, stage: str, kind: str, message: str, url: str | None = None) -> None:
        self.errors.append(ScanError(stage=stage, url=url, kind=kind, message=message))
        self.progress.error_added(stage, kind, message, url)

    async def get(self, path: str, *, stage: str = "scan", **kwargs: object) -> HttpResponse | None:
        url = self.url(path)
        try:
            return await self.http.get(url, **kwargs)
        except HttpRequestError as exc:
            self.add_error(stage, exc.kind, exc.message, url)
            self.logger.debug("GET %s failed (%s): %s", url, exc.kind, exc.message)
            return None
