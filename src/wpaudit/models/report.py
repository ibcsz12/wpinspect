"""Report, options, stats and error models."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Literal

from pydantic import BaseModel, Field, SecretStr

from .common import DetectionMode, WafInfo
from .component import Component
from .finding import Finding
from .user import User
from .vulnerability import VulnFinding


class Target(BaseModel):
    url: str
    scheme: str
    host: str
    port: int | None = None
    base_path: str = ""
    resolved_ip: str | None = None

    @property
    def base_url(self) -> str:
        netloc = self.host if self.port is None else f"{self.host}:{self.port}"
        return f"{self.scheme}://{netloc}{self.base_path}"


class ScanOptions(BaseModel):
    """Serializable scan options. Secrets are excluded from dumps by design."""

    detection_mode: DetectionMode = DetectionMode.passive
    threads: int = Field(default=8, ge=1, le=50)
    throttle_ms: int = Field(default=100, ge=0, le=60000)
    jitter_ms: int = Field(default=50, ge=0, le=60000)
    timeout_s: float = Field(default=20.0, gt=0.0, le=300.0)
    retries: int = Field(default=3, ge=0, le=10)
    user_agent: str | None = None
    rotate_ua: bool = False
    proxy: str | None = Field(default=None, exclude=True)
    proxy_used: bool = False
    insecure: bool = False
    api_token: SecretStr | None = Field(default=None, exclude=True)
    online_vuln: bool = False
    max_body_bytes: int = Field(default=1_048_576, ge=1024, le=20_971_520)
    no_cache: bool = False
    enumerate: list[str] = Field(default_factory=list)
    max_author_ids: int = Field(default=10, ge=1, le=1000)
    wordlist_plugins: str | None = None
    wordlist_themes: str | None = None
    templates_dir: str | None = None


class ScanError(BaseModel):
    stage: str
    url: str | None = None
    kind: str
    message: str


class ScanStats(BaseModel):
    requests: int = 0
    cached: int = 0
    retries: int = 0
    blocked: int = 0
    duration_ms: int = 0
    timeouts: int = 0
    transport_errors: int = 0
    request_wall_ms: float = 0.0
    limiter_wait_ms: float = 0.0
    retry_sleep_ms: float = 0.0
    max_concurrency: int = 0
    stage_ms: dict[str, int] = Field(default_factory=dict)


class ScanReport(BaseModel):
    schema_version: int = 1
    tool: str = "wpaudit"
    tool_version: str
    started_at: datetime
    finished_at: datetime
    target: Target
    options: ScanOptions
    detection_mode: DetectionMode
    interrupted: bool = False
    wp_version: Component | None = None
    plugins: list[Component] = Field(default_factory=list)
    themes: list[Component] = Field(default_factory=list)
    users: list[User] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    waf: WafInfo | None = None
    vulnerabilities: list[VulnFinding] = Field(default_factory=list)
    vuln_verdict: Literal["assessed", "not_assessed"] = "not_assessed"
    vuln_providers: list[str] = Field(default_factory=list)
    errors: list[ScanError] = Field(default_factory=list)
    stats: ScanStats = Field(default_factory=ScanStats)


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def vuln_fingerprint(vf: VulnFinding) -> str:
    """Stable key for diffing vulnerability findings between scans."""
    return f"{vf.component.kind.value}|{vf.component.slug}|{vf.vulnerability.id}|{vf.installed_version}|{vf.component.slug}"


def finding_fingerprint(finding: Finding) -> str:
    return f"{finding.kind}|{finding.id}|{finding.url}"
