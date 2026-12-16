"""Configuration loading: defaults < YAML file < environment < CLI flags."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import yaml
from pydantic import BaseModel, Field, SecretStr, ValidationError, field_validator

from .errors import ConfigError
from .logging_setup import register_secret
from .models.common import DetectionMode, Severity
from .models.report import ScanOptions

ENV_PREFIX = "WPAUDIT_"
ENV_PREFIX_ALT = "WPINSPECT_"
ALL_ENUMERATE: list[str] = ["core", "plugins", "themes", "users", "findings", "vulns"]
VALID_ENUMERATE: set[str] = set(ALL_ENUMERATE) | {"vt", "vp", "tt", "at", "config-backups", "db-exports"}
FORMATS: set[str] = {"console", "json", "sarif", "csv", "md", "markdown"}


class AppConfig(BaseModel):
    target: str | None = None
    detection_mode: DetectionMode = DetectionMode.passive
    threads: int = Field(default=8, ge=1, le=50)
    throttle_ms: int = Field(default=100, ge=0, le=60000)
    jitter_ms: int = Field(default=50, ge=0, le=60000)
    timeout_s: float = Field(default=20.0, gt=0.0, le=300.0)
    retries: int = Field(default=3, ge=0, le=10)
    user_agent: str | None = None
    rotate_ua: bool = False
    proxy: str | None = None
    insecure: bool = False
    api_token: SecretStr | None = None
    online_vuln: bool = False
    seebug: bool = True
    max_body_bytes: int = Field(default=1_048_576, ge=1024, le=20_971_520)
    no_cache: bool = False
    db_path: str | None = None
    enumerate: list[str] = Field(default_factory=lambda: list(ALL_ENUMERATE))
    max_author_ids: int = Field(default=10, ge=1, le=1000)
    wordlist_plugins: str | None = None
    wordlist_themes: str | None = None
    wordlist_limit: int = Field(default=500, ge=0, le=200000)
    templates_dir: str | None = None
    format: str = "console"
    output: str | None = None
    severity_min: Severity = Severity.info
    diff: str | None = None
    webhook: str | None = None
    webhook_min_severity: Severity = Severity.high
    telegram_token: SecretStr | None = None
    telegram_chat_id: str | None = None
    log_level: str = "info"
    log_file: str | None = None
    no_color: bool = False
    quiet: bool = False
    no_banner: bool = False
    no_progress: bool = False
    nvd_api_key: SecretStr | None = None
    github_token: SecretStr | None = None

    @field_validator("format")
    @classmethod
    def _format_ok(cls, v: str) -> str:
        v = v.lower()
        if v not in FORMATS:
            raise ValueError(f"format must be one of {sorted(FORMATS)}")
        return "markdown" if v == "md" else v

    @field_validator("enumerate", mode="before")
    @classmethod
    def _enumerate_ok(cls, v: Any) -> list[str]:
        if isinstance(v, str):
            v = [p.strip().lower() for p in v.split(",") if p.strip()]
        if not isinstance(v, list):
            raise ValueError("enumerate must be a list or comma-separated string")
        items = [str(p).strip().lower() for p in v if str(p).strip()]
        bad = [p for p in items if p not in VALID_ENUMERATE]
        if bad:
            raise ValueError(f"unknown enumerate value(s): {', '.join(bad)}")
        if "all" in items:
            return list(ALL_ENUMERATE)
        aliases = {"vp": "plugins", "vt": "themes", "tt": "themes", "at": "users"}
        out: list[str] = []
        for p in items:
            p = aliases.get(p, p)
            if p == "config-backups":
                p = "findings"
            if p == "db-exports":
                p = "findings"
            if p not in out:
                out.append(p)
        return out

    def to_scan_options(self) -> ScanOptions:
        proxy_used = bool(self.proxy)
        return ScanOptions(
            detection_mode=self.detection_mode,
            threads=self.threads,
            throttle_ms=self.throttle_ms,
            jitter_ms=self.jitter_ms,
            timeout_s=self.timeout_s,
            retries=self.retries,
            user_agent=self.user_agent,
            rotate_ua=self.rotate_ua,
            proxy=self.proxy,
            proxy_used=proxy_used,
            insecure=self.insecure,
            api_token=self.api_token,
            online_vuln=self.online_vuln,
            max_body_bytes=self.max_body_bytes,
            no_cache=self.no_cache,
            enumerate=list(self.enumerate),
            max_author_ids=self.max_author_ids,
            wordlist_plugins=self.wordlist_plugins,
            wordlist_themes=self.wordlist_themes,
            templates_dir=self.templates_dir,
        )

    def register_secrets(self) -> None:
        for secret in (self.api_token, self.telegram_token, self.nvd_api_key, self.github_token):

            if secret is not None:
                register_secret(secret.get_secret_value())
        if self.proxy:
            parsed = urlparse(self.proxy)
            if parsed.password:
                register_secret(parsed.password)


def _read_yaml(path: Path) -> dict[str, Any]:
    if not path.exists():
        raise ConfigError(f"config file not found: {path}")
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ConfigError(f"cannot parse config YAML {path}: {exc}") from exc
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ConfigError(f"config file {path} must contain a mapping at top level")
    known = set(AppConfig.model_fields)
    unknown = sorted(set(data) - known)
    if unknown:
        raise ConfigError(f"unknown config key(s) in {path}: {', '.join(unknown)}")
    return data


def _read_env(environ: dict[str, str] | None = None) -> dict[str, Any]:
    env = os.environ if environ is None else environ
    out: dict[str, Any] = {}
    for name in AppConfig.model_fields:
        primary = f"{ENV_PREFIX}{name.upper()}"
        alternative = f"{ENV_PREFIX_ALT}{name.upper()}"
        if primary in env and env[primary] != "":
            out[name] = env[primary]
        if alternative in env and env[alternative] != "":
            out[name] = env[alternative]
    return out


def _default_config_path() -> Path | None:
    for candidate in (Path.cwd() / "wpaudit.yaml", Path.cwd() / "wpaudit.yml"):
        if candidate.exists():
            return candidate
    return None


def load_config(
    cli_overrides: dict[str, Any] | None = None,
    config_file: str | Path | None = None,
    environ: dict[str, str] | None = None,
) -> AppConfig:
    """Merge defaults, YAML config, environment and CLI overrides (later wins)."""
    merged: dict[str, Any] = {}
    if config_file is not None:
        merged.update(_read_yaml(Path(config_file)))
    else:
        default_path = _default_config_path()
        if default_path is not None:
            merged.update(_read_yaml(default_path))
    merged.update(_read_env(environ))
    if cli_overrides:
        merged.update({k: v for k, v in cli_overrides.items() if v is not None})
    # api_token and online_vuln coupling: an explicit token implies online lookup unless disabled.
    if merged.get("api_token") and "online_vuln" not in merged:
        merged["online_vuln"] = True
    try:
        cfg = AppConfig.model_validate(merged)
    except ValidationError as exc:
        raise ConfigError(str(exc)) from exc
    cfg.register_secrets()
    if cfg.target is not None:
        try:
            from .utils import normalize_target_url

            cfg.target = normalize_target_url(cfg.target)
        except ValueError as exc:
            raise ConfigError(f"bad target: {exc}") from exc
    return cfg
