"""Structured stderr/file logging with mandatory secret masking."""

from __future__ import annotations

import json
import logging
import re
import sys
import threading
from pathlib import Path
from typing import Any

_SECRET_LOCK = threading.Lock()
_REGISTERED_SECRETS: set[str] = set()

_HEADER_RE = re.compile(r"(?im)^(authorization|proxy-authorization|cookie|set-cookie|x-api-key)\s*:\s*.*$")
_QUERY_TOKEN_RE = re.compile(r"(?i)([?&](?:token|api_token|api_key|key|secret|password)=)[^&\s\"']+")
_USERINFO_RE = re.compile(r"((?:https?|socks5h?|socks4)://)([^/@\s:]+):([^/@\s]+)@")
_KEY_JSON_RE = re.compile(r'(?i)("(?:api_token|token|password|secret|authorization)"\s*:\s*")[^"]*(")')
_BEARER_RE = re.compile(r"(?i)\b(bearer|token)\s+[A-Za-z0-9._~+/=-]{6,}")


def register_secret(value: str | None) -> None:
    """Register a literal secret so it is masked wherever it appears in logs."""
    if value and len(value) >= 4:
        with _SECRET_LOCK:
            _REGISTERED_SECRETS.add(value)


def mask_text(text: str) -> str:
    if not text:
        return text
    for secret in list(_REGISTERED_SECRETS):
        if secret in text:
            text = text.replace(secret, "***")
    text = _HEADER_RE.sub(lambda m: f"{m.group(1)}: ***", text)
    text = _QUERY_TOKEN_RE.sub(r"\1***", text)
    text = _USERINFO_RE.sub(r"\1***:***@", text)
    text = _KEY_JSON_RE.sub(r"\1***\2", text)
    text = _BEARER_RE.sub(r"\1 ***", text)
    return text


def mask_url(url: str) -> str:
    """URL-safe masking for log fields (proxy userinfo, token query params)."""
    return _USERINFO_RE.sub(r"\1***:***@", _QUERY_TOKEN_RE.sub(r"\1***", url))


class SecretMaskingFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        try:
            rendered = record.getMessage()
            if record.exc_info:
                rendered += " " + repr(record.exc_info[1])
            record.msg = mask_text(rendered)
            record.args = ()
        except Exception:  # never let masking break logging
            record.msg = "***"
            record.args = ()
        return True


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": self.formatTime(record, "%Y-%m-%dT%H:%M:%S%z"),
            "level": record.levelname.lower(),
            "logger": record.name,
            "msg": mask_text(record.getMessage()),
        }
        if record.exc_info:
            payload["exc"] = mask_text(self.formatException(record.exc_info))
        return json.dumps(payload, ensure_ascii=False)


class HumanFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        ts = self.formatTime(record, "%H:%M:%S")
        msg = mask_text(record.getMessage())
        return f"{ts} {record.levelname.lower():7s} {record.name}: {msg}"


def setup_logging(level: str = "info", log_file: Path | None = None) -> logging.Logger:
    root = logging.getLogger("wpaudit")
    root.handlers.clear()
    root.propagate = False
    numeric = getattr(logging, level.upper(), logging.INFO)
    root.setLevel(numeric)

    mask = SecretMaskingFilter()
    stream = logging.StreamHandler(sys.stderr)
    stream.setFormatter(HumanFormatter())
    stream.addFilter(mask)
    root.addHandler(stream)

    if log_file is not None:
        log_file.parent.mkdir(parents=True, exist_ok=True)
        fh = logging.FileHandler(log_file, encoding="utf-8")
        fh.setFormatter(JsonFormatter())
        fh.addFilter(mask)
        root.addHandler(fh)
    return root


def get_logger(name: str = "wpaudit") -> logging.Logger:
    if not name.startswith("wpaudit"):
        name = f"wpaudit.{name}"
    return logging.getLogger(name)
