"""Exception hierarchy. Scan-level failures are captured as models.ScanError instead of raising."""

from __future__ import annotations


class WpauditError(Exception):
    """Base class for all wpaudit errors."""


class ConfigError(WpauditError):
    """Invalid CLI/config/env combination."""


class HttpRequestError(WpauditError):
    """A request failed after all retry attempts."""

    def __init__(self, url: str, kind: str, message: str) -> None:
        super().__init__(f"{kind}: {message} ({url})")
        self.url = url
        self.kind = kind
        self.message = message


class TemplateError(WpauditError):
    """A YAML template failed to load or validate."""

    def __init__(self, source: str, message: str) -> None:
        super().__init__(f"{source}: {message}")
        self.source = source
        self.message = message


class ProviderError(WpauditError):
    """An online vulnerability provider failed."""


class VersionError(WpauditError):
    """Invalid version string or constraint."""
