"""CLI smoke tests: version, help and target validation."""

from __future__ import annotations

from typer.testing import CliRunner

from wpaudit.cli import app

runner = CliRunner()


def test_version():
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert "wpinspect" in result.stdout


def test_missing_target():
    result = runner.invoke(app, ["--no-banner"])
    assert result.exit_code == 1
    assert "target" in (result.output or "").lower()


def test_bad_scheme():
    result = runner.invoke(app, ["ftp://example.test", "--no-banner"])
    assert result.exit_code == 1
