"""wpinspect CLI entry point (typer)."""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from typing import Optional

import typer

from . import __version__
from .config import AppConfig, load_config
from .errors import ConfigError
from .logging_setup import setup_logging
from .models.common import DetectionMode, Severity
from .models.report import ScanReport
from .reporting import console as console_report
from .reporting import csv_report, json_report, markdown, sarif, webhook
from .reporting import diff as diff_mod
from .utils import build_target

app = typer.Typer(
    name="wpinspect",
    add_completion=False,
    no_args_is_help=True,
    help="Local WordPress security audit CLI. Use only on sites you are authorized to test.",
)

AUTH_WARNING = (
    "AUTHORIZATION REQUIRED: run wpinspect only against WordPress sites you own or have "
    "explicit written permission to test. Default detection mode is passive."
)


def _print_banner(cfg: AppConfig) -> None:
    if cfg.no_banner or cfg.quiet:
        return
    typer.echo(AUTH_WARNING, err=True)


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"wpinspect {__version__}")
        raise typer.Exit()


def _run_scan(cfg: AppConfig) -> ScanReport:
    from .progress import ScanProgress
    from .reporting.progress_ui import run_scan_with_progress

    if not cfg.target:
        raise ConfigError("target URL is required (pass a URL or set WPINSPECT_TARGET / WPAUDIT_TARGET)")

    try:
        report = run_scan_with_progress(cfg, ScanProgress())
    except KeyboardInterrupt:
        typer.echo("interrupted", err=True)
        raise typer.Exit(130) from None
    return report


def _emit_output(cfg: AppConfig, report: ScanReport) -> int:
    fmt = cfg.format
    if fmt == "json":
        content = json_report.render_json(report)
    elif fmt == "sarif":
        content = sarif.render_sarif(report)
    elif fmt == "csv":
        content = csv_report.render_csv(report)
    elif fmt == "markdown":
        content = markdown.render_markdown(report)
    else:
        content = ""

    if fmt == "console":
        console_report.render_console(report, no_color=cfg.no_color, quiet=cfg.quiet)
    else:
        if cfg.output:
            json_report.write_output(cfg.output, content)
            if not cfg.quiet:
                typer.echo(f"wrote {cfg.output}", err=True)
        else:
            typer.echo(content)

    exit_code = 0
    if report.errors and not report.interrupted:
        exit_code = 1
    if report.interrupted:
        exit_code = 130

    if cfg.diff:
        try:
            previous = json_report.load_report(cfg.diff)
        except Exception as exc:  # noqa: BLE001
            typer.echo(f"cannot load diff baseline {cfg.diff}: {exc}", err=True)
            return 1
        d = diff_mod.compute_diff(previous, report)
        if not cfg.quiet:
            typer.echo(
                f"diff: +{len(d.new_findings)} findings, +{len(d.new_vulns)} vulns "
                f"(-{len(d.resolved_findings)} findings, -{len(d.resolved_vulns)} vulns)",
                err=True,
            )
            for key, old, new in d.version_changes:
                typer.echo(f"  {key}: {old} -> {new}", err=True)
        for vf in d.new_vulns:
            if vf.vulnerability.severity.rank >= Severity.high.rank:
                exit_code = max(exit_code, 2)
        for f in d.new_findings:
            if f.severity.rank >= Severity.high.rank:
                exit_code = max(exit_code, 2)

    return exit_code


def _send_webhook_if_needed(cfg: AppConfig, report: ScanReport) -> None:
    if not cfg.webhook:
        return
    new_keys: set[str] | None = None
    if cfg.diff:
        try:
            previous = json_report.load_report(cfg.diff)
            d = diff_mod.compute_diff(previous, report)
            new_keys = set()
            for vf in d.new_vulns:
                new_keys.add(f"vuln|{vf.component.kind.value}|{vf.component.slug}|{vf.vulnerability.id}")
            for f in d.new_findings:
                new_keys.add(f"finding|{f.id}|{f.url}")
        except Exception:  # noqa: BLE001
            new_keys = None
    wh_cfg = webhook.WebhookConfig(
        url=cfg.webhook,
        min_severity=cfg.webhook_min_severity,
        telegram_token=cfg.telegram_token.get_secret_value() if cfg.telegram_token else None,
        telegram_chat_id=cfg.telegram_chat_id,
    )
    try:
        asyncio.run(webhook.send_webhook(wh_cfg, report, new_keys=new_keys))
    except Exception as exc:  # noqa: BLE001
        typer.echo(f"webhook failed: {exc}", err=True)


@app.command()
def scan(
    target: Optional[str] = typer.Argument(None, help="Target WordPress URL (https://site.tld)"),
    config_file: Optional[Path] = typer.Option(None, "--config", "-c", help="YAML config file"),
    detection_mode: Optional[DetectionMode] = typer.Option(
        None, "--detection-mode", "-m", help="passive|mixed|aggressive (default passive)"
    ),
    threads: Optional[int] = typer.Option(None, "--threads", "-t", min=1, max=50),
    throttle: Optional[int] = typer.Option(None, "--throttle", help="Delay between requests, ms"),
    jitter: Optional[int] = typer.Option(None, "--jitter", help="Random jitter added to throttle, ms"),
    timeout: Optional[float] = typer.Option(None, "--timeout", help="Per-request timeout, seconds"),
    retries: Optional[int] = typer.Option(None, "--retries", min=0, max=10),
    user_agent: Optional[str] = typer.Option(None, "--user-agent", "-u"),
    rotate_ua: bool = typer.Option(False, "--rotate-ua", help="Rotate User-Agent per request"),
    proxy: Optional[str] = typer.Option(None, "--proxy", help="HTTP/SOCKS5 proxy URL"),
    insecure: bool = typer.Option(
        False, "--insecure", help="Do not verify TLS certificates (needed for expired/self-signed certs)"
    ),
    api_token: Optional[str] = typer.Option(None, "--api-token", help="WPScan/Wordfence API token (enables online lookup)"),
    online_vuln: bool = typer.Option(False, "--online-vuln", help="Query free online vulnerability sources (OSV, NVD, GitHub, SeeBug)"),
    seebug: bool = typer.Option(True, "--seebug/--no-seebug", help="Use Seebug (Knownsec) as an additional online source when --online-vuln is on"),
    no_cache: bool = typer.Option(False, "--no-cache", help="Disable SQLite cache for this run"),
    db_path: Optional[str] = typer.Option(None, "--db-path", help="Override cache database path"),
    enumerate: Optional[str] = typer.Option(
        None, "--enumerate", "-e", help="Comma list: core,plugins,themes,users,findings,vulns"
    ),
    max_author_ids: Optional[int] = typer.Option(None, "--max-author-ids", min=1, max=1000),
    wordlist_plugins: Optional[str] = typer.Option(None, "--wordlist-plugins", help="Custom plugin slug wordlist"),
    wordlist_themes: Optional[str] = typer.Option(None, "--wordlist-themes", help="Custom theme slug wordlist"),
    wordlist_limit: Optional[int] = typer.Option(
        None,
        "--wordlist-limit",
        min=0,
        max=200000,
        help="Max slugs probed from a wordlist (0 = unlimited)",
    ),
    templates_dir: Optional[str] = typer.Option(None, "--templates-dir", help="Extra YAML templates directory"),
    format: Optional[str] = typer.Option(None, "--format", "-f", help="console|json|sarif|csv|markdown"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="Write report to file"),
    severity_min: Optional[Severity] = typer.Option(None, "--severity-min"),
    diff: Optional[str] = typer.Option(None, "--diff", help="Previous JSON report to diff against"),
    webhook_url: Optional[str] = typer.Option(None, "--webhook", help="Slack/Discord/Telegram webhook URL"),
    webhook_min_severity: Optional[Severity] = typer.Option(None, "--webhook-min-severity"),
    telegram_token: Optional[str] = typer.Option(None, "--telegram-token"),
    telegram_chat_id: Optional[str] = typer.Option(None, "--telegram-chat-id"),
    nvd_api_key: Optional[str] = typer.Option(None, "--nvd-api-key"),
    github_token: Optional[str] = typer.Option(None, "--github-token"),
    log_level: Optional[str] = typer.Option(None, "--log-level"),
    log_file: Optional[str] = typer.Option(None, "--log-file"),
    no_color: bool = typer.Option(False, "--no-color"),
    quiet: bool = typer.Option(False, "--quiet", "-q"),
    no_banner: bool = typer.Option(False, "--no-banner", help="Hide the authorization warning"),
    no_progress: bool = typer.Option(False, "--no-progress", help="Disable live progress output"),
    version: Optional[bool] = typer.Option(None, "--version", callback=_version_callback, is_eager=True),
) -> None:
    """Scan a WordPress site."""
    cli: dict[str, object] = {
        "target": target,
        "detection_mode": detection_mode.value if detection_mode else None,
        "threads": threads,
        "throttle_ms": throttle,
        "jitter_ms": jitter,
        "timeout_s": timeout,
        "retries": retries,
        "user_agent": user_agent,
        "rotate_ua": True if rotate_ua else None,
        "proxy": proxy,
        "insecure": True if insecure else None,
        "api_token": api_token,
        "online_vuln": True if online_vuln else None,
        "seebug": False if not seebug else None,
        "no_cache": True if no_cache else None,
        "db_path": db_path,
        "enumerate": enumerate,
        "max_author_ids": max_author_ids,
        "wordlist_plugins": wordlist_plugins,
        "wordlist_themes": wordlist_themes,
        "wordlist_limit": wordlist_limit,
        "templates_dir": templates_dir,
        "format": format,
        "output": output,
        "severity_min": severity_min.value if severity_min else None,
        "diff": diff,
        "webhook": webhook_url,
        "webhook_min_severity": webhook_min_severity.value if webhook_min_severity else None,
        "telegram_token": telegram_token,
        "telegram_chat_id": telegram_chat_id,
        "nvd_api_key": nvd_api_key,
        "github_token": github_token,
        "log_level": log_level,
        "log_file": log_file,
        "no_color": True if no_color else None,
        "quiet": True if quiet else None,
        "no_banner": True if no_banner else None,
        "no_progress": True if no_progress else None,
    }
    try:
        cfg = load_config(cli_overrides=cli, config_file=config_file)
    except ConfigError as exc:
        typer.echo(f"config error: {exc}", err=True)
        raise typer.Exit(1) from None
    if not cfg.target:
        typer.echo("error: target URL required", err=True)
        raise typer.Exit(1)
    try:
        build_target(cfg.target)
    except ValueError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(1) from None

    setup_logging(cfg.log_level, Path(cfg.log_file) if cfg.log_file else None)
    _print_banner(cfg)
    report = _run_scan(cfg)
    if cfg.severity_min and cfg.severity_min.rank > Severity.info.rank:
        pass  # exporters render the full report; severity_min reserved for future filtering
    if not cfg.insecure and any("CERTIFICATE_VERIFY_FAILED" in e.message or "certificate verify failed" in e.message for e in report.errors):
        typer.echo(
            "hint: TLS certificate verification failed; re-run with --insecure to scan sites with expired/self-signed certificates",
            err=True,
        )
    exit_code = _emit_output(cfg, report)
    _send_webhook_if_needed(cfg, report)
    raise typer.Exit(exit_code)


def main() -> None:
    argv = sys.argv[1:]
    if argv and argv[0] == "scan":
        argv = argv[1:]
    if not argv and sys.stdin.isatty() and sys.stdout.isatty():
        from .interactive import run_interactive

        try:
            code = run_interactive()
        except KeyboardInterrupt:
            typer.echo("interrupted", err=True)
            raise SystemExit(130) from None
        raise SystemExit(code)
    app(args=argv, prog_name="wpinspect")


if __name__ == "__main__":
    main()
