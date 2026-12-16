"""Console progress lines (wifite-style scrolling log) and timing summary."""

from __future__ import annotations

import asyncio
import threading
from typing import Any

from rich.console import Console
from rich.markup import escape

from ..config import AppConfig
from ..models.report import ScanReport, ScanStats
from ..progress import ScanProgress, format_duration, format_eta


def format_clock(seconds: float) -> str:
    seconds = max(0.0, seconds)
    total = int(seconds)
    hours, rem = divmod(total, 3600)
    minutes, sec = divmod(rem, 60)
    return f"[{hours}:{minutes:02d}:{sec:02d}]"


def stats_summary_lines(stats: ScanStats) -> list[str]:
    total = stats.duration_ms / 1000.0
    wall = stats.request_wall_ms / 1000.0
    limiter = stats.limiter_wait_ms / 1000.0
    retry_sleep = stats.retry_sleep_ms / 1000.0
    lines = [
        (
            f"Time: {total:.1f}s total | http wall {wall:.1f}s | limiter wait {limiter:.1f}s | "
            f"retry sleep {retry_sleep:.1f}s | requests {stats.requests} (cached {stats.cached}, "
            f"retries {stats.retries}, timeouts {stats.timeouts}, transport errors {stats.transport_errors}, "
            f"blocked {stats.blocked}) | max concurrency {stats.max_concurrency}"
        )
    ]
    if stats.stage_ms:
        parts = [f"{name} {ms / 1000.0:.1f}s" for name, ms in stats.stage_ms.items()]
        lines.append("Stages: " + ", ".join(parts))
    return lines


def print_stats_summary(stats: ScanStats, console: Console | None = None) -> None:
    console = console or Console(stderr=True, highlight=False, soft_wrap=True)
    for line in stats_summary_lines(stats):
        console.print(f"[dim]{line}[/dim]", highlight=False)


def _stderr_console(cfg: AppConfig) -> Console:
    return Console(stderr=True, no_color=cfg.no_color, highlight=False, soft_wrap=True)


class ConsoleProgress:
    """Line-per-event console progress: appends, never repaints the screen."""

    def __init__(
        self,
        progress: ScanProgress,
        console: Console,
        *,
        heartbeat_s: float = 2.0,
        show_requests: bool = False,
    ) -> None:
        self.progress = progress
        self.console = console
        self.heartbeat_s = heartbeat_s
        self.show_requests = show_requests
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        progress.subscribe(self._on_event)

    # ------------------------------------------------------------------ output
    def _emit(self, tag: str, text: str, style: str = "") -> None:
        clock = format_clock(self.progress.elapsed_s())
        body = f"{tag} {escape(text)}"
        if style:
            self.console.print(f"[dim]{clock}[/dim] [{style}]{body}[/{style}]", highlight=False)
        else:
            self.console.print(f"[dim]{clock}[/dim] {body}", highlight=False)

    def _on_event(self, kind: str, data: dict[str, Any]) -> None:
        if kind == "stage_start":
            detail = f" — {escape(str(data['detail']))}" if data.get("detail") else ""
            self._emit("[+]", f"{data['label']} started{detail}", "cyan")
        elif kind == "stage_done":
            detail = f" — {data['detail']}" if data.get("detail") else ""
            self._emit(
                "[+]",
                f"{data['label']} done in {format_duration(float(data['elapsed_s']))}{detail}",
                "green",
            )
        elif kind == "stage_error":
            self._emit("[x]", f"{data['label']} failed: {data.get('detail', '')}", "red")
        elif kind == "finding":
            self._emit(
                "[!]",
                f"finding [{data['severity']}] {data['title']} — {data['url']}",
                "yellow",
            )
        elif kind == "vuln":
            self._emit(
                "[!]",
                f"vuln [{data['severity']}] {data['id']} {data['component']} — {data.get('title', '')}",
                "bold red",
            )
        elif kind == "retry":
            self._emit(
                "[~]",
                f"retry #{data['attempt']} in {data['delay_s']:.2f}s — {data['url']}",
                "cyan",
            )
        elif kind == "timeout":
            self._emit("[!]", f"timeout: {data.get('url', '')}", "red")
        elif kind == "error":
            self._emit(
                "[x]",
                f"{data.get('stage', '')}: {data.get('kind', '')}: {data.get('message', '')}",
                "red",
            )
        elif kind == "request" and self.show_requests:
            status = data.get("status")
            if status is not None and status >= 400:
                self._emit("[.]", f"http {status} {data.get('url', '')}", "dim")

    # --------------------------------------------------------------- heartbeat
    def _heartbeat_line(self) -> str:
        snap = self.progress.snapshot()
        running = [s for s in snap["stages"] if s["status"] == "running"]
        parts: list[str] = []
        for stage in running:
            if stage["total"]:
                pct = stage["percent"] or 0.0
                eta = format_eta(stage["eta_s"])
                parts.append(f"{stage['label']} {stage['current']}/{stage['total']} ({pct:.0f}%, eta {eta})")
            else:
                parts.append(f"{stage['label']} {stage['current']} done")
        if not parts:
            return ""
        elapsed = max(0.001, snap["elapsed_s"])
        rate = snap["requests"] / elapsed
        tail = (
            f"http {snap['requests']} req ({rate:.1f}/s)"
            f" cached {snap['cached']} retries {snap['retries']} timeouts {snap['timeouts']}"
            f" findings {snap['findings']} vulns {snap['vulns']} errors {snap['errors']}"
        )
        if snap["overall_eta_s"] is not None:
            tail = f"~{format_eta(snap['overall_eta_s'])} left | " + tail
        return " | ".join(parts) + " | " + tail

    def _run_heartbeat(self) -> None:
        while not self._stop.wait(self.heartbeat_s):
            if self.progress.finished:
                break
            line = self._heartbeat_line()
            if line:
                self._emit("[*]", line, "dim")

    def start(self) -> None:
        if self._thread is None and self.heartbeat_s > 0:
            self._thread = threading.Thread(target=self._run_heartbeat, name="progress-heartbeat", daemon=True)
            self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None


def run_scan_with_progress(
    cfg: AppConfig,
    progress: ScanProgress,
    *,
    heartbeat_s: float = 2.0,
) -> ScanReport:
    """Run ScanController while streaming wifite-style progress lines to stderr."""
    from ..controllers.scan import ScanController

    console = _stderr_console(cfg)
    show = not cfg.no_progress and not cfg.quiet

    async def _main() -> ScanReport:
        controller = ScanController(cfg, progress=progress)
        return await controller.run()

    viewer: ConsoleProgress | None = None
    if show:
        viewer = ConsoleProgress(progress, console, heartbeat_s=heartbeat_s)
        console.print(
            f"[bold][+] wpinspect[/bold] {escape(str(cfg.target or ''))} "
            f"[dim]({cfg.detection_mode.value}, {cfg.threads} threads)[/dim]",
            highlight=False,
        )
        viewer.start()
    try:
        report = asyncio.run(_main())
    finally:
        if viewer is not None:
            viewer.stop()

    if show and viewer is not None:
        elapsed = report.stats.duration_ms / 1000.0
        console.print(
            f"[dim]{format_clock(elapsed)}[/dim] [bold green][+] scan finished in "
            f"{format_duration(elapsed)}[/bold green]",
            highlight=False,
        )
        print_stats_summary(report.stats, console)
    return report
