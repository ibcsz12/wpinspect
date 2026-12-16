"""Live scan progress state: stages, ETA, HTTP counters and event feed.

The object is deliberately renderer-agnostic. The Rich console progress view and
the Textual TUI both poll :meth:`ScanProgress.snapshot`; plain output and tests can
subscribe a lightweight listener that is notified on stage/finding transitions.
"""

from __future__ import annotations

import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Callable, Literal

StageStatus = Literal["pending", "running", "done", "error", "skipped"]

_STAGE_DEFAULT_TOTALS: dict[str, int | None] = {
    "templates": 1,
    "core": 5,
    "wp_version": 7,
    "plugins": None,
    "themes": None,
    "users": 2,
    "findings": None,
    "waf": 1,
    "vuln": 1,
}


@dataclass
class StageState:
    name: str
    label: str
    status: StageStatus = "pending"
    current: int = 0
    total: int | None = None
    started_at: float | None = None
    finished_at: float | None = None
    detail: str = ""

    def elapsed_s(self, now: float) -> float:
        if self.started_at is None:
            return 0.0
        end = self.finished_at if self.finished_at is not None else now
        return max(0.0, end - self.started_at)

    def eta_s(self, now: float) -> float | None:
        if self.status != "running":
            return 0.0 if self.status == "done" else None
        if not self.total or self.current <= 0 or self.started_at is None:
            return None
        elapsed = max(0.001, now - self.started_at)
        rate = self.current / elapsed
        remaining = max(0, self.total - self.current)
        if rate <= 0:
            return None
        return remaining / rate

    def percent(self) -> float | None:
        if not self.total or self.total <= 0:
            return None
        return min(100.0, 100.0 * self.current / self.total)

    def snapshot(self, now: float) -> dict[str, Any]:
        return {
            "name": self.name,
            "label": self.label,
            "status": self.status,
            "current": self.current,
            "total": self.total,
            "elapsed_s": self.elapsed_s(now),
            "eta_s": self.eta_s(now),
            "percent": self.percent(),
            "detail": self.detail,
        }


@dataclass
class ProgressEvent:
    ts: float
    kind: str
    message: str
    stage: str | None = None
    url: str | None = None
    status: int | None = None
    elapsed_ms: float | None = None


@dataclass
class ScanProgress:
    target: str = ""
    mode: str = "passive"
    threads: int = 8
    started_at: float = field(default_factory=time.monotonic)
    finished_at: float | None = None
    stages: dict[str, StageState] = field(default_factory=dict)
    events: deque[ProgressEvent] = field(default_factory=lambda: deque(maxlen=400))
    findings_found: int = 0
    vulns_found: int = 0
    errors_found: int = 0
    requests_seen: int = 0
    cached_seen: int = 0
    retries_seen: int = 0
    timeouts_seen: int = 0
    blocked_seen: int = 0
    listeners: list[Callable[[str, dict[str, Any]], None]] = field(default_factory=list)

    # ---------------------------------------------------------------- lifecycle
    def configure(self, *, target: str, mode: str, threads: int) -> None:
        self.target = target
        self.mode = mode
        self.threads = threads
        self.started_at = time.monotonic()
        self.finished_at = None
        self.stages.clear()
        self.events.clear()
        self.findings_found = 0
        self.vulns_found = 0
        self.errors_found = 0
        self.requests_seen = 0
        self.cached_seen = 0
        self.retries_seen = 0
        self.timeouts_seen = 0
        self.blocked_seen = 0

    def finish(self) -> None:
        if self.finished_at is None:
            self.finished_at = time.monotonic()
            now = self.finished_at
            for stage in self.stages.values():
                if stage.status == "running":
                    stage.status = "done"
                    stage.finished_at = now
            self._notify("scan_done", {})

    def subscribe(self, listener: Callable[[str, dict[str, Any]], None]) -> None:
        self.listeners.append(listener)

    def _notify(self, kind: str, data: dict[str, Any]) -> None:
        for listener in list(self.listeners):
            try:
                listener(kind, data)
            except Exception:  # a broken listener must never break the scan
                pass

    # ------------------------------------------------------------------- stages
    def register_stage(self, name: str, label: str, total: int | None = None) -> None:
        if name not in self.stages:
            self.stages[name] = StageState(
                name=name,
                label=label,
                total=total if total is not None else _STAGE_DEFAULT_TOTALS.get(name),
            )

    def stage_start(self, name: str, total: int | None = None, detail: str = "") -> None:
        stage = self.stages.setdefault(name, StageState(name=name, label=name))
        stage.status = "running"
        stage.started_at = time.monotonic()
        stage.finished_at = None
        stage.current = 0
        stage.detail = detail
        if total is not None:
            stage.total = total
        self._notify("stage_start", stage.snapshot(time.monotonic()))

    def stage_set_total(self, name: str, total: int | None) -> None:
        stage = self.stages.get(name)
        if stage is not None:
            stage.total = total

    def stage_advance(self, name: str, n: int = 1, detail: str | None = None) -> None:
        stage = self.stages.get(name)
        if stage is None:
            return
        stage.current += n
        if stage.total is not None and stage.current > stage.total:
            stage.current = stage.total
        if detail is not None:
            stage.detail = detail
        self._notify("stage_progress", stage.snapshot(time.monotonic()))

    def stage_detail(self, name: str, detail: str) -> None:
        stage = self.stages.get(name)
        if stage is not None:
            stage.detail = detail

    def stage_done(self, name: str, detail: str = "") -> None:
        stage = self.stages.get(name)
        if stage is None:
            return
        stage.status = "done"
        if stage.started_at is None:
            stage.started_at = time.monotonic()
        stage.finished_at = time.monotonic()
        if stage.total is not None:
            stage.current = stage.total
        if detail:
            stage.detail = detail
        self._notify("stage_done", stage.snapshot(time.monotonic()))

    def stage_error(self, name: str, detail: str = "") -> None:
        stage = self.stages.get(name)
        if stage is None:
            return
        stage.status = "error"
        if stage.started_at is None:
            stage.started_at = time.monotonic()
        stage.finished_at = time.monotonic()
        if detail:
            stage.detail = detail
        self.errors_found += 1
        self._notify("stage_error", stage.snapshot(time.monotonic()))

    def stage_skip(self, name: str) -> None:
        stage = self.stages.get(name)
        if stage is not None and stage.status == "pending":
            stage.status = "skipped"
            stage.finished_at = stage.started_at

    # ------------------------------------------------------------------- events
    def add_event(
        self,
        kind: str,
        message: str,
        *,
        stage: str | None = None,
        url: str | None = None,
        status: int | None = None,
        elapsed_ms: float | None = None,
    ) -> None:
        self.events.append(
            ProgressEvent(
                ts=time.monotonic(),
                kind=kind,
                message=message,
                stage=stage,
                url=url,
                status=status,
                elapsed_ms=elapsed_ms,
            )
        )

    def request_finished(
        self,
        method: str,
        url: str,
        *,
        status: int | None = None,
        elapsed_ms: float | None = None,
        error: str | None = None,
        cached: bool = False,
        stage: str | None = None,
    ) -> None:
        self.requests_seen += 1
        if cached:
            self.cached_seen += 1
        if error:
            if "Timeout" in error or "timeout" in error:
                self.timeouts_seen += 1
            kind = "timeout" if ("Timeout" in error or "timeout" in error) else "error"
            label = f"{error}: {url}"
        else:
            kind = "request"
            code = status if status is not None else 0
            label = f"{code} {method} {url}"
            if cached:
                kind = "cache"
                label = f"cache {method} {url}"
        self.add_event(
            kind,
            label,
            stage=stage,
            url=url,
            status=status,
            elapsed_ms=elapsed_ms,
        )
        self._notify(kind, {"url": url, "status": status, "error": error})

    def retry_scheduled(self, url: str, attempt: int, delay_s: float) -> None:
        self.retries_seen += 1
        self.add_event("retry", f"retry #{attempt} in {delay_s:.2f}s: {url}", url=url)
        self._notify("retry", {"url": url, "attempt": attempt, "delay_s": delay_s})

    def finding_added(self, finding_id: str, severity: str, title: str, url: str = "") -> None:
        self.findings_found += 1
        self.add_event("finding", f"[{severity}] {title} ({url})", url=url)
        self._notify("finding", {"id": finding_id, "severity": severity, "title": title, "url": url})

    def vuln_added(self, vuln_id: str, severity: str, component: str, title: str = "") -> None:
        self.vulns_found += 1
        self.add_event("vuln", f"[{severity}] {vuln_id} {component} {title}".strip())
        self._notify("vuln", {"id": vuln_id, "severity": severity, "component": component, "title": title})

    def error_added(self, stage: str, kind: str, message: str, url: str | None = None) -> None:
        self.errors_found += 1
        self.add_event("error", f"{stage}: {kind}: {message}" + (f" ({url})" if url else ""), stage=stage, url=url)
        self._notify("error", {"stage": stage, "kind": kind, "message": message, "url": url})

    # ----------------------------------------------------------------- snapshot
    def elapsed_s(self, now: float | None = None) -> float:
        now = time.monotonic() if now is None else now
        end = self.finished_at if self.finished_at is not None else now
        return max(0.0, end - self.started_at)

    @property
    def finished(self) -> bool:
        return self.finished_at is not None

    def snapshot(self) -> dict[str, Any]:
        now = time.monotonic()
        stages = [stage.snapshot(now) for stage in self.stages.values()]
        active = [s for s in stages if s["status"] == "running"]
        etas = [s["eta_s"] for s in active if s["eta_s"] is not None]
        return {
            "target": self.target,
            "mode": self.mode,
            "threads": self.threads,
            "elapsed_s": self.elapsed_s(now),
            "finished": self.finished,
            "stages": stages,
            "active": len(active),
            "overall_eta_s": max(etas) if etas and len(etas) == len(active) else None,
            "findings": self.findings_found,
            "vulns": self.vulns_found,
            "errors": self.errors_found,
            "requests": self.requests_seen,
            "cached": self.cached_seen,
            "retries": self.retries_seen,
            "timeouts": self.timeouts_seen,
            "events": list(self.events)[-80:],
        }


def format_eta(seconds: float | None) -> str:
    if seconds is None:
        return "…"
    if seconds <= 0.05:
        return "0s"
    seconds = int(round(seconds))
    if seconds < 60:
        return f"{seconds}s"
    minutes, sec = divmod(seconds, 60)
    if minutes < 60:
        return f"{minutes}m{sec:02d}s"
    hours, minutes = divmod(minutes, 60)
    return f"{hours}h{minutes:02d}m"


def format_duration(seconds: float) -> str:
    if seconds < 60:
        return f"{seconds:.1f}s"
    minutes, sec = divmod(seconds, 60)
    return f"{int(minutes)}m{sec:04.1f}s"
