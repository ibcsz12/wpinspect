"""Rich console report renderer."""

from __future__ import annotations

from rich.console import Console

from ..models.report import ScanReport
from .progress_ui import stats_summary_lines

_SEV_STYLE = {
    "critical": "bold white on red",
    "high": "bold red",
    "medium": "yellow",
    "low": "cyan",
    "info": "dim",
}


def render_console(report: ScanReport, no_color: bool = False, quiet: bool = False) -> None:
    console = Console(no_color=no_color, highlight=False, soft_wrap=True)
    if quiet:
        return
    console.print(f"[bold]Target:[/bold] {report.target.url}")
    console.print(
        f"[bold]Mode:[/bold] {report.detection_mode.value}   "
        f"[bold]Requests:[/bold] {report.stats.requests} (cached {report.stats.cached})   "
        f"[bold]Time:[/bold] {report.stats.duration_ms / 1000:.1f}s"
    )
    if report.waf and report.waf.name:
        console.print(f"[bold]WAF:[/bold] {report.waf.name} (confidence {report.waf.confidence:.2f})")
        if report.waf.blocked_urls:
            console.print(f"  blocked URLs: {len(report.waf.blocked_urls)}")

    console.print()
    console.print("[bold underline]Core[/bold underline]")
    if report.wp_version:
        c = report.wp_version
        ver = str(c.version) if c.version else "unknown"
        console.print(f"  WordPress {ver}  [dim]({c.version_source}, confidence {c.confidence:.2f})[/dim]")
    else:
        console.print("  [dim]not determined[/dim]")

    console.print()
    console.print(f"[bold underline]Plugins ({len(report.plugins)})[/bold underline]")
    for p in report.plugins:
        ver = str(p.version) if p.version else "unknown"
        console.print(f"  {p.slug} {ver}  [dim]({p.version_source or 'detected'}, {p.confidence:.2f})[/dim]")

    console.print()
    console.print(f"[bold underline]Themes ({len(report.themes)})[/bold underline]")
    for t in report.themes:
        ver = str(t.version) if t.version else "unknown"
        console.print(f"  {t.slug} {ver}  [dim]({t.version_source or 'detected'}, {t.confidence:.2f})[/dim]")

    console.print()
    console.print(f"[bold underline]Users ({len(report.users)})[/bold underline]")
    for u in report.users:
        uid = f"#{u.id} " if u.id is not None else ""
        console.print(f"  {uid}{u.slug}" + (f" ({u.display_name})" if u.display_name else "") + f" [dim]({u.source})[/dim]")

    if report.findings:
        console.print()
        console.print(f"[bold underline]Findings ({len(report.findings)})[/bold underline]")
        for f in sorted(report.findings, key=lambda x: -x.severity.rank):
            style = _SEV_STYLE.get(f.severity.value, "")
            console.print(f"  [{style}]{f.severity.value:8s}[/{style}] {f.title}  [dim]{f.url}[/dim]")
            if f.evidence:
                console.print(f"           [dim]{f.evidence[:160]}[/dim]")

    if report.vulnerabilities:
        console.print()
        console.print(f"[bold underline]Vulnerabilities ({len(report.vulnerabilities)})[/bold underline]")
        for vf in report.vulnerabilities:
            v = vf.vulnerability
            style = _SEV_STYLE.get(v.severity.value, "")
            comp = f"{vf.component.kind.value}/{vf.component.slug}@{vf.installed_version}"
            console.print(
                f"  [{style}]{v.severity.value:8s}[/{style}] {v.id}  {comp}  [dim]{v.title}[/dim]"
            )
            if v.fixed_in:
                console.print(f"           fixed in {v.fixed_in}")
    elif report.vuln_verdict == "not_assessed":
        console.print()
        console.print("[dim]Vulnerability verdict: not assessed (pass --online-vuln or provide templates)[/dim]")

    if report.errors:
        console.print()
        console.print(f"[bold yellow]Errors ({len(report.errors)})[/bold yellow]")
        for e in report.errors[:20]:
            console.print(f"  [dim]{e.stage}: {e.kind}: {e.message}[/dim]")

    if report.stats.stage_ms or report.stats.request_wall_ms:
        console.print()
        console.print("[bold underline]Timing[/bold underline]")
        for line in stats_summary_lines(report.stats):
            console.print(f"  [dim]{line}[/dim]")
