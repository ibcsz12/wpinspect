"""Markdown report exporter."""

from __future__ import annotations

from ..models.report import ScanReport


def render_markdown(report: ScanReport) -> str:
    lines: list[str] = []
    lines.append(f"# WordPress audit — {report.target.url}")
    lines.append("")
    lines.append(f"- Started: {report.started_at.isoformat()}")
    lines.append(f"- Finished: {report.finished_at.isoformat()}")
    lines.append(f"- Detection mode: **{report.detection_mode.value}**")
    lines.append(f"- Requests: {report.stats.requests} (cached {report.stats.cached})")
    lines.append(f"- Vulnerability verdict: **{report.vuln_verdict}**")
    if report.waf and report.waf.name:
        lines.append(f"- WAF: **{report.waf.name}** (confidence {report.waf.confidence:.2f})")
    lines.append("")

    lines.append("## Core")
    if report.wp_version and report.wp_version.version:
        c = report.wp_version
        lines.append(f"WordPress **{c.version}** ({c.version_source}, confidence {c.confidence:.2f})")
    else:
        lines.append("Not determined.")
    lines.append("")

    lines.append("## Plugins")
    if report.plugins:
        lines.append("| Slug | Version | Source | Confidence |")
        lines.append("|---|---|---|---|")
        for p in report.plugins:
            lines.append(f"| {p.slug} | {p.version or 'unknown'} | {p.version_source or ''} | {p.confidence:.2f} |")
    else:
        lines.append("None detected.")
    lines.append("")

    lines.append("## Themes")
    if report.themes:
        lines.append("| Slug | Version | Source | Confidence |")
        lines.append("|---|---|---|---|")
        for t in report.themes:
            lines.append(f"| {t.slug} | {t.version or 'unknown'} | {t.version_source or ''} | {t.confidence:.2f} |")
    else:
        lines.append("None detected.")
    lines.append("")

    lines.append("## Users")
    if report.users:
        for u in report.users:
            uid = f"#{u.id} " if u.id is not None else ""
            lines.append(f"- {uid}`{u.slug}`" + (f" — {u.display_name}" if u.display_name else ""))
    else:
        lines.append("None detected.")
    lines.append("")

    lines.append("## Findings")
    if report.findings:
        lines.append("| Severity | Title | URL |")
        lines.append("|---|---|---|")
        for f in sorted(report.findings, key=lambda x: -x.severity.rank):
            lines.append(f"| {f.severity.value} | {f.title} | {f.url} |")
    else:
        lines.append("None.")
    lines.append("")

    lines.append("## Vulnerabilities")
    if report.vulnerabilities:
        lines.append("| Severity | ID | Component | Installed | Fixed in | Title |")
        lines.append("|---|---|---|---|---|---|")
        for vf in report.vulnerabilities:
            v = vf.vulnerability
            lines.append(
                f"| {v.severity.value} | {v.id} | {vf.component.kind.value}/{vf.component.slug} | "
                f"{vf.installed_version} | {v.fixed_in or ''} | {v.title} |"
            )
    else:
        lines.append("Not assessed." if report.vuln_verdict == "not_assessed" else "None.")
    lines.append("")

    if report.errors:
        lines.append("## Errors")
        for e in report.errors:
            lines.append(f"- `{e.stage}` {e.kind}: {e.message}")
        lines.append("")
    return "\n".join(lines)
