"""Diff between two JSON reports: new and resolved findings/vulnerabilities."""

from __future__ import annotations

from dataclasses import dataclass, field

from ..models.report import ScanReport, finding_fingerprint, vuln_fingerprint


@dataclass
class ReportDiff:
    new_findings: list = field(default_factory=list)
    resolved_findings: list = field(default_factory=list)
    new_vulns: list = field(default_factory=list)
    resolved_vulns: list = field(default_factory=list)
    version_changes: list[tuple[str, str, str]] = field(default_factory=list)


def _components(report: ScanReport) -> dict[str, str]:
    out: dict[str, str] = {}
    if report.wp_version and report.wp_version.version:
        out["core:wordpress"] = str(report.wp_version.version)
    for p in report.plugins:
        out[f"plugin:{p.slug}"] = str(p.version) if p.version else ""
    for t in report.themes:
        out[f"theme:{t.slug}"] = str(t.version) if t.version else ""
    return out


def compute_diff(previous: ScanReport, current: ScanReport) -> ReportDiff:
    diff = ReportDiff()
    prev_f = {finding_fingerprint(f): f for f in previous.findings}
    cur_f = {finding_fingerprint(f): f for f in current.findings}
    for key, f in cur_f.items():
        if key not in prev_f:
            diff.new_findings.append(f)
    for key, f in prev_f.items():
        if key not in cur_f:
            diff.resolved_findings.append(f)

    prev_v = {vuln_fingerprint(v): v for v in previous.vulnerabilities}
    cur_v = {vuln_fingerprint(v): v for v in current.vulnerabilities}
    for key, v in cur_v.items():
        if key not in prev_v:
            diff.new_vulns.append(v)
    for key, v in prev_v.items():
        if key not in cur_v:
            diff.resolved_vulns.append(v)

    prev_c = _components(previous)
    cur_c = _components(current)
    for key in sorted(set(prev_c) | set(cur_c)):
        a = prev_c.get(key, "")
        b = cur_c.get(key, "")
        if a != b:
            diff.version_changes.append((key, a or "absent", b or "absent"))
    return diff
