"""CSV exporter (one row per finding and per vulnerability)."""

from __future__ import annotations

import csv
import io

from ..models.report import ScanReport


def render_csv(report: ScanReport) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["type", "severity", "id", "component", "version", "title", "url", "fixed_in", "source"])
    for f in report.findings:
        writer.writerow(["finding", f.severity.value, f.id, "", "", f.title, f.url, "", f.kind])
    for vf in report.vulnerabilities:
        v = vf.vulnerability
        writer.writerow(
            [
                "vulnerability",
                v.severity.value,
                v.id,
                f"{vf.component.kind.value}/{vf.component.slug}",
                str(vf.installed_version or ""),
                v.title,
                report.target.url,
                str(v.fixed_in or ""),
                v.source,
            ]
        )
    return buf.getvalue()
