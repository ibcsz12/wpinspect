"""SARIF 2.1.0 exporter."""

from __future__ import annotations

import hashlib
from typing import Any

from .. import __version__
from ..models.report import ScanReport, vuln_fingerprint

_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}


def render_sarif(report: ScanReport) -> str:
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    def add_rule(rule_id: str, name: str, description: str, severity: str, references: list[str]) -> None:
        if rule_id in rules:
            return
        rules[rule_id] = {
            "id": rule_id,
            "name": name,
            "shortDescription": {"text": name},
            "fullDescription": {"text": description or name},
            "helpUri": references[0] if references else "https://wordpress.org/documentation/article/hardening-wordpress/",
            "properties": {"security-severity": str(_sev_score(severity)), "tags": ["security", "wordpress"]},
        }

    for f in report.findings:
        add_rule(f.id, f.title, f.description, f.severity.value, f.references)
        results.append(
            {
                "ruleId": f.id,
                "level": _LEVEL.get(f.severity.value, "note"),
                "message": {"text": f"{f.title} ({f.evidence[:160]})" if f.evidence else f.title},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.url}}}],
                "partialFingerprints": {
                    "wpaudit/v1": hashlib.sha256(f"{f.id}|{f.url}".encode()).hexdigest()
                },
                "properties": {"severity": f.severity.value, "kind": f.kind},
            }
        )

    for vf in report.vulnerabilities:
        v = vf.vulnerability
        rule_id = f"vuln-{vf.component.kind.value}-{vf.component.slug}-{v.id}"
        add_rule(rule_id, v.title or v.id, v.description, v.severity.value, v.references)
        results.append(
            {
                "ruleId": rule_id,
                "level": _LEVEL.get(v.severity.value, "warning"),
                "message": {
                    "text": f"{vf.component.kind.value}/{vf.component.slug} {vf.installed_version}: {v.title or v.id} (fixed in {v.fixed_in})"
                },
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": report.target.url}}}],
                "partialFingerprints": {
                    "wpaudit/v1": hashlib.sha256(vuln_fingerprint(vf).encode()).hexdigest()
                },
                "properties": {"severity": v.severity.value, "fixed_in": str(v.fixed_in) if v.fixed_in else None},
            }
        )

    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "wpaudit",
                        "version": __version__,
                        "informationUri": "https://github.com/",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    import json

    return json.dumps(doc, indent=2, ensure_ascii=False)


def _sev_score(severity: str) -> float:
    return {"critical": 9.5, "high": 8.0, "medium": 5.5, "low": 3.0, "info": 0.0}.get(severity, 0.0)
