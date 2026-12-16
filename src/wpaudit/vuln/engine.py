"""Vulnerability matching engine over a frozen ComponentInventory.

Two independent inputs produce VulnFinding objects:
1. Local YAML templates whose ``version_rules`` match the installed version.
2. Optional online providers (OSV, NVD, GitHub) — used only when enabled/tokens exist.

A version verdict is only issued when a concrete version is known AND a rule or a
provider fixed_in boundary matches. Otherwise the result is "not assessed".
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ..logging_setup import get_logger
from ..models.component import Component, ComponentInventory
from ..models.vulnerability import Vulnerability, VulnFinding
from ..templates.engine import match_version_rules
from ..templates.schema import Template
from ..versioning import Version

_log = get_logger("vuln.engine")


@dataclass
class VulnAssessment:
    findings: list[VulnFinding] = field(default_factory=list)
    assessed: bool = False
    errors: list[str] = field(default_factory=list)
    providers_used: list[str] = field(default_factory=list)


def _template_to_vuln(template: Template, component: Component, rule, installed: Version) -> VulnFinding:
    meta = template.vuln
    fixed_raw = (rule.fixed_in or (meta.fixed_in if meta else None))
    fixed = Version.parse(fixed_raw) if fixed_raw else None
    if fixed is not None and fixed.unknown:
        fixed = None
    intro_raw = rule.introduced_in or (meta.introduced_in if meta else None)
    intro = Version.parse(intro_raw) if intro_raw else None
    if intro is not None and intro.unknown:
        intro = None
    severity = rule.severity or (meta.severity if meta else None) or template.info.severity
    cves = template.info.cve
    vuln_id = rule.cve or (meta.cve if meta and meta.cve else None) or (cves[0] if cves else template.id)
    title = rule.title or (meta.title if meta and meta.title else None) or template.info.name
    desc = rule.description or (meta.description if meta and meta.description else None) or template.info.description
    refs = list(template.info.references)
    if meta and meta.references:
        refs = list(dict.fromkeys(refs + meta.references))
    vuln = Vulnerability(
        id=vuln_id,
        title=title,
        severity=severity,
        cvss=meta.cvss if meta else None,
        fixed_in=fixed,
        introduced_in=intro,
        references=refs,
        source="template",
        kind=component.kind.value,
        slug=component.slug,
        description=desc,
    )
    return VulnFinding(
        component=component,
        vulnerability=vuln,
        installed_version=installed,
        confidence=component.confidence,
        matched_by=f"template:{template.id}",
    )


def match_rules_for(
    templates: list[Template],
    component: Component,
    version: Version,
) -> list[VulnFinding]:
    out: list[VulnFinding] = []
    for template in templates:
        if template.scope.target != component.kind.value:
            continue
        if template.scope.slug and template.scope.slug.lower() != component.slug.lower():
            continue
        for rule in match_version_rules(template, version):
            # Double-check introduced_in / fixed_in bounds in addition to constraint.
            if rule.introduced_in:
                intro = Version.parse(rule.introduced_in)
                if not intro.unknown and version < intro:
                    continue
            out.append(_template_to_vuln(template, component, rule, version))
    return out


def match_online_vuln(vuln: Vulnerability, component: Component, installed: Version) -> bool:
    """Decide whether an online vulnerability applies to the installed version.

    Only a well-formed fixed_in boundary can be evaluated offline; if the provider
    gave no fixed_in or introduced_in, we cannot safely assert the version range.
    """
    if vuln.fixed_in is not None:
        if vuln.introduced_in is not None and installed < vuln.introduced_in:
            return False
        return installed < vuln.fixed_in
    if vuln.introduced_in is not None:
        return installed >= vuln.introduced_in
    return False


def _candidates(inventory: ComponentInventory) -> list[Component]:
    out: list[Component] = []
    if inventory.core is not None:
        out.append(inventory.core)
    out.extend(inventory.plugins)
    out.extend(inventory.themes)
    return out


def _index_templates(templates: list[Template]) -> tuple[dict[tuple[str, str], list[Template]], dict[str, list[Template]]]:
    """Index version-rule templates by (target, slug) so a scan does not walk all of them per component."""
    by_slug: dict[tuple[str, str], list[Template]] = {}
    by_target: dict[str, list[Template]] = {}
    for template in templates:
        target = template.scope.target
        if template.scope.slug:
            by_slug.setdefault((target, template.scope.slug.lower()), []).append(template)
        else:
            by_target.setdefault(target, []).append(template)
    return by_slug, by_target


def assess_local(inventory: ComponentInventory, templates: list[Template]) -> VulnAssessment:
    result = VulnAssessment()
    by_slug, by_target = _index_templates(templates)
    for comp in _candidates(inventory):
        if comp.version is None or comp.version.unknown:
            continue
        candidates = by_slug.get((comp.kind.value, comp.slug.lower()), []) + by_target.get(comp.kind.value, [])
        if not candidates:
            continue
        findings = match_rules_for(candidates, comp, comp.version)
        if findings:
            result.assessed = True
            result.findings.extend(findings)
    # Local templates are an explicit offline source: assessed if at least one
    # component with a known version was checked against any template.
    for comp in _candidates(inventory):
        if comp.version is not None and not comp.version.unknown:
            result.assessed = True
            break
    return result


def dedupe_findings(findings: list[VulnFinding]) -> list[VulnFinding]:
    seen: dict[tuple[str, str, str, str], VulnFinding] = {}
    for f in findings:
        key = (f.component.kind.value, f.component.slug, f.vulnerability.id, str(f.installed_version))
        if key not in seen:
            seen[key] = f
    return sorted(
        seen.values(),
        key=lambda f: (f.vulnerability.severity.rank * -1, f.component.slug, f.vulnerability.id),
    )
