"""Vulnerability engine, providers (mocked HTTP) and cache."""

from __future__ import annotations

import httpx
import pytest

from wpaudit.cache.db import CacheDB
from wpaudit.models.common import ComponentKind, DetectionMode, Severity
from wpaudit.models.component import Component, ComponentInventory
from wpaudit.models.vulnerability import Vulnerability
from wpaudit.templates.loader import load_templates
from wpaudit.versioning import Version
from wpaudit.vuln.cache import VulnCache
from wpaudit.vuln.engine import assess_local, dedupe_findings, match_online_vuln
from wpaudit.vuln.feeds import FeedClient
from wpaudit.vuln.providers.github import GitHubAdvisoriesProvider
from wpaudit.vuln.providers.nvd import NvdProvider
from wpaudit.vuln.providers.osv import OsvProvider
from wpaudit.vuln.providers.seebug import SeebugProvider, _is_relevant, _severity_from_level
from wpaudit.vuln.providers.wpscan import WpscanProvider


def _comp(kind, slug, version):
    return Component(
        kind=kind,
        slug=slug,
        version=Version.parse(version) if version else None,
        version_source="test",
        confidence=0.8,
        detection=DetectionMode.passive,
    )


def test_local_template_match_and_no_verdict_without_version():
    templates, _ = load_templates()
    tpls = [t for t in templates.values() if t.version_rules]
    inv = ComponentInventory(plugins=[_comp(ComponentKind.plugin, "contact-form-7", "5.3.1")])
    res = assess_local(inv, tpls)
    assert res.assessed
    assert any(f.vulnerability.id == "CVE-2020-35489" for f in res.findings)

    # 5.3.2 fixes CVE-2020-35489 but is still inside later CF7 advisory ranges;
    # use a version beyond every bundled rule to assert a clean verdict.
    inv2 = ComponentInventory(plugins=[_comp(ComponentKind.plugin, "contact-form-7", "9.0")])
    res2 = assess_local(inv2, tpls)
    assert not res2.findings

    inv3 = ComponentInventory(plugins=[_comp(ComponentKind.plugin, "contact-form-7", "trunk")])
    res3 = assess_local(inv3, tpls)
    assert not res3.findings and not res3.assessed


def test_bundled_osv_templates_match_ranges():
    templates, errors = load_templates()
    assert not errors
    assert len([t for t in templates.values() if t.version_rules]) > 30000
    tpls = [t for t in templates.values() if t.version_rules]

    vulnerable = ComponentInventory(
        plugins=[
            _comp(ComponentKind.plugin, "cf-images", "1.10.2"),
            _comp(ComponentKind.plugin, "elementor", "3.0.0"),
        ]
    )
    res = assess_local(vulnerable, tpls)
    ids = {f.vulnerability.id for f in res.findings}
    assert "CVE-2026-9860" in ids
    assert len([f for f in res.findings if f.component.slug == "elementor"]) >= 10

    fixed = ComponentInventory(plugins=[_comp(ComponentKind.plugin, "cf-images", "1.10.3")])
    assert not assess_local(fixed, tpls).findings

    core = ComponentInventory(
        core=_comp(ComponentKind.core, "wordpress", "6.9.0"),
    )
    core_ids = {f.vulnerability.id for f in assess_local(core, tpls).findings}
    assert "CVE-2026-63030" in core_ids


def test_online_match_semantics():
    v = Vulnerability(id="CVE-X", fixed_in=Version.parse("2.0"))
    comp = _comp(ComponentKind.plugin, "x", "1.9")
    assert match_online_vuln(v, comp, comp.version)
    comp2 = _comp(ComponentKind.plugin, "x", "2.0")
    assert not match_online_vuln(v, comp2, comp2.version)
    v_no_fix = Vulnerability(id="CVE-Y")
    assert not match_online_vuln(v_no_fix, comp, comp.version)


def test_dedupe():
    a = _comp(ComponentKind.plugin, "x", "1.0")
    from wpaudit.models.vulnerability import VulnFinding

    f1 = VulnFinding(component=a, vulnerability=Vulnerability(id="CVE-1"), installed_version=a.version)
    f2 = VulnFinding(component=a, vulnerability=Vulnerability(id="CVE-1"), installed_version=a.version)
    assert len(dedupe_findings([f1, f2])) == 1


@pytest.mark.asyncio
async def test_osv_provider_mocked():
    def handler(request: httpx.Request) -> httpx.Response:
        assert str(request.url) == "https://api.osv.dev/v1/query"
        return httpx.Response(200, json={
            "vulns": [
                {
                    "id": "GHSA-xxxx",
                    "aliases": ["CVE-2020-35489"],
                    "summary": "Contact Form 7 bug",
                    "details": "details",
                    "affected": [{"ranges": [{"events": [{"introduced": "0"}, {"fixed": "5.3.2"}]}]}],
                    "database_specific": {"severity": "CRITICAL"},
                    "references": ["https://nvd.nist.gov/vuln/detail/CVE-2020-35489"],
                }
            ]
        })

    provider = OsvProvider(feed=FeedClient(transport=httpx.MockTransport(handler)))
    comp = _comp(ComponentKind.plugin, "contact-form-7", "5.3.1")
    vulns = await provider.fetch(comp)
    await provider.close()
    assert len(vulns) == 1
    assert vulns[0].id == "CVE-2020-35489"
    assert vulns[0].fixed_in == Version.parse("5.3.2")
    assert vulns[0].severity == Severity.critical


@pytest.mark.asyncio
async def test_nvd_provider_mocked():
    def handler(request: httpx.Request) -> httpx.Response:
        assert "services.nvd.nist.gov" in str(request.url)
        return httpx.Response(200, json={"vulnerabilities": [{
            "cve": {
                "id": "CVE-2021-1234",
                "descriptions": [{"lang": "en", "value": "The Foo Bar plugin for WordPress has SQLi"}],
                "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 8.8}}]},
                "references": [{"url": "https://example.test/advisory"}],
            }
        }]})

    provider = NvdProvider(feed=FeedClient(transport=httpx.MockTransport(handler)))
    comp = _comp(ComponentKind.plugin, "foo-bar", "1.0")
    vulns = await provider.fetch(comp)
    await provider.close()
    assert len(vulns) == 1
    assert vulns[0].cvss == 8.8
    assert vulns[0].severity == Severity.high


@pytest.mark.asyncio
async def test_github_provider_mocked():
    def handler(request: httpx.Request) -> httpx.Response:
        assert "api.github.com/advisories" in str(request.url)
        return httpx.Response(200, json=[{
            "ghsa_id": "GHSA-1111-2222-3333",
            "cve_id": "CVE-2022-0001",
            "summary": "Plugin X < 1.5 RCE",
            "severity": "critical",
            "cvss": {"score": 9.1},
            "vulnerabilities": [{"package": {"ecosystem": "composer"}, "vulnerable_version_range": ">= 1.0, < 1.5"}],
        }])

    provider = GitHubAdvisoriesProvider(feed=FeedClient(transport=httpx.MockTransport(handler)))
    comp = _comp(ComponentKind.plugin, "plugin-x", "1.2")
    vulns = await provider.fetch(comp)
    await provider.close()
    assert len(vulns) == 1
    assert vulns[0].id == "CVE-2022-0001"
    assert vulns[0].fixed_in == Version.parse("1.5")


@pytest.mark.asyncio
async def test_wpscan_provider_mocked():
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers.get("authorization") == "Token token=abc123"
        return httpx.Response(200, json={
            "contact-form-7": {
                "vulnerabilities": [{
                    "id": 10508,
                    "title": "CF7 < 5.3.2 - unrestricted file upload",
                    "cve": ["CVE-2020-35489"],
                    "cvss": {"score": 9.8},
                    "fixed_in": "5.3.2",
                    "references": {"cve": ["https://nvd.nist.gov/vuln/detail/CVE-2020-35489"]},
                }]
            }
        })

    provider = WpscanProvider(token="abc123", feed=FeedClient(transport=httpx.MockTransport(handler)))
    comp = _comp(ComponentKind.plugin, "contact-form-7", "5.3.1")
    vulns = await provider.fetch(comp)
    await provider.close()
    assert len(vulns) == 1
    assert vulns[0].id == "CVE-2020-35489"
    assert vulns[0].fixed_in == Version.parse("5.3.2")


def test_seebug_helpers():
    assert _severity_from_level(10) == Severity.critical
    assert _severity_from_level(8) == Severity.high
    assert _severity_from_level(5) == Severity.medium
    assert _severity_from_level(1) == Severity.low
    assert _is_relevant("woocommerce", "WordPress WooCommerce 2.4.12 RCE")
    assert _is_relevant("contact-form-7", "Contact Form 7 plugin file upload")
    assert not _is_relevant("contact-form-7", "WordPress core XSS")


@pytest.mark.asyncio
async def test_seebug_provider_mocked():
    def handler(request: httpx.Request) -> httpx.Response:
        assert str(request.url).startswith("https://www.seebug.org/api/search")
        kw = request.url.params.get("keywords")
        if kw and kw.upper() == "CVE-2020-35489":
            return httpx.Response(200, json={"count": 1, "next": None, "results": [{
                "id": 98384, "ssvid": "SSV-98384", "name": "WordPress Contact Form 7 upload",
                "summary": "CF7 unrestricted file upload", "cve_id": "CVE-2020-35489",
                "level": 9, "has_poc": True, "category": "文件上传",
            }]})
        return httpx.Response(200, json={"count": 2, "next": None, "results": [
            {"id": 91005, "ssvid": "SSV-91005", "name": "WordPress WooCommerce 2.4.12 远程命令执行漏洞",
             "summary": "WooCommerce RCE", "cve_id": "", "level": 8, "has_poc": True, "category": "命令执行"},
            {"id": 90001, "ssvid": "SSV-90001", "name": "WordPress core XSS",
             "summary": "unrelated", "cve_id": "CVE-2015-0001", "level": 4, "has_poc": False, "category": ""},
        ]})

    provider = SeebugProvider(feed=FeedClient(transport=httpx.MockTransport(handler)))
    comp = _comp(ComponentKind.plugin, "woocommerce", "2.4.11")
    vulns = await provider.fetch(comp)
    assert len(vulns) == 1
    assert vulns[0].id == "SSV-91005"
    assert vulns[0].severity == Severity.high
    assert vulns[0].references == ["https://www.seebug.org/vuldb/ssvid-91005"]
    assert "PoC available" in vulns[0].description
    refs = await provider.lookup_cve("CVE-2020-35489")
    await provider.close()
    assert len(refs) == 1
    assert refs[0].id == "CVE-2020-35489"
    assert refs[0].references == ["https://www.seebug.org/vuldb/ssvid-98384"]


def test_seebug_candidates_do_not_flip_assessed():
    from wpaudit.controllers.vuln import VulnStage
    from wpaudit.models.vulnerability import VulnFinding
    from wpaudit.vuln.engine import VulnAssessment

    comp = _comp(ComponentKind.plugin, "woocommerce", "2.4.11")
    cand = VulnFinding(
        component=comp,
        vulnerability=Vulnerability(id="SSV-91005", source="seebug", references=["https://www.seebug.org/vuldb/ssvid-91005"]),
        installed_version=comp.version,
        confidence=0.35,
        matched_by="online:seebug:candidate",
    )
    assessment = VulnAssessment(assessed=False)
    VulnStage._merge_candidates(assessment, [cand])
    assert assessment.assessed is False
    assert len(assessment.findings) == 1
    # Same CVE from a local template absorbs the SeeBug reference instead of duplicating.
    local = VulnFinding(
        component=comp,
        vulnerability=Vulnerability(id="CVE-X", source="template", references=[]),
        installed_version=comp.version,
    )
    dup = VulnFinding(
        component=comp,
        vulnerability=Vulnerability(id="CVE-X", source="seebug", references=["https://www.seebug.org/vuldb/ssvid-1"]),
        installed_version=comp.version,
    )
    a2 = VulnAssessment(assessed=True, findings=[local])
    VulnStage._merge_candidates(a2, [dup])
    assert len(a2.findings) == 1
    assert "https://www.seebug.org/vuldb/ssvid-1" in local.vulnerability.references


def test_vuln_cache_roundtrip():
    db = CacheDB(":memory:")
    cache = VulnCache(db)
    payload = [{"id": "CVE-1"}]
    cache.put("osv", "plugin", "x", "1.0", payload)
    assert cache.get("osv", "plugin", "x", "1.0") == payload
    assert cache.get("osv", "plugin", "x", "2.0") is None
    assert cache.get("osv", "plugin", "x", "1.0", now=9e12) is None
    db.close()
