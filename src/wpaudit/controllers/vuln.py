"""Vulnerability stage: runs local templates and optional online providers on the inventory."""

from __future__ import annotations

from pathlib import Path

from ..config import AppConfig
from ..logging_setup import get_logger
from ..models.component import Component, ComponentInventory
from ..models.vulnerability import VulnFinding
from ..progress import ScanProgress
from ..templates.loader import load_templates
from ..vuln.cache import VulnCache
from ..vuln.engine import VulnAssessment, assess_local, dedupe_findings, match_online_vuln
from ..vuln.feeds import FeedClient
from ..vuln.providers.github import GitHubAdvisoriesProvider
from ..vuln.providers.nvd import NvdProvider
from ..vuln.providers.osv import OsvProvider
from ..vuln.providers.seebug import SEEBUG_UA, SeebugProvider
from ..vuln.providers.wpscan import WordfenceProvider, WpscanProvider

_log = get_logger("stage.vuln")


class VulnStage:
    def __init__(self, config: AppConfig, cache: VulnCache | None = None) -> None:
        self.config = config
        self.cache = cache
        dirs: list[str | Path] | None = [Path(config.templates_dir)] if config.templates_dir else None
        self.templates, self.template_errors = load_templates(dirs)

    def _build_providers(self) -> list[object]:
        providers: list[object] = []
        # Only create a provider if we are actually allowed to go online.
        if not self.config.online_vuln:
            return providers
        feed = FeedClient()
        nvd_key = self.config.nvd_api_key.get_secret_value() if self.config.nvd_api_key else None
        providers.append(OsvProvider(feed=feed))
        providers.append(NvdProvider(feed=feed, api_key=nvd_key))
        gh_token = self.config.github_token.get_secret_value() if self.config.github_token else None
        providers.append(GitHubAdvisoriesProvider(feed=feed, token=gh_token))
        api_token = self.config.api_token.get_secret_value() if self.config.api_token else None
        if api_token:
            providers.append(WpscanProvider(token=api_token, feed=FeedClient(headers={"Authorization": f"Token token={api_token}"})))
            providers.append(WordfenceProvider(token=api_token, feed=FeedClient(headers={"Authorization": f"Bearer {api_token}"})))
        if self.config.seebug:
            providers.append(SeebugProvider(feed=FeedClient(headers={"User-Agent": SEEBUG_UA})))
        return providers

    @staticmethod
    def _publish_progress(progress: ScanProgress | None, findings: list[VulnFinding]) -> None:
        if progress is None:
            return
        for vf in findings:
            component = f"{vf.component.kind.value}/{vf.component.slug}@{vf.installed_version}"
            progress.vuln_added(vf.vulnerability.id, vf.vulnerability.severity.value, component, vf.vulnerability.title)

    async def run(self, inventory: ComponentInventory, progress: ScanProgress | None = None) -> VulnAssessment:
        if progress is not None:
            progress.stage_start("vuln", detail="local templates")
        local_templates = [t for t in self.templates.values() if t.version_rules]
        assessment = assess_local(inventory, local_templates)
        assessment.errors.extend(f"{e.source}: {e.message}" for e in self.template_errors)
        if progress is not None:
            progress.stage_advance("vuln", detail=f"{len(local_templates)} templates")

        if not self.config.online_vuln:
            assessment.findings = dedupe_findings(assessment.findings)
            self._publish_progress(progress, assessment.findings)
            if progress is not None:
                progress.stage_set_total("vuln", 1)
                if progress.stages["vuln"].current == 0:
                    progress.stage_advance("vuln")
                else:
                    progress.stages["vuln"].total = progress.stages["vuln"].current
                progress.stage_done("vuln", detail=f"{len(assessment.findings)} findings")
            return assessment

        providers = self._build_providers()
        candidates: list[VulnFinding] = []
        comps = _components(inventory)
        if progress is not None:
            progress.stage_set_total("vuln", 1 + len(providers) * len(comps))
        try:
            for provider in providers:
                assessment.providers_used.append(getattr(provider, "name", "provider"))
                candidate_only = bool(getattr(provider, "candidate_only", False))
                for comp in comps:
                    if comp.version is None or comp.version.unknown:
                        # Candidates without a version cannot be tied to any advisory either.
                        if candidate_only:
                            continue
                    try:
                        fetched = await self._fetch_with_cache(provider, comp)
                    except Exception as exc:  # noqa: BLE001
                        assessment.errors.append(f"{getattr(provider, 'name', 'provider')}: {exc}")
                        if progress is not None:
                            progress.stage_advance("vuln", detail=f"{getattr(provider, 'name', 'provider')}: error")
                        continue
                    if progress is not None:
                        progress.stage_advance(
                            "vuln", detail=f"{getattr(provider, 'name', 'provider')} / {comp.slug}"
                        )
                    for vuln in fetched:
                        if comp.version is not None and match_online_vuln(vuln, comp, comp.version):
                            assessment.assessed = True
                            assessment.findings.append(
                                VulnFinding(
                                    component=comp,
                                    vulnerability=vuln,
                                    installed_version=comp.version,
                                    confidence=comp.confidence,
                                    matched_by=f"online:{vuln.source}",
                                )
                            )
                        elif candidate_only:
                            # Seebug exposes no version ranges: keep it as an advisory
                            # candidate and never flip ``assessed`` on its own.
                            candidates.append(
                                VulnFinding(
                                    component=comp,
                                    vulnerability=vuln,
                                    installed_version=comp.version,
                                    confidence=min(comp.confidence, 0.35),
                                    matched_by=f"online:{vuln.source}:candidate",
                                )
                            )
            seebug = next((p for p in providers if getattr(p, "name", "") == "seebug"), None)
            if isinstance(seebug, SeebugProvider):
                await self._enrich_cves(assessment, seebug)
            self._merge_candidates(assessment, candidates)
        finally:
            for provider in providers:
                close = getattr(provider, "close", None)
                if close is not None:
                    try:
                        await close()
                    except Exception:  # noqa: BLE001
                        pass

        assessment.findings = dedupe_findings(assessment.findings)
        self._publish_progress(progress, assessment.findings)
        if progress is not None:
            progress.stage_done("vuln", detail=f"{len(assessment.findings)} findings")
        return assessment

    @staticmethod
    def _merge_candidates(assessment: VulnAssessment, candidates: list[VulnFinding]) -> None:
        """Fold SeeBug candidates into the findings list.

        A candidate that shares (kind, slug, CVE) with an existing finding only
        contributes its reference; otherwise it is appended as a candidate and
        leaves ``assessment.assessed`` untouched.
        """
        index: dict[tuple[str, str, str], VulnFinding] = {
            (f.component.kind.value, f.component.slug, f.vulnerability.id): f
            for f in assessment.findings
        }
        for cand in candidates:
            key = (cand.component.kind.value, cand.component.slug, cand.vulnerability.id)
            existing = index.get(key)
            if existing is not None:
                for ref in cand.vulnerability.references:
                    if ref not in existing.vulnerability.references:
                        existing.vulnerability.references.append(ref)
                continue
            index[key] = cand
            assessment.findings.append(cand)

    async def _enrich_cves(self, assessment: VulnAssessment, seebug: SeebugProvider) -> None:
        """Add SeeBug references/PoC flags to CVE findings from other sources (capped, cached)."""
        from ..models.vulnerability import Vulnerability

        cves: list[str] = []
        for finding in assessment.findings:
            vid = finding.vulnerability.id.upper()
            if vid.startswith("CVE-") and finding.vulnerability.source != "seebug" and vid not in cves:
                cves.append(vid)
        for cve in cves[:10]:
            refs: list[Vulnerability] | None = None
            if self.cache is not None:
                cached = self.cache.get("seebug", "cve", cve.lower(), None)
                if cached is not None:
                    try:
                        refs = [Vulnerability.model_validate(item) for item in cached]
                    except Exception:  # noqa: BLE001
                        refs = None
            if refs is None:
                try:
                    refs = await seebug.lookup_cve(cve)
                except Exception as exc:  # noqa: BLE001
                    assessment.errors.append(f"seebug lookup {cve}: {exc}")
                    continue
                if self.cache is not None:
                    self.cache.put(
                        "seebug", "cve", cve.lower(), None,
                        [v.model_dump(mode="json") for v in refs],
                    )
            if not refs:
                continue
            ref = refs[0]
            for finding in assessment.findings:
                if finding.vulnerability.id.upper() != cve:
                    continue
                for url in ref.references:
                    if url not in finding.vulnerability.references:
                        finding.vulnerability.references.append(url)
                desc = finding.vulnerability.description
                if "seebug" not in desc.lower():
                    finding.vulnerability.description = f"{desc} {ref.description}".strip()[:2000]

    async def _fetch_with_cache(self, provider: object, comp: Component):
        source = getattr(provider, "name", "provider")
        version_raw = comp.version.raw if comp.version else None
        if self.cache is not None:
            cached = self.cache.get(source, comp.kind.value, comp.slug, version_raw)
            if cached is not None:
                from ..models.vulnerability import Vulnerability

                return [Vulnerability.model_validate(item) for item in cached]
        vulns = await provider.fetch(comp)  # type: ignore[attr-defined]
        if self.cache is not None:
            self.cache.put(source, comp.kind.value, comp.slug, version_raw, [v.model_dump(mode="json") for v in vulns])
        return vulns


def _components(inventory: ComponentInventory) -> list[Component]:
    out: list[Component] = []
    if inventory.core is not None:
        out.append(inventory.core)
    out.extend(inventory.plugins)
    out.extend(inventory.themes)
    return out
