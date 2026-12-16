#!/usr/bin/env python3
"""Build built-in vulnerability templates from the public OSV WordPress ecosystem export.

Source: https://osv-vulnerabilities.storage.googleapis.com/WordPress/all.zip
(each entry is an OSV JSON with package ecosystem WordPress:Plugin / WordPress:Theme /
WordPress:Core and ECOSYSTEM version ranges).  Output: YAML bundles under
src/wpaudit/data/templates/vulns/osv-*.yaml; one template per (component, CVE).
"""

from __future__ import annotations

import argparse
import json
import math
import re
import sys
import urllib.request
import zipfile
from collections import Counter
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from wpaudit.models.common import Severity, severity_from_cvss  # noqa: E402
from wpaudit.versioning import Constraint, Version  # noqa: E402

OSV_URL = "https://osv-vulnerabilities.storage.googleapis.com/WordPress/all.zip"
DEFAULT_OUT = ROOT / "src" / "wpaudit" / "data" / "templates" / "vulns"
ECOSYSTEM_MAP = {
    "WordPress:Plugin": "plugin",
    "WordPress:Theme": "theme",
    "WordPress:Core": "core",
}
SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*$")
LONG_ID_RE = re.compile(r"^CVE-\d{4}-\d+$")
MAX_TITLE = 240
MAX_DESC = 600
MAX_REFS = 5


def cvss31_score(vector: str) -> float | None:
    """Base score for CVSS v3.0 / v3.1 vectors (no temporal/environmental metrics)."""
    try:
        metrics = dict(part.split(":", 1) for part in vector.split("/")[1:])
        av = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[metrics["AV"]]
        ac = {"L": 0.77, "H": 0.44}[metrics["AC"]]
        changed = metrics.get("S") == "C"
        pr_map = {"N": 0.85, "L": 0.68, "H": 0.5} if changed else {"N": 0.85, "L": 0.62, "H": 0.27}
        pr = pr_map[metrics["PR"]]
        ui = {"N": 0.85, "R": 0.62}[metrics["UI"]]
        cia = {"H": 0.56, "L": 0.22, "N": 0.0}
        iss = 1 - (1 - cia[metrics["C"]]) * (1 - cia[metrics["I"]]) * (1 - cia[metrics["A"]])
        if changed:
            impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
        else:
            impact = 6.42 * iss
        exploitability = 8.22 * av * ac * pr * ui
        if impact <= 0:
            return 0.0
        base = min(1.08 * (impact + exploitability), 10.0) if changed else min(impact + exploitability, 10.0)
        return math.ceil(base * 10 - 1e-9) / 10
    except (KeyError, ValueError, IndexError):
        return None


def severity_for(record: dict[str, Any]) -> tuple[Severity, float | None]:
    for item in record.get("severity") or []:
        if item.get("type") in ("CVSS_V3", "CVSS_V2"):
            score = cvss31_score(str(item.get("score", "")))
            if score is not None:
                return severity_from_cvss(score), score
    # CVSS v4 vectors are not scored here (only a handful of entries); keep them visible.
    for item in record.get("severity") or []:
        if item.get("type") == "CVSS_V4" and str(item.get("score", "")).startswith("CVSS:4.0/"):
            return Severity.medium, None
    return Severity.medium, None


def _valid_version(raw: str) -> str | None:
    raw = raw.strip()
    if not raw or raw == "0":
        return None
    parsed = Version.parse(raw)
    if parsed.unknown or not parsed.release:
        return None
    return raw


def parse_rules(record: dict[str, Any]) -> list[dict[str, Any]]:
    """Convert ECOSYSTEM event ranges into template version_rules."""
    rules: list[dict[str, Any]] = []
    seen: set[tuple[str, str | None]] = set()
    for affected in record.get("affected") or []:
        for rng in affected.get("ranges") or []:
            if rng.get("type") != "ECOSYSTEM":
                continue
            introduced: str | None = None
            intro_bad = False
            for event in rng.get("events") or []:
                if not isinstance(event, dict):
                    continue
                if "introduced" in event:
                    raw = str(event["introduced"])
                    if raw == "0":
                        introduced, intro_bad = None, False
                    else:
                        introduced = _valid_version(raw)
                        intro_bad = introduced is None
                    continue
                for key, op in (("fixed", "<"), ("last_affected", "<=")):
                    if key not in event:
                        continue
                    fixed_raw = _valid_version(str(event[key]))
                    if fixed_raw is None or intro_bad:
                        introduced, intro_bad = None, False
                        continue
                    constraint = f"{op} {fixed_raw}"
                    if introduced:
                        constraint = f">= {introduced}, {constraint}"
                    try:
                        Constraint(constraint)
                    except Exception:  # noqa: BLE001
                        introduced, intro_bad = None, False
                        continue
                    rule_key = (constraint, fixed_raw if key == "fixed" else None)
                    if rule_key not in seen:
                        seen.add(rule_key)
                        rule: dict[str, Any] = {"constraint": constraint}
                        if introduced:
                            rule["introduced_in"] = introduced
                        if key == "fixed":
                            rule["fixed_in"] = fixed_raw
                        rules.append(rule)
                    introduced, intro_bad = None, False
    return rules


def _pick_refs(record: dict[str, Any]) -> list[str]:
    urls: list[str] = []
    for ref in record.get("references") or []:
        url = ref.get("url") if isinstance(ref, dict) else None
        if isinstance(url, str) and url.startswith(("http://", "https://")):
            if url.startswith("https://wordpress.org/plugins/") or "wordpress.org/themes/" in url:
                rank = 0
            elif "patchstack.com" in url or "wordfence.com" in url:
                rank = 1
            elif "nvd.nist.gov" in url:
                rank = 2
            elif "cvelistv5" in url.lower():
                rank = 5
            else:
                rank = 3
            urls.append((rank, url))  # type: ignore[arg-type]
    urls.sort(key=lambda item: item[0])  # type: ignore[index]
    out: list[str] = []
    for _rank, url in urls:  # type: ignore[misc]
        if url not in out:
            out.append(url)
        if len(out) >= MAX_REFS:
            break
    return out


def _truncate(text: str, limit: int) -> str:
    text = " ".join(str(text or "").split())
    if len(text) <= limit:
        return text
    return text[: limit - 1].rstrip() + "…"


def _slug_for(record: dict[str, Any]) -> tuple[str, str] | None:
    """Return (target, normalized slug) or None when the record has no usable package."""
    for affected in record.get("affected") or []:
        package = affected.get("package") or {}
        target = ECOSYSTEM_MAP.get(package.get("ecosystem", ""))
        if target is None:
            continue
        if target == "core":
            return "core", "wordpress"
        name = str(package.get("name") or "").strip().lower().replace("_", "-")
        if not SLUG_RE.match(name):
            continue
        return target, name
    return None


def collect_templates(records: list[dict[str, Any]], existing_ids: set[str]) -> tuple[list[dict[str, Any]], Counter[str]]:
    stats: Counter[str] = Counter()
    merged: dict[tuple[str, str, str], dict[str, Any]] = {}
    for record in records:
        cve = str(record.get("id") or "").strip()
        if not LONG_ID_RE.match(cve):
            stats["skip:not_cve"] += 1
            continue
        pkg = _slug_for(record)
        if pkg is None:
            stats["skip:bad_package"] += 1
            continue
        target, slug = pkg
        rules = parse_rules(record)
        if not rules:
            stats["skip:no_valid_range"] += 1
            continue
        key = (target, slug, cve)
        severity, cvss = severity_for(record)
        if key in merged:
            entry = merged[key]
            known = {(r["constraint"], r.get("fixed_in")) for r in entry["version_rules"]}
            for rule in rules:
                if (rule["constraint"], rule.get("fixed_in")) not in known:
                    entry["version_rules"].append(rule)
            for ref in _pick_refs(record):
                if ref not in entry["vuln"]["references"]:
                    entry["vuln"]["references"].append(ref)
            entry["vuln"]["references"] = entry["vuln"]["references"][:MAX_REFS]
            stats["merged"] += 1
            continue

        title = _truncate(str(record.get("summary") or f"{cve} in {slug}"), MAX_TITLE)
        description = _truncate(str(record.get("details") or title), MAX_DESC)
        references = _pick_refs(record)
        tags = [target, "cve"]
        db = record.get("database_specific") or {}
        for cwe in (db.get("cwe_ids") or [])[:3]:
            cwe_text = str(cwe).lower()
            if cwe_text.startswith("cwe-"):
                tags.append(cwe_text.replace("_", "-"))
        template_id = f"vuln-{slug}-{cve.lower()}" if target != "core" else f"vuln-core-{cve.lower()}"
        if template_id in existing_ids:
            stats["skip:id_collision"] += 1
            continue
        if len(template_id) > 150:
            stats["skip:id_too_long"] += 1
            continue

        scope: dict[str, Any] = {"target": target, "mode": "passive"}
        if target != "core":
            scope["slug"] = slug
        vuln: dict[str, Any] = {
            "cve": cve,
            "title": title,
            "description": description,
            "severity": severity.value,
            "references": references,
        }
        if cvss is not None:
            vuln["cvss"] = cvss
        template: dict[str, Any] = {
            "schema": 1,
            "id": template_id,
            "info": {
                "name": title,
                "author": "osv-wordpress",
                "severity": severity.value,
                "tags": tags,
                "cve": [cve],
            },
            "scope": scope,
            "version_rules": [
                {**rule, "severity": severity.value, "cve": cve} for rule in rules
            ],
            "vuln": vuln,
        }
        merged[key] = template
        stats[f"template:{target}"] += 1
        stats[f"severity:{severity.value}"] += 1
        stats["rules"] += len(rules)
    return sorted(merged.values(), key=lambda t: t["id"]), stats


def _load_zip(path: Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    with zipfile.ZipFile(path) as zf:
        for name in sorted(zf.namelist()):
            if not name.endswith(".json"):
                continue
            try:
                data = json.loads(zf.read(name))
            except (ValueError, KeyError):
                continue
            if isinstance(data, dict):
                records.append(data)
    return records


def download_zip(dest: Path) -> None:
    print(f"downloading {OSV_URL} -> {dest}")
    req = urllib.request.Request(OSV_URL, headers={"User-Agent": "wpinspect-build/0.1"})
    with urllib.request.urlopen(req, timeout=180) as resp:
        dest.write_bytes(resp.read())


def _existing_ids(out_dir: Path) -> set[str]:
    ids: set[str] = set()
    for path in _dir_files_skip_osv(out_dir):
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        if isinstance(raw, dict) and isinstance(raw.get("id"), str):
            ids.add(raw["id"])
    return ids


def _dir_files_skip_osv(out_dir: Path) -> list[Path]:
    return [p for p in sorted(out_dir.glob("*.yaml")) if not p.name.startswith("osv-")]


def write_bundles(templates: list[dict[str, Any]], out_dir: Path, shard_size: int) -> list[Path]:
    for old in out_dir.glob("osv-*.yaml"):
        old.unlink()
    paths: list[Path] = []
    total = len(templates)
    width = max(3, len(str(max(1, (total + shard_size - 1) // shard_size))))
    for idx in range(0, total, shard_size):
        shard = templates[idx : idx + shard_size]
        number = idx // shard_size
        path = out_dir / f"osv-{number:0{width}d}.yaml"
        payload = {"templates": shard}
        header = (
            "# Generated by scripts/build_vuln_templates.py from the OSV WordPress export.\n"
            "# Do not edit by hand; rerun the script to refresh.\n"
        )
        body = yaml.safe_dump(payload, allow_unicode=True, sort_keys=False, default_flow_style=False, width=4096)
        path.write_text(header + body, encoding="utf-8")
        paths.append(path)
    write_index(templates, out_dir, paths)
    return paths


def write_index(templates: list[dict[str, Any]], out_dir: Path, bundle_paths: list[Path]) -> Path:
    """Compact runtime index for the YAML bundles (JSON + gzip)."""
    import gzip

    sources = {p.name: p.stat().st_size for p in bundle_paths}
    payload = {"schema": 1, "sources": sources, "templates": templates}
    raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    index_path = out_dir / "osv-index.json.gz"
    index_path.write_bytes(gzip.compress(raw, compresslevel=6, mtime=0))
    print(f"index: {index_path} ({index_path.stat().st_size:,} bytes, raw json {len(raw):,})")
    return index_path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--osv-zip", type=Path, default=Path("/tmp/wpinspect-osv-wordpress.zip"))
    parser.add_argument("--download", action="store_true", help="download the OSV archive first")
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--shard-size", type=int, default=500)
    parser.add_argument("--shards-dir", type=Path, default=None, help="write shards to another directory (dry run)")
    args = parser.parse_args(argv)

    if args.download or not args.osv_zip.exists():
        args.osv_zip.parent.mkdir(parents=True, exist_ok=True)
        download_zip(args.osv_zip)

    records = _load_zip(args.osv_zip)
    out_dir = args.out_dir
    out_dir.mkdir(parents=True, exist_ok=True)
    existing = _existing_ids(out_dir)
    templates, stats = collect_templates(records, existing)
    target_dir = args.shards_dir or out_dir
    target_dir.mkdir(parents=True, exist_ok=True)
    paths = write_bundles(templates, target_dir, args.shard_size)

    print(f"records: {len(records)}")
    print(f"templates: {len(templates)} in {len(paths)} bundle(s)")
    print(f"rules: {stats.get('rules', 0)}")
    for key in sorted(stats):
        if key.startswith(("template:", "severity:", "skip:")):
            print(f"  {key}: {stats[key]}")
    sizes = sum(p.stat().st_size for p in paths)
    print(f"bundle bytes: {sizes:,}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
