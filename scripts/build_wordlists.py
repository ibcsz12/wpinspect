#!/usr/bin/env python3
"""Harvest full WordPress.org plugin/theme slug lists into the bundled wordlists.

Sources:
  * WordPress.org plugins/info API (query_plugins, 250 per page, all pages)
  * WordPress.org themes/info API (query_themes, 250 per page, all pages)
  * slugs referenced by the OSV WordPress vulnerability export (optional --osv-dir)
  * the existing bundled lists (kept so older slugs are never dropped)

The API responses are cached under /tmp so reruns are fast and offline.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import re
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
WORDLIST_DIR = ROOT / "src" / "wpaudit" / "data" / "wordlists"
UA = "wpinspect-wordlist-builder/0.1 (+https://wordpress.org/)"
# ASCII directory names only: SVN carries legacy themes such as ``_base`` and
# ``Mooveit-Lite-production``; non-ASCII slugs are not reachable via clean URLs.
SLUG_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]*$")

PLUGINS_API = "https://api.wordpress.org/plugins/info/1.2/"
THEMES_API = "https://api.wordpress.org/themes/info/1.2/"
SVN_ROOTS = {
    "plugins": "https://plugins.svn.wordpress.org/",
    "themes": "https://themes.svn.wordpress.org/",
}


def _fetch_json(url: str, retries: int = 4, timeout: int = 60) -> dict[str, Any]:
    last_exc: Exception | None = None
    for attempt in range(retries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = json.load(resp)
            if isinstance(data, dict):
                return data
            raise ValueError(f"unexpected response type: {type(data).__name__}")
        except Exception as exc:  # noqa: BLE001
            last_exc = exc
            time.sleep(1.5 * (attempt + 1))
    raise RuntimeError(f"failed to fetch {url}: {last_exc}")


def _page_url(kind: str, page: int) -> str:
    base = PLUGINS_API if kind == "plugins" else THEMES_API
    action = "query_plugins" if kind == "plugins" else "query_themes"
    query = urllib.parse.urlencode(
        {
            "action": action,
            "request[page]": page,
            "request[per_page]": 250,
        }
    )
    return f"{base}?{query}"


def harvest(kind: str, workers: int, cache_path: Path, refresh: bool = False) -> list[str]:
    """Fetch every page for one kind and return unique non-empty slugs."""
    if cache_path.is_file() and not refresh:
        cached = json.loads(cache_path.read_text(encoding="utf-8"))
        if isinstance(cached, dict) and isinstance(cached.get("slugs"), list):
            return [str(s) for s in cached["slugs"]]

    first = _fetch_json(_page_url(kind, 1))
    info = first.get("info") or {}
    pages = int(info.get("pages") or 1)
    items = first.get(kind) or []
    print(f"{kind}: results={info.get('results')} pages={pages} first-page={len(items)}")

    def fetch_page(page: int) -> list[str]:
        data = _fetch_json(_page_url(kind, page))
        return [str(item.get("slug")) for item in (data.get(kind) or []) if item.get("slug")]

    slugs: list[str] = [str(item.get("slug")) for item in items if item.get("slug")]
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        futures = {pool.submit(fetch_page, page): page for page in range(2, pages + 1)}
        done = 0
        for fut in concurrent.futures.as_completed(futures):
            page = futures[fut]
            try:
                slugs.extend(fut.result())
            except Exception as exc:  # noqa: BLE001
                print(f"{kind}: page {page} failed: {exc}")
            done += 1
            if done % 40 == 0 or done == len(futures):
                print(f"{kind}: {done}/{len(futures)} pages fetched ({len(slugs)} slugs)")

    unique = sorted({s.strip() for s in slugs if s and s.strip()})
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    cache_path.write_text(json.dumps({"kind": kind, "pages": pages, "slugs": unique}), encoding="utf-8")
    return unique


def popular_slugs(kind: str, pages: int, cache_path: Path, refresh: bool = False) -> list[str]:
    """Fetch the top popular slugs (WordPress.org browse=popular) for bounded aggressive probing."""
    if cache_path.is_file() and not refresh:
        cached = json.loads(cache_path.read_text(encoding="utf-8"))
        if isinstance(cached, dict) and isinstance(cached.get("slugs"), list):
            return [str(s) for s in cached["slugs"]]
    action = "query_plugins" if kind == "plugins" else "query_themes"
    base = PLUGINS_API if kind == "plugins" else THEMES_API
    slugs: list[str] = []
    for page in range(1, pages + 1):
        query = urllib.parse.urlencode(
            {
                "action": action,
                "request[browse]": "popular",
                "request[per_page]": 250,
                "request[page]": page,
            }
        )
        data = _fetch_json(f"{base}?{query}")
        slugs.extend(str(item.get("slug")) for item in (data.get(kind) or []) if item.get("slug"))
    unique = list(dict.fromkeys(slugs))
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    cache_path.write_text(json.dumps({"kind": kind, "slugs": unique}), encoding="utf-8")
    return unique


def svn_slugs(kind: str, cache_path: Path, refresh: bool = False) -> list[str]:
    """List every top-level directory on the WordPress.org SVN root."""
    if cache_path.is_file() and not refresh:
        cached = json.loads(cache_path.read_text(encoding="utf-8"))
        if isinstance(cached, list):
            return [str(s) for s in cached]
    url = SVN_ROOTS[kind]
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=180) as resp:
        html = resp.read().decode("utf-8", "replace")
    names: set[str] = set()
    for href, _text in re.findall(r'<a href="([^"]+)">([^<]+)</a>', html):
        if not href.endswith("/") or href.startswith(("?", "http://", "https://")):
            continue
        name = urllib.parse.unquote(href.rstrip("/")).strip()
        if SLUG_RE.match(name):
            names.add(name)
    unique = sorted(names)
    cache_path.write_text(json.dumps(unique), encoding="utf-8")
    return unique


def osv_slugs(osv_dir: Path) -> tuple[set[str], set[str]]:
    plugins: set[str] = set()
    themes: set[str] = set()
    if not osv_dir.is_dir():
        return plugins, themes
    for path in osv_dir.glob("*.json"):
        try:
            record = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        for affected in record.get("affected") or []:
            package = affected.get("package") or {}
            ecosystem = package.get("ecosystem")
            name = str(package.get("name") or "").strip().lower().replace("_", "-")
            if not SLUG_RE.match(name):
                continue
            if ecosystem == "WordPress:Plugin":
                plugins.add(name)
            elif ecosystem == "WordPress:Theme":
                themes.add(name)
    return plugins, themes


def existing_slugs(path: Path) -> set[str]:
    if not path.is_file():
        return set()
    slugs: set[str] = set()
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            slugs.add(line)
    return slugs


def write_wordlist(path: Path, header: str, slugs: set[str]) -> None:
    ordered = sorted(s for s in slugs if SLUG_RE.match(s) and len(s) <= 200)
    body = "\n".join(ordered)
    path.write_text(f"{header}\n{body}\n", encoding="utf-8")
    print(f"wrote {path.name}: {len(ordered)} slugs, {path.stat().st_size:,} bytes")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workers", type=int, default=8)
    parser.add_argument("--cache-dir", type=Path, default=Path("/tmp/wpinspect-wordlists"))
    parser.add_argument("--refresh", action="store_true")
    parser.add_argument("--osv-dir", type=Path, default=Path("/tmp/osv_wp_all"))
    parser.add_argument("--out-dir", type=Path, default=WORDLIST_DIR)
    args = parser.parse_args(argv)

    out_dir: Path = args.out_dir
    out_dir.mkdir(parents=True, exist_ok=True)
    plugins_path = out_dir / "plugins.txt"
    themes_path = out_dir / "themes.txt"

    plugin_slugs = harvest("plugins", args.workers, args.cache_dir / "plugins.json", args.refresh)
    theme_slugs = harvest("themes", args.workers, args.cache_dir / "themes.json", args.refresh)
    svn_plugins = svn_slugs("plugins", args.cache_dir / "svn-plugins.json", args.refresh)
    svn_themes = svn_slugs("themes", args.cache_dir / "svn-themes.json", args.refresh)

    osv_plugins, osv_themes = osv_slugs(args.osv_dir)
    merged_plugins = existing_slugs(plugins_path) | set(plugin_slugs) | set(svn_plugins) | osv_plugins
    merged_themes = existing_slugs(themes_path) | set(theme_slugs) | set(svn_themes) | osv_themes

    write_wordlist(
        plugins_path,
        "# WordPress plugin slugs for aggressive detection. One slug per line.\n"
        "# Sources: WordPress.org API + SVN directory index + OSV WordPress export + seed list.\n"
        f"# Generated by scripts/build_wordlists.py ({len(merged_plugins)} slugs).",
        merged_plugins,
    )
    write_wordlist(
        themes_path,
        "# WordPress theme slugs for aggressive detection. One slug per line.\n"
        "# Sources: WordPress.org API + SVN directory index + OSV WordPress export + seed list.\n"
        f"# Generated by scripts/build_wordlists.py ({len(merged_themes)} slugs).",
        merged_themes,
    )

    popular_plugins = popular_slugs(
        "plugins", 2, args.cache_dir / "popular-plugins.json", args.refresh
    )
    popular_themes = popular_slugs(
        "themes", 1, args.cache_dir / "popular-themes.json", args.refresh
    )
    for name, kind, slugs in (
        ("plugins-popular.txt", "plugins", popular_plugins),
        ("themes-popular.txt", "themes", popular_themes),
    ):
        (out_dir / name).write_text(
            f"# Most popular WordPress {kind} (WordPress.org browse=popular).\n"
            f"# Bounded default for aggressive wordlist probing; full lists stay in {kind}.txt.\n"
            f"# Generated by scripts/build_wordlists.py ({len(slugs)} slugs).\n"
            + "\n".join(slugs)
            + "\n",
            encoding="utf-8",
        )
        print(f"wrote {name}: {len(slugs)} slugs")
    print(
        f"plugins: {len(merged_plugins)} (wp.org {len(plugin_slugs)}, svn {len(svn_plugins)}, osv {len(osv_plugins)})"
    )
    print(
        f"themes: {len(merged_themes)} (wp.org {len(theme_slugs)}, svn {len(svn_themes)}, osv {len(osv_themes)})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
