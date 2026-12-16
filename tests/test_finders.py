"""Finder parsing tests against a fake ScanContext (no network)."""

from __future__ import annotations

import pytest

from wpaudit.finders.plugin_version import asset_ver as plugin_asset_ver
from wpaudit.finders.plugin_version import readme as plugin_readme
from wpaudit.finders.theme_version import style as theme_style
from wpaudit.finders.users import rest_users
from wpaudit.finders.wp_version import feed_generators
from wpaudit.finders.wp_version import readme as core_readme
from wpaudit.http.client import HttpResponse
from wpaudit.versioning import Version


class FakeCtx:
    def __init__(self, routes: dict[str, tuple[int, str]]):
        self.routes = routes

    def url(self, path: str) -> str:
        return "https://t.test/" + path.lstrip("/")

    async def get(self, path: str, **_kwargs: object) -> HttpResponse | None:
        entry = self.routes.get(path)
        if entry is None:
            return HttpResponse(url=self.url(path), status=404, headers={}, body=b"")
        status, text = entry
        headers = {"content-type": "text/html; charset=utf-8"}
        return HttpResponse(url=self.url(path), status=status, headers=headers, body=text.encode())


@pytest.mark.asyncio
async def test_plugin_readme_detect():
    ctx = FakeCtx({
        "wp-content/plugins/contact-form-7/readme.txt": (
            200,
            "=== Contact Form 7 ===\nStable tag: 5.3.1\nRequires PHP: 5.6\n",
        )
    })
    meta = await plugin_readme.detect(ctx, "contact-form-7")
    assert meta.present
    assert meta.version == Version.parse("5.3.1")
    assert meta.source == "readme:Stable tag"
    assert meta.display_name == "Contact Form 7"


@pytest.mark.asyncio
async def test_plugin_readme_absent():
    meta = await plugin_readme.detect(FakeCtx({}), "nope")
    assert not meta.present and meta.version is None


@pytest.mark.asyncio
async def test_theme_style_detect():
    ctx = FakeCtx({
        "wp-content/themes/astra/style.css": (
            200,
            "/*\nTheme Name: Astra\nVersion: 4.6.1\n*/\n",
        )
    })
    meta = await theme_style.detect(ctx, "astra")
    assert meta.present
    assert meta.version == Version.parse("4.6.1")
    assert meta.source == "style.css:Version"
    assert meta.display_name == "Astra"


def test_asset_version_extraction():
    html = '<script src="/wp-content/plugins/contact-form-7/includes/js/index.js?ver=5.3.1"></script>'
    got = plugin_asset_ver.extract_asset_version(html, "plugin", "contact-form-7", "https://t.test/")
    assert got is not None
    assert got[0] == Version.parse("5.3.1")


@pytest.mark.asyncio
async def test_core_readme_and_feed():
    readme_ctx = FakeCtx({
        "readme.html": (200, "<html><head><title>WordPress &rsaquo; ReadMe</title></head><body>Version 6.4.2</body></html>"),
    })
    res = await core_readme.find(readme_ctx)
    assert res is not None and res[0] == Version.parse("6.4.2") and res[1] == "readme:version"

    feed_ctx = FakeCtx({
        "feed/": (200, '<rss><channel><generator>https://wordpress.org/?v=6.4.2</generator></channel></rss>'),
    })
    res2 = await feed_generators.find(feed_ctx)
    assert res2 is not None and res2[0] == Version.parse("6.4.2")
    assert res2[1] == "rss_generator"


@pytest.mark.asyncio
async def test_rest_users():
    import json

    payload = [
        {"id": 1, "slug": "admin", "name": "admin"},
        {"id": 2, "name": "Editor"},
        {"slug": "bad-no-id"},
    ]
    ctx = FakeCtx({
        "wp-json/wp/v2/users?per_page=100&context=view": (200, json.dumps(payload)),
    })
    users = await rest_users.find(ctx)
    assert len(users) == 3
    assert users[0].slug == "admin" and users[0].id == 1 and users[0].source == "rest_api"
    assert users[1].slug == "Editor" and users[1].id == 2
    assert users[2].slug == "bad-no-id" and users[2].id is None


def test_wordlist_default_is_bounded_popular(tmp_path):
    import logging
    import types

    from wpaudit.config import AppConfig
    from wpaudit.finders.plugins import known_locations

    ctx = types.SimpleNamespace(config=AppConfig(), logger=logging.getLogger("test"))
    slugs = known_locations.load_wordlist(ctx, "plugin")
    assert 0 < len(slugs) <= 500
    assert "elementor" in slugs

    ctx.config.wordlist_limit = 7
    assert len(known_locations.load_wordlist(ctx, "plugin")) == 7

    custom = tmp_path / "custom.txt"
    custom.write_text("\n".join(f"slug-{i}" for i in range(12)))
    ctx.config.wordlist_plugins = str(custom)
    ctx.config.wordlist_limit = 4
    assert known_locations.load_wordlist(ctx, "plugin") == [
        "slug-0",
        "slug-1",
        "slug-2",
        "slug-3",
    ]
    ctx.config.wordlist_limit = 0
    assert len(known_locations.load_wordlist(ctx, "plugin")) == 12


@pytest.mark.asyncio
async def test_probe_slugs_cancellation_drains_tasks():
    import asyncio
    import logging
    import types

    from wpaudit.finders.plugins import known_locations

    class HangingCtx:
        logger = logging.getLogger("test")
        progress = types.SimpleNamespace(stage_advance=lambda *a, **k: None)

        async def url(self, path: str) -> str:
            return "https://t.test/" + path

        async def get(self, path: str, **_kwargs: object):
            await asyncio.Event().wait()

    task = asyncio.create_task(known_locations.probe_slugs(HangingCtx(), ["a", "b", "c"]))
    await asyncio.sleep(0.01)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    await asyncio.sleep(0)
    pending = [t for t in asyncio.all_tasks() if t is not asyncio.current_task()]
    assert pending == []
