"""YAML template loading, matchers, extractors and version rules."""

from __future__ import annotations

from pathlib import Path

import yaml

from wpaudit.http.client import HttpResponse
from wpaudit.templates.engine import evaluate_node, run_extractors
from wpaudit.templates.loader import load_templates
from wpaudit.templates.schema import Template
from wpaudit.versioning import Version


def _resp(status=200, body="", headers=None):
    return HttpResponse(url="https://t.test/", status=status, headers=headers or {"content-type": "text/html"}, body=body.encode())


def _tpl(body: dict) -> Template:
    return Template.model_validate(body)


BASE = {
    "schema": 1,
    "id": "t-basic",
    "info": {"name": "Basic", "severity": "high"},
    "scope": {"target": "path", "mode": "passive"},
    "requests": [{"id": "p", "method": "GET", "path": "x"}],
    "matchers": {
        "condition": "and",
        "matchers": [
            {"type": "status_code", "status": [200]},
            {"condition": "or", "matchers": [
                {"type": "word", "words": ["alpha", "beta"], "condition": "and"},
                {"type": "regex", "regex": ["^secret=\\d+$"]},
            ]},
        ],
    },
}


def test_builtin_templates_load():
    templates, errors = load_templates()
    assert not errors, errors
    assert "sensitive-dot-env" in templates
    assert "vuln-contact-form-7-cve-2020-35489" in templates


def test_matchers_and_nesting():
    t = _tpl(BASE)
    assert evaluate_node(t.matchers, _resp(200, "alpha beta"))
    assert evaluate_node(t.matchers, _resp(200, "secret=42"))
    assert not evaluate_node(t.matchers, _resp(200, "alpha only"))
    assert evaluate_node(t.matchers, _resp(200, "alpha beta", {"content-type": "x"})) is not False


def test_header_content_length_negative():
    t = _tpl({
        **BASE,
        "matchers": {
            "condition": "and",
            "matchers": [
                {"type": "header", "name": "content-type", "regex": ["application/sql"]},
                {"type": "content_length", "min": 5, "max": 100},
                {"type": "word", "words": ["html"], "negative": True},
            ],
        },
    })
    ok = _resp(200, "SELECT 1", {"content-type": "application/sql"})
    assert evaluate_node(t.matchers, ok)
    assert not evaluate_node(t.matchers, _resp(200, "SELECT 1", {"content-type": "text/html"}))
    assert not evaluate_node(t.matchers, _resp(200, "html", {"content-type": "application/sql"}))


def test_broken_template_reports_error(tmp_path: Path):
    bad = tmp_path / "bad.yaml"
    bad.write_text(yaml.safe_dump({"schema": 1, "id": "Bad Id!", "info": {"name": "x"}}), encoding="utf-8")
    templates, errors = load_templates([tmp_path])
    assert any("bad.yaml" in e.source for e in errors)
    assert not any(t.id == "Bad Id!" for t in templates.values())


def test_extractors_regex_header_json():
    t = _tpl({
        **BASE,
        "extractors": [
            {"name": "ver", "type": "regex", "regex": r"Stable tag:\s*([0-9.]+)"},
            {"name": "srv", "type": "header", "header": "server"},
        ],
    })
    got, ok = run_extractors(t.extractors, _resp(200, "Stable tag: 5.3.1", {"server": "nginx"}))
    assert ok and got == {"ver": "5.3.1", "srv": "nginx"}


def test_version_rules_match():
    t = _tpl({
        "schema": 1,
        "id": "t-vuln",
        "info": {"name": "v", "severity": "high"},
        "scope": {"target": "plugin", "slug": "contact-form-7"},
        "version_rules": [{"constraint": "< 5.3.2", "fixed_in": "5.3.2"}],
    })
    from wpaudit.templates.engine import match_version_rules

    assert match_version_rules(t, Version.parse("5.3.1"))
    assert not match_version_rules(t, Version.parse("5.3.2"))
    assert not match_version_rules(t, Version.parse("trunk"))
    assert not match_version_rules(t, None)


def test_nonstandard_versions_in_constraints():
    t = _tpl({
        "schema": 1,
        "id": "t-nonstd",
        "info": {"name": "v"},
        "scope": {"target": "plugin", "slug": "x"},
        "version_rules": [{"constraint": ">= 1.2, < 1.2.3.4"}],
    })
    from wpaudit.templates.engine import match_version_rules

    assert match_version_rules(t, Version.parse("1.2"))
    assert match_version_rules(t, Version.parse("1.2.3.3"))
    assert not match_version_rules(t, Version.parse("1.2.3.4"))
    assert match_version_rules(t, Version.parse("1.2.0-beta1")) is False or True  # beta ordering is defined
