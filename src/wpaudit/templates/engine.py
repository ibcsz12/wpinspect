"""Template executor: variable rendering, matchers, extractors, version rules."""

from __future__ import annotations

import asyncio
import json
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Tuple

from ..errors import HttpRequestError
from ..http.client import AsyncHttpClient, HttpResponse
from ..logging_setup import get_logger
from ..utils import join_url
from ..versioning import Constraint, Version
from .loader import resolve_data_file
from .schema import Extractor, Matcher, MatcherGroup, Template

_log = get_logger("templates")
_VAR_RE = re.compile(r"\{\{\s*([a-zA-Z0-9_]+)\s*\}\}")


@dataclass
class TemplateResult:
    template: Template
    matched: bool = False
    extracted: dict[str, str] = field(default_factory=dict)
    url: str | None = None
    response: HttpResponse | None = None
    requests_made: int = 0
    vars: dict[str, str] = field(default_factory=dict)


def render_vars(text: str, variables: dict[str, str]) -> str:
    def repl(m: re.Match[str]) -> str:
        key = m.group(1)
        return variables.get(key, m.group(0))

    return _VAR_RE.sub(repl, text)


def part_text(part: str, resp: HttpResponse) -> str:
    if part == "headers":
        return "\n".join(f"{k}: {v}" for k, v in resp.headers.items())
    if part == "all":
        headers = "\n".join(f"{k}: {v}" for k, v in resp.headers.items())
        return headers + "\n\n" + resp.text
    return resp.text


def evaluate_matcher(m: Matcher, resp: HttpResponse) -> bool:
    if m.type == "status_code":
        result = resp.status in (m.status or [])
    elif m.type == "word":
        text = part_text(m.part, resp)
        if m.case_insensitive:
            text = text.lower()
        words = [w.lower() for w in (m.words or [])] if m.case_insensitive else (m.words or [])
        hits = [w in text for w in words]
        result = all(hits) if m.condition == "and" else any(hits)
    elif m.type == "regex":
        text = part_text(m.part, resp)
        flags = re.IGNORECASE if m.case_insensitive else 0
        hits = [re.search(pattern, text, flags) is not None for pattern in (m.regex or [])]
        result = all(hits) if m.condition == "and" else any(hits)
    elif m.type == "header":
        value = resp.headers.get((m.name or "").lower())
        if value is None:
            result = False
        elif m.value is not None:
            result = value == m.value
        elif m.regex:
            flags = re.IGNORECASE if m.case_insensitive else 0
            hits = [re.search(pattern, value, flags) is not None for pattern in m.regex]
            result = all(hits) if m.condition == "and" else any(hits)
        else:
            result = True
    elif m.type == "content_length":
        length = len(resp.body)
        result = (m.min is None or length >= m.min) and (m.max is None or length <= m.max)
    else:  # pragma: no cover - schema blocks unknown types
        result = False
    return (not result) if m.negative else result


def evaluate_node(node: Any, resp: HttpResponse) -> bool:
    if isinstance(node, MatcherGroup):
        results = [evaluate_node(child, resp) for child in node.matchers]
        return all(results) if node.condition == "and" else any(results)
    return evaluate_matcher(node, resp)


def _json_path(data: Any, path: str) -> Any:
    current = data
    for raw_part in path.split("."):
        if not raw_part:
            continue
        part = raw_part
        index: int | None = None
        if "[" in part and part.endswith("]"):
            name, idx = part[:-1].split("[", 1)
            part = name
            index = int(idx) if idx.isdigit() else None
        if part:
            if isinstance(current, dict):
                current = current.get(part)
            else:
                return None
        if index is not None:
            if isinstance(current, list) and 0 <= index < len(current):
                current = current[index]
            else:
                return None
        if current is None:
            return None
    return current


def run_extractor(ext: Extractor, resp: HttpResponse) -> str | None:
    if ext.type == "regex":
        text = part_text(ext.part, resp)
        match = re.search(ext.regex or "", text, re.IGNORECASE | re.MULTILINE)
        if not match:
            return None
        group: str | int | None = ext.group
        if group is None:
            group = "version" if "version" in match.groupdict() else (1 if match.groups() else 0)
        try:
            return match.group(group)
        except (IndexError, KeyError):
            return None
    if ext.type == "header":
        return resp.headers.get((ext.header or "").lower())
    if ext.type == "json":
        try:
            data = json.loads(resp.text)
        except (ValueError, TypeError):
            return None
        value = _json_path(data, ext.path or "")
        return None if value is None else (str(value) if not isinstance(value, (dict, list)) else json.dumps(value))
    if ext.type == "xpath":
        try:
            from lxml import html as lxml_html

            tree = lxml_html.fromstring(resp.text)
            found = tree.xpath(ext.path or "")
        except Exception:
            return None
        if not found:
            return None
        value = found[0]
        if hasattr(value, "text_content"):
            return str(value.text_content())
        return str(value)
    return None


def run_extractors(extractors: list[Extractor], resp: HttpResponse) -> tuple[dict[str, str], bool]:
    out: dict[str, str] = {}
    ok = True
    for ext in extractors:
        value = run_extractor(ext, resp)
        if value is not None:
            out[ext.name] = value.strip() if isinstance(value, str) else value
        elif ext.required:
            ok = False
    return out, ok


def match_version_rules(template: Template, version: Version | None) -> list[Any]:
    """Return version_rules that apply to the given installed version."""
    if version is None or version.unknown:
        return []
    hits = []
    for rule in template.version_rules:
        try:
            if Constraint(rule.constraint).matches(version):
                hits.append(rule)
        except Exception:  # validated at load; defensive
            continue
    return hits


_paths_cache: dict[str, list[str]] = {}


def _load_paths_file(name: str) -> list[str]:
    if name in _paths_cache:
        return list(_paths_cache[name])
    path = resolve_data_file(name)
    if path is None:
        return []
    out: list[str] = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            out.append(line)
    _paths_cache[name] = list(out)
    return out


def template_probe_count(template: Template) -> int:
    """Number of HTTP probes a path template will issue (for progress totals)."""
    if not template.requests or template.matchers is None:
        return 0
    if template.scope.paths_file:
        return len(_load_paths_file(template.scope.paths_file)) * len(template.requests)
    return len(template.requests)


class TemplateEngine:
    def __init__(self, templates: dict[str, Template]) -> None:
        self.templates = templates

    def select(self, target: str | None = None, mode_rank: int | None = None) -> list[Template]:
        out: list[Template] = []
        for t in self.templates.values():
            if not t.enabled:
                continue
            if target is not None and t.scope.target != target:
                continue
            if mode_rank is not None and t.scope.mode.rank > mode_rank:
                continue
            out.append(t)
        return sorted(out, key=lambda t: t.id)

    async def run_template(
        self,
        http: AsyncHttpClient,
        template: Template,
        base_url: str,
        base_vars: dict[str, str] | None = None,
        on_probe: Callable[[], None] | None = None,
    ) -> TemplateResult:
        result = TemplateResult(template=template)
        if not template.requests or template.matchers is None:
            return result
        vars_base = dict(base_vars or {})
        vars_base.setdefault("base_url", base_url.rstrip("/"))
        var_sets: list[dict[str, str]] = []
        if template.scope.paths_file:
            for rel in _load_paths_file(template.scope.paths_file):
                vs = dict(vars_base)
                vs["path"] = render_vars(rel, vars_base)
                var_sets.append(vs)
        else:
            var_sets.append(dict(vars_base))

        async def _try_vars(vs: dict[str, str]) -> Tuple[bool, str | None, HttpResponse | None, dict[str, str]]:
            for req in template.requests:
                rendered_path = render_vars(req.path, vs)
                url = rendered_path if rendered_path.startswith(("http://", "https://")) else join_url(base_url, rendered_path)
                headers = {k: render_vars(v, vs) for k, v in req.headers.items()}
                body = render_vars(req.body, vs).encode("utf-8") if req.body is not None else None
                try:
                    resp = await http.request(
                        req.method,
                        url,
                        headers=headers or None,
                        follow_redirects=req.follow_redirects,
                        max_body_bytes=req.max_body_bytes,
                        body=body,
                    )
                except HttpRequestError as exc:
                    _log.debug("template %s request failed: %s", template.id, exc)
                    if on_probe is not None:
                        on_probe()
                    continue
                if on_probe is not None:
                    on_probe()
                if evaluate_node(template.matchers, resp):
                    extracted, ok = run_extractors(template.extractors, resp)
                    if not ok:
                        continue
                    return True, url, resp, extracted
            return False, None, None, {}

        # Path wordlists expand to hundreds of URLs; the HTTP client's semaphore
        # bounds the actual concurrency while tasks wait for their slot.
        if len(var_sets) == 1:
            outcomes = [await _try_vars(var_sets[0])]
        else:
            outcomes = await asyncio.gather(*(_try_vars(vs) for vs in var_sets))
        for vs, (matched, matched_url, resp, extracted) in zip(var_sets, outcomes):
            if matched and resp is not None:
                result.matched = True
                result.extracted = extracted
                result.url = matched_url
                result.response = resp
                result.vars = vs
                result.requests_made = 1
                return result
        result.requests_made = len(var_sets)
        return result
