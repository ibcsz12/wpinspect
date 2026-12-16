"""Load and validate YAML templates from built-in and user directories."""

from __future__ import annotations

import gzip
import json
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from ..errors import TemplateError
from .schema import Template

# LibYAML binding when available: ~5-10x faster on the bundled OSV bundles.
_YamlLoader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
_OSV_INDEX_NAME = "osv-index.json.gz"


def builtin_templates_dir() -> Path:
    return Path(__file__).resolve().parent.parent / "data" / "templates"


def builtin_data_dir() -> Path:
    return Path(__file__).resolve().parent.parent / "data"


def _iter_template_items(raw: Any) -> list[Any] | None:
    """Return the list of template mappings contained in one YAML document.

    Accepted shapes:
      * a single template mapping (``schema: 1`` + ``id``);
      * a YAML list of templates;
      * a bundle mapping ``templates: [ ... ]``.
    """
    if isinstance(raw, list):
        return raw
    if isinstance(raw, dict):
        if "templates" in raw and "id" not in raw and "schema" not in raw:
            items = raw["templates"]
            return items if isinstance(items, list) else None
        return [raw]
    return None


def _validate_items(path: Path, raw: Any, templates: dict[str, Template], errors: list[TemplateError]) -> None:
    items = _iter_template_items(raw)
    if items is None:
        errors.append(TemplateError(str(path), "template must be a YAML mapping or a list of mappings"))
        return
    for idx, item in enumerate(items):
        source = str(path) if len(items) == 1 else f"{path}#{idx}"
        if not isinstance(item, dict):
            errors.append(TemplateError(source, "template must be a YAML mapping"))
            continue
        try:
            template = Template.model_validate(item)
        except ValidationError as exc:
            errors.append(TemplateError(source, _format_validation_error(exc)))
            continue
        templates[template.id] = template


def _read_yaml(path: Path) -> Any:
    return yaml.load(path.read_text(encoding="utf-8"), Loader=_YamlLoader)


def _dir_files(directory: Path) -> list[Path]:
    return sorted(list(directory.rglob("*.yaml")) + list(directory.rglob("*.yml")))


def _is_generated_bundle(path: Path) -> bool:
    return path.parent.name == "vulns" and path.name.startswith("osv-") and path.suffix in (".yaml", ".yml")


def _load_directory(directory: Path) -> tuple[dict[str, Template], list[TemplateError]]:
    templates: dict[str, Template] = {}
    errors: list[TemplateError] = []
    for path in _dir_files(directory):
        try:
            raw = _read_yaml(path)
        except (OSError, yaml.YAMLError) as exc:
            errors.append(TemplateError(str(path), f"cannot read YAML: {exc}"))
            continue
        _validate_items(path, raw, templates, errors)
    return templates, errors


def _load_generated_index(directory: Path) -> tuple[dict[str, Template], list[TemplateError]] | None:
    """Load the compact runtime index built next to the OSV YAML bundles.

    Returns None when the index is missing or does not match the YAML bundle sizes,
    so the caller falls back to parsing the YAML files directly.
    """
    index_path = directory / _OSV_INDEX_NAME
    if not index_path.is_file():
        return None
    try:
        with gzip.open(index_path, "rt", encoding="utf-8") as fh:
            payload = json.load(fh)
    except (OSError, ValueError):
        return None
    if not isinstance(payload, dict) or payload.get("schema") != 1:
        return None
    sources = payload.get("sources")
    items = payload.get("templates")
    if not isinstance(sources, dict) or not isinstance(items, list):
        return None
    bundles = {p.name: p for p in directory.glob("osv-*.yaml")}
    if set(bundles) != set(sources):
        return None
    for name, size in sources.items():
        path = bundles.get(name)
        if path is None or not isinstance(size, int) or path.stat().st_size != size:
            return None
    templates: dict[str, Template] = {}
    errors: list[TemplateError] = []
    for idx, item in enumerate(items):
        if not isinstance(item, dict):
            errors.append(TemplateError(f"{index_path}#{idx}", "template must be a YAML mapping"))
            continue
        try:
            template = Template.model_validate(item)
        except ValidationError as exc:
            errors.append(TemplateError(f"{index_path}#{idx}", _format_validation_error(exc)))
            continue
        templates[template.id] = template
    return templates, errors


# Built-in templates ship as large YAML bundles (tens of thousands of OSV entries);
# parsing them takes a noticeable slice of a scan, so keep the validated result for
# the lifetime of the process keyed by file mtimes/sizes.
_builtin_cache: tuple[tuple[tuple[str, int, int], ...], dict[str, Template], list[TemplateError]] | None = None


def _builtin_signature(directory: Path) -> tuple[tuple[str, int, int], ...]:
    sig: list[tuple[str, int, int]] = []
    index_path = directory / "vulns" / _OSV_INDEX_NAME
    paths = _dir_files(directory) + ([index_path] if index_path.is_file() else [])
    for path in paths:
        try:
            st = path.stat()
        except OSError:
            continue
        sig.append((str(path.relative_to(directory)), st.st_mtime_ns, st.st_size))
    return tuple(sorted(sig))


def _load_builtin(directory: Path) -> tuple[dict[str, Template], list[TemplateError]]:
    global _builtin_cache
    sig = _builtin_signature(directory)
    if _builtin_cache is not None and _builtin_cache[0] == sig:
        return dict(_builtin_cache[1]), list(_builtin_cache[2])

    templates: dict[str, Template] = {}
    errors: list[TemplateError] = []

    generated_dir = directory / "vulns"
    indexed = _load_generated_index(generated_dir) if generated_dir.is_dir() else None
    skip_generated = indexed is not None
    if indexed is not None:
        gen_templates, gen_errors = indexed
        templates.update(gen_templates)
        errors.extend(gen_errors)

    for path in _dir_files(directory):
        if skip_generated and _is_generated_bundle(path):
            continue
        try:
            raw = _read_yaml(path)
        except (OSError, yaml.YAMLError) as exc:
            errors.append(TemplateError(str(path), f"cannot read YAML: {exc}"))
            continue
        _validate_items(path, raw, templates, errors)

    _builtin_cache = (sig, dict(templates), list(errors))
    return templates, errors


def load_templates(
    dirs: list[str | Path] | None = None,
    include_builtin: bool = True,
) -> tuple[dict[str, Template], list[TemplateError]]:
    """Load templates; later directories override earlier ones by template id."""
    templates: dict[str, Template] = {}
    errors: list[TemplateError] = []
    if include_builtin:
        builtin_templates, builtin_errors = _load_builtin(builtin_templates_dir())
        templates.update(builtin_templates)
        errors.extend(builtin_errors)

    for d in dirs or []:
        p = Path(d)
        if not p.is_dir():
            errors.append(TemplateError(str(p), "templates directory not found"))
            continue
        dir_templates, dir_errors = _load_directory(p)
        templates.update(dir_templates)
        errors.extend(dir_errors)
    return templates, errors


def _format_validation_error(exc: ValidationError) -> str:
    parts: list[str] = []
    for err in exc.errors():
        loc = ".".join(str(x) for x in err.get("loc", ()))
        msg = err.get("msg", "invalid")
        parts.append(f"{loc}: {msg}" if loc else msg)
    return "; ".join(parts)


def resolve_data_file(name: str) -> Path | None:
    """Resolve a data file reference: absolute path or a file bundled under data/."""
    p = Path(name)
    if p.is_absolute():
        return p if p.is_file() else None
    bundled = builtin_data_dir() / name
    if bundled.is_file():
        return bundled
    if p.is_file():
        return p
    return None
