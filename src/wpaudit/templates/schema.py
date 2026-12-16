"""Pydantic schema for YAML check templates (schema version 1)."""

from __future__ import annotations

import re
from typing import Any, Literal, Union

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from ..errors import VersionError
from ..models.common import DetectionMode, Severity
from ..versioning import Constraint, Version

ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]*$")


def _compile(pattern: str, flags: int = 0) -> re.Pattern[str]:
    try:
        return re.compile(pattern, flags)
    except re.error as exc:
        raise ValueError(f"invalid regex {pattern!r}: {exc}") from exc


class TemplateInfo(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    author: str = "unknown"
    severity: Severity = Severity.info
    description: str = ""
    references: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    cve: list[str] = Field(default_factory=list)


class TemplateScope(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target: Literal["path", "plugin", "theme", "core", "user"] = "path"
    mode: DetectionMode = DetectionMode.passive
    slug: str | None = None
    paths_file: str | None = None

    @model_validator(mode="after")
    def _check(self) -> "TemplateScope":
        if self.target in ("plugin", "theme") and not self.slug:
            raise ValueError(f"scope.slug is required for target={self.target}")
        return self


class RequestSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = "probe"
    method: str = "GET"
    path: str
    headers: dict[str, str] = Field(default_factory=dict)
    follow_redirects: bool = False
    max_body_bytes: int = Field(default=65536, ge=1, le=10_485_760)
    body: str | None = None

    @field_validator("method")
    @classmethod
    def _method_ok(cls, v: str) -> str:
        v = v.upper()
        if v not in ("GET", "HEAD", "POST"):
            raise ValueError("only GET, HEAD and POST requests are supported in templates")
        return v


class Matcher(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: Literal["status_code", "word", "regex", "header", "content_length"]
    part: Literal["body", "headers", "all"] = "body"
    status: list[int] | None = None
    words: list[str] | None = None
    regex: list[str] | None = None
    name: str | None = None
    value: str | None = None
    condition: Literal["and", "or"] = "or"
    case_insensitive: bool = False
    min: int | None = None
    max: int | None = None
    negative: bool = False

    @field_validator("status", mode="before")
    @classmethod
    def _status_coerce(cls, v: Any) -> Any:
        if isinstance(v, int):
            return [v]
        return v

    @field_validator("words", mode="before")
    @classmethod
    def _words_coerce(cls, v: Any) -> Any:
        if isinstance(v, str):
            return [v]
        return v

    @field_validator("regex", mode="before")
    @classmethod
    def _regex_coerce(cls, v: Any) -> Any:
        if isinstance(v, str):
            return [v]
        return v

    @model_validator(mode="after")
    def _check(self) -> "Matcher":
        if self.type == "status_code" and not self.status:
            raise ValueError("status_code matcher requires non-empty 'status'")
        if self.type == "word":
            if not self.words:
                raise ValueError("word matcher requires non-empty 'words'")
            if self.condition == "and" and len(self.words) < 1:
                raise ValueError("word matcher 'and' needs words")
        if self.type == "regex":
            if not self.regex:
                raise ValueError("regex matcher requires non-empty 'regex'")
            for pattern in self.regex:
                _compile(pattern, re.IGNORECASE if self.case_insensitive else 0)
        if self.type == "header":
            if not self.name:
                raise ValueError("header matcher requires 'name'")
            if self.regex:
                for pattern in self.regex:
                    _compile(pattern, re.IGNORECASE if self.case_insensitive else 0)
        if self.type == "content_length":
            if self.min is None and self.max is None:
                raise ValueError("content_length matcher requires 'min' and/or 'max'")
            if self.min is not None and self.max is not None and self.min > self.max:
                raise ValueError("content_length min > max")
        return self


class MatcherGroup(BaseModel):
    model_config = ConfigDict(extra="forbid")

    condition: Literal["and", "or"] = "and"
    matchers: list[Union[Matcher, "MatcherGroup"]] = Field(min_length=1)

    @model_validator(mode="after")
    def _check(self) -> "MatcherGroup":
        return self


MatcherGroup.model_rebuild()
MatcherNode = Union[Matcher, MatcherGroup]


class Extractor(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    type: Literal["regex", "header", "json", "xpath"]
    part: Literal["body", "headers", "all"] = "body"
    regex: str | None = None
    group: str | int | None = None
    header: str | None = None
    path: str | None = None
    required: bool = False

    @model_validator(mode="after")
    def _check(self) -> "Extractor":
        if self.type == "regex":
            if not self.regex:
                raise ValueError("regex extractor requires 'regex'")
            _compile(self.regex, re.IGNORECASE | re.MULTILINE)
        if self.type == "header" and not self.header:
            raise ValueError("header extractor requires 'header'")
        if self.type in ("json", "xpath") and not self.path:
            raise ValueError(f"{self.type} extractor requires 'path'")
        return self


class VersionRule(BaseModel):
    model_config = ConfigDict(extra="forbid")

    constraint: str
    introduced_in: str | None = None
    fixed_in: str | None = None
    vulnerable: bool = True
    cve: str | None = None
    severity: Severity | None = None
    title: str | None = None
    description: str | None = None

    @model_validator(mode="after")
    def _check(self) -> "VersionRule":
        try:
            Constraint(self.constraint)
        except VersionError as exc:
            raise ValueError(str(exc)) from exc
        for field in ("introduced_in", "fixed_in"):
            raw = getattr(self, field)
            if raw is not None and Version.parse(raw).unknown:
                raise ValueError(f"invalid version in {field}: {raw!r}")
        return self


class VulnMeta(BaseModel):
    model_config = ConfigDict(extra="forbid")

    cve: str | None = None
    cvss: float | None = None
    title: str | None = None
    description: str | None = None
    fixed_in: str | None = None
    introduced_in: str | None = None
    references: list[str] = Field(default_factory=list)
    severity: Severity | None = None


class Template(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    schema_version: int = Field(default=1, alias="schema")
    id: str
    info: TemplateInfo
    scope: TemplateScope = Field(default_factory=TemplateScope)
    requests: list[RequestSpec] = Field(default_factory=list)
    matchers: MatcherGroup | None = None
    extractors: list[Extractor] = Field(default_factory=list)
    version_rules: list[VersionRule] = Field(default_factory=list)
    vuln: VulnMeta | None = None
    enabled: bool = True

    @field_validator("id")
    @classmethod
    def _id_ok(cls, v: str) -> str:
        if not ID_RE.match(v):
            raise ValueError(f"template id must match {ID_RE.pattern}")
        return v

    @model_validator(mode="after")
    def _check(self) -> "Template":
        if self.schema_version != 1:
            raise ValueError(f"unsupported template schema version: {self.schema_version}")
        if self.requests:
            if self.matchers is None:
                raise ValueError("template with requests must define matchers")
            for req in self.requests:
                if not req.path:
                    raise ValueError("request path is required")
        elif self.matchers is not None:
            raise ValueError("matchers require at least one request")
        if not self.requests and not self.version_rules:
            raise ValueError("template needs requests or version_rules")
        if self.vuln and not self.version_rules:
            raise ValueError("vuln metadata requires version_rules")
        return self
