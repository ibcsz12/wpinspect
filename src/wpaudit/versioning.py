"""WordPress-flavoured version parsing, ordering and constraint matching.

Handles formats that strict SemVer rejects: ``1.2``, ``1.2.3.4``, ``2.0-beta1``,
``2.0rc2``, ``v6.4.2``, ``1.0.0-alpha.beta``, ``6.4.2+build``, ``trunk`` (unknown).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import total_ordering

from .errors import VersionError

PRE_RANKS: dict[str, int] = {
    "dev": 0,
    "alpha": 1,
    "a": 1,
    "beta": 2,
    "b": 2,
    "rc": 3,
    "pre": 3,
    "preview": 3,
}
_POST_RANKS: dict[str, int] = {"post": 1, "pl": 1, "patch": 1}
_RELEASE_PRE_KEY = 4  # pre=None sorts after rc

_VERSION_RE = re.compile(
    r"^[vV]?(?P<release>\d+(?:\.\d+)*)"
    r"(?:[-._]?(?P<pre>dev|alpha|a|beta|b|rc|pre|preview)"
    r"(?:[-._]?(?P<prenum>\d+)|[.-](?P<prelocal>[0-9A-Za-z][0-9A-Za-z.-]*))?)?"
    r"(?:[-._]?(?P<post>post|pl|patch)[-._]?(?P<postnum>\d*))?"
    r"(?:[-.+](?P<local>[0-9A-Za-z][0-9A-Za-z.+-]*))?$",
    re.IGNORECASE,
)


@total_ordering
@dataclass(frozen=True)
class Version:
    raw: str
    release: tuple[int, ...] = ()
    pre: tuple[int, int] | None = None
    post: int = 0
    local: str | None = None
    unknown: bool = False

    @classmethod
    def parse(cls, value: str | "Version" | None) -> "Version":
        if isinstance(value, Version):
            return value
        if value is None:
            return cls.unknown_version("")
        raw = str(value).strip()
        if not raw:
            return cls.unknown_version(raw)
        m = _VERSION_RE.match(raw)
        if not m:
            return cls.unknown_version(raw)
        release = tuple(int(p) for p in m.group("release").split("."))
        pre: tuple[int, int] | None = None
        if m.group("pre"):
            tag = PRE_RANKS[m.group("pre").lower()]
            num = int(m.group("prenum")) if m.group("prenum") else 0
            pre = (tag, num)
        post = 0
        if m.group("post"):
            post = _POST_RANKS[m.group("post").lower()] * (int(m.group("postnum")) if m.group("postnum") else 1)
        return cls(
            raw=raw,
            release=release,
            pre=pre,
            post=post,
            local=m.group("local"),
            unknown=False,
        )

    @classmethod
    def unknown_version(cls, raw: str) -> "Version":
        return cls(raw=raw, unknown=True)

    # -- ordering ---------------------------------------------------------
    def _norm_release(self) -> tuple[int, ...]:
        release = list(self.release)
        while len(release) > 1 and release[-1] == 0:
            release.pop()
        return tuple(release)

    def _key(self) -> tuple[object, ...]:
        if self.unknown:
            return (0, self.raw)
        return (
            1,
            self._norm_release(),
            self.pre if self.pre is not None else (_RELEASE_PRE_KEY, 0),
            self.post,
        )

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Version):
            return NotImplemented
        if self.unknown or other.unknown:
            return self.unknown and other.unknown and self.raw == other.raw
        a, b = self.release, other.release
        n = max(len(a), len(b))
        if a + (0,) * (n - len(a)) != b + (0,) * (n - len(b)):
            return False
        pa = self.pre if self.pre is not None else (_RELEASE_PRE_KEY, 0)
        pb = other.pre if other.pre is not None else (_RELEASE_PRE_KEY, 0)
        return pa == pb and self.post == other.post

    def __hash__(self) -> int:
        if self.unknown:
            return hash(("unknown", self.raw))
        return hash((self._norm_release(), self.pre, self.post))

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, Version):
            return NotImplemented
        if self.unknown and other.unknown:
            return self.raw < other.raw
        if self.unknown:
            return True
        if other.unknown:
            return False
        a, b = self.release, other.release
        n = max(len(a), len(b))
        ra = a + (0,) * (n - len(a))
        rb = b + (0,) * (n - len(b))
        if ra != rb:
            return ra < rb
        pa = self.pre if self.pre is not None else (_RELEASE_PRE_KEY, 0)
        pb = other.pre if other.pre is not None else (_RELEASE_PRE_KEY, 0)
        if pa != pb:
            return pa < pb
        if self.post != other.post:
            return self.post < other.post
        return False

    def __str__(self) -> str:
        return self.raw or "unknown"

    def __repr__(self) -> str:
        return f"Version({self.raw!r}, unknown={self.unknown})"


_COMPARATOR_RE = re.compile(r"^(==|!=|<=|>=|~=|<|>|=)?\s*(.+)$")


@dataclass(frozen=True)
class Comparator:
    op: str
    target: Version

    def test(self, version: Version) -> bool:
        if version.unknown:
            return False
        if self.op == "==":
            return version == self.target
        if self.op == "!=":
            return version != self.target
        if self.op == "<":
            return version < self.target
        if self.op == "<=":
            return version < self.target or version == self.target
        if self.op == ">":
            return version > self.target
        if self.op == ">=":
            return version > self.target or version == self.target
        raise VersionError(f"unsupported comparator {self.op!r}")


class Constraint:
    """A comma-separated list of comparators, all of which must hold (AND)."""

    def __init__(self, expr: str) -> None:
        self.expr = expr.strip()
        self.comparators: list[Comparator] = []
        if not self.expr or self.expr == "*":
            return
        for raw_part in self.expr.split(","):
            part = raw_part.strip()
            if not part or part == "*":
                continue
            m = _COMPARATOR_RE.match(part)
            if not m:
                raise VersionError(f"bad version constraint: {expr!r}")
            op = m.group(1) or "=="
            target = Version.parse(m.group(2).strip())
            if target.unknown:
                raise VersionError(f"bad version in constraint: {part!r}")
            if op == "=":
                op = "=="
            if op == "~=":
                self.comparators.extend(self._expand_compatible(target))
            else:
                self.comparators.append(Comparator(op, target))

    @staticmethod
    def _expand_compatible(target: Version) -> list[Comparator]:
        rel = list(target.release)
        if len(rel) < 2:
            raise VersionError(f"~= requires at least major.minor: {target.raw!r}")
        upper = list(rel[:-1])
        upper[-1] += 1
        upper_version = Version(raw=".".join(str(x) for x in upper), release=tuple(upper))
        return [Comparator(">=", target), Comparator("<", upper_version)]

    def matches(self, version: Version | str | None) -> bool:
        if version is None:
            return False
        v = Version.parse(version)
        if v.unknown:
            return False
        return all(c.test(v) for c in self.comparators)

    def __repr__(self) -> str:
        return f"Constraint({self.expr!r})"
