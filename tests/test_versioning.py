"""Version parsing, ordering and constraint matching."""

from __future__ import annotations

import pytest

from wpaudit.errors import VersionError
from wpaudit.versioning import Constraint, Version


def test_parse_basic_and_padding():
    assert Version.parse("1.2") == Version.parse("1.2.0")
    assert Version.parse("1.2.3.4").release == (1, 2, 3, 4)
    assert Version.parse("v6.4.2").release == (6, 4, 2)
    assert Version.parse("2.0-beta1") < Version.parse("2.0")
    assert Version.parse("2.0rc2") > Version.parse("2.0-beta1")
    assert Version.parse("2.0-alpha") < Version.parse("2.0-beta")
    assert Version.parse("2.0-dev1") < Version.parse("2.0-alpha1")
    assert Version.parse("2.0") < Version.parse("2.0-post1")
    assert Version.parse("6.4.2+build").release == (6, 4, 2)
    assert Version.parse("1.0.0-alpha.beta") == Version.parse("1.0.0-alpha.beta")


def test_unknown_versions():
    for raw in ("trunk", "", "unknown", "nightly"):
        assert Version.parse(raw).unknown
    assert Version.parse(None).unknown
    assert not (Version.parse("trunk") > Version.parse("1.0"))
    assert Version.parse("trunk") < Version.parse("1.0")
    assert Constraint(">= 1.0").matches("trunk") is False


def test_constraints():
    assert Constraint("< 5.3.2").matches("5.3.1")
    assert not Constraint("< 5.3.2").matches("5.3.2")
    assert Constraint(">= 1.0, < 2.0").matches("1.9.9")
    assert not Constraint(">= 1.0, < 2.0").matches("2.0")
    assert Constraint("== 1.2").matches("1.2.0")
    assert Constraint("!= 1.2").matches("1.3")
    assert Constraint("~= 1.4.2").matches("1.4.9")
    assert not Constraint("~= 1.4.2").matches("1.5.0")
    assert Constraint("*").matches("0.1")
    assert not Constraint("*").matches("trunk")


def test_bad_constraint_raises():
    with pytest.raises(VersionError):
        Constraint(">=")
    with pytest.raises(VersionError):
        Constraint("~= 1")


def test_ordering_stability():
    versions = ["1.0", "1.0.1", "1.1", "2.0-beta1", "2.0", "2.0-post1"]
    parsed = [Version.parse(v) for v in versions]
    assert sorted(parsed) == parsed
