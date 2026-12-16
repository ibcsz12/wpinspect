"""Interactive console menu (redis-strike style)."""

from __future__ import annotations

import pytest

from wpaudit import interactive
from wpaudit.errors import ConfigError


def _feed(monkeypatch, answers):
    it = iter(answers)
    monkeypatch.setattr("builtins.input", lambda *a, **k: next(it))


def test_banner_and_menu_render(capsys, monkeypatch):
    monkeypatch.setattr(interactive, "_color_enabled", lambda: False)
    state = interactive.MenuState()
    interactive.banner()
    interactive.render_menu(state)
    out = capsys.readouterr().out
    assert "wpinspect 0.1.0" in out
    assert interactive._LOGO.strip().splitlines()[0] in out
    assert "TARGET" in out
    assert "not selected" in out
    assert "CONFIG" in out
    for label in ("Passive", "Mixed", "Aggressive", "Target", "Settings", "Quit"):
        assert label in out


def test_color_respects_env_and_tty(monkeypatch):
    class Tty:
        def isatty(self):
            return True

    monkeypatch.setattr(interactive.sys, "stdout", Tty())
    monkeypatch.delenv("NO_COLOR", raising=False)
    assert "\033[" in interactive._c("36", "x")
    monkeypatch.setenv("NO_COLOR", "1")
    assert interactive._c("36", "x") == "x"


def test_ask_helpers_retry_and_validate(monkeypatch, capsys):
    _feed(monkeypatch, ["", "ftp://bad.test", "example.test", "abc", "99", "6", "x", "150.5"])
    assert interactive.ask_target() == "https://example.test"
    assert interactive.ask_int("threads", 8, minimum=1, maximum=50) == 6
    assert interactive.ask_float("throttle", 100.0, minimum=0.0, maximum=300.0) == 150.5
    out = capsys.readouterr().out
    assert "target URL is required" in out
    assert "enter an integer" in out


def test_ask_yesno(monkeypatch):
    _feed(monkeypatch, ["", "д", "yes", "n"])
    assert interactive.ask_yesno("q?", False) is False
    assert interactive.ask_yesno("q?", False) is True
    assert interactive.ask_yesno("q?", False) is True
    assert interactive.ask_yesno("q?", True) is False


def test_settings_action_updates_state(monkeypatch):
    _feed(monkeypatch, ["6", "120", "40", "15", "2", "y", "y"])
    state = interactive.MenuState()
    interactive._action_settings(state)
    assert state.threads == 6
    assert state.throttle_ms == 120
    assert state.jitter_ms == 40
    assert state.timeout_s == 15.0
    assert state.retries == 2
    assert state.insecure is True
    assert state.online_vuln is True


def test_target_action_sets_target(monkeypatch):
    _feed(monkeypatch, ["example.test"])
    state = interactive.MenuState()
    interactive._action_target(state)
    assert state.target == "https://example.test"


def test_build_overrides_with_output():
    state = interactive.MenuState(
        target="https://example.test",
        threads=6,
        throttle_ms=120,
        jitter_ms=40,
        timeout_s=15.0,
        retries=2,
        insecure=True,
        online_vuln=True,
    )
    ov = interactive.build_overrides(state, "mixed", "/tmp/out.json")
    assert ov == {
        "target": "https://example.test",
        "detection_mode": "mixed",
        "threads": 6,
        "throttle_ms": 120,
        "jitter_ms": 40,
        "timeout_s": 15.0,
        "retries": 2,
        "insecure": True,
        "online_vuln": True,
        "output": "/tmp/out.json",
        "format": "json",
    }
    assert "output" not in interactive.build_overrides(state, "passive", "")


def test_scan_action_runs_with_config(monkeypatch):
    import wpaudit.cli as cli

    seen: dict = {}
    sentinel_cfg = object()

    def fake_load(*, cli_overrides, config_file=None):
        seen["overrides"] = cli_overrides
        return sentinel_cfg

    def fake_run(cfg):
        seen["cfg"] = cfg
        return "report"

    def fake_emit(cfg, report):
        seen["emit"] = (cfg, report)
        return 0

    monkeypatch.setattr(interactive, "load_config", fake_load)
    monkeypatch.setattr(cli, "_run_scan", fake_run)
    monkeypatch.setattr(cli, "_emit_output", fake_emit)
    _feed(monkeypatch, [""])
    state = interactive.MenuState(target="https://example.test")
    interactive._action_scan(state, "aggressive")
    assert seen["overrides"]["detection_mode"] == "aggressive"
    assert seen["overrides"]["target"] == "https://example.test"
    assert "output" not in seen["overrides"]
    assert seen["cfg"] is sentinel_cfg
    assert seen["emit"] == (sentinel_cfg, "report")


def test_scan_action_bad_config(monkeypatch, capsys):
    monkeypatch.setattr(interactive, "_color_enabled", lambda: False)

    def boom(*a, **k):
        raise ConfigError("bad config")

    monkeypatch.setattr(interactive, "load_config", boom)
    _feed(monkeypatch, [""])
    state = interactive.MenuState(target="https://example.test")
    interactive._action_scan(state, "passive")
    assert "bad config" in capsys.readouterr().out


def test_menu_loop_quits_and_rejects_unknown(monkeypatch, capsys):
    monkeypatch.setattr(interactive, "_color_enabled", lambda: False)
    _feed(monkeypatch, ["zzz", "q"])
    assert interactive.run_interactive() == 0
    out = capsys.readouterr().out
    assert "invalid choice" in out


def test_menu_loop_eof_returns(monkeypatch):
    monkeypatch.setattr(interactive, "_color_enabled", lambda: False)

    def eof(*a, **k):
        raise EOFError

    monkeypatch.setattr("builtins.input", eof)
    assert interactive.run_interactive() == 0


@pytest.mark.parametrize("mode", list(interactive.MODES))
def test_modes_build_valid_config(tmp_path, mode):
    state = interactive.MenuState(target="https://example.test")
    cfg = interactive.load_config(cli_overrides=interactive.build_overrides(state, mode, ""))
    assert cfg.detection_mode.value == mode
    assert cfg.target == "https://example.test"


def test_menu_choice_arrow_navigation(monkeypatch, capsys):
    monkeypatch.setattr(interactive, "_color_enabled", lambda: False)
    monkeypatch.setattr(interactive, "_is_tty", lambda: True)
    keys = iter(["down", "down", "up", "enter"])
    monkeypatch.setattr(interactive, "_read_key", lambda: next(keys))
    assert interactive._menu_choice() == "2"
    out = capsys.readouterr().out
    assert "selected:" in out


def test_menu_choice_digit_and_quit(monkeypatch, capsys):
    monkeypatch.setattr(interactive, "_color_enabled", lambda: False)
    monkeypatch.setattr(interactive, "_is_tty", lambda: True)
    monkeypatch.setattr(interactive, "_read_key", lambda: "4")
    assert interactive._menu_choice() == "4"
    monkeypatch.setattr(interactive, "_read_key", lambda: "eof")
    assert interactive._menu_choice() == "q"


def test_scan_action_ctrl_c_stays_in_menu(monkeypatch, capsys):
    import typer

    import wpaudit.cli as cli

    monkeypatch.setattr(interactive, "_color_enabled", lambda: False)
    monkeypatch.setattr(interactive, "load_config", lambda **k: object())

    def interrupted(cfg):
        raise typer.Exit(130)

    monkeypatch.setattr(cli, "_run_scan", interrupted)
    _feed(monkeypatch, [""])
    state = interactive.MenuState(target="https://example.test")
    interactive._action_scan(state, "passive")
    out = capsys.readouterr().out
    assert "130" not in out
