"""Interactive console menu for runs without CLI arguments (redis-strike style)."""

from __future__ import annotations

import os
import sys
import termios
import tty
from dataclasses import dataclass
from typing import Any

try:
    import readline  # noqa: F401 - enables cursor/arrow editing in input()
except ImportError:  # pragma: no cover - platform without readline
    pass

import typer

from . import __version__
from .config import load_config
from .errors import ConfigError
from .utils import build_target

MODES = ("passive", "mixed", "aggressive")

_LOGO = r"""
 _       ______  _____   _______ ____  __________________
| |     / / __ \/  _/ | / / ___// __ \/ ____/ ____/_  __/
| | /| / / /_/ // //  |/ /\__ \/ /_/ / __/ / /     / /
| |/ |/ / ____// // /|  /___/ / ____/ /___/ /___  / /
|__/|__/_/   /___/_/ |_//____/_/   /_____/\____/ /_/
"""

_RESET = "\033[0m"
_WIDTH = 58


def _color_enabled() -> bool:
    return sys.stdout.isatty() and os.environ.get("NO_COLOR") is None


def _is_tty() -> bool:
    try:
        return sys.stdin.isatty() and sys.stdout.isatty()
    except (AttributeError, ValueError):
        return False


def _c(code: str, text: str) -> str:
    if not _color_enabled():
        return text
    return f"\033[{code}m{text}{_RESET}"


# ---------------------------------------------------------------------------
# output helpers
# ---------------------------------------------------------------------------


def banner() -> None:
    print(_c("1;36", _LOGO))
    print(
        _c(
            "90",
            f"  wpinspect {__version__}  ·  WordPress security audit  ·  passive by default\n",
        )
    )


def rule(title: str = "") -> None:
    if title:
        pad = max(0, _WIDTH - len(title) - 5)
        print(_c("36", f"  ── {title} ") + _c("90", "─" * pad))
    else:
        print(_c("90", "  " + "─" * _WIDTH))


def ok(msg: str) -> None:
    print(_c("32", "[+] ") + msg)


def bad(msg: str) -> None:
    print(_c("31", "[-] ") + msg)


def info(msg: str) -> None:
    print(_c("90", "[*] ") + msg)


def warn(msg: str) -> None:
    print(_c("33", "[!] ") + msg)


def item(key: str, label: str, desc: str = "") -> None:
    line = f"   {_c('1;36', key.rjust(2))}  {label:<12}"
    if desc:
        line += _c("90", desc)
    print(line)


# ---------------------------------------------------------------------------
# input helpers
# ---------------------------------------------------------------------------


def ask(prompt: str, default: str = "") -> str:
    suffix = f" [{default}]" if default else ""
    try:
        value = input(_c("36", prompt + suffix + ": ")).strip()
    except EOFError:
        return default
    return value or default


def ask_int(prompt: str, default: int, *, minimum: int, maximum: int) -> int:
    while True:
        raw = ask(prompt, str(default))
        try:
            value = int(raw)
        except ValueError:
            bad(f"enter an integer between {minimum} and {maximum}")
            continue
        if minimum <= value <= maximum:
            return value
        bad(f"enter a number between {minimum} and {maximum}")


def ask_float(prompt: str, default: float, *, minimum: float, maximum: float) -> float:
    while True:
        raw = ask(prompt, str(default))
        try:
            value = float(raw)
        except ValueError:
            bad(f"enter a number between {minimum} and {maximum}")
            continue
        if minimum <= value <= maximum:
            return value
        bad(f"enter a number between {minimum} and {maximum}")


def ask_yesno(prompt: str, default: bool = False) -> bool:
    suffix = "Y/n" if default else "y/N"
    raw = ask(f"{prompt} ({suffix})", "").lower()
    if not raw:
        return default
    return raw in ("y", "yes", "д", "да")


def ask_target(default: str = "") -> str:
    while True:
        raw = ask("Target URL", default)
        if not raw:
            bad("target URL is required")
            continue
        if "://" not in raw:
            raw = "https://" + raw
        try:
            build_target(raw)
        except ValueError as exc:
            bad(str(exc))
            continue
        return raw


# ---------------------------------------------------------------------------
# arrow-key menu selector
# ---------------------------------------------------------------------------

_MENU_ORDER: tuple[tuple[str, str], ...] = (
    ("0", "Target"),
    ("1", "Passive"),
    ("2", "Mixed"),
    ("3", "Aggressive"),
    ("4", "Settings"),
    ("5", "Quit"),
)


def _read_key() -> str:
    fd = sys.stdin.fileno()
    old = termios.tcgetattr(fd)
    try:
        tty.setcbreak(fd)
        ch = sys.stdin.read(1)
        if ch == "\x1b":
            seq = sys.stdin.read(1)
            if seq == "[":
                code = sys.stdin.read(1)
                if code == "A":
                    return "up"
                if code == "B":
                    return "down"
            return "other"
        if ch in ("\r", "\n"):
            return "enter"
        if ch == "\x03":
            raise KeyboardInterrupt
        if ch in ("\x04", ""):
            return "eof"
        return ch
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old)


def _menu_choice() -> str:
    """Read a menu choice: arrow keys + Enter or a direct digit/letter."""
    if not _is_tty():
        return input(_c("36", "  choice › ")).strip().lower()

    keys = [key for key, _label in _MENU_ORDER]
    labels = dict(_MENU_ORDER)
    index = 1
    sys.stdout.write(_c("90", "  ↑/↓ select · Enter run · or type 0-5") + "\n")
    sys.stdout.flush()
    while True:
        sys.stdout.write(f"\r\033[K  selected: {_c('1;36', keys[index])}  {labels[keys[index]]}")
        sys.stdout.flush()
        key = _read_key()
        if key == "up":
            index = (index - 1) % len(keys)
        elif key == "down":
            index = (index + 1) % len(keys)
        elif key == "enter":
            print()
            return keys[index]
        elif key in ("eof",):
            print()
            return "q"
        elif key in ("q", "й"):
            print()
            return "q"
        elif key in keys:
            print()
            return key
        elif key in ("\x1b", "other"):
            continue


# ---------------------------------------------------------------------------
# menu state and actions
# ---------------------------------------------------------------------------


@dataclass
class MenuState:
    target: str = ""
    threads: int = 8
    throttle_ms: int = 100
    jitter_ms: int = 50
    timeout_s: float = 20.0
    retries: int = 3
    insecure: bool = False
    online_vuln: bool = False
    output: str = ""


def settings_line(state: MenuState) -> str:
    tls = "TLS off" if state.insecure else "TLS verify"
    online = "online CVE on" if state.online_vuln else "online CVE off"
    return " · ".join(
        [
            f"{state.threads} threads",
            f"throttle {state.throttle_ms}+{state.jitter_ms} ms",
            f"timeout {state.timeout_s:g}s",
            f"retries {state.retries}",
            tls,
            online,
        ]
    )


def render_menu(state: MenuState) -> None:
    rule()
    target = _c("1;33", "not selected") if not state.target else _c("32", state.target)
    print(f"  {_c('90', 'TARGET')}  {target}")
    print(f"  {_c('90', 'CONFIG')}  {_c('90', settings_line(state))}")
    print()
    rule("SCAN")
    item("1", "Passive", "GET only, no active probes")
    item("2", "Mixed", "passive + safe active checks")
    item("3", "Aggressive", "all checks, including risky ones")
    print()
    rule("SETUP")
    item("0", "Target", "set or change the URL")
    item("4", "Settings", "threads, throttle, timeout, retries, TLS, CVE")
    item("5", "Quit", "")
    print()


def build_overrides(state: MenuState, mode: str, output: str) -> dict[str, Any]:
    overrides: dict[str, Any] = {
        "target": state.target,
        "detection_mode": mode,
        "threads": state.threads,
        "throttle_ms": state.throttle_ms,
        "jitter_ms": state.jitter_ms,
        "timeout_s": state.timeout_s,
        "retries": state.retries,
        "insecure": state.insecure,
        "online_vuln": state.online_vuln,
    }
    if output:
        overrides["output"] = output
        overrides["format"] = "json"
    return overrides


def _action_target(state: MenuState) -> None:
    print()
    rule("TARGET")
    state.target = ask_target(state.target)
    ok(f"target: {state.target}")


def _action_settings(state: MenuState) -> None:
    print()
    rule("SETTINGS")
    state.threads = ask_int("Threads", state.threads, minimum=1, maximum=50)
    state.throttle_ms = ask_int(
        "Request delay, ms", state.throttle_ms, minimum=0, maximum=60000
    )
    state.jitter_ms = ask_int("Delay jitter, ms", state.jitter_ms, minimum=0, maximum=60000)
    state.timeout_s = ask_float(
        "Request timeout, s", state.timeout_s, minimum=0.1, maximum=300.0
    )
    state.retries = ask_int("Retries", state.retries, minimum=0, maximum=10)
    state.insecure = ask_yesno("Skip TLS certificate verification?", state.insecure)
    state.online_vuln = ask_yesno("Enable online CVE lookup?", state.online_vuln)
    ok("settings saved")


def _action_scan(state: MenuState, mode: str, config_file: str | None = None) -> None:
    from .cli import _emit_output, _run_scan

    print()
    rule(f"SCAN · {mode}")
    if not state.target:
        state.target = ask_target("")
    output = ask("JSON output file (empty = console)", state.output).strip()
    state.output = output
    overrides = build_overrides(state, mode, output)
    try:
        cfg = load_config(cli_overrides=overrides, config_file=config_file)
    except ConfigError as exc:
        bad(str(exc))
        return
    try:
        report = _run_scan(cfg)
        _emit_output(cfg, report)
    except typer.Exit:
        # Ctrl+C during the scan: _run_scan already reported it; stay in the menu.
        return
    except KeyboardInterrupt:
        print()
        warn("scan interrupted")
    except Exception as exc:  # noqa: BLE001
        bad(str(exc))


def run_interactive(config_file: str | None = None) -> int:
    """Show the banner and menu; return when the user chooses exit."""
    banner()
    state = MenuState()
    while True:
        render_menu(state)
        try:
            choice = _menu_choice()
        except (EOFError, KeyboardInterrupt):
            print()
            return 0

        if choice == "0":
            _action_target(state)
        elif choice == "1":
            _action_scan(state, "passive", config_file)
        elif choice == "2":
            _action_scan(state, "mixed", config_file)
        elif choice == "3":
            _action_scan(state, "aggressive", config_file)
        elif choice == "4":
            _action_settings(state)
        elif choice in ("5", "q", "quit", "exit"):
            return 0
        else:
            bad("invalid choice")
