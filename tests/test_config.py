"""Config precedence: defaults < YAML < env < CLI, and secret masking."""

from __future__ import annotations

import pytest

from wpaudit.config import load_config
from wpaudit.errors import ConfigError
from wpaudit.logging_setup import mask_text, register_secret
from wpaudit.models.common import DetectionMode


def test_defaults():
    cfg = load_config(cli_overrides={}, environ={}, config_file=None)
    assert cfg.detection_mode == DetectionMode.passive
    assert cfg.threads == 8
    assert "plugins" in cfg.enumerate


def test_precedence(tmp_path):
    cfg_file = tmp_path / "wpaudit.yaml"
    cfg_file.write_text("threads: 2\nthrottle_ms: 300\ntarget: https://yaml.example\n", encoding="utf-8")
    env = {"WPAUDIT_THREADS": "6", "WPAUDIT_TARGET": "https://env.example"}
    cfg = load_config(cli_overrides={"threads": 9}, environ=env, config_file=cfg_file)
    assert cfg.threads == 9
    assert cfg.throttle_ms == 300
    assert cfg.target == "https://env.example"


def test_unknown_yaml_key_rejected(tmp_path):
    cfg_file = tmp_path / "wpaudit.yaml"
    cfg_file.write_text("bogus_key: 1\n", encoding="utf-8")
    with pytest.raises(ConfigError):
        load_config(environ={}, config_file=cfg_file)


def test_enumerate_aliases():
    cfg = load_config(cli_overrides={"enumerate": "vp,vt,users"}, environ={}, config_file=None)
    assert cfg.enumerate == ["plugins", "themes", "users"]
    with pytest.raises(ConfigError):
        load_config(cli_overrides={"enumerate": "nope"}, environ={}, config_file=None)


def test_api_token_implies_online():
    cfg = load_config(cli_overrides={"api_token": "secret-token-1234"}, environ={}, config_file=None)
    assert cfg.online_vuln is True
    assert cfg.api_token is not None
    assert cfg.api_token.get_secret_value() == "secret-token-1234"


def test_secret_masking():
    register_secret("super-secret-token-xyz")
    masked = mask_text("Authorization: Bearer super-secret-token-xyz token=abc123456 proxy http://user:pass@host:8080")
    assert "super-secret-token-xyz" not in masked
    assert "***" in masked
    assert "pass@host" not in masked
