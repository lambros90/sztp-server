"""Tests for sZTP server configuration loading."""

import os
import tempfile

import pytest
import yaml

from sztp.config import load_config, ConfigError


def _write_config(data: dict, path: str) -> str:
    with open(path, "w") as f:
        yaml.dump(data, f)
    return path


def _minimal_config() -> dict:
    return {
        "server": {"host": "0.0.0.0", "port": 7000},
        "tls": {
            "cert": "certificates/tls/server.crt",
            "key": "certificates/tls/server.key",
            "client_ca": "certificates/cisco/sudi-ca-chain.pem",
        },
        "owner": {
            "cert": "certificates/owner/owner.cert",
            "key": "certificates/owner/owner.key",
            "pdc": "certificates/owner/pdc.cert",
        },
        "voucher": {"path": "vouchers/TEST123.vcj"},
        "cms": {"sign_onboarding_info": True},
        "onboarding": {"info": "examples/onboarding-config-only.json"},
    }


def test_load_valid_config(tmp_path):
    cfg_path = str(tmp_path / "config.yaml")
    _write_config(_minimal_config(), cfg_path)
    config = load_config(cfg_path)
    assert config.port == 7000
    assert config.tls.cert == "certificates/tls/server.crt"
    assert config.voucher_path == "vouchers/TEST123.vcj"


def test_missing_config_file():
    with pytest.raises(ConfigError, match="not found"):
        load_config("/nonexistent/config.yaml")


def test_missing_required_key(tmp_path):
    cfg = _minimal_config()
    del cfg["tls"]["cert"]
    cfg_path = str(tmp_path / "config.yaml")
    _write_config(cfg, cfg_path)
    with pytest.raises(ConfigError, match="tls.cert"):
        load_config(cfg_path)
