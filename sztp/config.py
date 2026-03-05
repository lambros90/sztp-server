"""Configuration loader for sZTP server (YAML-based)."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any

import yaml

from .exceptions import ConfigError

_DEFAULT_CONFIG_PATH = "config.yaml"


@dataclass
class TlsConfig:
    cert: str
    key: str
    client_ca: str


@dataclass
class OwnerConfig:
    cert: str
    key: str
    pdc: str


@dataclass
class CmsConfig:
    sign_onboarding_info: bool = True
    sign_redirect_info: bool = True
    encrypt: bool = False


@dataclass
class RedirectConfig:
    count: int = 0


@dataclass
class ServerConfig:
    """Validated sZTP server configuration."""

    host: str = "0.0.0.0"
    port: int = 7000
    tls: TlsConfig = field(default_factory=lambda: TlsConfig("", "", ""))
    owner: OwnerConfig = field(default_factory=lambda: OwnerConfig("", "", ""))
    cms: CmsConfig = field(default_factory=CmsConfig)
    redirect: RedirectConfig = field(default_factory=RedirectConfig)
    voucher_path: str = ""
    onboarding_info_path: str = ""


def load_config(path: str | None = None) -> ServerConfig:
    """Load and validate server configuration from a YAML file."""
    config_path = path or os.environ.get("SZTP_CONFIG", _DEFAULT_CONFIG_PATH)

    if not os.path.exists(config_path):
        raise ConfigError(
            f"Config file not found: {config_path}. "
            f"Copy config.yaml.example to config.yaml and update it."
        )

    with open(config_path) as f:
        raw: dict[str, Any] = yaml.safe_load(f)

    if not raw:
        raise ConfigError(f"Config file is empty: {config_path}")

    server = raw.get("server", {})
    tls = raw.get("tls", {})
    owner = raw.get("owner", {})
    cms_raw = raw.get("cms", {})
    redirect = raw.get("redirect", {})
    onboarding = raw.get("onboarding", {})
    voucher = raw.get("voucher", {})

    _require_keys(tls, ["cert", "key", "client_ca"], section="tls")
    _require_keys(owner, ["cert", "key", "pdc"], section="owner")
    _require_keys(voucher, ["path"], section="voucher")

    return ServerConfig(
        host=server.get("host", "0.0.0.0"),
        port=server.get("port", 7000),
        tls=TlsConfig(
            cert=tls["cert"],
            key=tls["key"],
            client_ca=tls["client_ca"],
        ),
        owner=OwnerConfig(
            cert=owner["cert"],
            key=owner["key"],
            pdc=owner["pdc"],
        ),
        cms=CmsConfig(
            sign_onboarding_info=cms_raw.get("sign_onboarding_info", True),
            sign_redirect_info=cms_raw.get("sign_redirect_info", True),
            encrypt=cms_raw.get("encrypt", False),
        ),
        redirect=RedirectConfig(count=redirect.get("count", 0)),
        voucher_path=voucher["path"],
        onboarding_info_path=onboarding.get("info", "examples/onboarding-config-only.json"),
    )


def _require_keys(d: dict, keys: list[str], section: str) -> None:
    for k in keys:
        if k not in d or not d[k]:
            raise ConfigError(f"Missing required config: {section}.{k}")
