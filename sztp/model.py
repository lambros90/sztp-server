"""Data models for the RFC 8572 sZTP bootstrap response.

The bootstrap server returns a JSON object with three top-level fields:

    {
        "conveyed-information": "<base64 CMS>",   # Config, scripts, or redirect
        "ownership-voucher":   "<base64 binary>",  # MASA-signed voucher binding PDC to device
        "owner-certificate":   "<base64 PKCS7>"    # Owner cert in degenerate PKCS#7 form
    }

The conveyed-information is a CMS structure (signed or unsigned) containing
either Onboarding Information (OI) or Redirect Information (RI), serialized
per the ``ietf-sztp-conveyed-info`` YANG model.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from typing import Any

from .config import ServerConfig
from .crypto import (
    b64,
    b64_file,
    build_owner_certificate_pkcs7,
    encrypt_data,
    sign_conveyed_info,
    wrap_conveyed_info,
)


@dataclass
class DeviceInfo:
    """Device details sent in the bootstrap request body."""

    hw_model: str | None = None
    os_name: str | None = None
    os_version: str | None = None


@dataclass
class BootImage:
    """IOS-XR image to install during onboarding."""

    os_name: str
    os_version: str
    download_uri: list[str]
    image_verification: list[dict[str, str]]

    def serialize(self) -> dict[str, Any]:
        return {
            "os-name": self.os_name,
            "os-version": self.os_version,
            "download-uri": self.download_uri,
            "image-verification": self.image_verification,
        }


class OnboardingInfo:
    """Onboarding Information (OI) per RFC 8572 / ietf-sztp-conveyed-info.

    Contains the artifacts to deliver to the device:
    - configuration (base64-encoded IOS-XR config)
    - pre/post configuration scripts (base64-encoded)
    - boot image (optional, for OS install/upgrade)
    - configuration-handling: "merge" or "replace"
    """

    def __init__(
        self,
        config_handling: str = "merge",
        config_file: str | None = None,
        pre_config_script: str | None = None,
        post_config_script: str | None = None,
        boot_image: BootImage | None = None,
    ):
        self.config_handling = config_handling
        self.configuration = b64_file(config_file)
        self.pre_config_script = b64_file(pre_config_script)
        self.post_config_script = b64_file(post_config_script)
        self.boot_image = boot_image

    def serialize(self) -> dict[str, Any]:
        oi: dict[str, Any] = {}
        if self.boot_image is not None:
            oi["boot-image"] = self.boot_image.serialize()
        oi["configuration-handling"] = self.config_handling
        if self.pre_config_script:
            oi["pre-configuration-script"] = self.pre_config_script
        if self.configuration:
            oi["configuration"] = self.configuration
        if self.post_config_script:
            oi["post-configuration-script"] = self.post_config_script
        return {"ietf-sztp-conveyed-info:onboarding-information": oi}


class RedirectInfo:
    """Redirect Information (RI) per RFC 8572 / ietf-sztp-conveyed-info.

    Tells the device to contact a different bootstrap server. Contains
    one or more bootstrap-server entries with address, port, and trust anchor.
    """

    def __init__(self, config: ServerConfig):
        self.address = config.host
        self.port = config.port
        self.trust_anchor = b64_file(config.tls.cert) if config.tls.cert else None

    def serialize(self) -> dict[str, Any]:
        server_entry: dict[str, Any] = {
            "address": self.address,
            "port": self.port,
        }
        if self.trust_anchor:
            server_entry["trust-anchor"] = self.trust_anchor
        return {
            "ietf-sztp-conveyed-info:redirect-information": {
                "bootstrap-server": [server_entry],
            }
        }


def _load_onboarding_data(config: ServerConfig) -> OnboardingInfo:
    """Load onboarding information from the JSON file specified in config."""
    oi_path = config.onboarding_info_path
    with open(oi_path) as f:
        raw = json.load(f)

    oi = raw.get("ietf-sztp-conveyed-info:onboarding-information", {})

    boot_image = None
    bi_raw = oi.get("boot-image")
    if bi_raw:
        boot_image = BootImage(
            os_name=bi_raw.get("os-name", ""),
            os_version=bi_raw.get("os-version", ""),
            download_uri=bi_raw.get("download-uri", []),
            image_verification=bi_raw.get("image-verification", []),
        )

    return OnboardingInfo(
        config_handling=oi.get("configuration-handling", "merge"),
        config_file=oi.get("configuration-file"),
        pre_config_script=oi.get("pre-configuration-script-file"),
        post_config_script=oi.get("post-configuration-script-file"),
        boot_image=boot_image,
    )


def build_bootstrap_response(
    config: ServerConfig,
    signed_data_preferred: bool,
    send_redirect: bool = False,
) -> dict[str, Any]:
    """Build the complete RFC 8572 bootstrap response.

    This is the top-level function called by the Flask endpoint. It assembles
    three components:

    1. **Conveyed Information** -- either OI or RI, optionally CMS-signed
    2. **Ownership Voucher** -- the MASA-signed .vcj file (binary, base64)
    3. **Owner Certificate** -- the OC in PKCS#7 degenerate form (base64)

    Returns:
        A dict ready to be serialized as the JSON response body.
    """
    if send_redirect:
        ci_data = json.dumps(RedirectInfo(config).serialize())
        should_sign = config.cms.sign_redirect_info and signed_data_preferred
    else:
        oi = _load_onboarding_data(config)
        ci_data = json.dumps(oi.serialize())
        should_sign = config.cms.sign_onboarding_info and signed_data_preferred

    if should_sign:
        cms_bytes = sign_conveyed_info(ci_data, config)
    else:
        cms_bytes = wrap_conveyed_info(ci_data)

    if config.cms.encrypt:
        cms_bytes = encrypt_data(cms_bytes, config.owner.cert)

    response: dict[str, Any] = {
        "conveyed-information": b64(cms_bytes),
    }

    ov_data = _load_voucher(config.voucher_path)
    if ov_data:
        response["ownership-voucher"] = b64(ov_data)

    oc_pkcs7 = build_owner_certificate_pkcs7(config.owner.cert)
    if config.cms.encrypt:
        oc_pkcs7 = encrypt_data(oc_pkcs7, config.owner.cert)
    response["owner-certificate"] = b64(oc_pkcs7)

    return response


def _load_voucher(path: str) -> bytes | None:
    """Load the Ownership Voucher binary file."""
    if not path or not os.path.exists(path):
        return None
    with open(path, "rb") as f:
        return f.read()
