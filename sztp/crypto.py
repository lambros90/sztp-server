"""High-level cryptographic operations for sZTP bootstrap responses.

Builds on the low-level CMS functions in ``sztp.cms`` to provide the
operations needed by the RFC 8572 bootstrap flow:

- CMS-sign the Conveyed Information Artifact (CIA) with the Owner Certificate
- Package the Owner Certificate in PKCS#7 degenerate form
- Optionally encrypt the CIA for the device's SUDI certificate
"""

from __future__ import annotations

import base64

from . import cms
from .config import ServerConfig


def sign_conveyed_info(data: str, config: ServerConfig) -> bytes:
    """CMS-sign the conveyed information JSON string.

    Returns DER-encoded CMS signedData.
    """
    return cms.cms_sign(
        data=data.encode(),
        private_key=config.owner.key,
        signer_cert=config.owner.cert,
        outform="DER",
    )


def wrap_conveyed_info(data: str) -> bytes:
    """Wrap conveyed information in an unsigned CMS ContentInfo (type=data).

    Used when the server is configured not to sign the CIA.
    Returns DER-encoded CMS data.
    """
    return cms.cms_data_create(data=data.encode(), outform="DER")


def encrypt_data(data: bytes, recipient_cert: str) -> bytes:
    """CMS-encrypt data for a recipient (device SUDI cert)."""
    return cms.cms_encrypt(
        data=data,
        recipient_cert=recipient_cert,
        inform="DER",
        outform="DER",
    )


def build_owner_certificate_pkcs7(cert_path: str) -> bytes:
    """Read the Owner Certificate PEM and return it in PKCS#7 degenerate form.

    RFC 8572 Section 3.2 requires the owner-certificate to be delivered as
    a CMS structure containing the certificate chain.
    """
    with open(cert_path) as f:
        cert_pem = f.read()
    return cms.crl2pkcs7(cert_pem)


def build_trust_anchor_pkcs7(pdc_path: str) -> bytes:
    """Read the PDC certificate and return it as a PKCS#7 bundle.

    Used for the trust-anchor field in redirect-information responses.
    """
    with open(pdc_path) as f:
        pdc_pem = f.read()
    return cms.crl2pkcs7(pdc_pem)


def b64(data: bytes | str) -> str:
    """Base64-encode bytes or a string, returning a UTF-8 string."""
    if isinstance(data, str):
        data = data.encode()
    return base64.b64encode(data).decode("utf-8")


def b64_file(path: str) -> str | None:
    """Base64-encode the contents of a file. Returns None if path is empty."""
    if not path:
        return None
    with open(path, "rb") as f:
        return base64.b64encode(f.read()).decode("utf-8")
