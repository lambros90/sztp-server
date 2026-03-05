"""Low-level CMS operations via OpenSSL CLI.

sZTP (RFC 8572) uses CMS (Cryptographic Message Syntax) structures to sign
and optionally encrypt the conveyed information delivered to devices. This
module wraps the ``openssl cms`` command-line tool to perform these operations.

Why CLI instead of native Python crypto?
  The pyca/cryptography library does not expose full CMS functionality
  (sign, encrypt, data_create, cmsout). OpenSSL CLI is the most portable
  and well-tested way to handle CMS structures for RFC 8572.
"""

from __future__ import annotations

import tempfile
from enum import Enum

from .exceptions import CryptoError, ErrorCode
from .util import remove_files, run_command

_TIMEOUT = 30


class CmsType(Enum):
    """Outermost content type of a CMS structure."""

    UNENCRYPTED = "data"
    SIGNED = "signedData"
    ENCRYPTED = "envelopedData"


# OID mapping for CMS content types
_OID_MAP = {
    "1.2.840.113549.1.7.1": CmsType.UNENCRYPTED,
    "1.2.840.113549.1.7.2": CmsType.SIGNED,
    "1.2.840.113549.1.7.3": CmsType.ENCRYPTED,
}


def _tmpfile() -> str:
    return tempfile.NamedTemporaryFile(prefix="sztp-", delete=False).name


def cms_data_create(data: bytes, outform: str = "DER") -> bytes:
    """Wrap raw data in a CMS ContentInfo structure (contentType = data)."""
    infile = _tmpfile()
    outfile = _tmpfile()
    try:
        with open(infile, "wb") as f:
            f.write(data)
        run_command(
            ["openssl", "cms", "-data_create",
             "-in", infile, "-outform", outform, "-out", outfile],
            timeout=_TIMEOUT,
        )
        with open(outfile, "rb") as f:
            return f.read()
    except Exception as exc:
        raise CryptoError(ErrorCode.CMS_DATA_CREATION_FAILED, str(exc)) from exc
    finally:
        remove_files([infile, outfile])


def cms_sign(
    data: bytes,
    private_key: str,
    signer_cert: str,
    outform: str = "DER",
) -> bytes:
    """CMS-sign data using the given private key and certificate.

    This produces a ``signedData`` CMS structure with the signed content
    embedded (``-nodetach``). The Owner Certificate signs the Conveyed
    Information Artifact per RFC 8572 Section 3.2.
    """
    infile = _tmpfile()
    outfile = _tmpfile()
    try:
        with open(infile, "wb") as f:
            f.write(data)
        run_command(
            ["openssl", "cms", "-sign", "-nodetach", "-binary",
             "-in", infile,
             "-inkey", private_key,
             "-signer", signer_cert,
             "-outform", outform,
             "-out", outfile],
            timeout=_TIMEOUT,
        )
        with open(outfile, "rb") as f:
            return f.read()
    except Exception as exc:
        raise CryptoError(ErrorCode.DATA_SIGNING_FAILED, str(exc)) from exc
    finally:
        remove_files([infile, outfile])


def cms_encrypt(
    data: bytes,
    recipient_cert: str,
    inform: str = "DER",
    outform: str = "DER",
) -> bytes:
    """CMS-encrypt data for a specific recipient certificate."""
    infile = _tmpfile()
    outfile = _tmpfile()
    try:
        with open(infile, "wb") as f:
            f.write(data)
        run_command(
            ["openssl", "cms", "-encrypt",
             "-in", infile, "-inform", inform, "-binary",
             "-outform", outform,
             "-out", outfile,
             recipient_cert],
            timeout=_TIMEOUT,
        )
        with open(outfile, "rb") as f:
            return f.read()
    except Exception as exc:
        raise CryptoError(ErrorCode.DATA_ENCRYPTION_FAILED, str(exc)) from exc
    finally:
        remove_files([infile, outfile])


def cms_verify(
    data: bytes,
    ca_file: str,
    cert_file: str,
) -> bytes:
    """Verify a CMS signed-data structure and return the inner content."""
    infile = _tmpfile()
    outfile = _tmpfile()
    try:
        with open(infile, "wb") as f:
            f.write(data)
        run_command(
            ["openssl", "cms", "-verify",
             "-in", infile,
             "-CAfile", ca_file,
             "-certfile", cert_file,
             "-out", outfile],
            timeout=_TIMEOUT,
        )
        with open(outfile, "rb") as f:
            return f.read()
    except Exception as exc:
        raise CryptoError(
            ErrorCode.SIGNATURE_VERIFICATION_FAILED, str(exc)
        ) from exc
    finally:
        remove_files([infile, outfile])


def cms_get_content_type(data: bytes) -> CmsType:
    """Determine the outermost CMS content type by parsing ``openssl cms -cmsout``."""
    infile = _tmpfile()
    try:
        with open(infile, "wb") as f:
            f.write(data)
        output = run_command(
            ["openssl", "cms", "-cmsout", "-in", infile, "-inform", "DER", "-print"],
            timeout=_TIMEOUT,
        )
        for line in output.splitlines():
            if "contentType" in line:
                for oid, cms_type in _OID_MAP.items():
                    if oid in line:
                        return cms_type
                break
        raise CryptoError(ErrorCode.INVALID_DATA, "unrecognized CMS content type")
    except CryptoError:
        raise
    except Exception as exc:
        raise CryptoError(ErrorCode.INVALID_DATA, str(exc)) from exc
    finally:
        remove_files([infile])


def crl2pkcs7(cert_pem: str) -> bytes:
    """Create a PKCS#7 degenerate (certs-only) structure from a PEM certificate.

    Used to package the Owner Certificate for delivery to the device
    per RFC 8572 Section 3.2.
    """
    certfile = _tmpfile()
    outfile = _tmpfile()
    try:
        with open(certfile, "w") as f:
            f.write(cert_pem)
        run_command(
            ["openssl", "crl2pkcs7", "-nocrl",
             "-certfile", certfile,
             "-outform", "DER",
             "-out", outfile],
            timeout=_TIMEOUT,
        )
        with open(outfile, "rb") as f:
            return f.read()
    except Exception as exc:
        raise CryptoError(ErrorCode.INVALID_DATA, str(exc)) from exc
    finally:
        remove_files([certfile, outfile])


def pkcs7_extract_certs(data: bytes, inform: str = "DER") -> str:
    """Extract PEM certificates from a PKCS#7 structure."""
    infile = _tmpfile()
    try:
        with open(infile, "wb") as f:
            f.write(data)
        return run_command(
            ["openssl", "pkcs7", "-in", infile, "-inform", inform, "-print_certs"],
            timeout=_TIMEOUT,
        )
    except Exception as exc:
        raise CryptoError(ErrorCode.INVALID_DATA, str(exc)) from exc
    finally:
        remove_files([infile])
