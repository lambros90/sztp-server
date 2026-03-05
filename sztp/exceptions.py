"""Custom exceptions for sZTP server operations."""

from enum import Enum


class ErrorCode(Enum):
    """Error codes for CMS and cryptographic operations."""

    DATA_SIGNING_FAILED = "data-signing-failed"
    DATA_ENCRYPTION_FAILED = "data-encryption-failed"
    DATA_ENCODING_FAILED = "data-encoding-failed"
    SIGNATURE_VERIFICATION_FAILED = "signature-verification-failed"
    DATA_DECRYPTION_FAILED = "data-decryption-failed"
    CMS_DATA_CREATION_FAILED = "cms-data-creation-failed"
    CMS_DATA_EXTRACTION_FAILED = "cms-data-extraction-failed"
    INVALID_DATA = "invalid-data"
    INVALID_CERTIFICATE = "invalid-certificate"

    def __str__(self) -> str:
        return self.value


class SztpError(Exception):
    """Base exception for all sZTP server errors."""


class CryptoError(SztpError):
    """Raised when a cryptographic operation fails."""

    def __init__(self, code: ErrorCode, detail: str | None = None):
        self.code = code
        self.detail = detail
        msg = str(code)
        if detail:
            msg += f": {detail}"
        super().__init__(msg)


class ConfigError(SztpError):
    """Raised when server configuration is invalid or missing."""


class ExecError(SztpError):
    """Raised when a subprocess command fails."""

    def __init__(self, cmd: str, detail: str):
        self.cmd = cmd
        self.detail = detail
        super().__init__(f"Command failed: {cmd} -- {detail}")
