from __future__ import annotations


class CharlieError(Exception):
    """Base class for every expected, user-reportable failure."""


class LedgerError(CharlieError):
    """The baseline ledger cannot be trusted or used."""


class LedgerCorruptError(LedgerError):
    """The ledger is not valid JSON or does not match the v2 schema."""


class LedgerSignatureError(LedgerError):
    """The ledger signature is missing or does not verify (possible tampering)."""


class LedgerMissingError(LedgerError):
    """The ledger is gone but a backup exists (possible deletion)."""


class KeyFileError(LedgerError):
    """The signing key is missing or unusable."""


class AuditLogError(CharlieError):
    """The audit log cannot be appended to or read."""


class LockTimeout(CharlieError):
    """Another process held a data-directory lock for too long."""
