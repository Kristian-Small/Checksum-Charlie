"""Signed, atomically written baseline ledger (schema v2)."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import shutil
import tempfile
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

from .errors import (
    KeyFileError,
    LedgerCorruptError,
    LedgerMissingError,
    LedgerSignatureError,
)
from .hashing import ALGORITHMS
from .locking import FileLock
from .paths import DataPaths
from .util import canonical_json, utc_now

SCHEMA_VERSION = 2
HISTORY_LIMIT = 20


def _opt_int(value: Any) -> Optional[int]:
    return None if value is None else int(value)


@dataclass
class FileRecord:
    path: str  # display spelling; the dict key in the ledger is the normalized form
    algorithm: str
    hash: str
    size: Optional[int]
    mtime_ns: Optional[int]
    mode: Optional[int]
    baselined_utc: str
    reason: str = ""
    history: List[Dict[str, Any]] = field(default_factory=list)

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "FileRecord":
        try:
            rec = cls(
                path=str(d["path"]),
                algorithm=str(d["algorithm"]),
                hash=str(d["hash"]).lower(),
                size=_opt_int(d.get("size")),
                mtime_ns=_opt_int(d.get("mtime_ns")),
                mode=_opt_int(d.get("mode")),
                baselined_utc=str(d["baselined_utc"]),
                reason=str(d.get("reason", "")),
                history=[dict(h) for h in d.get("history", [])],
            )
        except (KeyError, TypeError, ValueError, AttributeError) as exc:
            raise LedgerCorruptError(f"invalid file record: {exc!r}") from exc
        if rec.algorithm not in ALGORITHMS:
            raise LedgerCorruptError(f"unknown hash algorithm {rec.algorithm!r} for {rec.path}")
        return rec


@dataclass
class RootRecord:
    path: str
    recursive: bool
    exclude: List[str]
    algorithm: str
    added_utc: str

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "RootRecord":
        try:
            rec = cls(
                path=str(d["path"]),
                recursive=bool(d["recursive"]),
                exclude=[str(x) for x in d.get("exclude", [])],
                algorithm=str(d["algorithm"]),
                added_utc=str(d["added_utc"]),
            )
        except (KeyError, TypeError, ValueError, AttributeError) as exc:
            raise LedgerCorruptError(f"invalid root record: {exc!r}") from exc
        if rec.algorithm not in ALGORITHMS:
            raise LedgerCorruptError(f"unknown hash algorithm {rec.algorithm!r} for root {rec.path}")
        return rec


@dataclass
class Ledger:
    created_utc: str
    updated_utc: str
    roots: Dict[str, RootRecord] = field(default_factory=dict)
    files: Dict[str, FileRecord] = field(default_factory=dict)

    @classmethod
    def empty(cls) -> "Ledger":
        now = utc_now()
        return cls(created_utc=now, updated_utc=now)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "created_utc": self.created_utc,
            "updated_utc": self.updated_utc,
            "roots": {k: asdict(v) for k, v in self.roots.items()},
            "files": {k: asdict(v) for k, v in self.files.items()},
        }

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "Ledger":
        if d.get("schema_version") != SCHEMA_VERSION:
            raise LedgerCorruptError(
                f"unsupported ledger schema_version {d.get('schema_version')!r} (expected {SCHEMA_VERSION}); "
                "v1 ledgers are imported with the import-legacy command"
            )
        try:
            roots = {str(k): RootRecord.from_dict(v) for k, v in dict(d["roots"]).items()}
            files = {str(k): FileRecord.from_dict(v) for k, v in dict(d["files"]).items()}
            return cls(str(d["created_utc"]), str(d["updated_utc"]), roots, files)
        except (KeyError, TypeError, ValueError) as exc:
            raise LedgerCorruptError(f"ledger structure is invalid: {exc!r}") from exc


def read_key(path: Path) -> Optional[bytes]:
    """Return the key bytes, or None when the key file does not exist."""
    try:
        text = Path(path).read_text(encoding="ascii").strip()
    except FileNotFoundError:
        return None
    except (OSError, UnicodeDecodeError) as exc:
        raise KeyFileError(f"cannot read key file {path}: {exc}") from exc
    try:
        key = bytes.fromhex(text)
    except ValueError as exc:
        raise KeyFileError(f"key file {path} is not valid hex") from exc
    if len(key) < 32:
        raise KeyFileError(f"key file {path} is too short (need at least 32 bytes)")
    return key


def create_key(path: Path) -> bytes:
    """Create a new random 256-bit key; refuses to overwrite an existing file."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    key = os.urandom(32)
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as fh:
        fh.write(key.hex() + "\n")
    return key


def _fsync_dir(directory: Path) -> None:
    if os.name == "nt":
        return
    try:
        fd = os.open(str(directory), os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


class LedgerStore:
    def __init__(self, paths: DataPaths, key: Optional[bytes]) -> None:
        self.paths = paths
        self.key = key

    def _sign(self, body: Dict[str, Any]) -> str:
        assert self.key is not None
        return hmac.new(self.key, canonical_json(body), hashlib.sha256).hexdigest()

    def load(self) -> Ledger:
        """Load and verify the ledger. Never returns an empty ledger for a damaged one."""
        p = self.paths
        if not p.ledger.exists():
            if p.ledger_backup.exists():
                raise LedgerMissingError(
                    f"ledger {p.ledger} is missing but a backup exists at {p.ledger_backup}. "
                    "Something deleted it. Inspect the backup and copy it back if you trust it."
                )
            return Ledger.empty()
        try:
            doc = json.loads(p.ledger.read_bytes().decode("utf-8"))
        except (OSError, UnicodeDecodeError, ValueError) as exc:
            raise LedgerCorruptError(
                f"ledger {p.ledger} is unreadable or not valid JSON ({exc}). "
                f"It was NOT modified. A previous copy may be at {p.ledger_backup}."
            ) from exc
        if not isinstance(doc, dict):
            raise LedgerCorruptError(f"ledger {p.ledger} has an unexpected top-level structure")
        if self.key is None:
            raise KeyFileError(f"ledger exists but signing key {p.key} was not found; refusing to guess")
        mac = doc.get("hmac")
        if not isinstance(mac, str):
            raise LedgerSignatureError("ledger has no signature (it was stripped or written by something else)")
        body = {k: v for k, v in doc.items() if k != "hmac"}
        if not hmac.compare_digest(mac, self._sign(body)):
            raise LedgerSignatureError(
                "ledger signature does not match: the ledger was edited outside Checksum Charlie, "
                "or the key is wrong"
            )
        return Ledger.from_dict(body)

    def _write(self, ledger: Ledger) -> None:
        if self.key is None:
            raise KeyFileError(f"cannot sign the ledger: key {self.paths.key} not found")
        p = self.paths
        ledger.updated_utc = utc_now()
        body = ledger.to_dict()
        doc = dict(body)
        doc["hmac"] = self._sign(body)
        data = json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=True).encode("ascii") + b"\n"
        p.root.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix="ledger.", suffix=".tmp", dir=str(p.root))
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
            if p.ledger.exists():
                shutil.copy2(p.ledger, p.ledger_backup)
            os.replace(tmp, p.ledger)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        _fsync_dir(p.root)

    @contextmanager
    def transaction(self) -> Iterator[Ledger]:
        """Lock, load+verify, yield for mutation, then sign and write atomically.

        If the body raises, nothing is written. Do not write audit-log entries inside.
        """
        self.paths.root.mkdir(parents=True, exist_ok=True)
        with FileLock(self.paths.lock):
            ledger = self.load()
            yield ledger
            self._write(ledger)
