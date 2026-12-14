"""Append-only JSON Lines audit log with a keyed hash chain."""
from __future__ import annotations

import hashlib
import hmac
import json
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .errors import AuditLogError
from .locking import FileLock
from .util import canonical_json, utc_now

GENESIS = "0" * 64


@dataclass
class ChainResult:
    ok: bool
    entries: int
    error: Optional[str] = None
    line: Optional[int] = None


class AuditLog:
    """Each entry carries `seq`, `prev` (the previous entry's mac) and `mac`
    (HMAC-SHA256 over the entry). Editing, reordering or removing an entry anywhere
    except the very end breaks verification, and forging one needs the key.
    """

    def __init__(self, path: Path, key: bytes, lock_path: Optional[Path] = None) -> None:
        self.path = Path(path)
        self.key = key
        self.lock_path = Path(lock_path) if lock_path else self.path.with_suffix(".lock")

    def _mac(self, entry: Dict[str, Any]) -> str:
        body = {k: v for k, v in entry.items() if k != "mac"}
        return hmac.new(self.key, canonical_json(body), hashlib.sha256).hexdigest()

    def _last_line(self) -> bytes:
        try:
            fh = open(self.path, "rb")
        except FileNotFoundError:
            return b""
        with fh:
            fh.seek(0, 2)
            pos = fh.tell()
            data = b""
            while pos > 0:
                step = min(4096, pos)
                pos -= step
                fh.seek(pos)
                data = fh.read(step) + data
                lines = data.rstrip(b"\r\n").split(b"\n")
                if len(lines) > 1 or pos == 0:
                    return lines[-1]
        return b""

    def _head(self) -> Tuple[int, str]:
        raw = self._last_line().strip()
        if not raw:
            return 1, GENESIS
        try:
            last = json.loads(raw.decode("utf-8"))
            return int(last["seq"]) + 1, str(last["mac"])
        except (ValueError, KeyError, TypeError, UnicodeDecodeError) as exc:
            raise AuditLogError(
                f"last line of {self.path} is not a valid entry; refusing to extend a damaged log "
                "(run verify-log, then move the damaged file aside)"
            ) from exc

    def append(
        self,
        event: str,
        path: Optional[str] = None,
        severity: str = "info",
        details: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with FileLock(self.lock_path):
            seq, prev = self._head()
            entry: Dict[str, Any] = {
                "seq": seq,
                "ts": utc_now(),
                "event": event,
                "path": path,
                "severity": severity,
                "details": details or {},
                "prev": prev,
            }
            entry["mac"] = self._mac(entry)
            line = json.dumps(entry, sort_keys=True, ensure_ascii=True) + "\n"
            with open(self.path, "ab") as fh:
                fh.write(line.encode("ascii"))
                fh.flush()
                try:
                    import os

                    os.fsync(fh.fileno())
                except OSError:
                    pass
        return entry

    def verify(self) -> ChainResult:
        if not self.path.exists():
            return ChainResult(True, 0)
        prev, count = GENESIS, 0
        with open(self.path, "rb") as fh:
            for lineno, raw in enumerate(fh, 1):
                raw = raw.strip()
                if not raw:
                    return ChainResult(False, count, "blank line inside the log", lineno)
                try:
                    entry = json.loads(raw.decode("utf-8"))
                except (ValueError, UnicodeDecodeError):
                    return ChainResult(False, count, "line is not valid JSON", lineno)
                if not isinstance(entry, dict) or not isinstance(entry.get("mac"), str):
                    return ChainResult(False, count, "entry has no mac", lineno)
                if entry.get("seq") != count + 1:
                    return ChainResult(False, count, "sequence gap (entries removed or reordered)", lineno)
                if entry.get("prev") != prev:
                    return ChainResult(False, count, "hash chain broken", lineno)
                if not hmac.compare_digest(entry["mac"], self._mac(entry)):
                    return ChainResult(False, count, "mac mismatch (entry edited or wrong key)", lineno)
                prev, count = entry["mac"], count + 1
        return ChainResult(True, count)

    def tail(self, n: int) -> List[Dict[str, Any]]:
        if not self.path.exists():
            return []
        window: "deque[bytes]" = deque(maxlen=max(1, n))
        with open(self.path, "rb") as fh:
            for raw in fh:
                if raw.strip():
                    window.append(raw)
        out = []
        for raw in window:
            try:
                out.append(json.loads(raw.decode("utf-8")))
            except (ValueError, UnicodeDecodeError):
                out.append({"event": "UNPARSEABLE_LINE", "raw": raw.decode("utf-8", "replace").strip()})
        return out
