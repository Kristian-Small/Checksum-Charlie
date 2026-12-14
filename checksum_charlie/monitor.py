"""Checking ledger entries against the disk, and turning observations into deduplicated events."""
from __future__ import annotations

import os
import stat
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Dict, List, Optional

from .hashing import UnreadableError, hash_file
from .paths import normalize_key
from .scanner import walk_files
from .store import FileRecord, Ledger

LEDGER_KEY = "<ledger>"


class Status(str, Enum):
    OK = "ok"
    MODIFIED = "modified"
    MISSING = "missing"
    UNREADABLE = "unreadable"
    NEW = "new"
    METADATA = "metadata"
    LEDGER_INVALID = "ledger_invalid"


EVENT_FOR_STATUS = {
    Status.MODIFIED: "TAMPER_DETECTED",
    Status.MISSING: "FILE_MISSING",
    Status.UNREADABLE: "FILE_UNREADABLE",
    Status.NEW: "NEW_FILE",
    Status.METADATA: "METADATA_CHANGED",
    Status.LEDGER_INVALID: "LEDGER_INVALID",
}
SEVERITY = {
    Status.MODIFIED: "high",
    Status.MISSING: "high",
    Status.LEDGER_INVALID: "high",
    Status.UNREADABLE: "medium",
    Status.NEW: "medium",
    Status.METADATA: "low",
}


@dataclass
class Observation:
    key: str
    path: str
    status: Status
    expected: Optional[str] = None
    observed: Optional[str] = None
    detail: str = ""


@dataclass
class Event:
    kind: str
    path: str
    severity: str
    details: Dict[str, Any] = field(default_factory=dict)
    reminder: bool = False


def check_record(key: str, rec: FileRecord, *, full: bool) -> Observation:
    """Compare one ledger entry with the disk.

    With full=False and unchanged size+mtime the hash is skipped (fast path). A full
    check ignores metadata and trusts only the hash.
    """
    path = rec.path
    try:
        st = os.stat(path)
    except (FileNotFoundError, NotADirectoryError):
        return Observation(key, path, Status.MISSING, rec.hash, None, "file was deleted or moved since baseline")
    except OSError as exc:
        return Observation(key, path, Status.UNREADABLE, rec.hash, None, f"{type(exc).__name__}: {exc}")
    if not stat.S_ISREG(st.st_mode):
        return Observation(key, path, Status.MODIFIED, rec.hash, None, "path is no longer a regular file")
    if (
        not full
        and rec.size is not None
        and rec.mtime_ns is not None
        and st.st_size == rec.size
        and st.st_mtime_ns == rec.mtime_ns
    ):
        return Observation(key, path, Status.OK, rec.hash, rec.hash, "metadata unchanged (hash not recomputed)")
    try:
        digest = hash_file(path, rec.algorithm)
    except FileNotFoundError:
        return Observation(key, path, Status.MISSING, rec.hash, None, "file was deleted or moved since baseline")
    except UnreadableError as exc:
        return Observation(key, path, Status.UNREADABLE, rec.hash, None, str(exc))
    if digest.digest != rec.hash:
        return Observation(key, path, Status.MODIFIED, rec.hash, digest.digest, f"{rec.algorithm} mismatch")
    if os.name != "nt" and rec.mode is not None and digest.mode != rec.mode:
        return Observation(
            key, path, Status.METADATA, rec.hash, digest.digest,
            f"permission bits changed from {rec.mode:04o} to {digest.mode:04o}",
        )
    return Observation(key, path, Status.OK, rec.hash, digest.digest)


def check_all(ledger: Ledger, *, full: bool, workers: int = 1) -> List[Observation]:
    items = sorted(ledger.files.items())

    def work(item: "tuple[str, FileRecord]") -> Observation:
        return check_record(item[0], item[1], full=full)

    if workers <= 1 or len(items) < 2:
        return [work(i) for i in items]
    with ThreadPoolExecutor(max_workers=workers) as pool:
        return list(pool.map(work, items))


def find_new_files(ledger: Ledger, is_own: Callable[[str], bool]) -> List[Observation]:
    """Files under watched roots that are not in the ledger, plus unreadable roots/directories."""
    found: Dict[str, Observation] = {}
    for rkey, root in sorted(ledger.roots.items()):
        if not os.path.isdir(root.path):
            found[f"root:{rkey}"] = Observation(
                f"root:{rkey}", root.path, Status.UNREADABLE, None, None,
                "watched directory is missing or not a directory",
            )
            continue
        errors: "List[tuple[str, str]]" = []
        for p in walk_files(root.path, recursive=root.recursive, exclude=root.exclude, errors=errors):
            k = normalize_key(p)
            if k in ledger.files or is_own(k) or k in found:
                continue
            found[k] = Observation(k, p, Status.NEW, None, None, "file is not in the baseline")
        for ep, msg in errors:
            ek = f"scan:{normalize_key(ep)}"
            found[ek] = Observation(ek, ep, Status.UNREADABLE, None, None, f"cannot scan directory: {msg}")
    return list(found.values())


def summarize(observations: List[Observation]) -> Dict[str, int]:
    counts = {s.value: 0 for s in Status if s is not Status.LEDGER_INVALID}
    for ob in observations:
        if ob.key == LEDGER_KEY:
            continue
        counts[ob.status.value] += 1
    return counts


def exit_code_for(counts: Dict[str, int]) -> int:
    """0 clean, 1 changes detected, 2 only read errors. (3 = ledger/key/log integrity, set by the CLI.)"""
    if counts["modified"] + counts["missing"] + counts["new"] + counts["metadata"] > 0:
        return 1
    if counts["unreadable"] > 0:
        return 2
    return 0


@dataclass
class _Seen:
    status: Status
    observed: Optional[str]
    expected: Optional[str]
    last_alert: float


class AlertTracker:
    """Turns repeated observations into events: one per state change, optional reminders.

    clean -> modified: one TAMPER_DETECTED. Still modified next cycle: nothing.
    A different modification: a new TAMPER_DETECTED. Back to the baseline: FILE_RECOVERED.
    Approving a change or baselining a new file clears the state silently.
    """

    def __init__(self, realert_seconds: float = 3600.0, clock: Callable[[], float] = time.monotonic) -> None:
        self.realert = realert_seconds
        self._clock = clock
        self._seen: Dict[str, _Seen] = {}

    @staticmethod
    def _event(ob: Observation, reminder: bool = False) -> Event:
        details: Dict[str, Any] = {}
        if ob.expected:
            details["expected"] = ob.expected
        if ob.observed:
            details["found"] = ob.observed
        if ob.detail:
            details["detail"] = ob.detail
        return Event(EVENT_FOR_STATUS[ob.status], ob.path, SEVERITY[ob.status], details, reminder)

    def process(self, observations: List[Observation], *, partial: bool = False) -> List[Event]:
        """partial=True keeps state for keys that were not observed this round."""
        events: List[Event] = []
        now = self._clock()
        seen_keys = set()
        for ob in observations:
            seen_keys.add(ob.key)
            prev = self._seen.get(ob.key)
            if ob.status is Status.OK:
                if prev is not None:
                    del self._seen[ob.key]
                    if prev.expected == ob.expected:
                        kind = "LEDGER_RECOVERED" if prev.status is Status.LEDGER_INVALID else "FILE_RECOVERED"
                        detail = "ledger verifies again" if kind == "LEDGER_RECOVERED" else "file matches its baseline again"
                        events.append(Event(kind, ob.path, "info", {"detail": detail}))
                continue
            signature = (ob.status, ob.observed, ob.expected)
            if prev is None or (prev.status, prev.observed, prev.expected) != signature:
                events.append(self._event(ob))
                self._seen[ob.key] = _Seen(ob.status, ob.observed, ob.expected, now)
            elif self.realert > 0 and now - prev.last_alert >= self.realert:
                events.append(self._event(ob, reminder=True))
                prev.last_alert = now
        if not partial:
            for key in [k for k in self._seen if k not in seen_keys]:
                del self._seen[key]
        return events
