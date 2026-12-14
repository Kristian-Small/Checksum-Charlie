"""Operations behind every CLI command. Holds no console logic beyond the Reporter."""
from __future__ import annotations

import json
import os
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple, Union

from .auditlog import AuditLog
from .errors import CharlieError, LedgerError
from .hashing import ALGORITHMS, DEFAULT_ALGORITHM, FileDigest, UnreadableError, hash_file
from .monitor import (
    LEDGER_KEY,
    AlertTracker,
    Observation,
    Status,
    check_all,
    exit_code_for,
    find_new_files,
    summarize,
)
from .paths import DataPaths, display_path, is_within, normalize_key
from .reporting import Reporter
from .scanner import walk_files
from .store import FileRecord, Ledger, LedgerStore, RootRecord, HISTORY_LIMIT
from .util import utc_now

_HEX64 = re.compile(r"[0-9a-fA-F]{64}")
HashJob = Tuple[str, str, str]  # (key, path, algorithm)
HashOutcome = Union[FileDigest, Exception]


@dataclass
class BaselineResult:
    added: List[str] = field(default_factory=list)
    already_tracked: List[str] = field(default_factory=list)
    roots: List[str] = field(default_factory=list)
    errors: List[Tuple[str, str]] = field(default_factory=list)


@dataclass
class ApproveResult:
    approved: List[str] = field(default_factory=list)
    unchanged: List[str] = field(default_factory=list)
    errors: List[Tuple[str, str]] = field(default_factory=list)


@dataclass
class RemoveResult:
    removed: List[str] = field(default_factory=list)
    roots_removed: List[str] = field(default_factory=list)
    not_found: List[str] = field(default_factory=list)


@dataclass
class ImportResult:
    imported: List[str] = field(default_factory=list)
    skipped: List[str] = field(default_factory=list)
    errors: List[Tuple[str, str]] = field(default_factory=list)


@dataclass
class VerifyResult:
    empty: bool
    counts: Dict[str, int]
    exit_code: int


def _fmt(exc: Exception) -> str:
    return f"{type(exc).__name__}: {exc}"


class Service:
    def __init__(self, paths: DataPaths, key: Optional[bytes], reporter: Reporter, workers: int = 1) -> None:
        self.paths = paths
        self.key = key
        self.reporter = reporter
        self.workers = max(1, workers)
        self.store = LedgerStore(paths, key)
        self.audit: Optional[AuditLog] = AuditLog(paths.log, key, paths.log_lock) if key else None
        reporter.audit = self.audit

    # ------------------------------------------------------------------ helpers
    def _hash_all(self, jobs: Sequence[HashJob]) -> Dict[str, HashOutcome]:
        def one(job: HashJob) -> Tuple[str, HashOutcome]:
            key, path, algorithm = job
            try:
                return key, hash_file(path, algorithm)
            except (FileNotFoundError, UnreadableError) as exc:
                return key, exc

        if self.workers <= 1 or len(jobs) < 2:
            return dict(one(j) for j in jobs)
        with ThreadPoolExecutor(max_workers=self.workers) as pool:
            return dict(pool.map(one, jobs))

    def _new_files_under(self, ledger: Ledger, dir_key: str) -> Dict[str, str]:
        out: Dict[str, str] = {}
        for root in ledger.roots.values():
            rk = normalize_key(root.path)
            if not (is_within(dir_key, rk) or is_within(rk, dir_key)):
                continue
            for p in walk_files(root.path, recursive=root.recursive, exclude=root.exclude):
                pk = normalize_key(p)
                if is_within(pk, dir_key) and pk not in ledger.files and not self.paths.is_own(pk):
                    out[pk] = p
        return out

    # ------------------------------------------------------------------ baseline
    def baseline(self, targets: Iterable[str], *, recursive: bool = True, exclude: Sequence[str] = (),
                 algorithm: str = DEFAULT_ALGORITHM, reason: str = "") -> BaselineResult:
        if algorithm not in ALGORITHMS:
            raise CharlieError(f"unsupported algorithm {algorithm!r}; choose from {', '.join(ALGORITHMS)}")
        res = BaselineResult()
        existing = self.store.load()
        candidates: Dict[str, str] = {}
        new_roots: List[Tuple[str, RootRecord]] = []
        for target in targets:
            shown, key = display_path(target), normalize_key(target)
            if self.paths.is_own(key):
                res.errors.append((shown, "inside Charlie's own data directory (or is the key file); not tracked"))
            elif os.path.isdir(shown):
                new_roots.append((key, RootRecord(shown, recursive, list(exclude), algorithm, utc_now())))
                scan_errors: List[Tuple[str, str]] = []
                for p in walk_files(shown, recursive=recursive, exclude=exclude, errors=scan_errors):
                    pk = normalize_key(p)
                    if not self.paths.is_own(pk):
                        candidates[pk] = p
                res.errors.extend(scan_errors)
                res.roots.append(shown)
            elif os.path.isfile(shown):
                candidates[key] = shown
            elif os.path.lexists(shown):
                res.errors.append((shown, "not a regular file or directory"))
            else:
                res.errors.append((shown, "path does not exist"))

        jobs = [(k, p, algorithm) for k, p in candidates.items() if k not in existing.files]
        digests = self._hash_all(jobs)
        added: List[FileRecord] = []
        with self.store.transaction() as led:
            for rkey, root in new_roots:
                led.roots[rkey] = root
            for k, p in sorted(candidates.items()):
                if k in led.files:
                    res.already_tracked.append(p)
                    continue
                outcome = digests.get(k)
                if isinstance(outcome, FileDigest):
                    rec = FileRecord(p, algorithm, outcome.digest, outcome.size, outcome.mtime_ns, outcome.mode,
                                     utc_now(), reason)
                    led.files[k] = rec
                    added.append(rec)
                    res.added.append(p)
                else:
                    res.errors.append((p, _fmt(outcome) if outcome else "not hashed"))
        for _, root in new_roots:
            self.reporter.record("ROOT_ADDED", root.path, "info", {
                "recursive": root.recursive, "exclude": root.exclude, "algorithm": root.algorithm, "reason": reason})
        for rec in added:
            self.reporter.record("BASELINE_SET", rec.path, "info", {
                "algorithm": rec.algorithm, "hash": rec.hash, "size": rec.size, "reason": reason})
        return res

    # ------------------------------------------------------------------ approve
    def approve(self, targets: Iterable[str], *, reason: str) -> ApproveResult:
        if not reason.strip():
            raise CharlieError("approving a change requires a non-empty --reason")
        res = ApproveResult()
        ledger = self.store.load()
        paths: Dict[str, str] = {}
        for target in targets:
            shown, key = display_path(target), normalize_key(target)
            if self.paths.is_own(key):
                res.errors.append((shown, "inside Charlie's own data directory"))
            elif os.path.isdir(shown):
                for fk, rec in ledger.files.items():
                    if is_within(fk, key):
                        paths[fk] = rec.path
                paths.update(self._new_files_under(ledger, key))
            else:
                paths[key] = ledger.files[key].path if key in ledger.files else shown
        default_alg = next(iter(ledger.roots.values())).algorithm if ledger.roots else DEFAULT_ALGORITHM
        jobs = [(k, p, ledger.files[k].algorithm if k in ledger.files else default_alg) for k, p in paths.items()]
        digests = self._hash_all(jobs)
        log_items: List[Tuple[str, str, Optional[str], str]] = []
        with self.store.transaction() as led:
            for k, p in sorted(paths.items()):
                outcome = digests.get(k)
                if not isinstance(outcome, FileDigest):
                    msg = _fmt(outcome) if outcome else "not hashed"
                    if isinstance(outcome, FileNotFoundError):
                        msg += " (file is gone: use `remove` to stop tracking it)"
                    res.errors.append((p, msg))
                    continue
                rec = led.files.get(k)
                alg = rec.algorithm if rec else next((j[2] for j in jobs if j[0] == k), DEFAULT_ALGORITHM)
                if rec is not None and rec.hash == outcome.digest:
                    rec.size, rec.mtime_ns, rec.mode = outcome.size, outcome.mtime_ns, outcome.mode
                    res.unchanged.append(p)
                    continue
                old_hash = rec.hash if rec else None
                history = list(rec.history) if rec else []
                if rec:
                    history.append({"hash": rec.hash, "algorithm": rec.algorithm,
                                    "retired_utc": utc_now(), "reason": reason})
                led.files[k] = FileRecord(p, alg, outcome.digest, outcome.size, outcome.mtime_ns, outcome.mode,
                                          utc_now(), reason, history[-HISTORY_LIMIT:])
                res.approved.append(p)
                log_items.append((p, outcome.digest, old_hash, alg))
        for p, new_hash, old_hash, alg in log_items:
            self.reporter.record("CHANGE_APPROVED", p, "info", {
                "algorithm": alg, "old_hash": old_hash, "new_hash": new_hash, "reason": reason})
        return res

    # ------------------------------------------------------------------ remove
    def remove(self, targets: Iterable[str]) -> RemoveResult:
        res = RemoveResult()
        ledger = self.store.load()
        file_keys: Dict[str, str] = {}
        root_keys: Dict[str, str] = {}
        for target in targets:
            shown, key = display_path(target), normalize_key(target)
            hit = False
            if key in ledger.files:
                file_keys[key] = ledger.files[key].path
                hit = True
            for fk, rec in ledger.files.items():
                if fk != key and is_within(fk, key):
                    file_keys[fk] = rec.path
                    hit = True
            for rk, root in ledger.roots.items():
                if is_within(rk, key):
                    root_keys[rk] = root.path
                    hit = True
            if not hit:
                res.not_found.append(shown)
        if not file_keys and not root_keys:
            return res
        with self.store.transaction() as led:
            for fk in file_keys:
                led.files.pop(fk, None)
            for rk in root_keys:
                led.roots.pop(rk, None)
        res.removed = sorted(file_keys.values())
        res.roots_removed = sorted(root_keys.values())
        for p in res.removed:
            self.reporter.record("BASELINE_REMOVED", p, "info", {})
        for p in res.roots_removed:
            self.reporter.record("ROOT_REMOVED", p, "info", {})
        return res

    # ------------------------------------------------------------------ verify / watch
    def _scan(self, ledger: Ledger, full: bool) -> List[Observation]:
        return check_all(ledger, full=full, workers=self.workers) + find_new_files(ledger, self.paths.is_own)

    def verify(self, *, full: bool = True) -> VerifyResult:
        ledger = self.store.load()
        if not ledger.files and not ledger.roots:
            return VerifyResult(True, {}, 2)
        observations = self._scan(ledger, full)
        for event in AlertTracker().process(observations):
            self.reporter.emit(event)
        counts = summarize(observations)
        code = exit_code_for(counts)
        self.reporter.record("VERIFY_COMPLETE", None, "info", {"counts": counts, "mode": "full" if full else "fast",
                                                                "exit_code": code})
        return VerifyResult(False, counts, code)

    def watch(self, *, interval: float = 5.0, full_interval: float = 3600.0, realert: float = 3600.0,
              stop: Optional[threading.Event] = None, max_cycles: Optional[int] = None) -> int:
        stop = stop or threading.Event()
        tracker = AlertTracker(realert)
        last_full = float("-inf")
        cycles = 0
        self.reporter.record("WATCH_STARTED", None, "info", {
            "interval": interval, "full_interval": full_interval, "realert": realert})
        self.reporter.info(f"[*] Patrolling every {interval:g}s (full re-hash every {full_interval:g}s). Ctrl+C to stop.")
        try:
            while not stop.is_set():
                started = time.monotonic()
                try:
                    ledger = self.store.load()
                except LedgerError as exc:
                    bad = Observation(LEDGER_KEY, str(self.paths.ledger), Status.LEDGER_INVALID, None, str(exc)[:200], str(exc))
                    for event in tracker.process([bad], partial=True):
                        self.reporter.emit(event)
                else:
                    good = Observation(LEDGER_KEY, str(self.paths.ledger), Status.OK)
                    full = started - last_full >= full_interval
                    observations = self._scan(ledger, full)
                    for event in tracker.process(observations + [good]):
                        self.reporter.emit(event)
                    if full:
                        last_full = started
                    counts = summarize(observations)
                    ts = utc_now()
                    self.reporter.result(
                        {"event": "PATROL_CHECK", "ts": ts, "mode": "full" if full else "fast", **counts},
                        [f"[{ts}] PATROL CHECK ({'full' if full else 'fast'}): clean {counts['ok']} | modified "
                         f"{counts['modified']} | missing {counts['missing']} | new {counts['new']} | "
                         f"metadata {counts['metadata']} | unreadable {counts['unreadable']}"],
                    )
                cycles += 1
                if max_cycles is not None and cycles >= max_cycles:
                    break
                stop.wait(max(0.0, interval - (time.monotonic() - started)))
        except KeyboardInterrupt:
            pass
        finally:
            self.reporter.record("WATCH_STOPPED", None, "info", {"cycles": cycles})
        return 0

    # ------------------------------------------------------------------ inspection
    def status(self) -> Dict[str, object]:
        out: Dict[str, object] = {
            "data_dir": str(self.paths.root),
            "key_file": str(self.paths.key),
            "key_present": self.key is not None,
        }
        try:
            led = self.store.load()
            out.update(ledger="ok", files=len(led.files), roots=len(led.roots), ledger_updated_utc=led.updated_utc)
        except CharlieError as exc:
            out["ledger"] = f"INVALID: {exc}"
        if self.audit is not None:
            chain = self.audit.verify()
            out["log"] = "ok" if chain.ok else f"BROKEN at line {chain.line}: {chain.error}"
            out["log_entries"] = chain.entries
        else:
            out["log"] = "unverifiable (no key)"
        return out

    def list_records(self) -> Ledger:
        return self.store.load()

    # ------------------------------------------------------------------ v1 import
    def import_legacy(self, legacy_file: str) -> ImportResult:
        try:
            data = json.loads(Path(legacy_file).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise CharlieError(f"cannot read legacy baseline file: {exc}") from exc
        if not isinstance(data, dict):
            raise CharlieError("not a v1 checksum_baselines.json (expected an object of path -> record)")
        res = ImportResult()
        ledger = self.store.load()
        entries: List[Tuple[str, str, str, str]] = []
        for p, rec in data.items():
            if not isinstance(rec, dict) or not isinstance(rec.get("hash"), str) or not _HEX64.fullmatch(rec["hash"]):
                res.errors.append((str(p), "not a valid v1 record (needs a 64-hex SHA-256 hash)"))
                continue
            key = normalize_key(p)
            if key in ledger.files:
                res.skipped.append(str(p))
                continue
            entries.append((key, display_path(p), rec["hash"].lower(), str(rec.get("timestamp", "unknown"))))
        digests = self._hash_all([(k, d, "sha256") for k, d, _, _ in entries])
        with self.store.transaction() as led:
            for k, d, h, ts in entries:
                outcome = digests.get(k)
                size = mtime = mode = None
                note = f"imported from v1 ledger (original local timestamp {ts})"
                if isinstance(outcome, FileDigest):
                    if outcome.digest == h:
                        size, mtime, mode = outcome.size, outcome.mtime_ns, outcome.mode
                    else:
                        note += "; the file currently differs from the imported hash"
                led.files[k] = FileRecord(d, "sha256", h, size, mtime, mode, utc_now(), note)
                res.imported.append(d)
        for p in res.imported:
            self.reporter.record("BASELINE_IMPORTED", p, "info", {"source": str(legacy_file)})
        return res
