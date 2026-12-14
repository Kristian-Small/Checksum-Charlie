from __future__ import annotations

import argparse
import json
import os
import signal
import sys
import threading
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence

from . import __version__
from .errors import CharlieError, KeyFileError
from .hashing import ALGORITHMS, DEFAULT_ALGORITHM
from .paths import DataPaths, default_data_dir
from .reporting import Reporter
from .service import Service
from .sinks import syslog_sink, webhook_sink
from .store import create_key, read_key

EXIT_OK, EXIT_CHANGES, EXIT_ERRORS, EXIT_INTEGRITY = 0, 1, 2, 3


# ---------------------------------------------------------------- context
class Context:
    def __init__(self, args: argparse.Namespace, *, make_key: bool) -> None:
        root = Path(args.data_dir) if args.data_dir else default_data_dir()
        self.paths = DataPaths.at(root, args.key_file)
        if args.json:
            style = "json"
        elif args.plain or not sys.stdout.isatty():
            style = "plain"
        else:
            style = "persona"
        sinks = []
        if args.webhook:
            sinks.append(webhook_sink(args.webhook))
        if args.syslog:
            sinks.append(syslog_sink(args.syslog))
        self.reporter = Reporter(style=style, quiet=args.quiet, sinks=sinks)
        key = read_key(self.paths.key)
        if key is None and make_key:
            if self.paths.ledger.exists() or self.paths.ledger_backup.exists() or self.paths.log.exists():
                raise KeyFileError(
                    f"state exists in {self.paths.root} but the key {self.paths.key} is missing. "
                    "Refusing to create a new key over existing state; restore the original key."
                )
            key = create_key(self.paths.key)
            self.reporter.info(f"[*] Created signing key at {self.paths.key}")
        workers = args.workers if args.workers else min(4, os.cpu_count() or 1)
        self.service = Service(self.paths, key, self.reporter, workers)


# ---------------------------------------------------------------- commands
def cmd_init(ctx: Context, args: argparse.Namespace) -> int:
    ctx.paths.root.mkdir(parents=True, exist_ok=True)
    ctx.reporter.result(
        {"data_dir": str(ctx.paths.root), "key_file": str(ctx.paths.key)},
        [f"[v] Data directory: {ctx.paths.root}", f"[v] Signing key:    {ctx.paths.key}",
         "    Anyone who can read this key can re-sign a forged ledger. Keep a copy offline, or point",
         "    --key-file (or CHECKSUM_CHARLIE_KEY) at removable media to separate it from the data."],
    )
    return EXIT_OK


def cmd_baseline(ctx: Context, args: argparse.Namespace) -> int:
    res = ctx.service.baseline(args.paths, recursive=not args.no_recursive, exclude=args.exclude,
                               algorithm=args.algorithm, reason=args.reason)
    lines = [f"[v] Baselined {len(res.added)} file(s)."]
    if res.already_tracked:
        lines.append(f"[*] {len(res.already_tracked)} file(s) were already tracked and left untouched "
                     "(use `approve` to accept a change).")
    lines += [f"[-] {p}: {msg}" for p, msg in res.errors]
    ctx.reporter.result({"added": res.added, "already_tracked": res.already_tracked, "roots": res.roots,
                         "errors": [{"path": p, "error": m} for p, m in res.errors]}, lines)
    if res.errors:
        return EXIT_ERRORS
    return EXIT_OK if (res.added or res.already_tracked or res.roots) else EXIT_ERRORS


def cmd_approve(ctx: Context, args: argparse.Namespace) -> int:
    res = ctx.service.approve(args.paths, reason=args.reason)
    lines = [f"[v] Approved {len(res.approved)} change(s); {len(res.unchanged)} already matched."]
    lines += [f"[-] {p}: {msg}" for p, msg in res.errors]
    ctx.reporter.result({"approved": res.approved, "unchanged": res.unchanged,
                         "errors": [{"path": p, "error": m} for p, m in res.errors]}, lines)
    return EXIT_ERRORS if res.errors else EXIT_OK


def cmd_remove(ctx: Context, args: argparse.Namespace) -> int:
    res = ctx.service.remove(args.paths)
    lines = [f"[v] Stopped tracking {len(res.removed)} file(s) and {len(res.roots_removed)} watched folder(s)."]
    lines += [f"[-] not tracked: {p}" for p in res.not_found]
    ctx.reporter.result({"removed": res.removed, "roots_removed": res.roots_removed, "not_found": res.not_found}, lines)
    return EXIT_ERRORS if res.not_found else EXIT_OK


def cmd_verify(ctx: Context, args: argparse.Namespace) -> int:
    res = ctx.service.verify(full=not args.fast)
    if res.empty:
        ctx.reporter.error("Nothing is baselined yet. Run `baseline <path>` first.")
        return EXIT_ERRORS
    c = res.counts
    ctx.reporter.result(
        {"event": "VERIFY_COMPLETE", "mode": "fast" if args.fast else "full", "exit_code": res.exit_code, **c},
        [f"[=] Verified ({'fast' if args.fast else 'full'}): clean {c['ok']} | modified {c['modified']} | "
         f"missing {c['missing']} | new {c['new']} | metadata {c['metadata']} | unreadable {c['unreadable']}"],
    )
    return res.exit_code


def cmd_watch(ctx: Context, args: argparse.Namespace) -> int:
    if args.interval < 0.1:
        raise CharlieError("--interval must be at least 0.1 seconds")
    ctx.reporter.banner()
    stop = threading.Event()
    try:
        signal.signal(signal.SIGTERM, lambda *_: stop.set())
    except (ValueError, OSError):
        pass  # not the main thread, or unsupported on this platform
    return ctx.service.watch(interval=args.interval, full_interval=args.full_interval, realert=args.realert, stop=stop)


def cmd_list(ctx: Context, args: argparse.Namespace) -> int:
    led = ctx.service.list_records()
    if ctx.reporter.style == "json":
        ctx.reporter.result({"roots": {k: vars(v) for k, v in led.roots.items()},
                             "files": {k: vars(v) for k, v in led.files.items()}}, [])
        return EXIT_OK
    lines = [f"Watched folders ({len(led.roots)}):"]
    lines += [f"  {r.path}  [{'recursive' if r.recursive else 'top level'}; exclude: {', '.join(r.exclude) or '-'}]"
              for _, r in sorted(led.roots.items())]
    lines.append(f"Tracked files ({len(led.files)}):")
    lines += [f"  {f.algorithm}:{f.hash[:16]}...  {f.baselined_utc}  {f.path}" for _, f in sorted(led.files.items())]
    ctx.reporter.result({}, lines)
    return EXIT_OK


def cmd_status(ctx: Context, args: argparse.Namespace) -> int:
    st = ctx.service.status()
    ctx.reporter.result(st, [f"{k:>18}: {v}" for k, v in st.items()])
    bad = str(st.get("ledger", "")).startswith("INVALID") or str(st.get("log", "")).startswith("BROKEN")
    return EXIT_INTEGRITY if bad else EXIT_OK


def cmd_verify_log(ctx: Context, args: argparse.Namespace) -> int:
    if ctx.service.audit is None:
        raise KeyFileError("cannot verify the log without the signing key")
    chain = ctx.service.audit.verify()
    if chain.ok:
        ctx.reporter.result({"ok": True, "entries": chain.entries}, [f"[v] Audit log chain intact ({chain.entries} entries)."])
        return EXIT_OK
    ctx.reporter.result({"ok": False, "entries": chain.entries, "line": chain.line, "error": chain.error},
                        [f"[X] Audit log BROKEN at line {chain.line}: {chain.error} ({chain.entries} good entries before it)"])
    return EXIT_INTEGRITY


def cmd_log(ctx: Context, args: argparse.Namespace) -> int:
    if ctx.service.audit is None:
        raise KeyFileError("no signing key; nothing to read")
    for entry in ctx.service.audit.tail(args.tail):
        if ctx.reporter.style == "json":
            print(json.dumps(entry, sort_keys=True))
        else:
            tail = f" {entry.get('path')}" if entry.get("path") else ""
            print(f"{entry.get('seq', '?'):>5} {entry.get('ts', '?')} {entry.get('event', '?')}{tail}")
    return EXIT_OK


def cmd_import_legacy(ctx: Context, args: argparse.Namespace) -> int:
    res = ctx.service.import_legacy(args.file)
    lines = [f"[v] Imported {len(res.imported)} record(s); skipped {len(res.skipped)} already tracked."]
    lines += [f"[-] {p}: {m}" for p, m in res.errors]
    ctx.reporter.result({"imported": res.imported, "skipped": res.skipped,
                         "errors": [{"path": p, "error": m} for p, m in res.errors]}, lines)
    return EXIT_ERRORS if res.errors else EXIT_OK


# command -> (handler, needs a key created when absent)
COMMANDS: Dict[str, "tuple[Callable[[Context, argparse.Namespace], int], bool]"] = {
    "init": (cmd_init, True),
    "baseline": (cmd_baseline, True),
    "approve": (cmd_approve, True),
    "import-legacy": (cmd_import_legacy, True),
    "remove": (cmd_remove, False),
    "verify": (cmd_verify, False),
    "watch": (cmd_watch, False),
    "list": (cmd_list, False),
    "status": (cmd_status, False),
    "verify-log": (cmd_verify_log, False),
    "log": (cmd_log, False),
}


# ---------------------------------------------------------------- parser
def _add_common(p: argparse.ArgumentParser, sub: bool) -> None:
    def d(value):  # subparsers must not overwrite values given before the subcommand
        return argparse.SUPPRESS if sub else value

    p.add_argument("--data-dir", metavar="DIR", default=d(None),
                   help="where the ledger, key and audit log live (default: per-user data directory)")
    p.add_argument("--key-file", metavar="FILE", default=d(None),
                   help="signing key location; use removable media to keep it away from the data")
    p.add_argument("--plain", action="store_true", default=d(False), help="no persona text (automatic when not a terminal)")
    p.add_argument("--json", action="store_true", default=d(False), help="machine-readable JSON lines on stdout")
    p.add_argument("-q", "--quiet", action="store_true", default=d(False), help="print only medium/high alerts")
    p.add_argument("--workers", type=int, metavar="N", default=d(None), help="parallel hashing threads (default: up to 4)")
    p.add_argument("--webhook", metavar="URL", default=d(None), help="POST every event as JSON to this http(s) URL")
    p.add_argument("--syslog", metavar="ADDR", default=d(None), help="send every event to syslog (host[:port] or /dev/log)")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="checksum-charlie",
        description="Checksum Charlie: a tamper-evident file integrity monitor.",
        epilog="Exit codes: 0 clean, 1 changes detected, 2 read/usage errors, 3 ledger, key or log integrity failure.",
    )
    parser.add_argument("--version", action="version", version=f"checksum-charlie {__version__}")
    _add_common(parser, sub=False)
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")

    def add(name: str, help_: str) -> argparse.ArgumentParser:
        sp = sub.add_parser(name, help=help_, description=help_)
        _add_common(sp, sub=True)
        return sp

    add("init", "create the data directory and signing key")
    sp = add("baseline", "start tracking files or whole folders")
    sp.add_argument("paths", nargs="+", metavar="PATH")
    sp.add_argument("--no-recursive", action="store_true", help="folders: top level only")
    sp.add_argument("--exclude", action="append", default=[], metavar="GLOB", help="skip matching names or relative paths (repeatable)")
    sp.add_argument("--algorithm", choices=ALGORITHMS, default=DEFAULT_ALGORITHM)
    sp.add_argument("--reason", default="", help="why this is being baselined (kept in the ledger and log)")
    sp = add("approve", "accept the current state of changed or new files (records old hash and reason)")
    sp.add_argument("paths", nargs="+", metavar="PATH")
    sp.add_argument("--reason", required=True)
    sp = add("remove", "stop tracking files or folders")
    sp.add_argument("paths", nargs="+", metavar="PATH")
    sp = add("verify", "check everything once and exit with a status code")
    sp.add_argument("--fast", action="store_true", help="skip hashing files whose size and mtime are unchanged")
    sp = add("watch", "check continuously, alerting only on changes")
    sp.add_argument("--interval", type=float, default=5.0, metavar="SEC", help="seconds between checks (default 5)")
    sp.add_argument("--full-interval", type=float, default=3600.0, metavar="SEC",
                    help="between full re-hashes; other cycles use the size+mtime fast path (default 3600)")
    sp.add_argument("--realert", type=float, default=3600.0, metavar="SEC",
                    help="repeat a still-unresolved alert after this long, 0 = never (default 3600)")
    add("list", "show watched folders and tracked files")
    add("status", "show data directory, ledger and log health")
    add("verify-log", "verify the audit log hash chain")
    sp = add("log", "show recent audit log entries")
    sp.add_argument("--tail", type=int, default=20, metavar="N")
    sp = add("import-legacy", "import a v1 checksum_baselines.json")
    sp.add_argument("file", metavar="FILE")
    return parser


# ---------------------------------------------------------------- interactive menu
def _passthrough(args: argparse.Namespace) -> List[str]:
    out: List[str] = []
    for flag, value in (("--data-dir", args.data_dir), ("--key-file", args.key_file),
                        ("--webhook", args.webhook), ("--syslog", args.syslog)):
        if value:
            out += [flag, value]
    for flag, on in (("--plain", args.plain), ("--json", args.json), ("--quiet", args.quiet)):
        if on:
            out.append(flag)
    if args.workers:
        out += ["--workers", str(args.workers)]
    return out


def _interactive(args: argparse.Namespace) -> int:
    base = _passthrough(args)
    Reporter(style="plain" if args.plain or not sys.stdout.isatty() else "persona").banner()
    menu = ("1. Baseline a file or folder\n2. Verify once\n3. Continuous patrol (Ctrl+C to return)\n"
            "4. List tracked files\n5. Approve a change\n6. Status\n7. Exit")
    while True:
        print("\n" + "=" * 70 + "\n   CHECKSUM CHARLIE'S CONTROL ROOM\n" + "=" * 70 + "\n" + menu)
        try:
            choice = input("\nCharlie > Select an option (1-7): ").strip()
            if choice == "1":
                run(["baseline", input("Path to watch: ").strip()] + base)
            elif choice == "2":
                run(["verify"] + base)
            elif choice == "3":
                run(["watch"] + base)
            elif choice == "4":
                run(["list"] + base)
            elif choice == "5":
                path = input("Path to approve: ").strip()
                reason = input("Reason: ").strip()
                run(["approve", path, "--reason", reason] + base)
            elif choice == "6":
                run(["status"] + base)
            elif choice == "7":
                print("Charlie clocks out. Keep your network secure!")
                return EXIT_OK
            else:
                print("That option isn't on the clipboard. Pick 1 to 7.")
        except (EOFError, KeyboardInterrupt):
            print("\nCharlie clocks out.")
            return EXIT_OK


# ---------------------------------------------------------------- entry points
def _translate_legacy(argv: List[str]) -> List[str]:
    """v1 compatibility: `-b PATH` and `-a` / `--audit`."""
    if argv and argv[0] in ("-b", "--baseline"):
        return ["baseline"] + argv[1:]
    if argv and argv[0] in ("-a", "--audit"):
        return ["watch"] + argv[1:]
    return argv


def run(argv: Optional[Sequence[str]] = None) -> int:
    argv = _translate_legacy(list(sys.argv[1:] if argv is None else argv))
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        return _interactive(args)
    handler, make_key = COMMANDS[args.command]
    reporter_for_errors = Reporter(style="json" if args.json else "plain")
    try:
        ctx = Context(args, make_key=make_key)
        return handler(ctx, args)
    except CharlieError as exc:
        reporter_for_errors.error(str(exc))
        return EXIT_INTEGRITY if _is_integrity(exc) else EXIT_ERRORS
    except ValueError as exc:  # bad webhook/syslog arguments
        reporter_for_errors.error(str(exc))
        return EXIT_ERRORS
    except KeyboardInterrupt:
        return 130


def _is_integrity(exc: CharlieError) -> bool:
    from .errors import AuditLogError, LedgerError

    return isinstance(exc, (LedgerError, AuditLogError))


def main() -> None:
    sys.exit(run())
