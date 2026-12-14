from __future__ import annotations

import json
import sys
from typing import Any, Callable, Dict, List, Optional

from . import persona
from .auditlog import AuditLog
from .monitor import Event
from .util import utc_now

Sink = Callable[[Dict[str, Any]], None]


class Reporter:
    """Console, audit log and alert sinks behind one interface.

    style: "persona" (friendly, interactive), "plain" (neutral text), "json" (one JSON object per line).
    quiet hides routine information and low/info events; alerts at medium/high severity always print.
    """

    def __init__(
        self,
        *,
        style: str = "plain",
        quiet: bool = False,
        sinks: Optional[List[Sink]] = None,
        audit: Optional[AuditLog] = None,
    ) -> None:
        self.style = style
        self.quiet = quiet
        self.sinks = list(sinks or [])
        self.audit = audit

    def _print(self, text: str, err: bool = False) -> None:
        stream = sys.stderr if err else sys.stdout
        try:
            print(text, file=stream)
        except UnicodeEncodeError:
            print(text.encode("ascii", "backslashreplace").decode("ascii"), file=stream)
        try:
            stream.flush()
        except (OSError, ValueError):
            pass

    def warn(self, msg: str) -> None:
        self._print(f"[!] {msg}", err=True)

    def error(self, msg: str) -> None:
        self._print(f"[x] {msg}", err=True)

    def info(self, msg: str) -> None:
        if self.style != "json" and not self.quiet:
            self._print(msg)

    def banner(self) -> None:
        if self.style == "persona":
            self._print(persona.ASCII_BANNER)
            self._print(persona.MASCOT)
            self._print("=" * 70)

    def result(self, data: Dict[str, Any], lines: List[str]) -> None:
        if self.style == "json":
            self._print(json.dumps(data, sort_keys=True))
        elif not self.quiet:
            for line in lines:
                self._print(line)

    def record(self, kind: str, path: Optional[str] = None, severity: str = "info",
               details: Optional[Dict[str, Any]] = None) -> Optional[Dict[str, Any]]:
        """Write to the audit log only (no console, no sinks)."""
        if self.audit is None:
            return None
        try:
            return self.audit.append(kind, path=path, severity=severity, details=details or {})
        except Exception as exc:  # the monitor must keep running even if the log is damaged
            self.warn(f"audit log write failed: {exc}")
            return None

    def emit(self, event: Event) -> Dict[str, Any]:
        details = dict(event.details)
        if event.reminder:
            details["reminder"] = True
        entry = self.record(event.kind, event.path, event.severity, details)
        if entry is None:
            entry = {"ts": utc_now(), "event": event.kind, "path": event.path,
                     "severity": event.severity, "details": details}
        self._console(entry)
        for sink in self.sinks:
            try:
                sink(entry)
            except Exception as exc:
                self.warn(f"alert sink failed: {exc}")
        return entry

    def _console(self, entry: Dict[str, Any]) -> None:
        if self.style == "json":
            self._print(json.dumps(entry, sort_keys=True))
            return
        if self.quiet and entry.get("severity") in ("info", "low"):
            return
        d = entry.get("details", {})
        kind = entry["event"]
        tag = " (reminder)" if d.get("reminder") else ""
        lines = [f"[{entry['ts']}] {kind}{tag}: {entry['path']}"]
        if self.style == "persona" and kind in persona.PHRASES:
            lines.append(f"    Charlie: {persona.PHRASES[kind]}")
        if "expected" in d:
            lines.append(f"    expected: {d['expected']}")
        if "found" in d:
            lines.append(f"    found   : {d['found']}")
        if "detail" in d:
            lines.append(f"    detail  : {d['detail']}")
        self._print("\n".join(lines))
