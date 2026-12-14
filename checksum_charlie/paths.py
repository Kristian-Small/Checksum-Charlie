from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

ENV_HOME = "CHECKSUM_CHARLIE_HOME"
ENV_KEY = "CHECKSUM_CHARLIE_KEY"


def normalize_key(path: "str | os.PathLike[str]") -> str:
    """Canonical ledger key: absolute, case- and separator-normalized on Windows."""
    return os.path.normcase(os.path.abspath(os.path.expanduser(os.fspath(path))))


def display_path(path: "str | os.PathLike[str]") -> str:
    """Absolute path in the user's own spelling, for messages and file access."""
    return os.path.abspath(os.path.expanduser(os.fspath(path)))


def is_within(child_key: str, parent_key: str) -> bool:
    if child_key == parent_key:
        return True
    prefix = parent_key if parent_key.endswith(os.sep) else parent_key + os.sep
    return child_key.startswith(prefix)


def default_data_dir() -> Path:
    env = os.environ.get(ENV_HOME)
    if env:
        return Path(env)
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / "ChecksumCharlie"
    base = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    return Path(base) / "checksum-charlie"


@dataclass(frozen=True)
class DataPaths:
    root: Path
    ledger: Path
    ledger_backup: Path
    key: Path
    log: Path
    lock: Path
    log_lock: Path

    @classmethod
    def at(cls, root: "str | os.PathLike[str]", key_file: Optional[str] = None) -> "DataPaths":
        root_path = Path(display_path(root))
        if key_file:
            key = Path(display_path(key_file))
        elif os.environ.get(ENV_KEY):
            key = Path(display_path(os.environ[ENV_KEY]))
        else:
            key = root_path / "ledger.key"
        return cls(
            root=root_path,
            ledger=root_path / "ledger.json",
            ledger_backup=root_path / "ledger.json.bak",
            key=key,
            log=root_path / "audit.jsonl",
            lock=root_path / "ledger.lock",
            log_lock=root_path / "audit.lock",
        )

    def is_own(self, key: str) -> bool:
        """True for anything inside the data directory and for the key file."""
        return is_within(key, normalize_key(self.root)) or key == normalize_key(self.key)
