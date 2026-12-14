from __future__ import annotations

import fnmatch
import os
from typing import Iterator, List, Optional, Sequence, Tuple


def _excluded(name: str, rel: str, patterns: Sequence[str]) -> bool:
    return any(fnmatch.fnmatch(name, pat) or fnmatch.fnmatch(rel, pat) for pat in patterns)


def walk_files(
    root: "str | os.PathLike[str]",
    *,
    recursive: bool = True,
    exclude: Sequence[str] = (),
    errors: Optional[List[Tuple[str, str]]] = None,
) -> Iterator[str]:
    """Yield absolute paths of regular files under root.

    Symlinks are never followed or yielded. Exclude patterns are fnmatch globs matched
    against the entry name and against the path relative to root (forward slashes).
    Directories that cannot be read are reported through `errors` instead of raising.
    """
    root_abs = os.path.abspath(os.fspath(root))
    stack = [(root_abs, "")]
    while stack:
        current, rel_prefix = stack.pop()
        try:
            with os.scandir(current) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError as exc:
            if errors is not None:
                errors.append((current, f"{type(exc).__name__}: {exc}"))
            continue
        for entry in entries:
            rel = rel_prefix + entry.name
            if _excluded(entry.name, rel, exclude):
                continue
            try:
                if entry.is_symlink():
                    continue
                if entry.is_dir(follow_symlinks=False):
                    if recursive:
                        stack.append((entry.path, rel + "/"))
                elif entry.is_file(follow_symlinks=False):
                    yield entry.path
            except OSError as exc:
                if errors is not None:
                    errors.append((entry.path, f"{type(exc).__name__}: {exc}"))
