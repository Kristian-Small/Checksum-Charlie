from __future__ import annotations

import os
import time
from pathlib import Path
from typing import Optional

from .errors import LockTimeout


class FileLock:
    """Cross-process advisory lock (flock on POSIX, msvcrt.locking on Windows).

    Not re-entrant: never take the same lock twice in one process.
    """

    def __init__(self, path: "str | os.PathLike[str]", timeout: float = 15.0) -> None:
        self.path = Path(path)
        self.timeout = timeout
        self._fh = None  # type: Optional[object]

    def _try_lock(self) -> None:
        fh = self._fh
        assert fh is not None
        fd = fh.fileno()  # type: ignore[attr-defined]
        if os.name == "nt":
            import msvcrt

            fh.seek(0)  # type: ignore[attr-defined]
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)  # type: ignore[attr-defined]
        else:
            import fcntl

            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def __enter__(self) -> "FileLock":
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._fh = open(self.path, "a+b")
        deadline = time.monotonic() + self.timeout
        while True:
            try:
                self._try_lock()
                return self
            except OSError:
                if time.monotonic() >= deadline:
                    self._fh.close()  # type: ignore[attr-defined]
                    self._fh = None
                    raise LockTimeout(f"timed out waiting for lock {self.path}")
                time.sleep(0.05)

    def __exit__(self, *exc: object) -> None:
        fh = self._fh
        if fh is None:
            return
        try:
            if os.name == "nt":
                import msvcrt

                fh.seek(0)  # type: ignore[attr-defined]
                msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)  # type: ignore[attr-defined]
            else:
                import fcntl

                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)  # type: ignore[attr-defined]
        except OSError:
            pass
        finally:
            fh.close()  # type: ignore[attr-defined]
            self._fh = None
