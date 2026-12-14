from __future__ import annotations

import hashlib
import os
import stat
from dataclasses import dataclass

ALGORITHMS = ("sha256", "sha512", "sha3_256", "blake2b")
DEFAULT_ALGORITHM = "sha256"
CHUNK_SIZE = 1024 * 1024


class UnreadableError(Exception):
    """The path exists but cannot be hashed (permissions, lock, not a regular file, unstable)."""


@dataclass(frozen=True)
class FileDigest:
    digest: str
    size: int
    mtime_ns: int
    mode: int  # permission bits only (stat.S_IMODE)


def hash_file(path: "str | os.PathLike[str]", algorithm: str = DEFAULT_ALGORITHM, retries: int = 3) -> FileDigest:
    """Hash a regular file, reading through a single handle.

    The size and mtime are taken from that same handle before and after the read.
    If they differ the file changed mid-read, so the read is retried.

    Raises FileNotFoundError if the path is gone and UnreadableError for everything else.
    """
    if algorithm not in ALGORITHMS:
        raise ValueError(f"unsupported algorithm {algorithm!r}; choose from {', '.join(ALGORITHMS)}")
    for _ in range(max(1, retries)):
        try:
            with open(path, "rb") as fh:
                before = os.fstat(fh.fileno())
                if not stat.S_ISREG(before.st_mode):
                    raise UnreadableError("not a regular file")
                hasher = hashlib.new(algorithm)
                while True:
                    block = fh.read(CHUNK_SIZE)
                    if not block:
                        break
                    hasher.update(block)
                after = os.fstat(fh.fileno())
        except FileNotFoundError:
            raise
        except NotADirectoryError as exc:
            raise FileNotFoundError(str(exc)) from exc
        except UnreadableError:
            raise
        except OSError as exc:
            raise UnreadableError(f"{type(exc).__name__}: {exc}") from exc
        if (before.st_size, before.st_mtime_ns) == (after.st_size, after.st_mtime_ns):
            return FileDigest(hasher.hexdigest(), after.st_size, after.st_mtime_ns, stat.S_IMODE(after.st_mode))
    raise UnreadableError("file kept changing while it was being hashed")
