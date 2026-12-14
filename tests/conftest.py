import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from checksum_charlie.auditlog import AuditLog  # noqa: E402
from checksum_charlie.paths import DataPaths  # noqa: E402
from checksum_charlie.reporting import Reporter  # noqa: E402
from checksum_charlie.service import Service  # noqa: E402
from checksum_charlie.store import create_key  # noqa: E402


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for var in ("CHECKSUM_CHARLIE_HOME", "CHECKSUM_CHARLIE_KEY"):
        monkeypatch.delenv(var, raising=False)


@pytest.fixture
def data_paths(tmp_path):
    return DataPaths.at(tmp_path / "data")


@pytest.fixture
def key(data_paths):
    return create_key(data_paths.key)


@pytest.fixture
def svc(data_paths, key):
    return Service(data_paths, key, Reporter(style="json", quiet=True), workers=2)


@pytest.fixture
def work(tmp_path):
    d = tmp_path / "work"
    d.mkdir()
    return d
