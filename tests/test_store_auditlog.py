import json

import pytest

from checksum_charlie.auditlog import AuditLog
from checksum_charlie.errors import (KeyFileError, LedgerCorruptError, LedgerMissingError,
                                     LedgerSignatureError)
from checksum_charlie.store import FileRecord, LedgerStore, create_key, read_key


def _rec(path="/x"):
    return FileRecord(path, "sha256", "a" * 64, 1, 2, 0o644, "2026-01-01T00:00:00Z")


def test_roundtrip_and_backup(data_paths, key):
    store = LedgerStore(data_paths, key)
    with store.transaction() as led:
        led.files["k"] = _rec()
    assert store.load().files["k"].hash == "a" * 64
    assert not data_paths.ledger_backup.exists()
    with store.transaction() as led:
        led.files["k2"] = _rec("/y")
    assert data_paths.ledger_backup.exists()
    assert set(store.load().files) == {"k", "k2"}


def test_exception_in_transaction_writes_nothing(data_paths, key):
    store = LedgerStore(data_paths, key)
    with store.transaction() as led:
        led.files["k"] = _rec()
    with pytest.raises(RuntimeError):
        with store.transaction() as led:
            led.files["bad"] = _rec()
            raise RuntimeError("boom")
    assert set(store.load().files) == {"k"}


def test_edit_is_detected(data_paths, key):
    store = LedgerStore(data_paths, key)
    with store.transaction() as led:
        led.files["k"] = _rec()
    doc = json.loads(data_paths.ledger.read_text())
    doc["files"]["k"]["hash"] = "b" * 64
    data_paths.ledger.write_text(json.dumps(doc))
    with pytest.raises(LedgerSignatureError):
        store.load()


def test_stripped_signature_is_detected(data_paths, key):
    store = LedgerStore(data_paths, key)
    with store.transaction():
        pass
    doc = json.loads(data_paths.ledger.read_text())
    del doc["hmac"]
    data_paths.ledger.write_text(json.dumps(doc))
    with pytest.raises(LedgerSignatureError):
        store.load()


def test_corrupt_ledger_is_not_overwritten(data_paths, key):
    store = LedgerStore(data_paths, key)
    with store.transaction():
        pass
    data_paths.ledger.write_text("{ not json")
    with pytest.raises(LedgerCorruptError):
        store.load()
    with pytest.raises(LedgerCorruptError):
        with store.transaction():
            pass
    assert data_paths.ledger.read_text() == "{ not json"


def test_deleted_ledger_with_backup_is_an_error(data_paths, key):
    store = LedgerStore(data_paths, key)
    with store.transaction():
        pass
    with store.transaction():
        pass
    data_paths.ledger.unlink()
    with pytest.raises(LedgerMissingError):
        store.load()


def test_wrong_or_missing_key(data_paths, key, tmp_path):
    with LedgerStore(data_paths, key).transaction():
        pass
    with pytest.raises(LedgerSignatureError):
        LedgerStore(data_paths, b"\x01" * 32).load()
    with pytest.raises(KeyFileError):
        LedgerStore(data_paths, None).load()


def test_key_helpers(tmp_path):
    p = tmp_path / "k"
    assert read_key(p) is None
    k = create_key(p)
    assert read_key(p) == k and len(k) == 32
    with pytest.raises(FileExistsError):
        create_key(p)
    p.write_text("zz")
    with pytest.raises(KeyFileError):
        read_key(p)
    p.write_text("ab" * 8)
    with pytest.raises(KeyFileError):
        read_key(p)


def test_audit_chain_and_resume(data_paths, key):
    log = AuditLog(data_paths.log, key, data_paths.log_lock)
    for i in range(3):
        log.append("E", f"/p{i}", details={"i": i})
    assert log.verify().ok and log.verify().entries == 3
    log2 = AuditLog(data_paths.log, key, data_paths.log_lock)
    assert log2.append("E")["seq"] == 4
    assert log2.verify().ok
    assert [e["seq"] for e in log2.tail(2)] == [3, 4]


def test_audit_detects_edit_removal_and_wrong_key(data_paths, key):
    log = AuditLog(data_paths.log, key, data_paths.log_lock)
    for i in range(4):
        log.append("E", f"/p{i}")
    lines = data_paths.log.read_text().splitlines()

    edited = list(lines)
    edited[1] = edited[1].replace("/p1", "/zz")
    data_paths.log.write_text("\n".join(edited) + "\n")
    r = log.verify()
    assert not r.ok and r.line == 2

    removed = lines[:1] + lines[2:]
    data_paths.log.write_text("\n".join(removed) + "\n")
    r = log.verify()
    assert not r.ok and "sequence" in r.error

    data_paths.log.write_text("\n".join(lines) + "\n")
    assert log.verify().ok
    assert not AuditLog(data_paths.log, b"\x02" * 32, data_paths.log_lock).verify().ok
