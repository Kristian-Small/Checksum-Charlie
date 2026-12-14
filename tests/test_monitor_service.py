import os
import sys

import pytest

import checksum_charlie.monitor as monitor
from checksum_charlie.monitor import AlertTracker, Observation, Status, check_record
from checksum_charlie.paths import normalize_key
from checksum_charlie.store import LedgerStore


def kinds(events):
    return [e.kind for e in events]


def test_baseline_then_verify_clean(svc, work):
    f = work / "a.txt"
    f.write_text("hello")
    res = svc.baseline([str(f)])
    assert res.added == [str(f)] and not res.errors
    v = svc.verify()
    assert v.exit_code == 0 and v.counts["ok"] == 1


def test_baseline_does_not_overwrite_existing(svc, work):
    f = work / "a.txt"
    f.write_text("one")
    svc.baseline([str(f)])
    f.write_text("two")
    res = svc.baseline([str(f)])
    assert res.already_tracked == [str(f)] and not res.added
    assert svc.verify().counts["modified"] == 1  # still the original baseline


def test_modified_missing_recovered(svc, work):
    f = work / "a.txt"
    f.write_text("one")
    svc.baseline([str(f)])
    f.write_text("two")
    assert svc.verify().counts["modified"] == 1 and svc.verify().exit_code == 1
    f.write_text("one")
    assert svc.verify().exit_code == 0
    f.unlink()
    v = svc.verify()
    assert v.counts["missing"] == 1 and v.exit_code == 1


def test_new_file_in_watched_root(svc, work):
    (work / "a.txt").write_text("a")
    svc.baseline([str(work)])
    assert svc.verify().exit_code == 0
    (work / "b.txt").write_text("b")
    v = svc.verify()
    assert v.counts["new"] == 1 and v.exit_code == 1


def test_exclude_and_own_files(svc, work, data_paths):
    (work / "a.txt").write_text("a")
    (work / "x.log").write_text("noise")
    svc.baseline([str(work)], exclude=["*.log"])
    (work / "y.log").write_text("more noise")
    assert svc.verify().exit_code == 0
    res = svc.baseline([str(data_paths.root)])
    assert res.errors and not res.added


def test_approve_flow_records_history(svc, work, data_paths):
    f = work / "a.txt"
    f.write_text("one")
    svc.baseline([str(f)])
    f.write_text("two")
    with pytest.raises(Exception):
        svc.approve([str(f)], reason=" ")
    res = svc.approve([str(f)], reason="intentional edit")
    assert res.approved == [str(f)]
    assert svc.verify().exit_code == 0
    rec = svc.list_records().files[normalize_key(f)]
    assert rec.reason == "intentional edit" and len(rec.history) == 1
    assert rec.history[0]["reason"] == "intentional edit"
    assert svc.audit.verify().ok
    assert "CHANGE_APPROVED" in [e["event"] for e in svc.audit.tail(50)]


def test_approve_new_file_and_missing_file(svc, work):
    (work / "a.txt").write_text("a")
    svc.baseline([str(work)])
    (work / "b.txt").write_text("b")
    assert svc.approve([str(work)], reason="added b").approved == [str(work / "b.txt")]
    assert svc.verify().exit_code == 0
    (work / "a.txt").unlink()
    res = svc.approve([str(work / "a.txt")], reason="x")
    assert res.errors and "remove" in res.errors[0][1]


def test_remove(svc, work):
    (work / "a.txt").write_text("a")
    svc.baseline([str(work)])
    res = svc.remove([str(work)])
    assert len(res.removed) == 1 and len(res.roots_removed) == 1
    assert svc.verify().empty
    assert svc.remove([str(work / "zzz")]).not_found


@pytest.mark.skipif(sys.platform == "win32" or (hasattr(os, "geteuid") and os.geteuid() == 0),
                    reason="needs POSIX permissions and a non-root user")
def test_unreadable_is_separate_from_missing(svc, work):
    f = work / "a.txt"
    f.write_text("a")
    svc.baseline([str(f)])
    f.chmod(0)
    try:
        v = svc.verify()
        assert v.counts["unreadable"] == 1 and v.counts["missing"] == 0 and v.exit_code == 2
    finally:
        f.chmod(0o644)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX mode bits")
def test_permission_change_is_low_severity_metadata(svc, work):
    f = work / "a.txt"
    f.write_text("a")
    f.chmod(0o644)
    svc.baseline([str(f)])
    f.chmod(0o666)
    v = svc.verify()
    assert v.counts["metadata"] == 1 and v.exit_code == 1


def test_fast_path_skips_hashing_but_full_catches_same_mtime_edit(svc, work, monkeypatch):
    f = work / "a.txt"
    f.write_text("aaaa")
    svc.baseline([str(f)])
    rec = svc.list_records().files[normalize_key(f)]

    def boom(*a, **k):
        raise AssertionError("hash must not be computed on the fast path")

    monkeypatch.setattr(monitor, "hash_file", boom)
    assert check_record("k", rec, full=False).status is Status.OK
    monkeypatch.undo()

    f.write_text("bbbb")  # same size
    os.utime(f, ns=(rec.mtime_ns, rec.mtime_ns))  # attacker restores the mtime
    assert check_record("k", rec, full=False).status is Status.OK  # the documented fast-path blind spot
    assert check_record("k", rec, full=True).status is Status.MODIFIED


def test_tracker_dedup_reminder_recovery():
    now = [0.0]
    t = AlertTracker(realert_seconds=100, clock=lambda: now[0])
    bad = Observation("k", "/f", Status.MODIFIED, "e", "f1", "x")
    assert kinds(t.process([bad])) == ["TAMPER_DETECTED"]
    for _ in range(5):
        now[0] += 5
        assert t.process([bad]) == []
    now[0] += 100
    ev = t.process([bad])
    assert kinds(ev) == ["TAMPER_DETECTED"] and ev[0].reminder
    worse = Observation("k", "/f", Status.MODIFIED, "e", "f2", "x")
    assert kinds(t.process([worse])) == ["TAMPER_DETECTED"]
    gone = Observation("k", "/f", Status.MISSING, "e", None, "x")
    assert kinds(t.process([gone])) == ["FILE_MISSING"]
    ok = Observation("k", "/f", Status.OK, "e", "e")
    assert kinds(t.process([ok])) == ["FILE_RECOVERED"]
    assert t.process([ok]) == []


def test_tracker_approval_and_baseline_are_silent():
    t = AlertTracker()
    t.process([Observation("k", "/f", Status.MODIFIED, "old", "new")])
    assert t.process([Observation("k", "/f", Status.OK, "new", "new")]) == []
    t.process([Observation("n", "/n", Status.NEW)])
    assert t.process([Observation("n", "/n", Status.OK, "h", "h")]) == []


def test_watch_alerts_once(svc, work):
    f = work / "a.txt"
    f.write_text("one")
    svc.baseline([str(f)])
    f.write_text("two")
    events = []
    svc.reporter.sinks.append(events.append)
    svc.watch(interval=0.1, full_interval=0, realert=0, max_cycles=4)
    assert [e["event"] for e in events] == ["TAMPER_DETECTED"]
    names = [e["event"] for e in svc.audit.tail(50)]
    assert names.count("TAMPER_DETECTED") == 1
    assert names[-1] == "WATCH_STOPPED" and "WATCH_STARTED" in names
    assert svc.audit.verify().ok


def test_watch_reports_ledger_tampering_once_and_recovery(svc, work, data_paths, key):
    f = work / "a.txt"
    f.write_text("one")
    svc.baseline([str(f)])
    good = data_paths.ledger.read_text()
    data_paths.ledger.write_text(good.replace("sha256", "sha512"))
    events = []
    svc.reporter.sinks.append(events.append)
    svc.watch(interval=0.1, max_cycles=3)
    assert [e["event"] for e in events] == ["LEDGER_INVALID"]
    data_paths.ledger.write_text(good)
    svc.watch(interval=0.1, max_cycles=1)  # fresh tracker, ledger fine, nothing to report
    assert [e["event"] for e in events] == ["LEDGER_INVALID"]


def test_import_legacy(svc, work, tmp_path):
    import hashlib
    import json

    f = work / "secret.txt"
    f.write_text("hi")
    good = hashlib.sha256(b"hi").hexdigest()
    g = work / "other.txt"
    g.write_text("changed")
    legacy = tmp_path / "checksum_baselines.json"
    legacy.write_text(json.dumps({
        str(f): {"hash": good, "timestamp": "2026-09-27 19:51:36"},
        str(g): {"hash": "0" * 64, "timestamp": "t"},
        str(work / "bad"): {"hash": "nothex"},
    }))
    res = svc.import_legacy(str(legacy))
    assert len(res.imported) == 2 and len(res.errors) == 1
    v = svc.verify()
    assert v.counts["ok"] == 1 and v.counts["modified"] == 1
    assert svc.import_legacy(str(legacy)).skipped  # idempotent
