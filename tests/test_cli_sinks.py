import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from checksum_charlie.cli import run
from checksum_charlie.sinks import syslog_sink, webhook_sink


def cli(tmp_path, *argv):
    return run(list(argv) + ["--data-dir", str(tmp_path / "data"), "--plain"])


def test_exit_codes_end_to_end(tmp_path, capsys):
    f = tmp_path / "t.txt"
    f.write_text("one")
    assert cli(tmp_path, "verify") == 2  # nothing baselined
    assert cli(tmp_path, "baseline", str(f), "--reason", "test") == 0
    assert cli(tmp_path, "verify") == 0
    f.write_text("two")
    assert cli(tmp_path, "verify") == 1
    assert "TAMPER_DETECTED" in capsys.readouterr().out
    assert cli(tmp_path, "approve", str(f), "--reason", "edited on purpose") == 0
    assert cli(tmp_path, "verify") == 0
    assert cli(tmp_path, "status") == 0
    assert cli(tmp_path, "verify-log") == 0


def test_approve_requires_reason(tmp_path):
    with pytest.raises(SystemExit):
        cli(tmp_path, "approve", "x")


def test_ledger_tamper_gives_exit_3_and_file_untouched(tmp_path, capsys):
    f = tmp_path / "t.txt"
    f.write_text("one")
    cli(tmp_path, "baseline", str(f))
    ledger = tmp_path / "data" / "ledger.json"
    ledger.write_text(ledger.read_text().replace('"sha256"', '"sha512"'))
    before = ledger.read_text()
    assert cli(tmp_path, "verify") == 3
    assert cli(tmp_path, "baseline", str(f)) == 3
    assert cli(tmp_path, "status") == 3
    assert ledger.read_text() == before


def test_missing_key_with_existing_state_refuses_new_key(tmp_path):
    f = tmp_path / "t.txt"
    f.write_text("one")
    cli(tmp_path, "baseline", str(f))
    (tmp_path / "data" / "ledger.key").unlink()
    assert cli(tmp_path, "baseline", str(f)) == 3
    assert not (tmp_path / "data" / "ledger.key").exists()


def test_json_output_and_legacy_flag(tmp_path, capsys):
    f = tmp_path / "t.txt"
    f.write_text("one")
    assert run(["-b", str(f), "--data-dir", str(tmp_path / "data"), "--json"]) == 0
    capsys.readouterr()
    f.write_text("two")
    assert cli(tmp_path, "verify", "--json") == 1
    lines = [json.loads(l) for l in capsys.readouterr().out.splitlines()]
    assert lines[0]["event"] == "TAMPER_DETECTED" and lines[-1]["event"] == "VERIFY_COMPLETE"


def test_custom_key_file_location(tmp_path):
    f = tmp_path / "t.txt"
    f.write_text("one")
    key = tmp_path / "usb" / "k.key"
    args = ["--data-dir", str(tmp_path / "data"), "--key-file", str(key), "--plain"]
    assert run(["baseline", str(f)] + args) == 0
    assert key.exists() and not (tmp_path / "data" / "ledger.key").exists()
    assert run(["verify"] + args) == 0


def test_webhook_sink_posts_json():
    received = []

    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            received.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            self.send_response(200)
            self.end_headers()

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    t = threading.Thread(target=srv.handle_request)
    t.start()
    webhook_sink(f"http://127.0.0.1:{srv.server_port}/hook")({"event": "X", "severity": "high"})
    t.join(5)
    srv.server_close()
    assert received == [{"event": "X", "severity": "high"}]
    with pytest.raises(ValueError):
        webhook_sink("file:///etc/passwd")


def test_syslog_sink_udp():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    sock.settimeout(5)
    syslog_sink(f"127.0.0.1:{sock.getsockname()[1]}")({"event": "TAMPER_DETECTED", "severity": "high"})
    data = sock.recv(4096).decode()
    sock.close()
    assert "checksum-charlie" in data and "TAMPER_DETECTED" in data
