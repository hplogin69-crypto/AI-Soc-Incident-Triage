"""
Tests for blocklist.py and Flask SOAR enforcement integration (tests/test_blocklist.py).
Covers atomic reads/writes, IP validation, loopback refusal, CLI subcommands,
app.py before_request 403 handling + blocked=true logging, and log_analyzer.py classification.
"""

import json
import blocklist
import app as app_module
from log_analyzer import analyze_logs, read_logs_from_file


def test_load_blocked_missing_and_corrupt(tmp_path):
    assert blocklist.load_blocked(tmp_path / "missing.json") == []

    empty_file = tmp_path / "empty.json"
    empty_file.write_text("", encoding="utf-8")
    assert blocklist.load_blocked(empty_file) == []

    corrupt_file = tmp_path / "corrupt.json"
    corrupt_file.write_text("{not valid json", encoding="utf-8")
    assert blocklist.load_blocked(corrupt_file) == []

    non_list_file = tmp_path / "dict.json"
    non_list_file.write_text('{"ip": "1.2.3.4"}', encoding="utf-8")
    assert blocklist.load_blocked(non_list_file) == []


def test_refuses_loopback_and_invalid_ips(tmp_path):
    store = tmp_path / "blocked_ips.json"

    for protected in ("127.0.0.1", "127.0.0.2", "localhost", "::1", "0.0.0.0"):
        ok, msg = blocklist.block_ip(protected, reason="test", blocked_by="pytest", file_path=store)
        assert ok is False
        assert "Self-lockout protection active" in msg

    for invalid in ("", "   ", "not-an-ip", "999.999.999.999", "192.168.1"):
        ok, msg = blocklist.block_ip(invalid, reason="test", blocked_by="pytest", file_path=store)
        assert ok is False
        assert blocklist.is_blocked(invalid, file_path=store) is False

    assert blocklist.load_blocked(store) == []


def test_block_unblock_and_is_blocked_lifecycle(tmp_path):
    store = tmp_path / "blocked_ips.json"
    ip = "198.51.100.77"

    assert blocklist.is_blocked(ip, file_path=store) is False

    ok, _ = blocklist.block_ip(ip, reason="SQLi", blocked_by="Analyst", file_path=store)
    assert ok is True
    assert blocklist.is_blocked(ip, file_path=store) is True

    records = blocklist.load_blocked(store)
    assert len(records) == 1
    assert records[0]["ip"] == ip
    assert records[0]["reason"] == "SQLi"
    assert records[0]["blocked_by"] == "Analyst"
    assert records[0]["blocked_at"]

    ok_dup, _ = blocklist.block_ip(ip, file_path=store)
    assert ok_dup is False

    ok_unblock, _ = blocklist.unblock_ip(ip, file_path=store)
    assert ok_unblock is True
    assert blocklist.is_blocked(ip, file_path=store) is False


def test_cli_block_list_unblock(tmp_path, capsys):
    store = tmp_path / "blocked_ips.json"

    assert blocklist.main(["--file", str(store), "list"]) == 0
    assert "No IPs are currently quarantined" in capsys.readouterr().out

    rc = blocklist.main(
        ["--file", str(store), "block", "203.0.113.55", "--reason", "Recon", "--blocked-by", "CLI"]
    )
    assert rc == 0
    assert "successfully quarantined" in capsys.readouterr().out

    rc_bad = blocklist.main(["--file", str(store), "block", "127.0.0.1"])
    assert rc_bad == 1
    assert "Action Refused" in capsys.readouterr().out

    rc_invalid = blocklist.main(["--file", str(store), "block", "bad-ip"])
    assert rc_invalid == 1
    assert "Invalid IP" in capsys.readouterr().out

    assert blocklist.main(["--file", str(store), "list"]) == 0
    out_list = capsys.readouterr().out
    assert "203.0.113.55" in out_list
    assert "Recon" in out_list

    assert blocklist.main(["--file", str(store), "unblock", "203.0.113.55"]) == 0
    assert "successfully unblocked" in capsys.readouterr().out
    assert blocklist.is_blocked("203.0.113.55", file_path=store) is False


def test_app_before_request_enforces_403_logs_and_analyzer_classifies_info(tmp_path, monkeypatch):
    store = tmp_path / "blocked_ips.json"
    log_file = tmp_path / "live_server.log"

    monkeypatch.setattr(blocklist, "BLOCKED_IPS_FILE", store)
    monkeypatch.setattr(app_module, "LOG_FILE", log_file)

    attacker_ip = "198.51.100.88"
    ok, _ = blocklist.block_ip(attacker_ip, reason="Credential stuffing", blocked_by="SOAR Test")
    assert ok is True

    client = app_module.app.test_client()

    # Blocked IP hitting sensitive endpoint receives styled 403 page
    resp_blocked = client.get("/admin", headers={"X-Forwarded-For": attacker_ip})
    assert resp_blocked.status_code == 403
    body = resp_blocked.get_data(as_text=True)
    assert "403 Forbidden: Blocked by JECRC SOC" in body
    assert attacker_ip in body

    # Unblocked localhost IP still reaches portal home normally
    resp_ok = client.get("/")
    assert resp_ok.status_code == 200

    # Verify JSONL telemetry log contains blocked=true, status=403
    lines = [json.loads(line) for line in log_file.read_text(encoding="utf-8").splitlines() if line.strip()]
    blocked_entries = [entry for entry in lines if entry.get("ip") == attacker_ip]
    assert len(blocked_entries) == 1
    assert blocked_entries[0]["blocked"] is True
    assert blocked_entries[0]["status"] == 403
    assert blocked_entries[0]["endpoint"] == "/admin"

    # Verify log_analyzer classifies blocked attempt as Info and not probing noise
    parsed_records = read_logs_from_file(log_file)
    events = analyze_logs(parsed_records)
    assert len(events) == 1
    assert events[0]["type"] == "Blocked Attempt (SOAR Enforced)"
    assert events[0]["severity"] == "Info"
    assert events[0]["ip"] == attacker_ip


def test_healthz_is_unlogged_get_only_while_root_is_logged(tmp_path, monkeypatch):
    store = tmp_path / "blocked_ips.json"
    log_file = tmp_path / "live_server.log"

    monkeypatch.setattr(blocklist, "BLOCKED_IPS_FILE", store)
    monkeypatch.setattr(app_module, "LOG_FILE", log_file)

    client = app_module.app.test_client()

    # GET /healthz with query string returns 'ok' 200 and logs zero lines
    r_hz = client.get("/healthz?probe=1&noise=<script>")
    assert r_hz.status_code == 200
    assert r_hz.get_data(as_text=True) == "ok"
    assert not log_file.exists() or log_file.read_text(encoding="utf-8").strip() == ""

    # POST /healthz is rejected with 405 and logs zero lines
    r_post = client.post("/healthz", data={"a": "b"})
    assert r_post.status_code == 405
    assert not log_file.exists() or log_file.read_text(encoding="utf-8").strip() == ""

    # Normal GET / is still logged
    r_root = client.get("/")
    assert r_root.status_code == 200
    lines = [ln for ln in log_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert len(lines) == 1
    assert json.loads(lines[0])["endpoint"] == "/"
