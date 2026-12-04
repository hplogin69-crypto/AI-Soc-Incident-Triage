"""
Unit and API tests for engine_api.py (tests/test_engine_api.py).
Uses FastAPI TestClient against isolated tmp_path files without touching live logs or keys.
"""

import json
import pytest
from fastapi.testclient import TestClient

import blocklist
import engine_api


TEST_API_KEY = "test-engine-api-key-0123456789abcdef0123456789abcdef"


@pytest.fixture
def isolated_engine(tmp_path, monkeypatch):
    """Configures engine_api + blocklist to use isolated temporary files and a test API key."""
    log_file = tmp_path / "live_server.log"
    block_file = tmp_path / "blocked_ips.json"
    incidents_file = tmp_path / "incidents.json"

    monkeypatch.setenv("ENGINE_API_KEY", TEST_API_KEY)
    monkeypatch.setenv("GEMINI_API_KEY", "")
    monkeypatch.setattr(engine_api, "LOG_FILE", log_file)
    monkeypatch.setattr(blocklist, "BLOCKED_IPS_FILE", block_file)
    monkeypatch.setattr(engine_api, "INCIDENTS_FILE", incidents_file)

    sample_lines = [
        json.dumps({
            "timestamp": "2026-12-01T10:00:00+00:00",
            "ip": "203.0.113.88",
            "method": "GET",
            "endpoint": "/courses",
            "status": 200,
            "inputs": {"query": "' OR 1=1 --"},
            "blocked": False,
        }),
        "{THIS IS CORRUPT NON-JSON LOG LINE",
        json.dumps({
            "timestamp": "2026-12-01T10:01:00+00:00",
            "ip": "198.51.100.199",
            "method": "GET",
            "endpoint": "/.env",
            "status": 404,
            "inputs": {},
            "blocked": False,
        }),
        json.dumps({
            "timestamp": "2026-12-01T10:02:00+00:00",
            "ip": "192.0.2.77",
            "method": "POST",
            "endpoint": "/apply",
            "status": 200,
            "inputs": {"message": "<script>alert(1)</script>"},
            "blocked": False,
        }),
    ]
    log_file.write_text("\n".join(sample_lines) + "\n", encoding="utf-8")

    with TestClient(engine_api.app) as client:
        yield client, log_file, block_file


def auth_headers(key: str = TEST_API_KEY) -> dict:
    return {"X-API-Key": key}


def test_startup_fails_when_engine_api_key_missing(monkeypatch):
    # Ensure missing, empty, or placeholder ENGINE_API_KEY fails clearly without spawning a server
    monkeypatch.setattr(engine_api, "load_dotenv", lambda *args, **kwargs: False)

    monkeypatch.delenv("ENGINE_API_KEY", raising=False)
    with pytest.raises(RuntimeError, match="ENGINE_API_KEY"):
        engine_api.get_configured_api_key()

    monkeypatch.setenv("ENGINE_API_KEY", "   ")
    with pytest.raises(RuntimeError, match="ENGINE_API_KEY"):
        engine_api.get_configured_api_key()

    monkeypatch.setenv("ENGINE_API_KEY", "replace-with-random-64-char-hex-engine-api-key")
    with pytest.raises(RuntimeError, match="ENGINE_API_KEY"):
        engine_api.get_configured_api_key()


def test_api_routes_reject_missing_or_wrong_key(isolated_engine):
    client, _, _ = isolated_engine
    endpoints = [
        ("GET", "/api/health"),
        ("GET", "/api/portal-status"),
        ("GET", "/api/logs"),
        ("GET", "/api/summary"),
        ("GET", "/api/flagged"),
        ("GET", "/api/blocklist"),
        ("POST", "/api/blocklist"),
        ("DELETE", "/api/blocklist/198.51.100.10"),
        ("POST", "/api/triage"),
        ("POST", "/api/report/pdf"),
        ("DELETE", "/api/logs?confirm=true"),
    ]
    for method, path in endpoints:
        r_missing = client.request(method, path)
        assert r_missing.status_code == 401, f"{method} {path} should require X-API-Key"

        r_wrong = client.request(method, path, headers=auth_headers("wrong-key"))
        assert r_wrong.status_code == 401, f"{method} {path} should reject wrong X-API-Key"


def test_cors_is_disabled_and_docs_accessible(isolated_engine):
    client, _, _ = isolated_engine
    root_resp = client.get("/")
    assert root_resp.status_code == 200
    assert root_resp.json()["docs"] == "/docs"

    resp = client.get("/api/health", headers={**auth_headers(), "Origin": "https://evil.example"})
    assert resp.status_code == 200
    assert "access-control-allow-origin" not in {k.lower() for k in resp.headers.keys()}

    docs_resp = client.get("/docs")
    assert docs_resp.status_code == 200


def test_health_and_portal_status(isolated_engine, monkeypatch):
    client, _, _ = isolated_engine

    health = client.get("/api/health", headers=auth_headers())
    assert health.status_code == 200
    data = health.json()
    assert data["status"] == "ok"
    assert data["log_file_exists"] is True

    class DummyResp:
        status_code = 200

    called_urls = []

    def fake_get(url, timeout):
        called_urls.append(url)
        return DummyResp()

    monkeypatch.setattr(engine_api.httpx, "get", fake_get)
    portal = client.get("/api/portal-status", headers=auth_headers())
    assert portal.status_code == 200
    assert portal.json()["online"] is True
    assert portal.json()["status_code"] == 200
    assert called_urls == [engine_api.TARGET_PORTAL_HEALTH_URL]
    assert called_urls[0].endswith("/healthz")


def test_portal_status_against_app_adds_zero_log_lines(isolated_engine, monkeypatch):
    client, log_file, _ = isolated_engine
    import app as app_module

    monkeypatch.setattr(app_module, "LOG_FILE", log_file)
    before_lines = log_file.read_text(encoding="utf-8").splitlines()

    flask_client = app_module.app.test_client()

    class ShimResp:
        def __init__(self, r):
            self.status_code = r.status_code

    def forward_to_flask(url, timeout):
        assert url.endswith("/healthz")
        return ShimResp(flask_client.get("/healthz"))

    monkeypatch.setattr(engine_api.httpx, "get", forward_to_flask)
    resp = client.get("/api/portal-status", headers=auth_headers())
    assert resp.status_code == 200
    assert resp.json()["online"] is True

    after_lines = log_file.read_text(encoding="utf-8").splitlines()
    assert len(after_lines) == len(before_lines)


def test_logs_malformed_skipped_and_limit_enforced(isolated_engine):
    client, _, _ = isolated_engine

    resp = client.get("/api/logs?limit=2", headers=auth_headers())
    assert resp.status_code == 200
    body = resp.json()
    assert body["count"] == 2
    assert len(body["logs"]) == 2
    # Latest entry returned first; malformed line skipped
    assert body["logs"][0]["ip"] == "192.0.2.77"

    # Full valid log count skips the corrupt line (3 valid out of 4 lines)
    all_resp = client.get("/api/logs?limit=500", headers=auth_headers())
    assert all_resp.status_code == 200
    assert all_resp.json()["count"] == 3

    # Over-limit (>500) rejected cleanly by FastAPI validation
    bad_limit = client.get("/api/logs?limit=501", headers=auth_headers())
    assert bad_limit.status_code == 422


def test_summary_and_flagged_filtering_preserves_raw_json(isolated_engine):
    client, _, _ = isolated_engine

    summary_resp = client.get("/api/summary", headers=auth_headers())
    assert summary_resp.status_code == 200
    summary = summary_resp.json()
    assert summary["total_requests"] == 3
    assert summary["flagged_count"] == 3
    assert summary["unique_attacker_ips"] == 3
    assert "SQL Injection (SQLi)" in summary["per_type_counts"]

    # Filter by type
    sqli_resp = client.get("/api/flagged?type=SQLi", headers=auth_headers())
    assert sqli_resp.status_code == 200
    assert sqli_resp.json()["count"] == 1
    assert sqli_resp.json()["events"][0]["ip"] == "203.0.113.88"

    # Filter by IP and verify attacker-controlled XSS string stays raw JSON (not pre-escaped)
    xss_resp = client.get("/api/flagged?ip=192.0.2.77", headers=auth_headers())
    assert xss_resp.status_code == 200
    assert xss_resp.json()["count"] == 1
    assert "<script>alert(1)</script>" in xss_resp.json()["events"][0]["details"]


def test_blocklist_endpoints_and_self_lockout_refusal(isolated_engine):
    client, _, _ = isolated_engine

    # Refuse 127.0.0.1 and invalid IP
    refused_loopback = client.post(
        "/api/blocklist",
        headers=auth_headers(),
        json={"ip": "127.0.0.1", "reason": "test", "blocked_by": "pytest"},
    )
    assert refused_loopback.status_code == 400
    assert "Self-lockout protection" in refused_loopback.json()["detail"]

    refused_invalid = client.post(
        "/api/blocklist",
        headers=auth_headers(),
        json={"ip": "not-an-ip", "reason": "test", "blocked_by": "pytest"},
    )
    assert refused_invalid.status_code == 400

    # Block valid IP
    added = client.post(
        "/api/blocklist",
        headers=auth_headers(),
        json={"ip": "203.0.113.88", "reason": "SQLi attack", "blocked_by": "pytest"},
    )
    assert added.status_code == 201
    assert added.json()["ip"] == "203.0.113.88"

    listed = client.get("/api/blocklist", headers=auth_headers())
    assert listed.status_code == 200
    assert listed.json()["count"] == 1

    # Unblock via DELETE
    removed = client.delete("/api/blocklist/203.0.113.88", headers=auth_headers())
    assert removed.status_code == 200
    assert removed.json()["status"] == "unblocked"

    listed_after = client.get("/api/blocklist", headers=auth_headers())
    assert listed_after.json()["count"] == 0


def test_triage_fallback_and_pdf_generation(isolated_engine):
    client, _, _ = isolated_engine

    # Offline fallback works when GEMINI_API_KEY is empty
    triage_resp = client.post("/api/triage", headers=auth_headers(), json={})
    assert triage_resp.status_code == 200
    triage_data = triage_resp.json()
    assert triage_data["is_ai"] is False
    assert triage_data["event_count"] == 3
    assert "### Executive Summary" in triage_data["report_markdown"]
    assert "Root Cause Analysis" in triage_data["report_markdown"]
    assert triage_data["report_markdown"].index("### Executive Summary") < triage_data[
        "report_markdown"
    ].index("### 1. Incident Type(s) & Severity")

    # Calibrated wording in fallback Executive Summary for Possible Account Compromise
    from ai_triage import generate_fallback_triage_report

    comp_report = generate_fallback_triage_report(
        [
            {
                "type": "Possible Account Compromise",
                "ip": "198.51.100.42",
                "endpoint": "/login",
                "mitre_id": "T1078",
                "severity": "Critical",
            }
        ]
    )
    assert "possible account compromise (1)" in comp_report.lower()

    # 1-page PDF export
    pdf_resp = client.post(
        "/api/report/pdf",
        headers=auth_headers(),
        json={"triage_text": triage_data["report_markdown"]},
    )
    assert pdf_resp.status_code == 200
    assert pdf_resp.headers["content-type"] == "application/pdf"
    assert pdf_resp.content.startswith(b"%PDF-")


def test_clear_logs_requires_confirm_true(isolated_engine):
    client, log_file, _ = isolated_engine

    refused_no_param = client.delete("/api/logs", headers=auth_headers())
    assert refused_no_param.status_code == 400

    refused_false = client.delete("/api/logs?confirm=false", headers=auth_headers())
    assert refused_false.status_code == 400
    assert log_file.read_text(encoding="utf-8").strip() != ""

    confirmed = client.delete("/api/logs?confirm=true", headers=auth_headers())
    assert confirmed.status_code == 200
    assert confirmed.json()["status"] == "cleared"
    assert log_file.read_text(encoding="utf-8") == ""


def test_incidents_full_log_case_management_and_reset_pruning(isolated_engine):
    client, log_file, _ = isolated_engine

    # Append 550 SQLi log entries (> 500 cap) from 198.51.100.80 plus 127.0.0.1 test entry
    lines = []
    for i in range(550):
        minute = (i // 60) % 10
        sec = i % 60
        lines.append(
            json.dumps(
                {
                    "timestamp": f"2026-12-03T11:{minute:02d}:{sec:02d}+00:00",
                    "ip": "198.51.100.80",
                    "method": "GET",
                    "endpoint": "/courses",
                    "status": 200,
                    "inputs": {"query": "' OR 1=1 --"},
                    "blocked": False,
                }
            )
        )
    lines.append(
        json.dumps(
            {
                "timestamp": "2026-12-03T11:01:00+00:00",
                "ip": "127.0.0.1",
                "method": "GET",
                "endpoint": "/.env",
                "status": 404,
                "inputs": {},
                "blocked": False,
            }
        )
    )
    with open(log_file, "a", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")

    # GET /api/incidents correlates over FULL log without 500-event cap
    inc_resp = client.get("/api/incidents", headers=auth_headers())
    assert inc_resp.status_code == 200
    body = inc_resp.json()
    assert body["total_events"] >= 554
    large_inc = [inc for inc in body["incidents"] if inc["ip"] == "198.51.100.80"][0]
    assert large_inc["event_count"] == 550

    local_inc = [inc for inc in body["incidents"] if inc["ip"] == "127.0.0.1"][0]
    assert local_inc["local_test_traffic"] is True
    assert local_inc["traffic_label"] == "Local test traffic"

    # PATCH validation: invalid status and >1000-char notes rejected
    bad_status = client.patch(
        f"/api/incidents/{large_inc['id']}",
        headers=auth_headers(),
        json={"status": "InvalidState", "notes": "hello"},
    )
    assert bad_status.status_code == 400

    bad_notes = client.patch(
        f"/api/incidents/{large_inc['id']}",
        headers=auth_headers(),
        json={"status": "Investigating", "notes": "n" * 1001},
    )
    assert bad_notes.status_code == 400

    not_found = client.patch(
        "/api/incidents/INC-99999999-ffff",
        headers=auth_headers(),
        json={"status": "Investigating", "notes": "test"},
    )
    assert not_found.status_code == 404

    # Valid PATCH persists in logs/incidents.json and appears on subsequent GET /api/incidents
    saved = client.patch(
        f"/api/incidents/{large_inc['id']}",
        headers=auth_headers(),
        json={"status": "Investigating", "notes": "Escalated 550 SQLi events"},
    )
    assert saved.status_code == 200
    assert saved.json()["incident"]["status"] == "Investigating"
    assert saved.json()["incident"]["notes"] == "Escalated 550 SQLi events"

    inc_after = client.get("/api/incidents", headers=auth_headers()).json()
    reloaded = [inc for inc in inc_after["incidents"] if inc["id"] == large_inc["id"]][0]
    assert reloaded["status"] == "Investigating"
    assert reloaded["notes"] == "Escalated 550 SQLi events"

    # Log reset removes saved cases whose events no longer exist
    assert engine_api.INCIDENTS_FILE.exists()
    cleared = client.delete("/api/logs?confirm=true", headers=auth_headers())
    assert cleared.status_code == 200
    assert json.loads(engine_api.INCIDENTS_FILE.read_text(encoding="utf-8")) == {}


def test_playbooks_catalog_progress_persistence_and_stale_handling(isolated_engine):
    client, log_file, _ = isolated_engine

    # 1. Catalog endpoint exposes 5 playbooks and NIST SP 800-61 Rev. 3 note
    catalog_res = client.get("/api/playbooks", headers=auth_headers())
    assert catalog_res.status_code == 200
    catalog = catalog_res.json()
    assert len(catalog["playbooks"]) == 5
    assert "NIST SP 800-61 Rev. 3 (2025)" in catalog["nist_note"]

    # 2. Seed one SQLi incident
    log_file.write_text(
        json.dumps(
            {
                "timestamp": "2026-12-03T12:00:00+00:00",
                "ip": "203.0.113.44",
                "method": "GET",
                "endpoint": "/courses",
                "status": 200,
                "inputs": {"query": "' UNION SELECT username FROM users--"},
            }
        )
        + "\n",
        encoding="utf-8",
    )
    inc = client.get("/api/incidents", headers=auth_headers()).json()["incidents"][0]
    inc_id = inc["id"]
    assert inc["recommended_playbook_id"] == "sqli"

    # Reject invalid step ID and unknown playbook ID
    bad_step = client.patch(
        f"/api/incidents/{inc_id}/playbook",
        headers=auth_headers(),
        json={"playbook_id": "sqli", "checked_steps": ["sqli-det-1", "invalid-step"]},
    )
    assert bad_step.status_code == 400

    bad_pb = client.patch(
        f"/api/incidents/{inc_id}/playbook",
        headers=auth_headers(),
        json={"playbook_id": "unknown-pb", "checked_steps": []},
    )
    assert bad_pb.status_code == 400

    # Save progress + status notes together and ensure neither overwrites the other
    pb_saved = client.patch(
        f"/api/incidents/{inc_id}/playbook",
        headers=auth_headers(),
        json={"playbook_id": "sqli", "checked_steps": ["sqli-det-1", "sqli-con-1"]},
    )
    assert pb_saved.status_code == 200
    assert pb_saved.json()["incident"]["playbook_progress"]["sqli"] == ["sqli-det-1", "sqli-con-1"]

    case_saved = client.patch(
        f"/api/incidents/{inc_id}",
        headers=auth_headers(),
        json={"status": "Investigating", "notes": "Tracking SQLi"},
    )
    assert case_saved.status_code == 200

    # Inject a stale step ID on disk and verify GET /api/incidents silently ignores it
    disk_cases = json.loads(engine_api.INCIDENTS_FILE.read_text(encoding="utf-8"))
    disk_cases[inc_id]["playbook_progress"]["sqli"].append("stale-removed-step")
    engine_api.INCIDENTS_FILE.write_text(json.dumps(disk_cases), encoding="utf-8")

    reloaded = client.get("/api/incidents", headers=auth_headers()).json()["incidents"][0]
    assert reloaded["status"] == "Investigating"
    assert reloaded["playbook_progress"]["sqli"] == ["sqli-det-1", "sqli-con-1"]

    # Deleting logs prunes saved case + playbook progress
    cleared = client.delete("/api/logs?confirm=true", headers=auth_headers())
    assert cleared.status_code == 200
    assert json.loads(engine_api.INCIDENTS_FILE.read_text(encoding="utf-8")) == {}


def test_osint_endpoints_auth_validation_and_telemetry_enrichment(isolated_engine, monkeypatch):
    client, log_file, _ = isolated_engine
    monkeypatch.delenv("OSINT_ENABLE_LIVE_LOOKUP", raising=False)

    # API key enforced
    assert client.get("/api/osint/overview").status_code == 401
    assert client.get("/api/osint/ip/203.0.113.88").status_code == 401
    assert client.get("/api/osint/ip/203.0.113.88", headers={"X-API-Key": "wrong"}).status_code == 401

    # Invalid IPs return 400
    for bad in ("not-an-ip", "999.999.999.999", "abc.def"):
        bad_res = client.get(f"/api/osint/ip/{bad}", headers=auth_headers())
        assert bad_res.status_code == 400

    # Seed flagged events from simulator IP 203.0.113.88
    log_file.write_text(
        "\n".join(
            json.dumps(e)
            for e in [
                {
                    "timestamp": "2026-12-03T11:00:00+00:00",
                    "ip": "203.0.113.88",
                    "method": "GET",
                    "endpoint": "/.env",
                    "status": 404,
                    "inputs": {},
                },
                {
                    "timestamp": "2026-12-03T11:01:00+00:00",
                    "ip": "203.0.113.88",
                    "method": "GET",
                    "endpoint": "/courses",
                    "status": 200,
                    "inputs": {"query": "' OR 1=1 --"},
                },
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    ip_res = client.get("/api/osint/ip/203.0.113.88", headers=auth_headers())
    assert ip_res.status_code == 200
    body = ip_res.json()
    assert body["network_class"] == "Documentation / Simulator Range (RFC 5737)"
    assert body["simulated"] is True
    assert body["geo"]["location_label"] == "Frankfurt, Germany"
    assert set(body["mitre_ids"]) == {"T1595", "T1190"}
    assert body["event_count"] == 2
    assert len(body["related_incident_ids"]) == 1
    assert body["quarantine_status"] == "Not Blocked"

    ov_res = client.get("/api/osint/overview", headers=auth_headers())
    assert ov_res.status_code == 200
    ov = ov_res.json()
    assert ov["jecrc_soc"]["lat"] == 26.7755
    assert ov["jecrc_soc"]["lon"] == 75.8775
    assert ov["live_lookup_enabled"] is False
    assert ov["attacker_count"] == 1
    assert ov["attackers"][0]["ip"] == "203.0.113.88"


def test_validation_errors_return_fixed_friendly_messages_without_exception_leaks(
    isolated_engine, monkeypatch
):
    client, _, _ = isolated_engine

    # 1. Invalid IP on /api/osint/ip/{ip} returns fixed friendly string (never raw ValueError text)
    bad_ip = client.get("/api/osint/ip/not-an-ip", headers=auth_headers())
    assert bad_ip.status_code == 400
    detail = bad_ip.json()["detail"]
    assert detail == "Enter a valid IPv4 or IPv6 address."
    assert "does not appear to be" not in detail

    # 2. Malformed Pydantic input returns fixed 422 message (never raw validation traceback/object list)
    bad_limit = client.get("/api/logs?limit=9999", headers=auth_headers())
    assert bad_limit.status_code == 422
    assert bad_limit.json()["detail"] == "Invalid request parameters. Check field types and value limits."

    bad_triage = client.post(
        "/api/triage",
        headers=auth_headers(),
        json={"limit": "not-an-int"},
    )
    assert bad_triage.status_code == 422
    assert isinstance(bad_triage.json()["detail"], str)
    assert "Input should be" not in bad_triage.json()["detail"]

    # 3. Gemini exception text never leaks via /api/triage fallback status_message
    import ai_triage
    import google.genai

    monkeypatch.setenv("GEMINI_API_KEY", "dummy-key-for-test")

    class _BoomModels:
        def generate_content(self, **_kwargs):
            raise RuntimeError("INTERNAL_SECRET_DIAGNOSTIC_TEXT")

    class _BoomClient:
        def __init__(self, **_kwargs):
            self.models = _BoomModels()

    monkeypatch.setattr(google.genai, "Client", _BoomClient)
    report, is_ai, status_msg = ai_triage.run_ai_triage([])
    assert is_ai is False
    assert "INTERNAL_SECRET_DIAGNOSTIC_TEXT" not in status_msg
    assert "INTERNAL_SECRET_DIAGNOSTIC_TEXT" not in report
