"""
Unit tests for log_analyzer.py (tests/test_log_analyzer.py)
Pytest-style test suite for JECRC SOC detection rules.
Student Demonstration Project & Academic Lab - JECRC University.
"""

import pytest
from log_analyzer import analyze_logs


def test_benign_lookalike_traffic_not_flagged():
    """Verify that benign look-alike traffic (apostrophes, hyphens, normal logins) produces 0 false alerts."""
    benign_logs = [
        # Course search with apostrophe (O'Reilly)
        (
            {"timestamp": "2026-11-22T10:00:00Z", "ip": "192.168.1.101", "method": "GET", "endpoint": "/courses", "status": 200, "inputs": {"query": "O'Reilly"}},
            '{"timestamp": "2026-11-22T10:00:00Z", "ip": "192.168.1.101", "method": "GET", "endpoint": "/courses", "status": 200, "inputs": {"query": "O\'Reilly"}}'
        ),
        # Single mistyped login (1 failure only, below threshold 3)
        (
            {"timestamp": "2026-11-22T10:00:05Z", "ip": "192.168.1.102", "method": "POST", "endpoint": "/login", "status": 401, "inputs": {"username": "admin", "login_result": "FAILED"}},
            '{"timestamp": "2026-11-22T10:00:05Z", "ip": "192.168.1.102", "method": "POST", "endpoint": "/login", "status": 401, "inputs": {"username": "admin", "login_result": "FAILED"}}'
        ),
        # Normal application submission with hyphenated name
        (
            {"timestamp": "2026-11-22T10:00:10Z", "ip": "192.168.1.103", "method": "POST", "endpoint": "/apply", "status": 200, "inputs": {"name": "Mary-Jane Watson", "email": "mary-jane@student.edu", "course": "B.Tech in Computer Science & Engineering", "message": "Applying with dual-major interest."}},
            '{"timestamp": "2026-11-22T10:00:10Z", "ip": "192.168.1.103", "method": "POST", "endpoint": "/apply", "status": 200, "inputs": {"name": "Mary-Jane Watson", "email": "mary-jane@student.edu", "course": "B.Tech in Computer Science & Engineering", "message": "Applying with dual-major interest."}}'
        ),
        # Normal single successful login without preceding failures
        (
            {"timestamp": "2026-11-22T10:00:15Z", "ip": "192.168.1.104", "method": "POST", "endpoint": "/login", "status": 200, "inputs": {"username": "admin", "login_result": "SUCCESS"}},
            '{"timestamp": "2026-11-22T10:00:15Z", "ip": "192.168.1.104", "method": "POST", "endpoint": "/login", "status": 200, "inputs": {"username": "admin", "login_result": "SUCCESS"}}'
        )
    ]
    results = analyze_logs(benign_logs)
    assert len(results) == 0, f"Benign traffic was falsely flagged: {results}"


def test_xss_with_html_comments_flagged_only_as_xss():
    """Verify that XSS containing HTML comments (<!-- -->) is flagged exclusively as XSS, not as SQLi."""
    xss_comment_logs = [
        (
            {"timestamp": "2026-11-22T10:01:00Z", "ip": "192.0.2.77", "method": "POST", "endpoint": "/apply", "status": 200, "inputs": {"message": "<!-- test comment --><script>alert('xss')</script>"}},
            '{"timestamp": "2026-11-22T10:01:00Z", "ip": "192.0.2.77", "method": "POST", "endpoint": "/apply", "status": 200, "inputs": {"message": "<!-- test comment --><script>alert(\'xss\')</script>"}}'
        )
    ]
    results = analyze_logs(xss_comment_logs)
    xss_types = [r["type"] for r in results]
    assert "Cross-Site Scripting (XSS)" in xss_types, "Failed to flag XSS payload"
    assert "SQL Injection (SQLi)" not in xss_types, "XSS with <!-- was falsely flagged as SQLi!"


def test_sql_injection_detected():
    """Verify that SQL injection payloads with comment syntax and UNION SELECT are detected with MITRE T1190."""
    sqli_logs = [
        (
            {"timestamp": "2026-11-22T10:02:00Z", "ip": "203.0.113.88", "method": "GET", "endpoint": "/courses", "status": 200, "inputs": {"query": "' OR 1=1 --"}},
            '{"timestamp": "2026-11-22T10:02:00Z", "ip": "203.0.113.88", "method": "GET", "endpoint": "/courses", "status": 200, "inputs": {"query": "\' OR 1=1 --"}}'
        ),
        (
            {"timestamp": "2026-11-22T10:02:05Z", "ip": "203.0.113.88", "method": "GET", "endpoint": "/courses", "status": 200, "inputs": {"query": "admin' UNION SELECT null, null--"}},
            '{"timestamp": "2026-11-22T10:02:05Z", "ip": "203.0.113.88", "method": "GET", "endpoint": "/courses", "status": 200, "inputs": {"query": "admin\' UNION SELECT null, null--"}}'
        )
    ]
    results = analyze_logs(sqli_logs)
    assert len(results) == 2, f"Expected 2 SQLi alerts, got {len(results)}"
    assert all(r["type"] == "SQL Injection (SQLi)" for r in results)
    assert all(r["mitre_id"] == "T1190" for r in results)


def test_unauthorized_probing_detected_and_blocked_requests_excluded():
    """Verify that unauthorized probing on sensitive paths is flagged with MITRE T1595, while blocked requests are ignored."""
    probe_logs = [
        (
            {"timestamp": "2026-11-22T10:03:00Z", "ip": "198.51.100.199", "method": "GET", "endpoint": "/admin", "status": 403, "inputs": {}},
            '{"timestamp": "2026-11-22T10:03:00Z", "ip": "198.51.100.199", "method": "GET", "endpoint": "/admin", "status": 403, "inputs": {}}'
        ),
        (
            {"timestamp": "2026-11-22T10:03:05Z", "ip": "198.51.100.199", "method": "GET", "endpoint": "/.env", "status": 404, "inputs": {}},
            '{"timestamp": "2026-11-22T10:03:05Z", "ip": "198.51.100.199", "method": "GET", "endpoint": "/.env", "status": 404, "inputs": {}}'
        ),
        # Blocked request should NOT be treated as probe noise
        (
            {"timestamp": "2026-11-22T10:03:10Z", "ip": "198.51.100.199", "method": "GET", "endpoint": "/admin", "status": 403, "inputs": {}, "blocked": True},
            '{"timestamp": "2026-11-22T10:03:10Z", "ip": "198.51.100.199", "method": "GET", "endpoint": "/admin", "status": 403, "inputs": {}, "blocked": true}'
        )
    ]
    results = analyze_logs(probe_logs)
    probing_events = [r for r in results if r["type"] == "Unauthorized Probing / Recon"]
    blocked_events = [r for r in results if r["type"] == "Blocked Attempt (SOAR Enforced)"]
    assert len(probing_events) == 2, f"Expected 2 probing events (excluding blocked), got {len(probing_events)}"
    assert all(r["mitre_id"] == "T1595" for r in probing_events)
    assert len(blocked_events) == 1, f"Expected 1 blocked attempt info event, got {len(blocked_events)}"
    assert blocked_events[0]["severity"] == "Info"


def test_brute_force_and_possible_account_compromise():
    """Verify that 3+ failed logins trigger Brute Force (T1110) and a subsequent SUCCESS triggers Possible Account Compromise (T1078, T1110)."""
    auth_logs = [
        # 3 Failed logins from 198.51.100.42 within 2 minutes
        (
            {"timestamp": "2026-11-22T10:10:00Z", "ip": "198.51.100.42", "method": "POST", "endpoint": "/login", "status": 401, "inputs": {"username": "admin", "login_result": "FAILED"}},
            '{"timestamp": "2026-11-22T10:10:00Z", "ip": "198.51.100.42", "method": "POST", "endpoint": "/login", "status": 401, "inputs": {"username": "admin", "login_result": "FAILED"}}'
        ),
        (
            {"timestamp": "2026-11-22T10:10:30Z", "ip": "198.51.100.42", "method": "POST", "endpoint": "/login", "status": 401, "inputs": {"username": "admin", "login_result": "FAILED"}},
            '{"timestamp": "2026-11-22T10:10:30Z", "ip": "198.51.100.42", "method": "POST", "endpoint": "/login", "status": 401, "inputs": {"username": "admin", "login_result": "FAILED"}}'
        ),
        (
            {"timestamp": "2026-11-22T10:11:00Z", "ip": "198.51.100.42", "method": "POST", "endpoint": "/login", "status": 401, "inputs": {"username": "admin", "login_result": "FAILED"}},
            '{"timestamp": "2026-11-22T10:11:00Z", "ip": "198.51.100.42", "method": "POST", "endpoint": "/login", "status": 401, "inputs": {"username": "admin", "login_result": "FAILED"}}'
        ),
        # 4th attempt: SUCCESS from same IP at 10:13:00 (within 10 minutes of failures)
        (
            {"timestamp": "2026-11-22T10:13:00Z", "ip": "198.51.100.42", "method": "POST", "endpoint": "/login", "status": 200, "inputs": {"username": "admin", "login_result": "SUCCESS"}},
            '{"timestamp": "2026-11-22T10:13:00Z", "ip": "198.51.100.42", "method": "POST", "endpoint": "/login", "status": 200, "inputs": {"username": "admin", "login_result": "SUCCESS"}}'
        )
    ]
    results = analyze_logs(auth_logs)
    auth_types = {r["type"] for r in results}
    assert "Brute Force Attack" in auth_types, "Failed to flag Brute Force Attack"
    assert "Possible Account Compromise" in auth_types, "Failed to flag Possible Account Compromise"
    compromise_ev = next(r for r in results if r["type"] == "Possible Account Compromise")
    assert compromise_ev["mitre_id"] == "T1078, T1110"
    assert compromise_ev["severity"] == "Critical"


def test_account_compromise_not_flagged_outside_ten_minute_window():
    """Verify that a successful login more than 10 minutes after failed attempts does NOT trigger Possible Account Compromise."""
    old_auth_logs = [
        (
            {"timestamp": "2026-11-22T10:00:00Z", "ip": "198.51.100.50", "method": "POST", "endpoint": "/login", "status": 401, "inputs": {"username": "admin", "login_result": "FAILED"}},
            '{"timestamp": "2026-11-22T10:00:00Z", "ip": "198.51.100.50", "method": "POST", "endpoint": "/login", "status": 401, "inputs": {"username": "admin", "login_result": "FAILED"}}'
        ),
        (
            {"timestamp": "2026-11-22T10:00:30Z", "ip": "198.51.100.50", "method": "POST", "endpoint": "/login", "status": 401, "inputs": {"username": "admin", "login_result": "FAILED"}},
            '{"timestamp": "2026-11-22T10:00:30Z", "ip": "198.51.100.50", "method": "POST", "endpoint": "/login", "status": 401, "inputs": {"username": "admin", "login_result": "FAILED"}}'
        ),
        (
            {"timestamp": "2026-11-22T10:01:00Z", "ip": "198.51.100.50", "method": "POST", "endpoint": "/login", "status": 401, "inputs": {"username": "admin", "login_result": "FAILED"}},
            '{"timestamp": "2026-11-22T10:01:00Z", "ip": "198.51.100.50", "method": "POST", "endpoint": "/login", "status": 401, "inputs": {"username": "admin", "login_result": "FAILED"}}'
        ),
        # Success 25 minutes later (outside 10-minute window)
        (
            {"timestamp": "2026-11-22T10:26:00Z", "ip": "198.51.100.50", "method": "POST", "endpoint": "/login", "status": 200, "inputs": {"username": "admin", "login_result": "SUCCESS"}},
            '{"timestamp": "2026-11-22T10:26:00Z", "ip": "198.51.100.50", "method": "POST", "endpoint": "/login", "status": 200, "inputs": {"username": "admin", "login_result": "SUCCESS"}}'
        )
    ]
    results = analyze_logs(old_auth_logs)
    auth_types = {r["type"] for r in results}
    assert "Possible Account Compromise" not in auth_types, "Account Compromise falsely flagged outside 10 minute window!"


def test_two_failed_logins_do_not_trigger_brute_force():
    """Verify that exactly 2 failed logins from the same IP (below the threshold of 3) do NOT trigger brute force."""
    two_failed_logs = [
        (
            {"timestamp": "2026-11-22T10:30:00Z", "ip": "198.51.100.60", "method": "POST", "endpoint": "/login", "status": 401, "inputs": {"username": "faculty", "login_result": "FAILED"}},
            '{"timestamp": "2026-11-22T10:30:00Z", "ip": "198.51.100.60", "method": "POST", "endpoint": "/login", "status": 401, "inputs": {"username": "faculty", "login_result": "FAILED"}}'
        ),
        (
            {"timestamp": "2026-11-22T10:30:15Z", "ip": "198.51.100.60", "method": "POST", "endpoint": "/login", "status": 401, "inputs": {"username": "faculty", "login_result": "FAILED"}},
            '{"timestamp": "2026-11-22T10:30:15Z", "ip": "198.51.100.60", "method": "POST", "endpoint": "/login", "status": 401, "inputs": {"username": "faculty", "login_result": "FAILED"}}'
        )
    ]
    results = analyze_logs(two_failed_logs)
    types = [r["type"] for r in results]
    assert "Brute Force Attack" not in types, f"2 failed logins falsely triggered Brute Force Attack: {results}"
    assert len(results) == 0, f"Expected 0 alerts for 2 failed logins, got: {results}"


def test_success_login_with_no_prior_failures_does_not_trigger_compromise():
    """Verify that a SUCCESS login with 0 prior failed attempts does NOT trigger Possible Account Compromise."""
    success_only_logs = [
        (
            {"timestamp": "2026-11-22T10:40:00Z", "ip": "198.51.100.70", "method": "POST", "endpoint": "/login", "status": 200, "inputs": {"username": "student_lead", "login_result": "SUCCESS"}},
            '{"timestamp": "2026-11-22T10:40:00Z", "ip": "198.51.100.70", "method": "POST", "endpoint": "/login", "status": 200, "inputs": {"username": "student_lead", "login_result": "SUCCESS"}}'
        ),
        (
            {"timestamp": "2026-11-22T10:45:00Z", "ip": "198.51.100.70", "method": "POST", "endpoint": "/login", "status": 200, "inputs": {"username": "student_lead", "login_result": "SUCCESS"}},
            '{"timestamp": "2026-11-22T10:45:00Z", "ip": "198.51.100.70", "method": "POST", "endpoint": "/login", "status": 200, "inputs": {"username": "student_lead", "login_result": "SUCCESS"}}'
        )
    ]
    results = analyze_logs(success_only_logs)
    types = [r["type"] for r in results]
    assert "Possible Account Compromise" not in types, f"Successful login with no prior failures falsely triggered Account Compromise: {results}"
    assert len(results) == 0, f"Expected 0 alerts for clean successful logins, got: {results}"
