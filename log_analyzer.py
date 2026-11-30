"""
Rule-Based Threat Detection Engine (log_analyzer.py)
Parses structured JSON Lines web server telemetry and identifies security incidents:
- Brute Force Attacks (MITRE ATT&CK T1110)
- SQL Injection (MITRE ATT&CK T1190)
- Cross-Site Scripting (MITRE ATT&CK T1190)
- Unauthorized Probing / Reconnaissance (MITRE ATT&CK T1595)

Includes integrated unit test suite for instant verification.
"""

import json
import re
from pathlib import Path
from typing import List, Dict, Any, Tuple
from collections import defaultdict


# ==============================================================================
# Detection Signatures & Thresholds
# ==============================================================================

BRUTE_FORCE_THRESHOLD = 3

# Regex patterns for SQL Injection (case-insensitive)
SQLI_PATTERNS = [
    re.compile(r"('|\")\s*(OR|AND)\s+[\w\d]+[\s=<>]+[\w\d]+", re.IGNORECASE),
    re.compile(r"('|\")\s*(OR|AND)\s*('|\")?\d+('|\")?\s*=\s*('|\")?\d+", re.IGNORECASE),
    re.compile(r"UNION(\s+ALL)?\s+SELECT", re.IGNORECASE),
    re.compile(r"--|/\*|\*/", re.IGNORECASE),
    re.compile(r";\s*(DROP|SELECT|INSERT|UPDATE|DELETE|EXEC)\b", re.IGNORECASE),
    re.compile(r"\bSLEEP\s*\(\s*\d+\s*\)", re.IGNORECASE),
    re.compile(r"\bOR\s+1\s*=\s*1\b", re.IGNORECASE),
    re.compile(r"' OR '1'='1", re.IGNORECASE),
]

# Regex patterns for Cross-Site Scripting (case-insensitive)
XSS_PATTERNS = [
    re.compile(r"<script[\s>]", re.IGNORECASE),
    re.compile(r"</script>", re.IGNORECASE),
    re.compile(r"javascript\s*:", re.IGNORECASE),
    re.compile(r"onerror\s*=", re.IGNORECASE),
    re.compile(r"onload\s*=", re.IGNORECASE),
    re.compile(r"onclick\s*=", re.IGNORECASE),
    re.compile(r"<img[^>]+src=[^>]*alert", re.IGNORECASE),
    re.compile(r"<svg[^>]*onload", re.IGNORECASE),
    re.compile(r"alert\s*\(", re.IGNORECASE),
    re.compile(r"document\.cookie", re.IGNORECASE),
]

# Sensitive paths targeted in unauthorized probing / recon
SENSITIVE_PROBE_PATHS = [
    "/admin",
    "/.env",
    "/.git",
    "/wp-admin",
    "/wp-login.php",
    "/config",
    "/config.php",
    "/phpmyadmin",
    "/backup",
    "/api/debug",
    "/server-status"
]


# ==============================================================================
# Log Parsing Helper
# ==============================================================================

def parse_log_line(raw_line: str) -> Tuple[Dict[str, Any], str]:
    """
    Parses a single JSON line. Returns (dict, raw_line).
    Returns (None, raw_line) if the line is empty or malformed.
    """
    cleaned = raw_line.strip()
    if not cleaned:
        return None, cleaned
    try:
        data = json.loads(cleaned)
        if isinstance(data, dict):
            return data, cleaned
    except (json.JSONDecodeError, ValueError):
        pass
    return None, cleaned


def read_logs_from_file(file_path: Path) -> List[Tuple[Dict[str, Any], str]]:
    """
    Safely reads and parses a JSON Lines log file line-by-line.
    Skips invalid lines without crashing.
    """
    records = []
    if not file_path.exists():
        return records

    try:
        with open(file_path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                parsed, raw = parse_log_line(line)
                if parsed is not None:
                    records.append((parsed, raw))
    except Exception as e:
        print(f"[!] Error reading log file {file_path}: {e}")
    return records


# ==============================================================================
# Threat Analyzers
# ==============================================================================

def match_sqli(value: str) -> str:
    """Returns the matching regex description if SQLi detected, else empty string."""
    for pattern in SQLI_PATTERNS:
        if pattern.search(value):
            return pattern.pattern
    return ""


def match_xss(value: str) -> str:
    """Returns the matching regex description if XSS detected, else empty string."""
    for pattern in XSS_PATTERNS:
        if pattern.search(value):
            return pattern.pattern
    return ""


def is_sensitive_probe(endpoint: str, status: int) -> bool:
    """
    Checks if request is an unauthorized probe (403 on /admin, or 403/404 on known sensitive paths).
    """
    if status not in (403, 404):
        return False

    endpoint_clean = endpoint.lower().split("?")[0].rstrip("/")
    if not endpoint_clean:
        endpoint_clean = "/"

    # Check exact match or prefix
    for path in SENSITIVE_PROBE_PATHS:
        clean_path = path.lower().rstrip("/")
        if endpoint_clean == clean_path or endpoint_clean.startswith(clean_path + "/"):
            return True
    return False


def analyze_logs(parsed_records: List[Tuple[Dict[str, Any], str]]) -> List[Dict[str, Any]]:
    """
    Analyzes parsed JSON log records and returns structured threat events:
    Each event contains:
    - type: Attack classification
    - ip: Originating IP
    - timestamp: ISO 8601 timestamp
    - status: HTTP status code
    - endpoint: Target URL path
    - mitre_id: MITRE ATT&CK technique identifier
    - details: Human-readable threat evidence
    - raw_line: Original serialized JSON line
    """
    flagged_events: List[Dict[str, Any]] = []

    # Track failed logins per IP to detect brute force attacks
    failed_logins_by_ip = defaultdict(list)

    for entry, raw_line in parsed_records:
        ip = entry.get("ip", "unknown")
        timestamp = entry.get("timestamp", "")
        method = entry.get("method", "GET")
        endpoint = entry.get("endpoint", "")
        status = entry.get("status", 200)
        inputs = entry.get("inputs", {})

        # ----------------------------------------------------------------------
        # 1. SQL Injection Check (MITRE T1190)
        # ----------------------------------------------------------------------
        sqli_detected = False
        for field_name, field_val in inputs.items():
            if isinstance(field_val, str) and field_val:
                match = match_sqli(field_val)
                if match:
                    flagged_events.append({
                        "type": "SQL Injection (SQLi)",
                        "ip": ip,
                        "timestamp": timestamp,
                        "method": method,
                        "endpoint": endpoint,
                        "status": status,
                        "mitre_id": "T1190",
                        "details": f"Field '{field_name}' matched SQLi pattern: {field_val}",
                        "raw_line": raw_line
                    })
                    sqli_detected = True
                    break

        # ----------------------------------------------------------------------
        # 2. Cross-Site Scripting (XSS) Check (MITRE T1190)
        # ----------------------------------------------------------------------
        xss_detected = False
        for field_name, field_val in inputs.items():
            if isinstance(field_val, str) and field_val:
                match = match_xss(field_val)
                if match:
                    flagged_events.append({
                        "type": "Cross-Site Scripting (XSS)",
                        "ip": ip,
                        "timestamp": timestamp,
                        "method": method,
                        "endpoint": endpoint,
                        "status": status,
                        "mitre_id": "T1190",
                        "details": f"Field '{field_name}' matched XSS pattern: {field_val}",
                        "raw_line": raw_line
                    })
                    xss_detected = True
                    break

        # ----------------------------------------------------------------------
        # 3. Unauthorized Probing / Reconnaissance (MITRE T1595)
        # ----------------------------------------------------------------------
        if is_sensitive_probe(endpoint, status):
            flagged_events.append({
                "type": "Unauthorized Probing / Recon",
                "ip": ip,
                "timestamp": timestamp,
                "method": method,
                "endpoint": endpoint,
                "status": status,
                "mitre_id": "T1595",
                "details": f"Probed sensitive resource '{endpoint}' with HTTP {status}",
                "raw_line": raw_line
            })

        # ----------------------------------------------------------------------
        # 4. Failed Login Tracking for Brute Force (MITRE T1110)
        # ----------------------------------------------------------------------
        if inputs.get("login_result") == "FAILED":
            failed_logins_by_ip[ip].append((entry, raw_line))

    # Evaluate Brute Force Threshold (>= BRUTE_FORCE_THRESHOLD failed logins from same IP)
    for ip, attempts in failed_logins_by_ip.items():
        if len(attempts) >= BRUTE_FORCE_THRESHOLD:
            for entry, raw_line in attempts:
                flagged_events.append({
                    "type": "Brute Force Attack",
                    "ip": ip,
                    "timestamp": entry.get("timestamp", ""),
                    "method": entry.get("method", "POST"),
                    "endpoint": entry.get("endpoint", "/login"),
                    "status": entry.get("status", 401),
                    "mitre_id": "T1110",
                    "details": f"Repeated failed credential attempts (Total observed: {len(attempts)})",
                    "raw_line": raw_line
                })

    # Sort flagged events chronologically
    flagged_events.sort(key=lambda x: x.get("timestamp", ""))
    return flagged_events


# ==============================================================================
# Unit Test Suite
# ==============================================================================

def run_unit_tests():
    """Runs a series of tests against dummy log lines to verify 100% detection accuracy."""
    print("[*] Running log_analyzer unit tests...")

    test_logs = [
        # Normal request
        (
            {"timestamp": "2026-11-22T10:00:00Z", "ip": "10.0.0.1", "method": "GET", "endpoint": "/", "status": 200, "inputs": {}},
            '{"timestamp": "2026-11-22T10:00:00Z", "ip": "10.0.0.1", "method": "GET", "endpoint": "/", "status": 200, "inputs": {}}'
        ),
        # SQL Injection in query parameter
        (
            {"timestamp": "2026-11-22T10:01:00Z", "ip": "203.0.113.5", "method": "GET", "endpoint": "/courses", "status": 200, "inputs": {"query": "' OR 1=1 --"}},
            '{"timestamp": "2026-11-22T10:01:00Z", "ip": "203.0.113.5", "method": "GET", "endpoint": "/courses", "status": 200, "inputs": {"query": "\' OR 1=1 --"}}'
        ),
        # XSS in apply message
        (
            {"timestamp": "2026-11-22T10:02:00Z", "ip": "198.51.100.9", "method": "POST", "endpoint": "/apply", "status": 200, "inputs": {"message": "<script>alert('pwned')</script>"}},
            '{"timestamp": "2026-11-22T10:02:00Z", "ip": "198.51.100.9", "method": "POST", "endpoint": "/apply", "status": 200, "inputs": {"message": "<script>alert(\'pwned\')</script>"}}'
        ),
        # Unauthorized Probing on /.env
        (
            {"timestamp": "2026-11-22T10:03:00Z", "ip": "192.0.2.14", "method": "GET", "endpoint": "/.env", "status": 404, "inputs": {}},
            '{"timestamp": "2026-11-22T10:03:00Z", "ip": "192.0.2.14", "method": "GET", "endpoint": "/.env", "status": 404, "inputs": {}}'
        ),
        # Unauthorized Probing on /admin without login (403)
        (
            {"timestamp": "2026-11-22T10:04:00Z", "ip": "192.0.2.14", "method": "GET", "endpoint": "/admin", "status": 403, "inputs": {}},
            '{"timestamp": "2026-11-22T10:04:00Z", "ip": "192.0.2.14", "method": "GET", "endpoint": "/admin", "status": 403, "inputs": {}}'
        ),
        # 3 Failed logins from same IP (Brute Force)
        (
            {"timestamp": "2026-11-22T10:05:00Z", "ip": "198.51.100.42", "method": "POST", "endpoint": "/login", "status": 401, "inputs": {"username": "admin", "login_result": "FAILED"}},
            '{"timestamp": "2026-11-22T10:05:00Z", "ip": "198.51.100.42", "method": "POST", "endpoint": "/login", "status": 401, "inputs": {"username": "admin", "login_result": "FAILED"}}'
        ),
        (
            {"timestamp": "2026-11-22T10:05:05Z", "ip": "198.51.100.42", "method": "POST", "endpoint": "/login", "status": 401, "inputs": {"username": "admin", "login_result": "FAILED"}},
            '{"timestamp": "2026-11-22T10:05:05Z", "ip": "198.51.100.42", "method": "POST", "endpoint": "/login", "status": 401, "inputs": {"username": "admin", "login_result": "FAILED"}}'
        ),
        (
            {"timestamp": "2026-11-22T10:05:10Z", "ip": "198.51.100.42", "method": "POST", "endpoint": "/login", "status": 401, "inputs": {"username": "admin", "login_result": "FAILED"}},
            '{"timestamp": "2026-11-22T10:05:10Z", "ip": "198.51.100.42", "method": "POST", "endpoint": "/login", "status": 401, "inputs": {"username": "admin", "login_result": "FAILED"}}'
        )
    ]

    results = analyze_logs(test_logs)
    types_found = {r["type"] for r in results}
    mitre_ids = {r["mitre_id"] for r in results}

    assert "SQL Injection (SQLi)" in types_found, "Failed to detect SQL Injection"
    assert "Cross-Site Scripting (XSS)" in types_found, "Failed to detect Cross-Site Scripting"
    assert "Unauthorized Probing / Recon" in types_found, "Failed to detect Unauthorized Probing"
    assert "Brute Force Attack" in types_found, "Failed to detect Brute Force Attack"
    assert "T1110" in mitre_ids, "Missing MITRE T1110 mapping"
    assert "T1190" in mitre_ids, "Missing MITRE T1190 mapping"
    assert "T1595" in mitre_ids, "Missing MITRE T1595 mapping"

    print("[+] All log_analyzer unit tests PASSED successfully!")
    print(f"[+] Total flagged incidents from test suite: {len(results)}")
    for r in results:
        print(f"    - [{r['mitre_id']}] {r['type']} from {r['ip']} ({r['details']})")


if __name__ == "__main__":
    run_unit_tests()
