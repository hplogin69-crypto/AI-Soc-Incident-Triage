"""
Rule-Based Threat Detection Engine (log_analyzer.py)
Parses structured JSON Lines web server telemetry and identifies security incidents:
- Brute Force Attacks (MITRE ATT&CK T1110)
- SQL Injection (MITRE ATT&CK T1190)
- Cross-Site Scripting (MITRE ATT&CK T1190)
- Unauthorized Probing / Reconnaissance (MITRE ATT&CK T1595)
- Possible Account Compromise (MITRE ATT&CK T1078, T1110)

Includes unit test suite in tests/test_log_analyzer.py.
"""

import json
import re
from pathlib import Path
from datetime import datetime, timezone, timedelta
from typing import List, Dict, Any, Tuple, Optional
from collections import defaultdict


# ==============================================================================
# Detection Signatures & Thresholds
# ==============================================================================

BRUTE_FORCE_THRESHOLD = 3
COMPROMISE_WINDOW_MINUTES = 10

# Regex patterns for SQL Injection (case-insensitive)
# SQL comment pattern triggers strictly in SQL context ('--, ;--, -- followed by space or end)
# and never on HTML/XML comments (<!-- or -->)
SQLI_PATTERNS = [
    re.compile(r"('|\")\s*(OR|AND)\s+[\w\d]+[\s=<>]+[\w\d]+", re.IGNORECASE),
    re.compile(r"('|\")\s*(OR|AND)\s*('|\")?\d+('|\")?\s*=\s*('|\")?\d+", re.IGNORECASE),
    re.compile(r"UNION(\s+ALL)?\s+SELECT", re.IGNORECASE),
    re.compile(r"(?:'--|;--|(?<!<)(?<!<!)--(?:\s+|$))", re.IGNORECASE),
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
# Helpers
# ==============================================================================

def parse_iso_timestamp(ts_str: str) -> Optional[datetime]:
    """Safely parses ISO 8601 timestamp string into a timezone-aware datetime."""
    if not ts_str:
        return None
    try:
        clean = ts_str.replace("Z", "+00:00")
        dt = datetime.fromisoformat(clean)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except Exception:
        return None


def parse_log_line(raw_line: str) -> Tuple[Optional[Dict[str, Any]], str]:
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


def is_sensitive_probe(endpoint: str, status: int, is_blocked: bool = False) -> bool:
    """
    Checks if request is an unauthorized probe (403 on /admin, or 403/404 on known sensitive paths).
    Blocked requests (is_blocked=True) are excluded from probing noise.
    """
    if is_blocked:
        return False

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

    # Track failed logins per IP: list of (entry, raw_line, dt)
    failed_logins_by_ip = defaultdict(list)

    for entry, raw_line in parsed_records:
        ip = entry.get("ip", "unknown")
        timestamp = entry.get("timestamp", "")
        dt = parse_iso_timestamp(timestamp)
        method = entry.get("method", "GET")
        endpoint = entry.get("endpoint", "")
        status = entry.get("status", 200)
        inputs = entry.get("inputs", {})
        is_blocked = entry.get("blocked", False)

        # ----------------------------------------------------------------------
        # SOAR Active Response: Intercepted & Blocked Requests
        # ----------------------------------------------------------------------
        if is_blocked:
            flagged_events.append({
                "type": "Blocked Attempt (SOAR Enforced)",
                "ip": ip,
                "timestamp": timestamp,
                "method": method,
                "endpoint": endpoint,
                "status": status,
                "mitre_id": "T1190 / Mitigated",
                "severity": "Info",
                "details": f"Blocked IP attempted access to '{endpoint}' (intercepted and dropped with HTTP 403 by SOAR)",
                "raw_line": raw_line
            })
            continue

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
                        "severity": "High",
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
                        "severity": "High",
                        "details": f"Field '{field_name}' matched XSS pattern: {field_val}",
                        "raw_line": raw_line
                    })
                    xss_detected = True
                    break

        # ----------------------------------------------------------------------
        # 3. Unauthorized Probing / Reconnaissance (MITRE T1595)
        # ----------------------------------------------------------------------
        if is_sensitive_probe(endpoint, status, is_blocked=is_blocked):
            flagged_events.append({
                "type": "Unauthorized Probing / Recon",
                "ip": ip,
                "timestamp": timestamp,
                "method": method,
                "endpoint": endpoint,
                "status": status,
                "mitre_id": "T1595",
                "severity": "Medium",
                "details": f"Probed sensitive resource '{endpoint}' with HTTP {status}",
                "raw_line": raw_line
            })

        # ----------------------------------------------------------------------
        # 4. Authentication Tracking (Brute Force & Account Compromise)
        # ----------------------------------------------------------------------
        login_res = inputs.get("login_result")
        if login_res == "FAILED":
            failed_logins_by_ip[ip].append((entry, raw_line, dt))

        elif login_res == "SUCCESS":
            # Possible Account Compromise: 3+ failed logins within previous 10 minutes
            if dt:
                window_start = dt - timedelta(minutes=COMPROMISE_WINDOW_MINUTES)
                recent_failures = [
                    (e, r, f_dt) for e, r, f_dt in failed_logins_by_ip[ip]
                    if f_dt and window_start <= f_dt <= dt
                ]
            else:
                recent_failures = failed_logins_by_ip[ip]

            if len(recent_failures) >= BRUTE_FORCE_THRESHOLD:
                flagged_events.append({
                    "type": "Possible Account Compromise",
                    "ip": ip,
                    "timestamp": timestamp,
                    "method": method,
                    "endpoint": endpoint,
                    "status": status,
                    "mitre_id": "T1078, T1110",
                    "severity": "Critical",
                    "details": f"Successful authentication after {len(recent_failures)} failed attempts within 10 minutes (Credential Stuffing / Account Takeover)",
                    "raw_line": raw_line
                })

    # Evaluate Brute Force Threshold (>= BRUTE_FORCE_THRESHOLD failed logins from same IP)
    for ip, attempts in failed_logins_by_ip.items():
        if len(attempts) >= BRUTE_FORCE_THRESHOLD:
            for entry, raw_line, _ in attempts:
                flagged_events.append({
                    "type": "Brute Force Attack",
                    "ip": ip,
                    "timestamp": entry.get("timestamp", ""),
                    "method": entry.get("method", "POST"),
                    "endpoint": entry.get("endpoint", "/login"),
                    "status": entry.get("status", 401),
                    "mitre_id": "T1110",
                    "severity": "High",
                    "details": f"Repeated failed credential attempts (Total observed: {len(attempts)})",
                    "raw_line": raw_line
                })

    # Sort flagged events chronologically
    flagged_events.sort(key=lambda x: x.get("timestamp", ""))
    return flagged_events

