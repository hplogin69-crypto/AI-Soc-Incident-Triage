"""
JECRC SOC Console - SOAR Active Response Utilities (soar_utils.py)
Thread-safe, process-safe atomic file handling for logs/blocked_ips.json.
Student Demonstration Project & Academic Lab - JECRC University.
"""

import os
import json
import uuid
from pathlib import Path
from datetime import datetime, timezone
from typing import List, Dict, Any, Tuple, Optional

BLOCKED_IPS_FILE = Path(__file__).resolve().parent / "logs" / "blocked_ips.json"
PROTECTED_IPS = {"127.0.0.1", "localhost", "::1", "0.0.0.0"}


def read_blocked_ips(file_path: Optional[Path] = None) -> List[Dict[str, Any]]:
    """
    Defensively reads quarantined IP records from blocked_ips.json.
    Returns an empty list if the file is missing, empty, or corrupted.
    """
    target = file_path or BLOCKED_IPS_FILE
    if not target.exists():
        return []

    try:
        content = target.read_text(encoding="utf-8").strip()
        if not content:
            return []
        data = json.loads(content)
        if isinstance(data, list):
            return data
        return []
    except (json.JSONDecodeError, OSError):
        return []


def write_blocked_ips(records: List[Dict[str, Any]], file_path: Optional[Path] = None) -> bool:
    """
    Atomically writes quarantined IP records to blocked_ips.json.
    Writes to a process-unique temporary file first, then uses os.replace for atomic swap.
    """
    target = file_path or BLOCKED_IPS_FILE
    target.parent.mkdir(parents=True, exist_ok=True)

    temp_file = target.parent / f"{target.name}.tmp.{uuid.uuid4().hex}"
    try:
        with open(temp_file, "w", encoding="utf-8") as f:
            json.dump(records, f, indent=2)
            f.flush()
            os.fsync(f.fileno())

        os.replace(temp_file, target)
        return True
    except Exception:
        if temp_file.exists():
            try:
                temp_file.unlink()
            except OSError:
                pass
        return False


def is_ip_blocked(ip: str, file_path: Optional[Path] = None) -> Tuple[bool, Optional[Dict[str, Any]]]:
    """Checks whether the specified IP is currently quarantined."""
    clean_ip = ip.strip()
    records = read_blocked_ips(file_path)
    for record in records:
        if record.get("ip", "").strip() == clean_ip:
            return True, record
    return False, None


def block_ip(
    ip: str,
    reason: str = "Malicious activity flagged by JECRC SOC",
    blocked_by: str = "JECRC SOC Analyst",
    file_path: Optional[Path] = None
) -> Tuple[bool, str]:
    """
    Quarantines an IP address with self-lockout guardrails.
    Refuses to block 127.0.0.1, localhost, or ::1.
    """
    clean_ip = ip.strip()
    if not clean_ip:
        return False, "IP address cannot be empty."

    # Prevent Console Self-Lockout
    if clean_ip.lower() in PROTECTED_IPS:
        return False, f"Action Refused: Cannot block {clean_ip} - Self-lockout protection active."

    records = read_blocked_ips(file_path)
    for rec in records:
        if rec.get("ip", "").strip() == clean_ip:
            return False, f"IP {clean_ip} is already quarantined in active blocklist."

    new_record = {
        "ip": clean_ip,
        "reason": reason.strip() or "Security policy violation",
        "blocked_at": datetime.now(timezone.utc).isoformat(),
        "blocked_by": blocked_by.strip() or "JECRC SOC Console"
    }
    records.append(new_record)
    success = write_blocked_ips(records, file_path)
    if success:
        return True, f"IP {clean_ip} successfully quarantined by JECRC SOC."
    return False, "Failed to write blocklist atomically."


def unblock_ip(ip: str, file_path: Optional[Path] = None) -> Tuple[bool, str]:
    """Removes an IP address from the quarantine blocklist."""
    clean_ip = ip.strip()
    records = read_blocked_ips(file_path)
    initial_len = len(records)
    filtered = [rec for rec in records if rec.get("ip", "").strip() != clean_ip]

    if len(filtered) == initial_len:
        return False, f"IP {clean_ip} was not found in the active blocklist."

    success = write_blocked_ips(filtered, file_path)
    if success:
        return True, f"IP {clean_ip} successfully unblocked."
    return False, "Failed to update blocklist atomically."
