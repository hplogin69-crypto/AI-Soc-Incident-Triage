"""
JECRC SOC Console - SOAR Blocklist Backend (blocklist.py)
Atomic file-backed IP quarantine store with IP validation, loopback self-lockout
protection, defensive JSON loading, and a management CLI.
Student Demonstration Project & Academic Lab - JECRC University.
"""

import argparse
import ipaddress
import json
import os
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

BLOCKED_IPS_FILE = Path(__file__).resolve().parent / "logs" / "blocked_ips.json"
PROTECTED_IPS = {"127.0.0.1", "localhost", "::1", "0.0.0.0"}


def _normalize_ip_for_lookup(ip: str) -> str:
    """Normalizes a candidate IP string when valid, otherwise returns stripped text."""
    cleaned = (ip or "").strip()
    if not cleaned:
        return ""
    try:
        return str(ipaddress.ip_address(cleaned))
    except ValueError:
        return cleaned


def validate_target_ip(ip: str) -> Tuple[bool, str, str]:
    """
    Validates an IP address for blocklist operations.
    Refuses empty values, invalid IP syntax, and localhost/loopback/unspecified addresses.
    Returns (is_valid, normalized_ip, error_message).
    """
    clean_ip = (ip or "").strip()
    if not clean_ip:
        return False, "", "IP address cannot be empty."

    if clean_ip.lower() in PROTECTED_IPS:
        return (
            False,
            "",
            f"Action Refused: Cannot block {clean_ip} - Self-lockout protection active.",
        )

    try:
        parsed = ipaddress.ip_address(clean_ip)
    except ValueError:
        return False, "", f"Invalid IP address: '{clean_ip}'."

    if parsed.is_loopback or parsed.is_unspecified:
        return (
            False,
            "",
            f"Action Refused: Cannot block {clean_ip} - Self-lockout protection active.",
        )

    return True, str(parsed), ""


def load_blocked(file_path: Optional[Path] = None) -> List[Dict[str, Any]]:
    """
    Defensively reads quarantined IP records from logs/blocked_ips.json.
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
            return [item for item in data if isinstance(item, dict)]
        return []
    except (json.JSONDecodeError, OSError):
        return []


def save_blocked(records: List[Dict[str, Any]], file_path: Optional[Path] = None) -> bool:
    """
    Atomically writes quarantined IP records to logs/blocked_ips.json.
    Writes to a unique temporary file in the same directory, fsyncs, and swaps via os.replace.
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


def get_block_info(
    ip: str, file_path: Optional[Path] = None
) -> Tuple[bool, Optional[Dict[str, Any]]]:
    """Checks whether the specified IP is currently quarantined and returns its record."""
    lookup_ip = _normalize_ip_for_lookup(ip)
    if not lookup_ip:
        return False, None

    records = load_blocked(file_path)
    for record in records:
        rec_ip = _normalize_ip_for_lookup(str(record.get("ip", "")))
        if rec_ip == lookup_ip:
            return True, record
    return False, None


def is_blocked(ip: str, file_path: Optional[Path] = None) -> bool:
    """Returns True if the specified IP is currently in the blocklist, else False."""
    blocked, _ = get_block_info(ip, file_path=file_path)
    return blocked


def block_ip(
    ip: str,
    reason: str = "Malicious activity flagged by JECRC SOC",
    blocked_by: str = "JECRC SOC Analyst",
    file_path: Optional[Path] = None,
) -> Tuple[bool, str]:
    """
    Quarantines a valid non-loopback IP address using atomic storage.
    Refuses 127.0.0.1, localhost, ::1, 0.0.0.0, other loopback IPs, and invalid IPs.
    """
    valid, normalized_ip, error_msg = validate_target_ip(ip)
    if not valid:
        return False, error_msg

    records = load_blocked(file_path)
    for rec in records:
        if _normalize_ip_for_lookup(str(rec.get("ip", ""))) == normalized_ip:
            return False, f"IP {normalized_ip} is already quarantined in active blocklist."

    new_record = {
        "ip": normalized_ip,
        "reason": (reason or "").strip() or "Security policy violation",
        "blocked_at": datetime.now(timezone.utc).isoformat(),
        "blocked_by": (blocked_by or "").strip() or "JECRC SOC Console",
    }
    records.append(new_record)
    if save_blocked(records, file_path=file_path):
        return True, f"IP {normalized_ip} successfully quarantined by JECRC SOC."
    return False, "Failed to write blocklist atomically."


def unblock_ip(ip: str, file_path: Optional[Path] = None) -> Tuple[bool, str]:
    """Removes an IP address from the quarantine blocklist atomically."""
    clean_ip = (ip or "").strip()
    if not clean_ip:
        return False, "IP address cannot be empty."

    try:
        normalized_ip = str(ipaddress.ip_address(clean_ip))
    except ValueError:
        return False, f"Invalid IP address: '{clean_ip}'."

    records = load_blocked(file_path)
    filtered = [
        rec for rec in records if _normalize_ip_for_lookup(str(rec.get("ip", ""))) != normalized_ip
    ]

    if len(filtered) == len(records):
        return False, f"IP {normalized_ip} was not found in the active blocklist."

    if save_blocked(filtered, file_path=file_path):
        return True, f"IP {normalized_ip} successfully unblocked."
    return False, "Failed to update blocklist atomically."


def _build_cli_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="JECRC SOC Console - Blocklist Management CLI"
    )
    parser.add_argument(
        "--file",
        type=Path,
        default=None,
        help="Optional custom path to blocked_ips.json (defaults to logs/blocked_ips.json).",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    p_block = subparsers.add_parser("block", help="Quarantine an IP address")
    p_block.add_argument("ip", help="Target IPv4/IPv6 address to block")
    p_block.add_argument(
        "--reason",
        default="Manual quarantine via JECRC SOC CLI",
        help="Reason for blocking the IP",
    )
    p_block.add_argument(
        "--blocked-by",
        default="JECRC SOC CLI",
        help="Operator or module initiating the block",
    )

    p_unblock = subparsers.add_parser("unblock", help="Remove an IP address from quarantine")
    p_unblock.add_argument("ip", help="Target IPv4/IPv6 address to unblock")

    subparsers.add_parser("list", help="List all currently quarantined IP addresses")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = _build_cli_parser()
    args = parser.parse_args(argv)
    target_file: Optional[Path] = args.file

    if args.command == "block":
        ok, msg = block_ip(
            args.ip,
            reason=args.reason,
            blocked_by=args.blocked_by,
            file_path=target_file,
        )
        print(msg)
        return 0 if ok else 1

    if args.command == "unblock":
        ok, msg = unblock_ip(args.ip, file_path=target_file)
        print(msg)
        return 0 if ok else 1

    if args.command == "list":
        records = load_blocked(file_path=target_file)
        if not records:
            print("No IPs are currently quarantined.")
            return 0
        print(f"Quarantined IPs ({len(records)}):")
        for rec in records:
            print(
                f"- {rec.get('ip', 'unknown')} | reason={rec.get('reason', '')} | "
                f"blocked_at={rec.get('blocked_at', '')} | blocked_by={rec.get('blocked_by', '')}"
            )
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
