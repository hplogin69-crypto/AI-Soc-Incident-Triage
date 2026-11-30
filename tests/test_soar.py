"""
Unit tests for soar_utils.py (tests/test_soar.py)
Verifies thread-safe atomic blocklist storage, self-lockout prevention, and defensive reading.
Student Demonstration Project & Academic Lab - JECRC University.
"""

import json
from pathlib import Path
import pytest
from soar_utils import (
    read_blocked_ips,
    write_blocked_ips,
    block_ip,
    unblock_ip,
    is_ip_blocked
)


def test_read_blocked_ips_missing_and_corrupt(tmp_path):
    """Verify that read_blocked_ips handles non-existent, empty, and corrupted files defensively."""
    # 1. Non-existent file
    missing_file = tmp_path / "non_existent.json"
    assert read_blocked_ips(missing_file) == []

    # 2. Empty file
    empty_file = tmp_path / "empty.json"
    empty_file.write_text("", encoding="utf-8")
    assert read_blocked_ips(empty_file) == []

    # 3. Malformed / Corrupted JSON
    corrupt_file = tmp_path / "corrupt.json"
    corrupt_file.write_text("{malformed_json: true, broken...", encoding="utf-8")
    assert read_blocked_ips(corrupt_file) == []

    # 4. Valid JSON that is not a list
    obj_file = tmp_path / "obj.json"
    obj_file.write_text('{"key": "value"}', encoding="utf-8")
    assert read_blocked_ips(obj_file) == []


def test_atomic_write_and_read(tmp_path):
    """Verify that write_blocked_ips atomically writes and read_blocked_ips reads records accurately."""
    test_file = tmp_path / "blocked_ips.json"
    records = [
        {
            "ip": "198.51.100.199",
            "reason": "Unauthorized directory scan",
            "blocked_at": "2026-12-01T00:00:00Z",
            "blocked_by": "JECRC SOC Analyst"
        }
    ]

    success = write_blocked_ips(records, test_file)
    assert success is True
    assert test_file.exists()

    loaded = read_blocked_ips(test_file)
    assert len(loaded) == 1
    assert loaded[0]["ip"] == "198.51.100.199"
    assert loaded[0]["reason"] == "Unauthorized directory scan"


def test_protect_localhost_from_block(tmp_path):
    """Verify that 127.0.0.1, localhost, and ::1 cannot be blocked under any circumstances."""
    test_file = tmp_path / "blocked_ips.json"

    # Attempt to block 127.0.0.1
    ok, msg = block_ip("127.0.0.1", reason="Testing lockout", file_path=test_file)
    assert ok is False
    assert "Cannot block 127.0.0.1" in msg
    assert "Self-lockout protection active" in msg

    # Attempt to block localhost
    ok_local, msg_local = block_ip("localhost", reason="Testing lockout", file_path=test_file)
    assert ok_local is False
    assert "Self-lockout protection active" in msg_local

    # Attempt to block ::1
    ok_ipv6, msg_ipv6 = block_ip("::1", reason="Testing lockout", file_path=test_file)
    assert ok_ipv6 is False
    assert "Self-lockout protection active" in msg_ipv6

    # Verify blocklist remains empty
    assert len(read_blocked_ips(test_file)) == 0


def test_block_and_unblock_cycle(tmp_path):
    """Verify complete quarantine and release lifecycle for an attacker IP."""
    test_file = tmp_path / "blocked_ips.json"
    target_ip = "203.0.113.88"

    # Initially not blocked
    blocked, info = is_ip_blocked(target_ip, file_path=test_file)
    assert blocked is False
    assert info is None

    # Block attacker IP
    ok, msg = block_ip(target_ip, reason="Repeated SQL Injection attempts", blocked_by="Test Analyst", file_path=test_file)
    assert ok is True
    assert "successfully quarantined" in msg

    # Verify blocked
    blocked, info = is_ip_blocked(target_ip, file_path=test_file)
    assert blocked is True
    assert info["reason"] == "Repeated SQL Injection attempts"
    assert info["blocked_by"] == "Test Analyst"

    # Cannot block duplicate
    ok_dup, msg_dup = block_ip(target_ip, file_path=test_file)
    assert ok_dup is False
    assert "already quarantined" in msg_dup

    # Unblock attacker IP
    ok_unblock, msg_unblock = unblock_ip(target_ip, file_path=test_file)
    assert ok_unblock is True
    assert "successfully unblocked" in msg_unblock

    # Verify no longer blocked
    blocked_after, _ = is_ip_blocked(target_ip, file_path=test_file)
    assert blocked_after is False

    # Unblock non-existent IP
    ok_non_exist, _ = unblock_ip("192.0.2.1", file_path=test_file)
    assert ok_non_exist is False
