"""
JECRC SOC Console - SOAR Active Response Utilities (soar_utils.py)
Compatibility wrapper delegating to the canonical blocklist.py module.
Student Demonstration Project & Academic Lab - JECRC University.
"""

from blocklist import (
    BLOCKED_IPS_FILE,
    PROTECTED_IPS,
    load_blocked as read_blocked_ips,
    save_blocked as write_blocked_ips,
    get_block_info as is_ip_blocked,
    block_ip,
    unblock_ip,
)

__all__ = [
    "BLOCKED_IPS_FILE",
    "PROTECTED_IPS",
    "read_blocked_ips",
    "write_blocked_ips",
    "is_ip_blocked",
    "block_ip",
    "unblock_ip",
]
