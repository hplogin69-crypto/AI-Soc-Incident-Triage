"""
JECRC SOC Console - Incident Correlation & Case Management (incidents.py)
Pure correlation over full flagged telemetry plus atomic file-backed case state.

Rules:
- Groups events per attacker IP; starts a new incident when > 10 minutes pass since that IP's previous event.
- Stable ID derived deterministically from attacker IP and first event timestamp (e.g. INC-20261203-1a2b).
- Offensive stage order: Recon -> Brute Force -> Injection/XSS -> Account Compromise.
- Severity escalates along multi-stage chains; blocked-only activity is Info.
- Loopback (127.0.0.1 / ::1) incidents are tagged as "Local test traffic".
"""

import hashlib
import ipaddress
import json
import os
import threading
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from log_analyzer import parse_iso_timestamp
from playbooks_catalog import (
    PLAYBOOKS_BY_ID,
    get_valid_step_ids,
    recommend_playbook_id,
    sanitize_playbook_progress,
)

# Single lock serializing all reads and writes of logs/incidents.json
_INCIDENTS_LOCK = threading.Lock()

INCIDENTS_FILE = Path(__file__).resolve().parent / "logs" / "incidents.json"
INCIDENT_WINDOW_MINUTES = 10
VALID_STATUSES = ("New", "Investigating", "Contained", "Closed")
MAX_NOTES_LENGTH = 1000

STAGE_ORDER = {
    "Recon": 1,
    "Brute Force": 2,
    "Injection/XSS": 3,
    "Account Compromise": 4,
}

EVENT_TYPE_TO_STAGE = {
    "Unauthorized Probing / Recon": "Recon",
    "Brute Force Attack": "Brute Force",
    "SQL Injection (SQLi)": "Injection/XSS",
    "Cross-Site Scripting (XSS)": "Injection/XSS",
    "Possible Account Compromise": "Account Compromise",
    "Blocked Attempt (SOAR Enforced)": "Blocked Attempt",
}

SEVERITY_RANK = {
    "Info": 1,
    "Low": 1,
    "Medium": 2,
    "High": 3,
    "Critical": 4,
}

RANK_TO_SEVERITY = {
    1: "Info",
    2: "Medium",
    3: "High",
    4: "Critical",
}


def is_local_test_ip(ip: str) -> bool:
    """Returns True when IP represents localhost/loopback lab test traffic."""
    clean = str(ip or "").strip().lower()
    if clean in ("127.0.0.1", "localhost", "::1"):
        return True
    try:
        return ipaddress.ip_address(clean).is_loopback
    except ValueError:
        return False


def make_incident_id(ip: str, first_timestamp: str) -> str:
    """
    Derives a stable incident identifier from attacker IP and first event timestamp,
    formatted as INC-YYYYMMDD-xxxx (never a shifting sequential counter).
    """
    clean_ip = str(ip or "unknown").strip()
    clean_ts = str(first_timestamp or "").strip()
    dt = parse_iso_timestamp(clean_ts)
    if dt is not None:
        date_part = dt.astimezone(timezone.utc).strftime("%Y%m%d")
    else:
        date_part = "00000000"
    digest = hashlib.sha256(f"{clean_ip}|{clean_ts}".encode("utf-8")).hexdigest()[:4]
    return f"INC-{date_part}-{digest}"


def compute_stage_chain_and_severity(cluster_events: List[Dict[str, Any]]) -> Tuple[List[str], str]:
    """
    Computes the ordered attack stage chain and escalated severity for an incident cluster.
    - Blocked-only activity resolves strictly to Info.
    - Offensive stage chain is ordered: Recon -> Brute Force -> Injection/XSS -> Account Compromise.
    - Escalates severity across multi-stage progression.
    """
    offensive_stages: Set[str] = set()
    has_blocked = False
    base_max_rank = 1

    for ev in cluster_events:
        ev_type = str(ev.get("type", "")).strip()
        stage = EVENT_TYPE_TO_STAGE.get(ev_type)
        if ev_type == "Blocked Attempt (SOAR Enforced)" or stage == "Blocked Attempt":
            has_blocked = True
            continue
        if stage in STAGE_ORDER:
            offensive_stages.add(stage)
        ev_sev = str(ev.get("severity", "Medium")).strip().capitalize()
        base_max_rank = max(base_max_rank, SEVERITY_RANK.get(ev_sev, 2))

    if not offensive_stages:
        chain = ["Blocked Attempt"] if has_blocked else []
        return chain, "Info"

    ordered_chain = sorted(offensive_stages, key=lambda s: STAGE_ORDER[s])

    final_rank = base_max_rank
    if "Account Compromise" in offensive_stages or len(offensive_stages) >= 3:
        final_rank = 4
    elif "Brute Force" in offensive_stages and "Injection/XSS" in offensive_stages:
        final_rank = 4
    elif len(offensive_stages) >= 2:
        final_rank = max(final_rank, 3)

    return ordered_chain, RANK_TO_SEVERITY.get(final_rank, "Medium")


def correlate_incidents(
    flagged_events: List[Dict[str, Any]],
    blocked_records: Optional[List[Dict[str, Any]]] = None,
    saved_cases: Optional[Dict[str, Dict[str, Any]]] = None,
    window_minutes: int = INCIDENT_WINDOW_MINUTES,
) -> List[Dict[str, Any]]:
    """
    Pure incident correlation over the full flagged event list.
    Groups per attacker IP into windows separated by > window_minutes (default 10 min).
    """
    if not flagged_events:
        return []

    blocked_ips: Set[str] = set()
    for rec in blocked_records or []:
        ip_val = str(rec.get("ip", "")).strip()
        if ip_val:
            blocked_ips.add(ip_val)

    cases_map = saved_cases or {}
    events_by_ip: Dict[str, List[Tuple[Optional[datetime], int, Dict[str, Any]]]] = {}

    for idx, ev in enumerate(flagged_events):
        ip = str(ev.get("ip", "unknown")).strip() or "unknown"
        ts = str(ev.get("timestamp", "")).strip()
        dt = parse_iso_timestamp(ts)
        events_by_ip.setdefault(ip, []).append((dt, idx, ev))

    window_delta = timedelta(minutes=window_minutes)
    incidents: List[Dict[str, Any]] = []

    for ip, tagged_events in events_by_ip.items():
        # Sort chronologically, breaking equal timestamps by original log order
        tagged_events.sort(
            key=lambda item: (
                item[0] if item[0] is not None else datetime.min.replace(tzinfo=timezone.utc),
                item[1],
            )
        )

        clusters: List[List[Dict[str, Any]]] = []
        current_cluster: List[Dict[str, Any]] = []
        prev_dt: Optional[datetime] = None

        for dt, _idx, ev in tagged_events:
            if not current_cluster:
                current_cluster = [ev]
                prev_dt = dt
                continue

            if dt is not None and prev_dt is not None and (dt - prev_dt) > window_delta:
                clusters.append(current_cluster)
                current_cluster = [ev]
                prev_dt = dt
            else:
                current_cluster.append(ev)
                if dt is not None:
                    prev_dt = dt

        if current_cluster:
            clusters.append(current_cluster)

        for cluster in clusters:
            first_ts = str(cluster[0].get("timestamp", "")).strip()
            last_ts = str(cluster[-1].get("timestamp", "")).strip()
            inc_id = make_incident_id(ip, first_ts)
            stage_chain, severity = compute_stage_chain_and_severity(cluster)

            mitre_ids: List[str] = []
            seen_mitre: Set[str] = set()
            endpoints: Set[str] = set()
            timeline: List[Dict[str, Any]] = []

            for ev in cluster:
                mid = str(ev.get("mitre_id", "")).strip()
                if mid and mid not in seen_mitre:
                    seen_mitre.add(mid)
                    mitre_ids.append(mid)
                ep = str(ev.get("endpoint", "")).strip()
                if ep:
                    endpoints.add(ep)
                timeline.append(
                    {
                        "timestamp": str(ev.get("timestamp", "")),
                        "type": str(ev.get("type", "Unknown")),
                        "severity": str(ev.get("severity", "Info")),
                        "mitre_id": mid,
                        "method": str(ev.get("method", "GET")),
                        "endpoint": ep,
                        "status": int(ev.get("status") or 0),
                        "details": str(ev.get("details", "")),
                    }
                )

            saved = cases_map.get(inc_id) if isinstance(cases_map.get(inc_id), dict) else {}
            raw_status = str(saved.get("status", "New")).strip()
            case_status = raw_status if raw_status in VALID_STATUSES else "New"
            raw_notes = str(saved.get("notes", ""))[:MAX_NOTES_LENGTH]
            playbook_progress = sanitize_playbook_progress(saved.get("playbook_progress"))
            recommended_pb = recommend_playbook_id(
                stage_chain, [str(ev.get("type", "")) for ev in cluster]
            )

            is_local = is_local_test_ip(ip)
            is_contained = ip in blocked_ips

            incidents.append(
                {
                    "id": inc_id,
                    "ip": ip,
                    "local_test_traffic": is_local,
                    "traffic_label": "Local test traffic" if is_local else "External / Simulated IP",
                    "severity": severity,
                    "stage_chain": stage_chain,
                    "recommended_playbook_id": recommended_pb,
                    "mitre_ids": mitre_ids,
                    "endpoints": sorted(endpoints),
                    "event_count": len(cluster),
                    "first_seen": first_ts,
                    "last_seen": last_ts,
                    "blocked": is_contained,
                    "containment_state": "Quarantined" if is_contained else ("Local / Protected" if is_local else "Uncontained"),
                    "status": case_status,
                    "notes": raw_notes,
                    "playbook_progress": playbook_progress,
                    "updated_at": saved.get("updated_at"),
                    "events": timeline,
                }
            )

    incidents.sort(key=lambda inc: (inc["last_seen"], inc["first_seen"], inc["id"]), reverse=True)
    return incidents


def validate_case_update(status_value: str, notes_value: str) -> Tuple[bool, str, str, str]:
    """Validates analyst case update inputs against fixed statuses and 1000-char note cap."""
    clean_status = str(status_value or "").strip()
    if clean_status not in VALID_STATUSES:
        return (
            False,
            "",
            "",
            f"Invalid status '{clean_status}'. Allowed: {', '.join(VALID_STATUSES)}.",
        )

    clean_notes = "" if notes_value is None else str(notes_value)
    if len(clean_notes) > MAX_NOTES_LENGTH:
        return (
            False,
            "",
            "",
            f"Analyst notes exceed maximum length of {MAX_NOTES_LENGTH} characters.",
        )

    return True, clean_status, clean_notes, ""


def _read_cases_unlocked(file_path: Optional[Path] = None) -> Dict[str, Dict[str, Any]]:
    target = file_path or INCIDENTS_FILE
    if not target.exists():
        return {}
    try:
        raw = target.read_text(encoding="utf-8").strip()
        if not raw:
            return {}
        data = json.loads(raw)
        if not isinstance(data, dict):
            return {}
        cleaned: Dict[str, Dict[str, Any]] = {}
        for k, v in data.items():
            if isinstance(k, str) and isinstance(v, dict):
                cleaned[k] = v
        return cleaned
    except (json.JSONDecodeError, OSError):
        return {}


def _write_cases_unlocked(cases: Dict[str, Dict[str, Any]], file_path: Optional[Path] = None) -> bool:
    target = file_path or INCIDENTS_FILE
    target.parent.mkdir(parents=True, exist_ok=True)
    temp_file = target.parent / f"{target.name}.tmp.{uuid.uuid4().hex}"
    try:
        with open(temp_file, "w", encoding="utf-8") as f:
            json.dump(cases, f, indent=2)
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


def load_incident_cases(file_path: Optional[Path] = None) -> Dict[str, Dict[str, Any]]:
    """Defensively reads persisted incident case state from logs/incidents.json under lock."""
    with _INCIDENTS_LOCK:
        return _read_cases_unlocked(file_path=file_path)


def save_incident_cases(cases: Dict[str, Dict[str, Any]], file_path: Optional[Path] = None) -> bool:
    """Atomically writes incident case state to logs/incidents.json via temp + fsync + os.replace under lock."""
    with _INCIDENTS_LOCK:
        return _write_cases_unlocked(cases, file_path=file_path)


def update_incident_case(
    incident_id: str,
    status_value: str,
    notes_value: str,
    valid_incident_ids: Iterable[str],
    file_path: Optional[Path] = None,
) -> Tuple[bool, Optional[Dict[str, Any]], str, int]:
    """Validates and atomically updates persisted case status and notes while preserving playbook_progress."""
    active_set = set(valid_incident_ids)
    if incident_id not in active_set:
        return False, None, f"Incident '{incident_id}' not found in current telemetry.", 404

    ok, clean_status, clean_notes, err = validate_case_update(status_value, notes_value)
    if not ok:
        return False, None, err, 400

    with _INCIDENTS_LOCK:
        cases = _read_cases_unlocked(file_path=file_path)
        existing = cases.get(incident_id) if isinstance(cases.get(incident_id), dict) else {}
        preserved_progress = sanitize_playbook_progress(existing.get("playbook_progress"))
        record = {
            "status": clean_status,
            "notes": clean_notes,
            "playbook_progress": preserved_progress,
            "updated_at": datetime.now(timezone.utc).isoformat(),
        }
        cases[incident_id] = record
        if not _write_cases_unlocked(cases, file_path=file_path):
            return False, None, "Failed to persist incident case file safely.", 500
        return True, record, "Incident case updated.", 200


def update_incident_playbook(
    incident_id: str,
    playbook_id: str,
    checked_steps: Iterable[str],
    valid_incident_ids: Iterable[str],
    file_path: Optional[Path] = None,
) -> Tuple[bool, Optional[Dict[str, Any]], str, int]:
    """
    Validates playbook ID and fixed step IDs, then atomically replaces the full
    checked_steps list for that playbook on the incident case record (idempotent).
    """
    active_set = set(valid_incident_ids)
    if incident_id not in active_set:
        return False, None, f"Incident '{incident_id}' not found in current telemetry.", 404

    clean_pb = str(playbook_id or "").strip()
    if clean_pb not in PLAYBOOKS_BY_ID:
        return False, None, f"Unknown playbook ID '{clean_pb}'.", 400

    allowed_steps = get_valid_step_ids(clean_pb)
    allowed_set = set(allowed_steps)
    requested_list = list(checked_steps) if checked_steps is not None else []
    invalid_steps = [
        str(step) for step in requested_list if not isinstance(step, str) or step not in allowed_set
    ]
    if invalid_steps:
        return (
            False,
            None,
            f"Invalid step ID(s) for playbook '{clean_pb}': {', '.join(invalid_steps)}.",
            400,
        )

    requested_set = set(requested_list)
    normalized_steps = [sid for sid in allowed_steps if sid in requested_set]

    with _INCIDENTS_LOCK:
        cases = _read_cases_unlocked(file_path=file_path)
        existing = cases.get(incident_id) if isinstance(cases.get(incident_id), dict) else {}
        raw_status = str(existing.get("status", "New")).strip()
        preserved_status = raw_status if raw_status in VALID_STATUSES else "New"
        preserved_notes = str(existing.get("notes", ""))[:MAX_NOTES_LENGTH]
        progress_map = sanitize_playbook_progress(existing.get("playbook_progress"))

        if normalized_steps:
            progress_map[clean_pb] = normalized_steps
        else:
            progress_map.pop(clean_pb, None)

        record = {
            "status": preserved_status,
            "notes": preserved_notes,
            "playbook_progress": progress_map,
            "updated_at": datetime.now(timezone.utc).isoformat(),
        }
        cases[incident_id] = record
        if not _write_cases_unlocked(cases, file_path=file_path):
            return False, None, "Failed to persist playbook progress safely.", 500
        return True, record, "Playbook progress updated.", 200


def prune_incident_cases(
    valid_incident_ids: Iterable[str], file_path: Optional[Path] = None
) -> int:
    """Removes saved cases whose events no longer exist and atomically persists under lock."""
    active_set = set(valid_incident_ids)
    with _INCIDENTS_LOCK:
        cases = _read_cases_unlocked(file_path=file_path)
        if not cases:
            return 0
        filtered = {k: v for k, v in cases.items() if k in active_set}
        removed_count = len(cases) - len(filtered)
        if removed_count > 0:
            _write_cases_unlocked(filtered, file_path=file_path)
        return removed_count
