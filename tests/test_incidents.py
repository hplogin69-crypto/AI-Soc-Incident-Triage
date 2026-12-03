"""
Unit tests for pure incident correlation and case management store (tests/test_incidents.py).
"""

import concurrent.futures
import json
import re
from pathlib import Path

import incidents
import playbooks_catalog


def _ev(ts, ip="203.0.113.88", ev_type="SQL Injection (SQLi)", sev="High", mitre="T1190", ep="/courses"):
    return {
        "timestamp": ts,
        "ip": ip,
        "type": ev_type,
        "severity": sev,
        "mitre_id": mitre,
        "method": "GET",
        "endpoint": ep,
        "status": 200,
        "details": f"{ev_type} evidence on {ep}",
    }


def test_ten_minute_window_splitting_and_stable_ids():
    # Boundary: 10m00s since last event stays in same incident; 10m01s starts a new incident
    ev1 = _ev("2026-12-03T10:00:00+00:00", ev_type="Unauthorized Probing / Recon", sev="Medium", mitre="T1595", ep="/.env")
    ev2 = _ev("2026-12-03T10:10:00+00:00", ev_type="SQL Injection (SQLi)", sev="High", mitre="T1190")
    ev3 = _ev("2026-12-03T10:20:01+00:00", ev_type="Brute Force Attack", sev="High", mitre="T1110", ep="/login")

    res_initial = incidents.correlate_incidents([ev1, ev2])
    assert len(res_initial) == 1
    first_id = res_initial[0]["id"]
    assert re.match(r"^INC-20261203-[0-9a-f]{4}$", first_id)

    # Appending another event (> 10 min gap) + another IP keeps first_id unchanged
    ev_other_ip = _ev("2026-12-03T10:05:00+00:00", ip="198.51.100.42")
    res_later = incidents.correlate_incidents([ev1, ev2, ev3, ev_other_ip])
    assert len(res_later) == 3

    first_cluster = [inc for inc in res_later if inc["first_seen"] == "2026-12-03T10:00:00+00:00" and inc["ip"] == "203.0.113.88"][0]
    assert first_cluster["id"] == first_id
    assert first_cluster["event_count"] == 2


def test_stage_order_severity_escalation_blocked_info_and_local_traffic():
    # 1. Blocked-only activity resolves to Info
    blocked_only = incidents.correlate_incidents([
        _ev("2026-12-03T10:00:00Z", ip="192.0.2.77", ev_type="Blocked Attempt (SOAR Enforced)", sev="Info", mitre="T1190 / Mitigated")
    ])
    assert blocked_only[0]["severity"] == "Info"
    assert blocked_only[0]["stage_chain"] == ["Blocked Attempt"]

    # 2. Recon only -> Medium
    recon_only = incidents.correlate_incidents([
        _ev("2026-12-03T10:00:00Z", ip="198.51.100.10", ev_type="Unauthorized Probing / Recon", sev="Medium", mitre="T1595")
    ])
    assert recon_only[0]["severity"] == "Medium"
    assert recon_only[0]["stage_chain"] == ["Recon"]

    # 3. Recon + Brute Force -> High, ordered Recon -> Brute Force
    bf_recon = incidents.correlate_incidents([
        _ev("2026-12-03T10:01:00Z", ip="198.51.100.11", ev_type="Brute Force Attack", sev="High", mitre="T1110"),
        _ev("2026-12-03T10:00:00Z", ip="198.51.100.11", ev_type="Unauthorized Probing / Recon", sev="Medium", mitre="T1595"),
    ])
    assert bf_recon[0]["stage_chain"] == ["Recon", "Brute Force"]
    assert bf_recon[0]["severity"] == "High"

    # 4. Brute Force + Injection/XSS -> escalates to Critical, ordered canonically
    multi_critical = incidents.correlate_incidents([
        _ev("2026-12-03T10:02:00Z", ip="198.51.100.12", ev_type="SQL Injection (SQLi)", sev="High", mitre="T1190"),
        _ev("2026-12-03T10:00:00Z", ip="198.51.100.12", ev_type="Brute Force Attack", sev="High", mitre="T1110"),
        _ev("2026-12-03T10:01:00Z", ip="198.51.100.12", ev_type="Unauthorized Probing / Recon", sev="Medium", mitre="T1595"),
    ])
    assert multi_critical[0]["stage_chain"] == ["Recon", "Brute Force", "Injection/XSS"]
    assert multi_critical[0]["severity"] == "Critical"

    # 5. 127.0.0.1 tagged as "Local test traffic"
    local_inc = incidents.correlate_incidents([
        _ev("2026-12-03T10:00:00Z", ip="127.0.0.1", ev_type="Unauthorized Probing / Recon", sev="Medium", mitre="T1595")
    ])
    assert local_inc[0]["local_test_traffic"] is True
    assert local_inc[0]["traffic_label"] == "Local test traffic"


def test_atomic_case_persistence_validation_and_prune(tmp_path):
    case_file = tmp_path / "incidents.json"
    # Defensive load when missing or corrupt
    assert incidents.load_incident_cases(case_file) == {}
    case_file.write_text("{corrupt", encoding="utf-8")
    assert incidents.load_incident_cases(case_file) == {}

    valid_ids = ["INC-20261203-aaaa", "INC-20261203-bbbb"]

    # Unknown ID rejected (404)
    ok, _, _, code = incidents.update_incident_case("INC-UNKNOWN", "Investigating", "note", valid_ids, file_path=case_file)
    assert ok is False and code == 404

    # Invalid status rejected (400)
    ok, _, msg, code = incidents.update_incident_case("INC-20261203-aaaa", "BogusStatus", "note", valid_ids, file_path=case_file)
    assert ok is False and code == 400 and "Invalid status" in msg

    # Notes > 1000 chars rejected (400)
    ok, _, msg, code = incidents.update_incident_case("INC-20261203-aaaa", "Investigating", "x" * 1001, valid_ids, file_path=case_file)
    assert ok is False and code == 400 and "1000" in msg

    # Valid save persisted atomically
    ok, rec, _, code = incidents.update_incident_case(
        "INC-20261203-aaaa",
        "Contained",
        "Quarantined <script>alert(1)</script> IP cleanly.",
        valid_ids,
        file_path=case_file,
    )
    assert ok is True and code == 200
    assert rec["status"] == "Contained"

    ok2, _, _, code2 = incidents.update_incident_case("INC-20261203-bbbb", "Investigating", "checking", valid_ids, file_path=case_file)
    assert ok2 is True and code2 == 200

    loaded = json.loads(case_file.read_text(encoding="utf-8"))
    assert set(loaded.keys()) == set(valid_ids)

    # Prune removes cases whose events no longer exist
    removed = incidents.prune_incident_cases(["INC-20261203-aaaa"], file_path=case_file)
    assert removed == 1
    assert set(incidents.load_incident_cases(case_file).keys()) == {"INC-20261203-aaaa"}


def test_playbook_progress_validation_stale_step_and_concurrency(tmp_path):
    case_file = tmp_path / "incidents.json"
    inc_id = "INC-20261203-aaaa"
    valid_ids = {inc_id}

    # Unknown incident -> 404
    ok, _, _, code = incidents.update_incident_playbook(
        "INC-99999999-ffff", "sqli", ["sqli-det-1"], valid_ids, file_path=case_file
    )
    assert ok is False and code == 404

    # Unknown playbook or invalid step ID -> 400
    ok, _, _, code = incidents.update_incident_playbook(
        inc_id, "does-not-exist", [], valid_ids, file_path=case_file
    )
    assert ok is False and code == 400

    ok, _, msg, code = incidents.update_incident_playbook(
        inc_id, "sqli", ["sqli-det-1", "bogus-step-id"], valid_ids, file_path=case_file
    )
    assert ok is False and code == 400 and "bogus-step-id" in msg

    # Idempotent full-list replacement per incident + playbook
    ok, rec, _, code = incidents.update_incident_playbook(
        inc_id, "sqli", ["sqli-con-1", "sqli-det-1", "sqli-det-1"], valid_ids, file_path=case_file
    )
    assert ok is True and code == 200
    assert rec["playbook_progress"]["sqli"] == ["sqli-det-1", "sqli-con-1"]

    ok, rec, _, code = incidents.update_incident_playbook(
        inc_id, "sqli", ["sqli-det-2"], valid_ids, file_path=case_file
    )
    assert ok is True and code == 200
    assert rec["playbook_progress"]["sqli"] == ["sqli-det-2"]

    # Stale step IDs in logs/incidents.json are silently ignored when reading/correlating
    raw_disk = json.loads(case_file.read_text(encoding="utf-8"))
    raw_disk[inc_id]["playbook_progress"]["sqli"].append("retired-old-step-99")
    raw_disk[inc_id]["playbook_progress"]["removed-playbook"] = ["x-1"]
    case_file.write_text(json.dumps(raw_disk), encoding="utf-8")

    sanitized = playbooks_catalog.sanitize_playbook_progress(
        incidents.load_incident_cases(case_file)[inc_id]["playbook_progress"]
    )
    assert sanitized == {"sqli": ["sqli-det-2"]}

    correlated = incidents.correlate_incidents(
        [_ev("2026-12-03T10:00:00+00:00")],
        saved_cases={inc_id: raw_disk[inc_id]},
    )
    # Match using explicit saved_cases keyed by generated id
    gen_id = correlated[0]["id"]
    correlated_with_stale = incidents.correlate_incidents(
        [_ev("2026-12-03T10:00:00+00:00")],
        saved_cases={gen_id: raw_disk[inc_id]},
    )
    assert correlated_with_stale[0]["playbook_progress"] == {"sqli": ["sqli-det-2"]}
    assert correlated_with_stale[0]["recommended_playbook_id"] == "sqli"

    # Rapid concurrent case status/notes PATCH + playbook PATCH must not lose either update
    def write_case_notes(idx):
        return incidents.update_incident_case(
            inc_id, "Investigating", f"Concurrent note {idx}", valid_ids, file_path=case_file
        )

    def write_playbook_steps(step_subset):
        return incidents.update_incident_playbook(
            inc_id, "bruteforce", step_subset, valid_ids, file_path=case_file
        )

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        futs = []
        for i in range(12):
            futs.append(pool.submit(write_case_notes, i))
            futs.append(pool.submit(write_playbook_steps, ["bf-det-1", "bf-con-1"]))
        for fut in futs:
            f_ok, _, _, f_code = fut.result()
            assert f_ok is True and f_code == 200

    final_saved = incidents.load_incident_cases(case_file)[inc_id]
    assert final_saved["status"] == "Investigating"
    assert final_saved["notes"].startswith("Concurrent note ")
    assert final_saved["playbook_progress"]["bruteforce"] == ["bf-det-1", "bf-con-1"]
    assert final_saved["playbook_progress"]["sqli"] == ["sqli-det-2"]

    # Clearing cases removes playbook progress too
    removed = incidents.prune_incident_cases([], file_path=case_file)
    assert removed == 1
    assert incidents.load_incident_cases(case_file) == {}
