"""
JECRC SOC Console - Canonical Incident Response Playbook Catalog (playbooks_catalog.py)
Defines 5 immutable playbooks with fixed step IDs aligned with classic incident-handling
phases and concrete references to JECRC SOC Console workflows.
"""

from typing import Any, Dict, List, Optional, Set, Tuple

NIST_PLAYBOOK_NOTE = (
    "Phases follow the classic incident-handling lifecycle; see NIST SP 800-61 Rev. 3 (2025), "
    "which supersedes Rev. 2 and aligns incident response with CSF 2.0."
)

CLASSIC_PHASES: Tuple[str, ...] = (
    "Detection & Analysis",
    "Containment",
    "Eradication",
    "Recovery",
    "Post-Incident",
)

PLAYBOOKS: List[Dict[str, Any]] = [
    {
        "id": "bruteforce",
        "title": "Brute Force Attack (T1110)",
        "mitre_id": "T1110",
        "severity": "High",
        "summary": "Respond to high-volume credential guessing against /login.",
        "phases": [
            {
                "name": "Detection & Analysis",
                "steps": [
                    {
                        "id": "bf-det-1",
                        "label": "Open Live Threat Monitor (/live-monitor) and filter Flagged Events by Brute Force Attack (T1110).",
                    },
                    {
                        "id": "bf-det-2",
                        "label": "Inspect the correlated incident Event Timeline on Incidents (/incidents) to verify failed HTTP 401 bursts and targeted usernames.",
                    },
                    {
                        "id": "bf-det-3",
                        "label": "Check whether a later HTTP 200 login succeeded from the same IP in Live Telemetry.",
                    },
                ],
            },
            {
                "name": "Containment",
                "steps": [
                    {
                        "id": "bf-con-1",
                        "label": "Click Quarantine IP on Incidents (/incidents) or block the attacker IP on AI Incident Triage (/triage) and confirm HTTP 403 enforcement.",
                    },
                    {
                        "id": "bf-con-2",
                        "label": "Set the incident Case Status to Investigating or Contained on Incidents (/incidents) with source IP context.",
                    },
                ],
            },
            {
                "name": "Eradication",
                "steps": [
                    {
                        "id": "bf-era-1",
                        "label": "Rotate credentials for any targeted portal accounts (such as the demo admin account) if spraying occurred.",
                    },
                    {
                        "id": "bf-era-2",
                        "label": "Plan login rate-limiting and progressive lockout controls for /login in app hardening tasks.",
                    },
                ],
            },
            {
                "name": "Recovery",
                "steps": [
                    {
                        "id": "bf-rec-1",
                        "label": "Verify subsequent attempts from the quarantined IP appear with Blocked badges and Dropped counts in Live Threat Monitor (/live-monitor).",
                    },
                    {
                        "id": "bf-rec-2",
                        "label": "Confirm legitimate portal traffic on /login returns normal HTTP 200/401 responses without false blocks.",
                    },
                ],
            },
            {
                "name": "Post-Incident",
                "steps": [
                    {
                        "id": "bf-post-1",
                        "label": "Run AI Incident Triage on /triage and click Download 1-Page PDF for shift documentation.",
                    },
                    {
                        "id": "bf-post-2",
                        "label": "Save final Analyst Notes on Incidents (/incidents), mark the case Closed when resolved, and export Shift Handover notes on Playbooks (/playbooks).",
                    },
                ],
            },
        ],
    },
    {
        "id": "sqli",
        "title": "SQL Injection (T1190)",
        "mitre_id": "T1190",
        "severity": "Critical",
        "summary": "Contain and remediate SQL injection probes targeting /courses and /apply.",
        "phases": [
            {
                "name": "Detection & Analysis",
                "steps": [
                    {
                        "id": "sqli-det-1",
                        "label": "Filter Flagged Events on Live Threat Monitor (/live-monitor) by SQL Injection (SQLi) and review the Evidence column.",
                    },
                    {
                        "id": "sqli-det-2",
                        "label": "Open the correlated Event Timeline on Incidents (/incidents) to map targeted endpoints (/courses, /apply) and payload patterns.",
                    },
                ],
            },
            {
                "name": "Containment",
                "steps": [
                    {
                        "id": "sqli-con-1",
                        "label": "Click Quarantine IP on Incidents (/incidents) or Approve block after running AI Incident Triage (/triage).",
                    },
                    {
                        "id": "sqli-con-2",
                        "label": "Update the incident Case Status to Contained on Incidents (/incidents) once HTTP 403 blocking is active.",
                    },
                ],
            },
            {
                "name": "Eradication",
                "steps": [
                    {
                        "id": "sqli-era-1",
                        "label": "Audit query handling on /courses and /apply to enforce parameterized queries instead of string interpolation.",
                    },
                    {
                        "id": "sqli-era-2",
                        "label": "Verify database account least privilege and confirm no unexpected errors or table leaks occurred.",
                    },
                ],
            },
            {
                "name": "Recovery",
                "steps": [
                    {
                        "id": "sqli-rec-1",
                        "label": "Validate benign look-alike searches (such as O'Reilly on /courses) work normally after hardening.",
                    },
                    {
                        "id": "sqli-rec-2",
                        "label": "Monitor Live Telemetry on /live-monitor with Live polling enabled to confirm blocked probes drop with HTTP 403.",
                    },
                ],
            },
            {
                "name": "Post-Incident",
                "steps": [
                    {
                        "id": "sqli-post-1",
                        "label": "Run AI Incident Triage on /triage (filtered to SQL Injection) and Download 1-Page PDF.",
                    },
                    {
                        "id": "sqli-post-2",
                        "label": "Document payload signatures in Analyst Notes on Incidents (/incidents) and close the case.",
                    },
                ],
            },
        ],
    },
    {
        "id": "xss",
        "title": "Cross-Site Scripting (T1190)",
        "mitre_id": "T1190",
        "severity": "High",
        "summary": "Respond to reflected or stored script/event-handler payloads on portal forms.",
        "phases": [
            {
                "name": "Detection & Analysis",
                "steps": [
                    {
                        "id": "xss-det-1",
                        "label": "Filter Flagged Events on Live Threat Monitor (/live-monitor) for Cross-Site Scripting (XSS) payloads.",
                    },
                    {
                        "id": "xss-det-2",
                        "label": "Inspect submitted /apply fields in the Incidents (/incidents) Event Timeline and confirm payloads remain safely escaped.",
                    },
                ],
            },
            {
                "name": "Containment",
                "steps": [
                    {
                        "id": "xss-con-1",
                        "label": "Click Quarantine IP on Incidents (/incidents) or block the source IP via SOAR Active Response on /triage.",
                    },
                    {
                        "id": "xss-con-2",
                        "label": "Remove or quarantine any untrusted test submissions awaiting reviewer display.",
                    },
                ],
            },
            {
                "name": "Eradication",
                "steps": [
                    {
                        "id": "xss-era-1",
                        "label": "Verify Jinja2 HTML auto-escaping and strict Content-Security-Policy (script-src 'self') remain enforced.",
                    },
                    {
                        "id": "xss-era-2",
                        "label": "Confirm console views render attacker strings strictly via EJS <%= %> and textContent without innerHTML.",
                    },
                ],
            },
            {
                "name": "Recovery",
                "steps": [
                    {
                        "id": "xss-rec-1",
                        "label": "Re-test /apply form rendering and verify benign applicant submissions display cleanly.",
                    },
                ],
            },
            {
                "name": "Post-Incident",
                "steps": [
                    {
                        "id": "xss-post-1",
                        "label": "Run AI Incident Triage and export the PDF on /triage, then mark the incident Closed on Incidents (/incidents).",
                    },
                ],
            },
        ],
    },
    {
        "id": "recon",
        "title": "Reconnaissance / Probing (T1595)",
        "mitre_id": "T1595",
        "severity": "Medium",
        "summary": "Triage automated scanning of sensitive routes (/.env, /.git, /admin, /wp-admin).",
        "phases": [
            {
                "name": "Detection & Analysis",
                "steps": [
                    {
                        "id": "recon-det-1",
                        "label": "Inspect Unauthorized Probing / Recon alerts on Live Threat Monitor (/live-monitor) and Charts Attack Vector Distribution.",
                    },
                    {
                        "id": "recon-det-2",
                        "label": "Check Incidents (/incidents) to see whether the scanner IP carries the Local test traffic badge or external test IP.",
                    },
                ],
            },
            {
                "name": "Containment",
                "steps": [
                    {
                        "id": "recon-con-1",
                        "label": "For external scanner IPs, click Quarantine IP on Incidents (/incidents); keep 127.0.0.1 unblocked via self-lockout protection.",
                    },
                ],
            },
            {
                "name": "Eradication",
                "steps": [
                    {
                        "id": "recon-era-1",
                        "label": "Verify /.env, /.git, /config, and /admin return HTTP 404/403 without leaking secrets or stack traces.",
                    },
                ],
            },
            {
                "name": "Recovery",
                "steps": [
                    {
                        "id": "recon-rec-1",
                        "label": "Watch the incident Stage chain on Incidents (/incidents) for escalation into Brute Force or Injection/XSS.",
                    },
                ],
            },
            {
                "name": "Post-Incident",
                "steps": [
                    {
                        "id": "recon-post-1",
                        "label": "Record scanner endpoints in Analyst Notes on Incidents (/incidents) and mark Closed if scanning ceased.",
                    },
                ],
            },
        ],
    },
    {
        "id": "account-compromise",
        "title": "Possible Account Compromise (T1078 / T1110)",
        "mitre_id": "T1078 / T1110",
        "severity": "Critical",
        "summary": "Immediate response when HTTP 200 login follows 3+ failed attempts within 10 minutes.",
        "phases": [
            {
                "name": "Detection & Analysis",
                "steps": [
                    {
                        "id": "comp-det-1",
                        "label": "Review the Critical incident on Incidents (/incidents) and expand Event Timeline to verify failed logins followed by SUCCESS.",
                    },
                    {
                        "id": "comp-det-2",
                        "label": "Check Needs Attention on Home (/) and Compromise (T1078) count on Live Threat Monitor (/live-monitor).",
                    },
                ],
            },
            {
                "name": "Containment",
                "steps": [
                    {
                        "id": "comp-con-1",
                        "label": "Immediately click Quarantine IP on Incidents (/incidents) or Approve block on /triage to halt attacker session access.",
                    },
                    {
                        "id": "comp-con-2",
                        "label": "Set Case Status to Investigating on Incidents (/incidents) and lock affected portal credentials.",
                    },
                ],
            },
            {
                "name": "Eradication",
                "steps": [
                    {
                        "id": "comp-era-1",
                        "label": "Invalidate active sessions and reset passwords for all compromised portal accounts.",
                    },
                    {
                        "id": "comp-era-2",
                        "label": "Audit Live Telemetry on /live-monitor for any /admin actions executed by the attacker IP after the SUCCESS login.",
                    },
                ],
            },
            {
                "name": "Recovery",
                "steps": [
                    {
                        "id": "comp-rec-1",
                        "label": "Confirm attacker requests drop with HTTP 403 and restore account access only after password rotation.",
                    },
                ],
            },
            {
                "name": "Post-Incident",
                "steps": [
                    {
                        "id": "comp-post-1",
                        "label": "Run AI Incident Triage and export the PDF on /triage to document root cause and timeline.",
                    },
                    {
                        "id": "comp-post-2",
                        "label": "Mark case Contained/Closed on Incidents (/incidents) and export Shift Handover notes on Playbooks (/playbooks).",
                    },
                ],
            },
        ],
    },
]

PLAYBOOKS_BY_ID: Dict[str, Dict[str, Any]] = {pb["id"]: pb for pb in PLAYBOOKS}


def get_valid_step_ids(playbook_id: str) -> List[str]:
    """Returns ordered valid fixed step IDs for a given playbook, or [] if unknown."""
    pb = PLAYBOOKS_BY_ID.get(str(playbook_id or "").strip())
    if not pb:
        return []
    step_ids: List[str] = []
    for phase in pb.get("phases", []):
        for step in phase.get("steps", []):
            step_ids.append(str(step["id"]))
    return step_ids


def sanitize_playbook_progress(raw_progress: Any) -> Dict[str, List[str]]:
    """
    Filters saved playbook progress to valid playbooks and currently existing step IDs,
    silently ignoring stale step IDs that no longer exist in the catalog.
    """
    if not isinstance(raw_progress, dict):
        return {}
    cleaned: Dict[str, List[str]] = {}
    for pb_id, raw_steps in raw_progress.items():
        if pb_id not in PLAYBOOKS_BY_ID or not isinstance(raw_steps, list):
            continue
        valid_order = get_valid_step_ids(pb_id)
        raw_set: Set[str] = {str(s) for s in raw_steps if isinstance(s, str)}
        matched = [sid for sid in valid_order if sid in raw_set]
        if matched:
            cleaned[pb_id] = matched
    return cleaned


def recommend_playbook_id(stage_chain: List[str], event_types: Optional[List[str]] = None) -> str:
    """Selects the most specific default playbook ID matching an incident's highest stage/vector."""
    stages = set(stage_chain or [])
    ev_types = {str(t or "") for t in (event_types or [])}

    if "Account Compromise" in stages or "Possible Account Compromise" in ev_types:
        return "account-compromise"
    if "SQL Injection (SQLi)" in ev_types:
        return "sqli"
    if "Cross-Site Scripting (XSS)" in ev_types:
        return "xss"
    if "Injection/XSS" in stages:
        return "sqli"
    if "Brute Force" in stages or "Brute Force Attack" in ev_types:
        return "bruteforce"
    if "Recon" in stages or "Unauthorized Probing / Recon" in ev_types:
        return "recon"
    return "recon"
