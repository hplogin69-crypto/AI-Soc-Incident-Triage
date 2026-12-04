"""
JECRC SOC Console - FastAPI Engine API (engine_api.py)
Localhost-only (127.0.0.1:8000) JSON API wrapping the Python detection,
SOAR blocklist, AI triage, and executive PDF report generation modules.

Security model:
- CORS is intentionally disabled (server-to-server local access only).
- Requires ENGINE_API_KEY in .env at startup; fails clearly if missing.
- Every /api/* route validates X-API-Key with hmac.compare_digest.
- Log-derived strings returned in JSON are raw attacker-controlled data;
  all UI clients must escape them before rendering.
"""

import hmac
import os
import uuid
from collections import Counter
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import httpx
import uvicorn
from dotenv import load_dotenv
from fastapi import (
    Body,
    Depends,
    FastAPI,
    HTTPException,
    Path as ApiPath,
    Query,
    Request,
    Response,
    Security,
    status,
)
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.security import APIKeyHeader
from pydantic import BaseModel, Field

from ai_triage import run_ai_triage
import blocklist
import incidents
import osint
import playbooks_catalog
from log_analyzer import analyze_logs, read_logs_from_file
from report_generator import generate_pdf_report

load_dotenv()

BASE_DIR = Path(__file__).resolve().parent
LOG_FILE = BASE_DIR / "logs" / "live_server.log"
INCIDENTS_FILE = BASE_DIR / "logs" / "incidents.json"
TARGET_PORTAL_URL = "http://127.0.0.1:5000/"
TARGET_PORTAL_HEALTH_URL = "http://127.0.0.1:5000/healthz"
PLACEHOLDER_API_PREFIX = "replace-with-"

api_key_header = APIKeyHeader(
    name="X-API-Key",
    auto_error=False,
    description="Engine API key matching ENGINE_API_KEY configured in .env",
)


def get_configured_api_key() -> str:
    """Reads and validates ENGINE_API_KEY from the environment."""
    key = os.getenv("ENGINE_API_KEY", "").strip()
    if not key or key.startswith(PLACEHOLDER_API_PREFIX):
        raise RuntimeError(
            "ENGINE_API_KEY is missing or unconfigured in .env. "
            'Generate one with: python -c "import secrets; print(secrets.token_hex(32))"'
        )
    return key


def verify_api_key(provided_key: Optional[str] = Security(api_key_header)) -> str:
    """Validates X-API-Key on every /api/* request using constant-time comparison."""
    expected_key = os.getenv("ENGINE_API_KEY", "").strip()
    if not expected_key or expected_key.startswith(PLACEHOLDER_API_PREFIX):
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Engine API key is not configured on the server.",
        )

    if not provided_key or not hmac.compare_digest(
        provided_key.strip().encode("utf-8"),
        expected_key.encode("utf-8"),
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing X-API-Key header.",
        )
    return provided_key


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Fail fast at startup if ENGINE_API_KEY is missing from environment / .env."""
    get_configured_api_key()
    yield


# ==============================================================================
# Pydantic Schemas (Bounded Inputs & Rich Swagger Examples)
# ==============================================================================


class HealthResponse(BaseModel):
    status: str = Field(..., examples=["ok"])
    service: str = Field(..., examples=["JECRC SOC Engine API"])
    log_file_exists: bool
    blocked_count: int = Field(..., ge=0)
    gemini_model: str = Field(..., examples=["gemini-3.6-flash"])
    timestamp: str


class PortalStatusResponse(BaseModel):
    online: bool
    status_code: Optional[int] = Field(default=None, examples=[200])
    url: str = Field(..., examples=[TARGET_PORTAL_URL])
    checked_at: str


class LogsResponse(BaseModel):
    count: int = Field(..., ge=0)
    limit: int = Field(..., ge=1, le=500)
    logs: List[Dict[str, Any]]


class SummaryResponse(BaseModel):
    total_requests: int = Field(..., ge=0)
    flagged_count: int = Field(..., ge=0)
    per_type_counts: Dict[str, int]
    unique_attacker_ips: int = Field(..., ge=0)
    blocked_count: int = Field(..., ge=0)
    dropped_requests_count: int = Field(..., ge=0)


class FlaggedEventsResponse(BaseModel):
    count: int = Field(..., ge=0)
    events: List[Dict[str, Any]]


class BlockIPRequest(BaseModel):
    ip: str = Field(
        ...,
        min_length=1,
        max_length=64,
        description="Valid IPv4/IPv6 address to quarantine (loopback/localhost refused).",
        examples=["198.51.100.77"],
    )
    reason: str = Field(
        default="Flagged by JECRC SOC Analyst",
        min_length=1,
        max_length=300,
        examples=["Repeated SQL injection probes against /courses"],
    )
    blocked_by: str = Field(
        default="JECRC SOC API",
        min_length=1,
        max_length=100,
        examples=["SOC Console Operator"],
    )


class BlocklistListResponse(BaseModel):
    count: int = Field(..., ge=0)
    blocked: List[Dict[str, Any]]


class BlockActionResponse(BaseModel):
    status: str = Field(..., examples=["blocked"])
    ip: str = Field(..., examples=["198.51.100.77"])
    message: str


class TriageRequest(BaseModel):
    limit: int = Field(
        default=200,
        ge=1,
        le=200,
        description="Maximum number of most-recent flagged events sent for triage.",
        examples=[100],
    )
    event_type: Optional[str] = Field(
        default=None,
        max_length=120,
        description="Optional threat type substring filter before triage.",
        examples=["SQL Injection"],
    )
    ip: Optional[str] = Field(
        default=None,
        max_length=64,
        description="Optional attacker IP filter before triage.",
        examples=["203.0.113.88"],
    )


class TriageResponse(BaseModel):
    event_count: int = Field(..., ge=0)
    is_ai: bool
    status_message: str
    report_markdown: str


class ReportPDFRequest(BaseModel):
    triage_text: Optional[str] = Field(
        default=None,
        max_length=20000,
        description="Optional pre-generated triage report text; auto-generated if omitted.",
    )
    target_name: str = Field(
        default="JECRC University Admission Portal",
        min_length=1,
        max_length=120,
    )


class ClearLogsResponse(BaseModel):
    status: str = Field(..., examples=["cleared"])
    message: str


class IncidentsResponse(BaseModel):
    count: int = Field(..., ge=0)
    total_events: int = Field(..., ge=0)
    incidents: List[Dict[str, Any]]


class UpdateIncidentRequest(BaseModel):
    status: str = Field(
        ...,
        min_length=1,
        max_length=32,
        description="Incident workflow status: New, Investigating, Contained, or Closed.",
        examples=["Investigating"],
    )
    notes: str = Field(
        default="",
        description="Analyst investigation notes (maximum 1000 characters).",
        examples=["Confirmed SQLi probe against /courses; monitoring follow-up traffic."],
    )


class UpdateIncidentResponse(BaseModel):
    status: str = Field(..., examples=["updated"])
    incident: Dict[str, Any]


class PlaybooksResponse(BaseModel):
    nist_note: str
    phases: List[str]
    playbooks: List[Dict[str, Any]]


class UpdateIncidentPlaybookRequest(BaseModel):
    playbook_id: str = Field(
        ...,
        min_length=1,
        max_length=64,
        description="Canonical playbook ID (e.g. bruteforce, sqli, xss, recon, account-compromise).",
        examples=["sqli"],
    )
    checked_steps: List[str] = Field(
        default_factory=list,
        description="Full list of checked fixed step IDs for this playbook (idempotent replacement).",
        examples=[["sqli-det-1", "sqli-con-1"]],
    )


class OsintIpResponse(BaseModel):
    ip: str
    network_class: str
    geo: Dict[str, Any]
    simulated: bool
    total_requests: int = Field(..., ge=0)
    event_count: int = Field(..., ge=0)
    attack_types: List[str]
    mitre_ids: List[str]
    targeted_endpoints: List[str]
    related_incident_ids: List[str]
    related_incidents: List[Dict[str, Any]]
    is_blocked: bool
    quarantine_status: str
    blocked_record: Optional[Dict[str, Any]] = None


class OsintOverviewResponse(BaseModel):
    jecrc_soc: Dict[str, Any]
    live_lookup_enabled: bool
    attacker_count: int = Field(..., ge=0)
    attackers: List[OsintIpResponse]


# ==============================================================================
# FastAPI Application Setup (No CORS Middleware)
# ==============================================================================

app = FastAPI(
    title="JECRC SOC Console — Engine API",
    description=(
        "Local JSON API (127.0.0.1:8000) exposing rule-based threat detection, "
        "SOAR blocklist enforcement, Gemini AI triage with deterministic fallback, "
        "and 1-page executive PDF report export.\n\n"
        "**Security Notice:** Log-derived strings returned by `/api/logs` and `/api/flagged` "
        "are raw attacker-controlled data and MUST be escaped by every client before rendering."
    ),
    version="1.0.0",
    lifespan=lifespan,
)


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(
    _request: Request, _exc: RequestValidationError
) -> JSONResponse:
    """Returns a fixed, friendly 422 message instead of raw Pydantic/Python exception details."""
    return JSONResponse(
        status_code=422,
        content={"detail": "Invalid request parameters. Check field types and value limits."},
    )


@app.exception_handler(Exception)
async def generic_exception_handler(_request: Request, _exc: Exception) -> JSONResponse:
    """Returns a fixed 500 message instead of raw Python exception text."""
    return JSONResponse(
        status_code=500,
        content={"detail": "Internal engine error."},
    )


def _filter_flagged_events(
    events: List[Dict[str, Any]],
    event_type: Optional[str] = None,
    ip: Optional[str] = None,
) -> List[Dict[str, Any]]:
    filtered = events
    if event_type and event_type.strip():
        needle = event_type.strip().lower()
        filtered = [ev for ev in filtered if needle in str(ev.get("type", "")).lower()]
    if ip and ip.strip():
        target_ip = ip.strip()
        filtered = [ev for ev in filtered if str(ev.get("ip", "")).strip() == target_ip]
    return filtered


def _atomic_clear_log_file(log_path: Path) -> None:
    """Atomically replaces the telemetry log file with an empty file."""
    log_path.parent.mkdir(parents=True, exist_ok=True)
    temp_file = log_path.parent / f"{log_path.name}.tmp.{uuid.uuid4().hex}"
    try:
        with open(temp_file, "w", encoding="utf-8") as f:
            f.flush()
            os.fsync(f.fileno())
        os.replace(temp_file, log_path)
    except Exception:
        if temp_file.exists():
            try:
                temp_file.unlink()
            except OSError:
                pass
        raise


def _handle_unblock(ip: str) -> BlockActionResponse:
    valid, normalized_ip, error_msg = blocklist.validate_target_ip(ip)
    if not valid:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=error_msg)

    ok, msg = blocklist.unblock_ip(normalized_ip)
    if not ok:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=msg)

    return BlockActionResponse(status="unblocked", ip=normalized_ip, message=msg)


# ==============================================================================
# API Endpoints (All /api/* routes require X-API-Key)
# ==============================================================================


@app.get(
    "/",
    summary="Engine API Root",
    description="Returns basic service metadata and links to Swagger documentation.",
)
def read_root() -> Dict[str, str]:
    return {
        "service": "JECRC SOC Console — Engine API",
        "status": "online",
        "docs": "/docs",
        "redoc": "/redoc",
        "note": "All /api/* endpoints require an X-API-Key header.",
    }


@app.get(
    "/api/health",
    response_model=HealthResponse,
    summary="Engine Health Check",
    description="Returns engine API readiness, log file presence, blocklist size, and active Gemini model name.",
    dependencies=[Depends(verify_api_key)],
)
def get_health() -> HealthResponse:
    blocked_records = blocklist.load_blocked()
    return HealthResponse(
        status="ok",
        service="JECRC SOC Engine API",
        log_file_exists=LOG_FILE.exists(),
        blocked_count=len(blocked_records),
        gemini_model=os.getenv("GEMINI_MODEL", "gemini-3.6-flash").strip() or "gemini-3.6-flash",
        timestamp=datetime.now(timezone.utc).isoformat(),
    )


@app.get(
    "/api/portal-status",
    response_model=PortalStatusResponse,
    summary="Target Flask Portal Status",
    description="Checks whether the JECRC target portal on 127.0.0.1:5000/healthz responds within a 1-second timeout.",
    dependencies=[Depends(verify_api_key)],
)
def get_portal_status() -> PortalStatusResponse:
    checked_at = datetime.now(timezone.utc).isoformat()
    try:
        resp = httpx.get(TARGET_PORTAL_HEALTH_URL, timeout=1.0)
        return PortalStatusResponse(
            online=(resp.status_code == 200),
            status_code=resp.status_code,
            url=TARGET_PORTAL_URL,
            checked_at=checked_at,
        )
    except Exception:
        return PortalStatusResponse(
            online=False,
            status_code=None,
            url=TARGET_PORTAL_URL,
            checked_at=checked_at,
        )


@app.get(
    "/api/logs",
    response_model=LogsResponse,
    summary="Retrieve Parsed Telemetry Logs",
    description="Reads logs/live_server.log (skipping malformed lines) and returns the latest entries, capped at 500.",
    dependencies=[Depends(verify_api_key)],
)
def get_logs(
    limit: int = Query(
        default=100,
        ge=1,
        le=500,
        description="Maximum number of recent log records to return (1-500).",
    )
) -> LogsResponse:
    parsed_records = read_logs_from_file(LOG_FILE)
    recent_entries = [entry for entry, _ in parsed_records[-limit:]][::-1]
    return LogsResponse(count=len(recent_entries), limit=limit, logs=recent_entries)


@app.get(
    "/api/summary",
    response_model=SummaryResponse,
    summary="Telemetry & Threat Summary Metrics",
    description="Aggregates request totals, flagged threat counts, per-vector counts, unique attacker IPs, and blocklist stats.",
    dependencies=[Depends(verify_api_key)],
)
def get_summary() -> SummaryResponse:
    parsed_records = read_logs_from_file(LOG_FILE)
    flagged_events = analyze_logs(parsed_records)
    per_type_counts = dict(Counter(str(ev.get("type", "Unknown")) for ev in flagged_events))
    unique_attackers = {
        ev.get("ip")
        for ev in flagged_events
        if ev.get("ip") and ev.get("type") != "Blocked Attempt (SOAR Enforced)"
    }
    dropped_count = sum(1 for entry, _ in parsed_records if entry.get("blocked") is True)
    blocked_records = blocklist.load_blocked()

    return SummaryResponse(
        total_requests=len(parsed_records),
        flagged_count=len(flagged_events),
        per_type_counts=per_type_counts,
        unique_attacker_ips=len(unique_attackers),
        blocked_count=len(blocked_records),
        dropped_requests_count=dropped_count,
    )


@app.get(
    "/api/flagged",
    response_model=FlaggedEventsResponse,
    summary="Query Flagged Threat Events",
    description="Runs log_analyzer over current telemetry and returns flagged events optionally filtered by type and IP.",
    dependencies=[Depends(verify_api_key)],
)
def get_flagged(
    type: Optional[str] = Query(
        default=None,
        max_length=120,
        description="Optional threat classification filter (case-insensitive substring).",
        examples=["SQLi"],
    ),
    ip: Optional[str] = Query(
        default=None,
        max_length=64,
        description="Optional exact source IP filter.",
        examples=["203.0.113.88"],
    ),
    limit: int = Query(
        default=500,
        ge=1,
        le=500,
        description="Maximum number of flagged events to return (1-500).",
    ),
) -> FlaggedEventsResponse:
    parsed_records = read_logs_from_file(LOG_FILE)
    flagged_events = analyze_logs(parsed_records)
    filtered = _filter_flagged_events(flagged_events, event_type=type, ip=ip)
    bounded = filtered[-limit:]
    return FlaggedEventsResponse(count=len(bounded), events=bounded)


@app.get(
    "/api/blocklist",
    response_model=BlocklistListResponse,
    summary="List Active Blocklist",
    description="Returns all currently quarantined IP records from logs/blocked_ips.json.",
    dependencies=[Depends(verify_api_key)],
)
def list_blocklist() -> BlocklistListResponse:
    records = blocklist.load_blocked()
    return BlocklistListResponse(count=len(records), blocked=records)


@app.post(
    "/api/blocklist",
    response_model=BlockActionResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Quarantine an IP Address",
    description="Validates IP syntax, refuses loopback/localhost/127.0.0.1 and invalid IPs, and atomically updates logs/blocked_ips.json.",
    dependencies=[Depends(verify_api_key)],
)
def add_to_blocklist(payload: BlockIPRequest) -> BlockActionResponse:
    valid, normalized_ip, error_msg = blocklist.validate_target_ip(payload.ip)
    if not valid:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=error_msg)

    ok, msg = blocklist.block_ip(
        normalized_ip,
        reason=payload.reason,
        blocked_by=payload.blocked_by,
    )
    if not ok:
        if "already quarantined" in msg.lower():
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=msg)
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=msg)

    return BlockActionResponse(status="blocked", ip=normalized_ip, message=msg)


@app.delete(
    "/api/blocklist/{ip}",
    response_model=BlockActionResponse,
    summary="Unblock IP by Path Parameter",
    description="Removes an IP address from the active SOAR blocklist atomically.",
    dependencies=[Depends(verify_api_key)],
)
def delete_from_blocklist_path(
    ip: str = ApiPath(..., min_length=1, max_length=64, examples=["198.51.100.77"])
) -> BlockActionResponse:
    return _handle_unblock(ip)


@app.delete(
    "/api/blocklist",
    response_model=BlockActionResponse,
    summary="Unblock IP by Query Parameter",
    description="Removes an IP address specified via ?ip= from the active SOAR blocklist atomically.",
    dependencies=[Depends(verify_api_key)],
)
def delete_from_blocklist_query(
    ip: str = Query(..., min_length=1, max_length=64, examples=["198.51.100.77"])
) -> BlockActionResponse:
    return _handle_unblock(ip)


@app.post(
    "/api/triage",
    response_model=TriageResponse,
    summary="Run AI Incident Triage & RCA",
    description="Runs Gemini AI triage on current flagged events (up to 200) with automatic deterministic offline fallback.",
    dependencies=[Depends(verify_api_key)],
)
def post_triage(payload: TriageRequest = Body(default_factory=TriageRequest)) -> TriageResponse:
    parsed_records = read_logs_from_file(LOG_FILE)
    flagged_events = analyze_logs(parsed_records)
    filtered = _filter_flagged_events(
        flagged_events, event_type=payload.event_type, ip=payload.ip
    )
    scoped = filtered[-payload.limit :]
    report_markdown, is_ai, status_msg = run_ai_triage(scoped)
    return TriageResponse(
        event_count=len(scoped),
        is_ai=is_ai,
        status_message=status_msg,
        report_markdown=report_markdown,
    )


@app.post(
    "/api/report/pdf",
    summary="Generate 1-Page Executive PDF Report",
    description="Generates a single-page PDF executive briefing via report_generator.py and returns raw application/pdf bytes.",
    responses={200: {"content": {"application/pdf": {}}}},
    dependencies=[Depends(verify_api_key)],
)
def post_report_pdf(
    payload: ReportPDFRequest = Body(default_factory=ReportPDFRequest),
) -> Response:
    parsed_records = read_logs_from_file(LOG_FILE)
    flagged_events = analyze_logs(parsed_records)

    triage_text = (payload.triage_text or "").strip()
    if not triage_text:
        if flagged_events:
            triage_text, _, _ = run_ai_triage(flagged_events[-200:])
        else:
            triage_text = "No flagged security incidents detected in current telemetry."

    pdf_bytes = generate_pdf_report(
        flagged_events=flagged_events,
        triage_text=triage_text,
        target_name=payload.target_name,
    )
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": 'attachment; filename="jecrc_soc_incident_report.pdf"'
        },
    )


def _correlate_current_incidents() -> Tuple[List[Dict[str, Any]], int]:
    """Correlates incidents over the full telemetry log and merges saved case state."""
    parsed_records = read_logs_from_file(LOG_FILE)
    flagged_events = analyze_logs(parsed_records)
    blocked_records = blocklist.load_blocked()
    saved_cases = incidents.load_incident_cases(file_path=INCIDENTS_FILE)
    correlated = incidents.correlate_incidents(
        flagged_events,
        blocked_records=blocked_records,
        saved_cases=saved_cases,
    )
    return correlated, len(flagged_events)


@app.get(
    "/api/incidents",
    response_model=IncidentsResponse,
    summary="Correlate Incidents Over Full Telemetry Log",
    description=(
        "Groups all flagged telemetry events by attacker IP (>10 min window split) with deterministic "
        "incident IDs, stage chains, severity escalation, local test traffic tagging, and case state."
    ),
    dependencies=[Depends(verify_api_key)],
)
def get_incidents() -> IncidentsResponse:
    correlated, total_events = _correlate_current_incidents()
    return IncidentsResponse(
        count=len(correlated),
        total_events=total_events,
        incidents=correlated,
    )


@app.patch(
    "/api/incidents/{incident_id}",
    response_model=UpdateIncidentResponse,
    summary="Update Incident Case Status and Analyst Notes",
    description="Validates status (New, Investigating, Contained, Closed) and notes (<= 1000 chars) and persists atomically to logs/incidents.json.",
    dependencies=[Depends(verify_api_key)],
)
def patch_incident(
    payload: UpdateIncidentRequest,
    incident_id: str = ApiPath(..., min_length=1, max_length=64, examples=["INC-20261203-1a2b"]),
) -> UpdateIncidentResponse:
    current, _ = _correlate_current_incidents()
    ok, _record, msg, code = incidents.update_incident_case(
        incident_id=incident_id,
        status_value=payload.status,
        notes_value=payload.notes,
        valid_incident_ids=[inc["id"] for inc in current],
        file_path=INCIDENTS_FILE,
    )
    if not ok:
        raise HTTPException(status_code=code, detail=msg)

    refreshed, _ = _correlate_current_incidents()
    updated = next((inc for inc in refreshed if inc["id"] == incident_id), None)
    if updated is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident '{incident_id}' no longer exists.",
        )
    return UpdateIncidentResponse(status="updated", incident=updated)


@app.get(
    "/api/playbooks",
    response_model=PlaybooksResponse,
    summary="List Canonical SOC Incident Playbooks",
    description="Returns the 5 console-specific incident response playbooks with classic lifecycle phases and NIST SP 800-61 Rev. 3 reference note.",
    dependencies=[Depends(verify_api_key)],
)
def get_playbooks() -> PlaybooksResponse:
    return PlaybooksResponse(
        nist_note=playbooks_catalog.NIST_PLAYBOOK_NOTE,
        phases=list(playbooks_catalog.CLASSIC_PHASES),
        playbooks=playbooks_catalog.PLAYBOOKS,
    )


@app.patch(
    "/api/incidents/{incident_id}/playbook",
    response_model=UpdateIncidentResponse,
    summary="Replace Checked Playbook Steps for an Incident",
    description="Validates playbook_id and fixed checked_steps against the catalog and atomically replaces that playbook's progress in logs/incidents.json.",
    dependencies=[Depends(verify_api_key)],
)
def patch_incident_playbook(
    payload: UpdateIncidentPlaybookRequest,
    incident_id: str = ApiPath(..., min_length=1, max_length=64, examples=["INC-20261203-1a2b"]),
) -> UpdateIncidentResponse:
    current, _ = _correlate_current_incidents()
    ok, _record, msg, code = incidents.update_incident_playbook(
        incident_id=incident_id,
        playbook_id=payload.playbook_id,
        checked_steps=payload.checked_steps,
        valid_incident_ids=[inc["id"] for inc in current],
        file_path=INCIDENTS_FILE,
    )
    if not ok:
        raise HTTPException(status_code=code, detail=msg)

    refreshed, _ = _correlate_current_incidents()
    updated = next((inc for inc in refreshed if inc["id"] == incident_id), None)
    if updated is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident '{incident_id}' no longer exists.",
        )
    return UpdateIncidentResponse(status="updated", incident=updated)


@app.get(
    "/api/osint/overview",
    response_model=OsintOverviewResponse,
    summary="List OSINT Threat Intel for Flagged Attacker IPs",
    description="Returns JECRC SOC Jaipur anchor, live lookup setting status, and offline/enriched OSINT profiles for all flagged attacker IPs in telemetry.",
    dependencies=[Depends(verify_api_key)],
)
def get_osint_overview() -> OsintOverviewResponse:
    return OsintOverviewResponse(
        **osint.build_osint_overview(LOG_FILE, INCIDENTS_FILE)
    )


@app.get(
    "/api/osint/ip/{ip}",
    response_model=OsintIpResponse,
    summary="Inspect OSINT Context and Telemetry Enrichment for an IP",
    description="Validates IP with ipaddress, classifies network scope, enriches with live logs/incidents/blocklist, and resolves offline lab geo or optional live public geo.",
    dependencies=[Depends(verify_api_key)],
)
def get_osint_ip(
    ip: str = ApiPath(
        ...,
        min_length=1,
        max_length=64,
        description="IPv4 or IPv6 literal to inspect.",
        examples=["203.0.113.88"],
    )
) -> OsintIpResponse:
    try:
        report = osint.build_ip_osint_report(ip, LOG_FILE, INCIDENTS_FILE)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Enter a valid IPv4 or IPv6 address.",
        ) from exc
    return OsintIpResponse(**report)


@app.delete(
    "/api/logs",
    response_model=ClearLogsResponse,
    summary="Clear Telemetry Log File",
    description="Clears logs/live_server.log atomically only when confirm=true is explicitly passed, and removes stale saved incident cases.",
    dependencies=[Depends(verify_api_key)],
)
def delete_logs(
    confirm: bool = Query(
        default=False,
        description="Safety confirmation flag. Must be true to clear telemetry logs.",
    )
) -> ClearLogsResponse:
    if not confirm:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Refused: set confirm=true query parameter to clear telemetry logs.",
        )
    _atomic_clear_log_file(LOG_FILE)
    remaining, _ = _correlate_current_incidents()
    incidents.prune_incident_cases(
        valid_incident_ids=[inc["id"] for inc in remaining],
        file_path=INCIDENTS_FILE,
    )
    return ClearLogsResponse(
        status="cleared",
        message="Telemetry log file cleared atomically.",
    )


if __name__ == "__main__":
    uvicorn.run("engine_api:app", host="127.0.0.1", port=8000)
