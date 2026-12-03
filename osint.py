"""
JECRC SOC Console - OSINT Threat Intelligence & Geo Enrichment (osint.py)

Provides:
- Strict IP address validation (ipaddress.ip_address) and network classification.
- Offline-by-default lab simulator geo table returning simulated=True badges.
- Telemetry enrichment (event count, MITRE IDs, attack types, endpoints, incidents, containment).
- Optional opt-in live lookup against ip-api.com (HTTP only, 3s timeout, TTL cache, strict Public Routable guard).
"""

import ipaddress
import os
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import quote

import httpx

import blocklist
import incidents
from log_analyzer import analyze_logs, read_logs_from_file

JECRC_SOC_NODE: Dict[str, Any] = {
    "name": "JECRC SOC (Jaipur)",
    "city": "Jaipur",
    "country": "India",
    "lat": 26.7755,
    "lon": 75.8775,
}

# RFC 5737 Documentation / Simulator ranges + RFC 3849 IPv6 Documentation
_DOC_NETWORKS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("2001:db8::/32"),
)

# RFC 1918 IPv4 + RFC 4193 IPv6 ULA
_PRIVATE_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
)

# Fixed offline lab geo table for demo/simulator IPs only
SIMULATOR_GEO_TABLE: Dict[str, Dict[str, Any]] = {
    "198.51.100.42": {
        "city": "Ashburn",
        "country": "United States",
        "lat": 39.0438,
        "lon": -77.4874,
        "isp": "Lab Simulator Range (TEST-NET-2)",
    },
    "203.0.113.88": {
        "city": "Frankfurt",
        "country": "Germany",
        "lat": 50.1109,
        "lon": 8.6821,
        "isp": "Lab Simulator Range (TEST-NET-3)",
    },
    "192.0.2.77": {
        "city": "Moscow",
        "country": "Russia",
        "lat": 55.7558,
        "lon": 37.6173,
        "isp": "Lab Simulator Range (TEST-NET-1)",
    },
    "198.51.100.199": {
        "city": "Singapore",
        "country": "Singapore",
        "lat": 1.3521,
        "lon": 103.8198,
        "isp": "Lab Simulator Range (TEST-NET-2)",
    },
    "127.0.0.1": {
        "city": "Jaipur",
        "country": "India",
        "lat": 26.9124,
        "lon": 75.7873,
        "isp": "Localhost Loopback",
    },
}

LIVE_LOOKUP_ENV_VAR = "OSINT_ENABLE_LIVE_LOOKUP"
LIVE_LOOKUP_TIMEOUT_SECONDS = 3.0
LIVE_CACHE_TTL_SECONDS = 600.0
LIVE_FAILURE_TTL_SECONDS = 60.0
_LIVE_CACHE_LOCK = threading.Lock()
_LIVE_GEO_CACHE: Dict[str, Tuple[float, Dict[str, Any]]] = {}


def is_live_lookup_enabled() -> bool:
    """Returns True only when OSINT_ENABLE_LIVE_LOOKUP is explicitly enabled."""
    raw = os.getenv(LIVE_LOOKUP_ENV_VAR, "").strip().lower()
    return raw in {"1", "true", "yes", "on"}


def clear_live_geo_cache() -> None:
    """Clears the in-memory live geo lookup cache (used in tests/resets)."""
    with _LIVE_CACHE_LOCK:
        _LIVE_GEO_CACHE.clear()


def validate_and_classify_ip(raw_ip: str) -> Tuple[str, str]:
    """
    Validates raw_ip using ipaddress.ip_address and classifies its network scope.
    Raises ValueError on invalid IP input.
    """
    candidate = str(raw_ip or "").strip()
    if not candidate:
        raise ValueError("IP address cannot be empty.")

    ip_obj = ipaddress.ip_address(candidate)
    canonical = str(ip_obj)

    if ip_obj.is_loopback:
        return canonical, "Loopback / Local Test Traffic"

    if any(ip_obj in net for net in _DOC_NETWORKS):
        return canonical, "Documentation / Simulator Range (RFC 5737)"

    if ip_obj.is_link_local:
        return canonical, "Link-Local Address"

    if ip_obj.is_multicast:
        return canonical, "Multicast Address"

    if any(ip_obj in net for net in _PRIVATE_NETWORKS):
        return canonical, "Private Network (RFC 1918)"

    if ip_obj.is_reserved or ip_obj.is_unspecified or not ip_obj.is_global:
        return canonical, "Reserved / Non-Routable"

    return canonical, "Public Routable"


def _default_offline_geo(location_label: str = "No location data", note: Optional[str] = None) -> Dict[str, Any]:
    return {
        "has_location": False,
        "location_label": location_label,
        "city": None,
        "country": None,
        "lat": None,
        "lon": None,
        "isp": None,
        "simulated": False,
        "source": "offline",
        "lookup_note": note,
    }


def _build_ip_api_url(canonical_ip: str) -> str:
    """Builds the fixed ip-api.com HTTP endpoint strictly from a canonical ipaddress literal."""
    ip_obj = ipaddress.ip_address(canonical_ip)
    safe_literal = quote(str(ip_obj), safe=":")
    return f"http://ip-api.com/json/{safe_literal}?fields=status,message,country,city,lat,lon,isp"


def _default_http_get(url: str, timeout: float) -> Tuple[int, Dict[str, Any]]:
    with httpx.Client(timeout=timeout) as client:
        resp = client.get(url)
        data = resp.json() if resp.status_code == 200 else {}
        return resp.status_code, data if isinstance(data, dict) else {}


def fetch_live_public_geo(
    canonical_ip: str,
    network_class: str,
    http_get: Optional[Callable[[str, float], Tuple[int, Dict[str, Any]]]] = None,
) -> Dict[str, Any]:
    """
    Performs cached ip-api.com lookup ONLY if live lookup is enabled AND network_class is Public Routable.
    Never sends private, loopback, documentation, link-local, multicast, or reserved IPs out.
    """
    # Defense-in-depth re-validation before any outbound call
    revalidated_ip, revalidated_class = validate_and_classify_ip(canonical_ip)
    if revalidated_class != "Public Routable" or network_class != "Public Routable":
        return _default_offline_geo("No location data", "Refused outbound lookup for non-public IP.")

    if not is_live_lookup_enabled():
        return _default_offline_geo("No location data", "Live lookup disabled.")

    now = time.monotonic()
    with _LIVE_CACHE_LOCK:
        cached = _LIVE_GEO_CACHE.get(revalidated_ip)
        if cached and cached[0] > now:
            return dict(cached[1])

    getter = http_get or _default_http_get
    url = _build_ip_api_url(revalidated_ip)

    try:
        status_code, payload = getter(url, LIVE_LOOKUP_TIMEOUT_SECONDS)
    except Exception:
        result = _default_offline_geo("No location data", "Live lookup timed out or failed.")
        with _LIVE_CACHE_LOCK:
            _LIVE_GEO_CACHE[revalidated_ip] = (now + LIVE_FAILURE_TTL_SECONDS, result)
        return dict(result)

    if status_code == 429:
        result = _default_offline_geo("No location data", "Live lookup rate-limited (HTTP 429).")
        with _LIVE_CACHE_LOCK:
            _LIVE_GEO_CACHE[revalidated_ip] = (now + LIVE_FAILURE_TTL_SECONDS, result)
        return dict(result)

    if status_code != 200 or not isinstance(payload, dict) or payload.get("status") != "success":
        err_msg = payload.get("message") if isinstance(payload, dict) else None
        note = f"Live lookup returned no result ({err_msg})." if err_msg else "Live lookup returned no result."
        result = _default_offline_geo("No location data", note)
        with _LIVE_CACHE_LOCK:
            _LIVE_GEO_CACHE[revalidated_ip] = (now + LIVE_FAILURE_TTL_SECONDS, result)
        return dict(result)

    city = str(payload.get("city") or "").strip() or None
    country = str(payload.get("country") or "").strip() or None
    lat_val = payload.get("lat")
    lon_val = payload.get("lon")
    has_coords = isinstance(lat_val, (int, float)) and isinstance(lon_val, (int, float))

    if not has_coords:
        result = _default_offline_geo("No location data", "Live lookup omitted coordinates.")
        with _LIVE_CACHE_LOCK:
            _LIVE_GEO_CACHE[revalidated_ip] = (now + LIVE_FAILURE_TTL_SECONDS, result)
        return dict(result)

    label_parts = [p for p in (city, country) if p]
    location_label = ", ".join(label_parts) if label_parts else "Coordinates resolved"

    result = {
        "has_location": True,
        "location_label": location_label,
        "city": city,
        "country": country,
        "lat": float(lat_val),
        "lon": float(lon_val),
        "isp": str(payload.get("isp") or "").strip() or None,
        "simulated": False,
        "source": "ip-api.com (live HTTP)",
        "lookup_note": "Resolved via live ip-api.com HTTP lookup.",
    }
    with _LIVE_CACHE_LOCK:
        _LIVE_GEO_CACHE[revalidated_ip] = (now + LIVE_CACHE_TTL_SECONDS, result)
    return dict(result)


def resolve_ip_geo(
    canonical_ip: str,
    network_class: str,
    http_get: Optional[Callable[[str, float], Tuple[int, Dict[str, Any]]]] = None,
) -> Dict[str, Any]:
    """Resolves geo context from the lab table (simulated=True) or optional gated live lookup."""
    lab = SIMULATOR_GEO_TABLE.get(canonical_ip)
    if lab is not None:
        return {
            "has_location": True,
            "location_label": f"{lab['city']}, {lab['country']}",
            "city": lab["city"],
            "country": lab["country"],
            "lat": lab["lat"],
            "lon": lab["lon"],
            "isp": lab["isp"],
            "simulated": True,
            "source": "lab_simulator_table",
            "lookup_note": "Fixed offline lab simulator mapping (not a live external lookup).",
        }

    if network_class == "Public Routable" and is_live_lookup_enabled():
        return fetch_live_public_geo(canonical_ip, network_class, http_get=http_get)

    return _default_offline_geo("No location data")


def _load_telemetry_context(
    log_file: Path,
    incidents_file: Optional[Path] = None,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]:
    logs = read_logs_from_file(log_file)
    flagged = analyze_logs(logs)
    blocked_records = blocklist.load_blocked()
    saved_cases = incidents.load_incident_cases(incidents_file) if incidents_file else {}
    correlated = incidents.correlate_incidents(
        flagged,
        blocked_records=blocked_records,
        saved_cases=saved_cases,
    )
    return logs, flagged, blocked_records, correlated


def _enrich_single_ip_from_context(
    canonical_ip: str,
    network_class: str,
    logs: List[Dict[str, Any]],
    flagged: List[Dict[str, Any]],
    blocked_records: List[Dict[str, Any]],
    correlated: List[Dict[str, Any]],
    http_get: Optional[Callable[[str, float], Tuple[int, Dict[str, Any]]]] = None,
) -> Dict[str, Any]:
    ip_logs = []
    for row in logs:
        entry = row[0] if isinstance(row, tuple) and row else row
        if isinstance(entry, dict) and str(entry.get("ip", "")).strip() == canonical_ip:
            ip_logs.append(entry)
    ip_flagged = [ev for ev in flagged if str(ev.get("ip", "")).strip() == canonical_ip]
    ip_incidents = [inc for inc in correlated if str(inc.get("ip", "")).strip() == canonical_ip]
    block_rec = next(
        (rec for rec in blocked_records if str(rec.get("ip", "")).strip() == canonical_ip),
        None,
    )

    attack_types: List[str] = []
    mitre_ids: List[str] = []
    endpoints: List[str] = []
    seen_types = set()
    seen_mitre = set()
    seen_ep = set()

    for ev in ip_flagged:
        ev_type = str(ev.get("type") or "").strip()
        if ev_type and ev_type not in seen_types:
            seen_types.add(ev_type)
            attack_types.append(ev_type)
        mitre = str(ev.get("mitre_id") or "").strip()
        if mitre and mitre not in seen_mitre:
            seen_mitre.add(mitre)
            mitre_ids.append(mitre)
        ep = str(ev.get("endpoint") or "").strip()
        if ep and ep not in seen_ep:
            seen_ep.add(ep)
            endpoints.append(ep)

    if block_rec is not None:
        quarantine_status = "Quarantined"
    elif network_class == "Loopback / Local Test Traffic":
        quarantine_status = "Protected (Localhost)"
    else:
        quarantine_status = "Not Blocked"

    geo = resolve_ip_geo(canonical_ip, network_class, http_get=http_get)

    related_incidents = [
        {
            "id": inc["id"],
            "severity": inc["severity"],
            "status": inc["status"],
            "stage_chain": inc["stage_chain"],
            "event_count": inc["event_count"],
        }
        for inc in ip_incidents
    ]

    return {
        "ip": canonical_ip,
        "network_class": network_class,
        "geo": geo,
        "simulated": bool(geo.get("simulated")),
        "total_requests": len(ip_logs),
        "event_count": len(ip_flagged),
        "attack_types": attack_types,
        "mitre_ids": mitre_ids,
        "targeted_endpoints": endpoints,
        "related_incident_ids": [inc["id"] for inc in ip_incidents],
        "related_incidents": related_incidents,
        "is_blocked": block_rec is not None,
        "quarantine_status": quarantine_status,
        "blocked_record": block_rec,
    }


def build_ip_osint_report(
    raw_ip: str,
    log_file: Path,
    incidents_file: Optional[Path] = None,
    http_get: Optional[Callable[[str, float], Tuple[int, Dict[str, Any]]]] = None,
) -> Dict[str, Any]:
    """
    Validates, classifies, enriches from local telemetry/incidents/blocklist,
    and resolves geo context for one IP address. Raises ValueError on invalid IP.
    """
    canonical_ip, network_class = validate_and_classify_ip(raw_ip)
    logs, flagged, blocked_records, correlated = _load_telemetry_context(log_file, incidents_file)
    return _enrich_single_ip_from_context(
        canonical_ip,
        network_class,
        logs,
        flagged,
        blocked_records,
        correlated,
        http_get=http_get,
    )


def build_osint_overview(
    log_file: Path,
    incidents_file: Optional[Path] = None,
    http_get: Optional[Callable[[str, float], Tuple[int, Dict[str, Any]]]] = None,
) -> Dict[str, Any]:
    """
    Builds the OSINT overview snapshot containing the JECRC SOC Jaipur anchor,
    live-lookup flag status, and enriched records for all flagged attacker IPs in telemetry.
    """
    logs, flagged, blocked_records, correlated = _load_telemetry_context(log_file, incidents_file)

    ip_order: List[str] = []
    seen = set()
    # Order by newest flagged event first so active attackers appear first in dropdown
    for ev in reversed(flagged):
        raw = str(ev.get("ip") or "").strip()
        if not raw:
            continue
        try:
            canon, net_class = validate_and_classify_ip(raw)
        except ValueError:
            continue
        if canon not in seen:
            seen.add(canon)
            ip_order.append((canon, net_class))

    attacker_profiles: List[Dict[str, Any]] = [
        _enrich_single_ip_from_context(
            canon,
            net_class,
            logs,
            flagged,
            blocked_records,
            correlated,
            http_get=http_get,
        )
        for canon, net_class in ip_order
    ]

    return {
        "jecrc_soc": dict(JECRC_SOC_NODE),
        "live_lookup_enabled": is_live_lookup_enabled(),
        "attacker_count": len(attacker_profiles),
        "attackers": attacker_profiles,
    }
