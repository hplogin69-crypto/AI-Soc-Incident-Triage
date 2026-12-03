"""
Unit tests for OSINT classification, lab simulator geo table, telemetry enrichment,
and strict outbound live-lookup privacy/security guards (tests/test_osint.py).
"""

import json
import pytest

import blocklist
import osint


def test_ip_validation_and_classification():
    assert osint.validate_and_classify_ip("127.0.0.1") == ("127.0.0.1", "Loopback / Local Test Traffic")
    assert osint.validate_and_classify_ip("::1") == ("::1", "Loopback / Local Test Traffic")

    assert osint.validate_and_classify_ip("10.0.0.5") == ("10.0.0.5", "Private Network (RFC 1918)")
    assert osint.validate_and_classify_ip("172.16.4.2") == ("172.16.4.2", "Private Network (RFC 1918)")
    assert osint.validate_and_classify_ip("192.168.1.25") == ("192.168.1.25", "Private Network (RFC 1918)")

    # Documentation ranges must NOT be misclassified as generic Private RFC 1918 or Public
    assert osint.validate_and_classify_ip("198.51.100.42") == (
        "198.51.100.42",
        "Documentation / Simulator Range (RFC 5737)",
    )
    assert osint.validate_and_classify_ip("203.0.113.88") == (
        "203.0.113.88",
        "Documentation / Simulator Range (RFC 5737)",
    )
    assert osint.validate_and_classify_ip("192.0.2.77") == (
        "192.0.2.77",
        "Documentation / Simulator Range (RFC 5737)",
    )

    assert osint.validate_and_classify_ip("169.254.1.1")[1] == "Link-Local Address"
    assert osint.validate_and_classify_ip("224.0.0.1")[1] == "Multicast Address"
    assert osint.validate_and_classify_ip("100.64.0.1")[1] == "Reserved / Non-Routable"
    assert osint.validate_and_classify_ip("8.8.8.8") == ("8.8.8.8", "Public Routable")

    for bad_ip in ("", "not-an-ip", "999.999.999.999", "192.168.1.0/24", "http://127.0.0.1"):
        with pytest.raises(ValueError):
            osint.validate_and_classify_ip(bad_ip)


def test_lab_geo_table_simulated_flag_and_offline_unknowns(monkeypatch):
    osint.clear_live_geo_cache()
    monkeypatch.delenv("OSINT_ENABLE_LIVE_LOOKUP", raising=False)

    expected = {
        "198.51.100.42": ("Ashburn", "United States"),
        "203.0.113.88": ("Frankfurt", "Germany"),
        "192.0.2.77": ("Moscow", "Russia"),
        "198.51.100.199": ("Singapore", "Singapore"),
        "127.0.0.1": ("Jaipur", "India"),
    }
    for ip, (city, country) in expected.items():
        _, net_class = osint.validate_and_classify_ip(ip)
        geo = osint.resolve_ip_geo(ip, net_class)
        assert geo["has_location"] is True
        assert geo["simulated"] is True
        assert geo["city"] == city
        assert geo["country"] == country
        assert isinstance(geo["lat"], float) and isinstance(geo["lon"], float)

    # Unlisted documentation IP, RFC1918 private IP, and public IP (with live OFF) -> "No location data"
    for ip in ("203.0.113.250", "10.1.2.3", "8.8.8.8"):
        _, net_class = osint.validate_and_classify_ip(ip)
        geo = osint.resolve_ip_geo(ip, net_class)
        assert geo["has_location"] is False
        assert geo["simulated"] is False
        assert geo["location_label"] == "No location data"


def test_outbound_live_lookup_guards_caching_and_rate_limit(monkeypatch, tmp_path):
    osint.clear_live_geo_cache()
    monkeypatch.setattr(blocklist, "BLOCKED_IPS_FILE", tmp_path / "blocked.json")
    (tmp_path / "blocked.json").write_text("[]", encoding="utf-8")
    log_file = tmp_path / "live_server.log"
    log_file.write_text("", encoding="utf-8")

    called_urls = []

    def mock_http_get(url, timeout):
        called_urls.append((url, timeout))
        return 200, {
            "status": "success",
            "country": "United States",
            "city": "Mountain View",
            "lat": 37.386,
            "lon": -122.0838,
            "isp": "Google LLC",
        }

    # Even when live lookup is enabled, non-public IPs must NEVER trigger an outbound HTTP request
    monkeypatch.setenv("OSINT_ENABLE_LIVE_LOOKUP", "true")
    for non_public in (
        "127.0.0.1",
        "::1",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "198.51.100.42",
        "203.0.113.200",
        "169.254.169.254",
        "224.0.0.1",
        "100.64.0.1",
    ):
        report = osint.build_ip_osint_report(non_public, log_file, http_get=mock_http_get)
        assert report["network_class"] != "Public Routable"
    assert called_urls == [], f"Outbound lookup attempted for non-public IP: {called_urls}"

    # When live lookup is OFF, even Public Routable IPs make 0 outbound calls
    monkeypatch.setenv("OSINT_ENABLE_LIVE_LOOKUP", "false")
    off_report = osint.build_ip_osint_report("8.8.8.8", log_file, http_get=mock_http_get)
    assert off_report["geo"]["location_label"] == "No location data"
    assert called_urls == []

    # When enabled for Public Routable IP: fixed HTTP URL, 3s timeout, and cached on repeat call
    monkeypatch.setenv("OSINT_ENABLE_LIVE_LOOKUP", "true")
    live1 = osint.build_ip_osint_report("8.8.8.8", log_file, http_get=mock_http_get)
    live2 = osint.build_ip_osint_report("8.8.8.8", log_file, http_get=mock_http_get)
    assert len(called_urls) == 1
    assert called_urls[0] == (
        "http://ip-api.com/json/8.8.8.8?fields=status,message,country,city,lat,lon,isp",
        3.0,
    )
    assert live1["geo"]["has_location"] is True
    assert live1["geo"]["simulated"] is False
    assert live1["geo"]["city"] == "Mountain View"
    assert live2["geo"]["location_label"] == "Mountain View, United States"

    # Graceful rate-limit / failure handling returns "No location data"
    def rate_limited_get(_url, _timeout):
        return 429, {}

    osint.clear_live_geo_cache()
    limited = osint.build_ip_osint_report("1.1.1.1", log_file, http_get=rate_limited_get)
    assert limited["geo"]["has_location"] is False
    assert limited["geo"]["location_label"] == "No location data"
    assert "429" in (limited["geo"]["lookup_note"] or "")


def test_telemetry_enrichment_uses_real_logs_only(monkeypatch, tmp_path):
    osint.clear_live_geo_cache()
    monkeypatch.delenv("OSINT_ENABLE_LIVE_LOOKUP", raising=False)
    block_file = tmp_path / "blocked.json"
    block_file.write_text(json.dumps([{"ip": "203.0.113.88", "reason": "SQLi", "blocked_at": "2026-12-03T10:10:00Z", "blocked_by": "analyst"}]), encoding="utf-8")
    monkeypatch.setattr(blocklist, "BLOCKED_IPS_FILE", block_file)

    log_file = tmp_path / "live_server.log"
    events = [
        {
            "timestamp": "2026-12-03T10:00:00+00:00",
            "ip": "203.0.113.88",
            "method": "GET",
            "endpoint": "/courses",
            "status": 200,
            "inputs": {"query": "' OR 1=1 --"},
        },
        {
            "timestamp": "2026-12-03T10:01:00+00:00",
            "ip": "203.0.113.88",
            "method": "GET",
            "endpoint": "/.env",
            "status": 404,
            "inputs": {},
        },
        {
            "timestamp": "2026-12-03T10:02:00+00:00",
            "ip": "203.0.113.88",
            "method": "GET",
            "endpoint": "/",
            "status": 200,
            "inputs": {},
        },
    ]
    log_file.write_text("\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8")

    rep = osint.build_ip_osint_report("203.0.113.88", log_file)
    assert rep["total_requests"] == 3
    assert rep["event_count"] == 2
    assert set(rep["mitre_ids"]) == {"T1190", "T1595"}
    assert set(rep["targeted_endpoints"]) == {"/courses", "/.env"}
    assert len(rep["related_incident_ids"]) == 1
    assert rep["is_blocked"] is True
    assert rep["quarantine_status"] == "Quarantined"
    assert rep["simulated"] is True
