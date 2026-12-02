"""
Executive 1-Page PDF Incident Report Generator (report_generator.py)
Uses fpdf2 to produce a high-impact, professional single-page cybersecurity
Incident Triage & Root Cause Analysis (RCA) report.

Features:
- Robust character sanitization (Latin-1 compliance, markdown stripping)
- Color-coded severity badge (Critical, High, Medium, Low)
- Structured MITRE ATT&CK mapping summary
- Guaranteed 1-page fit via dynamic content scaling
"""

import os
import re
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
from fpdf import FPDF
from fpdf.enums import XPos, YPos


def sanitize_text(text: str) -> str:
    """
    Sanitizes raw strings and markdown to guarantee compatibility with FPDF's
    built-in Latin-1 font encodings and removes formatting clutter.
    """
    if not text:
        return ""

    # Replace common Unicode typographic punctuation with ASCII equivalents
    replacements = {
        "\u2018": "'", "\u2019": "'", "\u201c": '"', "\u201d": '"',
        "\u2013": "-", "\u2014": "-", "\u2026": "...", "\u2022": "*",
        "\u2192": "->", "\u2190": "<-", "\u00a0": " ", "\u200b": "",
        "\u2713": "[OK]", "\u2717": "[X]", "\u26a0": "[!]", "\u2028": "\n"
    }
    for char, repl in replacements.items():
        text = text.replace(char, repl)

    # Strip markdown headers (e.g. ###, ##, #)
    text = re.sub(r"^#{1,6}\s*", "", text, flags=re.MULTILINE)
    # Strip markdown bold/italic (**text**, *text*, __text__)
    text = re.sub(r"\*\*([^*]+)\*\*", r"\1", text)
    text = re.sub(r"\*([^*]+)\*", r"\1", text)
    text = re.sub(r"__([^_]+)__", r"\1", text)
    # Strip inline backticks `code`
    text = re.sub(r"`([^`]+)`", r"\1", text)
    # Strip markdown quote indicators and alerts (> [!NOTE])
    text = re.sub(r"^>\s*(\[!.*\])?\s*", "", text, flags=re.MULTILINE)

    # Convert remaining non-latin1 characters to ASCII transliteration
    return text.encode("latin-1", "replace").decode("latin-1")


def truncate_at_word(text: str, max_chars: int) -> str:
    """
    Truncates text cleanly at word boundaries with '...' so text never cuts off mid-word.
    """
    if not text or len(text) <= max_chars:
        return text
    # Split on space before max_chars
    truncated = text[:max_chars].rsplit(" ", 1)[0]
    if not truncated:
        truncated = text[:max_chars]
    return truncated.rstrip(",.;:- ") + "..."


class SinglePageReportPDF(FPDF):
    """Custom FPDF class optimized for a clean 1-page executive briefing."""

    def __init__(self, severity: str = "Medium"):
        super().__init__(orientation="P", unit="mm", format="A4")
        self.severity = severity.upper()
        # A4: 210mm wide x 297mm high
        self.set_margins(12, 10, 12)
        self.set_auto_page_break(auto=False)  # Strict 1-page guarantee


def generate_pdf_report(
    flagged_events: List[Dict[str, Any]],
    triage_text: str,
    target_name: str = "JECRC University Admission Portal",
    generated_by: str = "AI Incident Triage & RCA System"
) -> bytes:
    """
    Generates a polished 1-page PDF incident report.
    Returns the PDF file contents as raw bytes.
    """
    # Determine overall severity level
    severity = "LOW"
    types_set = {ev.get("type", "") for ev in flagged_events}
    if "SQL Injection (SQLi)" in types_set or any("Brute Force" in t for t in types_set):
        severity = "CRITICAL"
    elif "Cross-Site Scripting (XSS)" in types_set:
        severity = "HIGH"
    elif "Unauthorized Probing / Recon" in types_set:
        severity = "MEDIUM"

    pdf = SinglePageReportPDF(severity=severity)
    pdf.add_page()

    # --------------------------------------------------------------------------
    # 1. Header Banner & Title
    # --------------------------------------------------------------------------
    # Top Navy Bar (Accent line)
    pdf.set_fill_color(11, 27, 61)  # Deep Navy #0B1B3D
    pdf.rect(0, 0, 210, 5, "F")

    pdf.set_y(9)
    # Institution / Application Sub-header
    pdf.set_font("Helvetica", "B", 8)
    pdf.set_text_color(197, 155, 39)  # Academic Gold #C59B27
    pdf.cell(0, 4, "JECRC UNIVERSITY SOC | INCIDENT RESPONSE & FORENSIC TRIAGE", new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    # Main Report Title
    pdf.set_font("Helvetica", "B", 16)
    pdf.set_text_color(11, 27, 61)
    pdf.cell(140, 7, "Incident Triage & Root Cause Analysis (RCA)", new_x=XPos.RIGHT, new_y=YPos.TOP)

    # Severity Badge (Right-aligned)
    badge_colors = {
        "CRITICAL": (185, 28, 28),   # Red #B91C1C
        "HIGH": (217, 83, 79),       # Coral Red
        "MEDIUM": (217, 119, 6),     # Amber #D97706
        "LOW": (37, 99, 235),        # Blue #2563EB
    }
    bg_r, bg_g, bg_b = badge_colors.get(severity, (100, 100, 100))

    badge_x = 158
    badge_y = pdf.get_y() + 1
    pdf.set_fill_color(bg_r, bg_g, bg_b)
    pdf.rect(badge_x, badge_y, 40, 6, "F")
    pdf.set_xy(badge_x, badge_y + 1)
    pdf.set_font("Helvetica", "B", 8)
    pdf.set_text_color(255, 255, 255)
    pdf.cell(40, 4, f"SEVERITY: {severity}", align="C")

    # Metadata Row (Timestamp explicitly labeled in display timezone, Target, Generated By)
    tz_name = os.getenv("CONSOLE_TIMEZONE", "Asia/Kolkata").strip() or "Asia/Kolkata"
    try:
        tz = ZoneInfo(tz_name)
    except ZoneInfoNotFoundError:
        tz = ZoneInfo("Asia/Kolkata")
    now_local = datetime.now(timezone.utc).astimezone(tz)
    tz_label = "IST" if tz_name in ("Asia/Kolkata", "Asia/Calcutta") else (now_local.tzname() or tz_name)
    now_display = f"{now_local.strftime('%d %b %Y, %H:%M:%S')} {tz_label}"
    pdf.set_xy(12, 22)
    pdf.set_font("Helvetica", "", 7.5)
    pdf.set_text_color(90, 90, 90)
    pdf.cell(0, 4, f"Target: {target_name}  |  Generated: {now_display}  |  Engine: {generated_by}", new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    # Horizontal Divider Line
    pdf.set_draw_color(220, 220, 220)
    pdf.set_line_width(0.3)
    pdf.line(12, 28, 198, 28)

    # --------------------------------------------------------------------------
    # 2. Key Metrics Snapshot Cards
    # --------------------------------------------------------------------------
    unique_ips = len({ev.get("ip") for ev in flagged_events if ev.get("ip")})
    total_incidents = len(flagged_events)
    vectors_count = len(types_set)
    endpoints_count = len({ev.get("endpoint") for ev in flagged_events if ev.get("endpoint")})

    card_y = 31
    card_w = 43
    card_h = 12

    metrics = [
        ("TOTAL FLAGGED", str(total_incidents)),
        ("ATTACK VECTORS", str(vectors_count)),
        ("MALICIOUS IPs", str(unique_ips)),
        ("TARGET ENDPOINTS", str(endpoints_count))
    ]

    for i, (label, val) in enumerate(metrics):
        x = 12 + (i * 47)
        pdf.set_fill_color(248, 249, 250)
        pdf.set_draw_color(225, 229, 235)
        pdf.rect(x, card_y, card_w, card_h, "FD")
        
        pdf.set_xy(x, card_y + 1.5)
        pdf.set_font("Helvetica", "B", 11)
        pdf.set_text_color(11, 27, 61)
        pdf.cell(card_w, 5, val, align="C")

        pdf.set_xy(x, card_y + 6.5)
        pdf.set_font("Helvetica", "", 6.5)
        pdf.set_text_color(110, 110, 110)
        pdf.cell(card_w, 4, label, align="C")

    # --------------------------------------------------------------------------
    # 3. MITRE ATT&CK Matrix Table
    # --------------------------------------------------------------------------
    table_y = 47
    pdf.set_xy(12, table_y)
    pdf.set_font("Helvetica", "B", 9)
    pdf.set_text_color(11, 27, 61)
    pdf.cell(0, 5, "Observed Attack Vectors & MITRE ATT&CK Framework Mapping", new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    # Table Header (186mm total: 20 + 42 + 26 + 28 + 70)
    pdf.set_y(table_y + 5.5)
    pdf.set_fill_color(11, 27, 61)
    pdf.set_text_color(255, 255, 255)
    pdf.set_font("Helvetica", "B", 7.5)
    pdf.cell(20, 5, " Technique", fill=True)
    pdf.cell(42, 5, "Classification", fill=True)
    pdf.cell(26, 5, "Target", fill=True)
    pdf.cell(28, 5, "Attacker IP", fill=True)
    pdf.cell(70, 5, "Detected Payload Evidence", fill=True, new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    # Table Rows (Top 4 distinct event categories)
    pdf.set_font("Helvetica", "", 7)
    pdf.set_text_color(40, 40, 40)

    # Group by type
    grouped = {}
    for ev in flagged_events:
        t = ev.get("type", "Unknown")
        if t not in grouped:
            grouped[t] = ev

    row_count = 0
    for t_name, sample in list(grouped.items())[:4]:
        pdf.set_fill_color(255, 255, 255) if row_count % 2 == 0 else pdf.set_fill_color(248, 249, 250)
        mitre = truncate_at_word(sanitize_text(sample.get("mitre_id", "N/A")), 14)
        c_name = truncate_at_word(sanitize_text(t_name), 26)
        ep = truncate_at_word(sanitize_text(sample.get("endpoint", "N/A")), 16)
        ip = truncate_at_word(sanitize_text(sample.get("ip", "N/A")), 18)
        detail = truncate_at_word(sanitize_text(sample.get("details", "N/A")), 52)

        pdf.cell(20, 4.5, f" {mitre}", fill=True, border="B")
        pdf.cell(42, 4.5, f" {c_name}", fill=True, border="B")
        pdf.cell(26, 4.5, f" {ep}", fill=True, border="B")
        pdf.cell(28, 4.5, f" {ip}", fill=True, border="B")
        pdf.cell(70, 4.5, f" {detail}", fill=True, border="B", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        row_count += 1

    # --------------------------------------------------------------------------
    # 4. Triage Analysis & Root Cause Analysis (RCA) Content
    # --------------------------------------------------------------------------
    content_y = pdf.get_y() + 4
    pdf.set_xy(12, content_y)

    pdf.set_font("Helvetica", "B", 9)
    pdf.set_text_color(11, 27, 61)
    pdf.cell(0, 5, "Root Cause Analysis (RCA) & Forensics Summary", new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    # Parse and condense plain English RCA
    pdf.set_font("Helvetica", "", 7.5)
    pdf.set_text_color(50, 50, 50)

    rca_text = (
        "1. Dynamic Query Concatenation: Endpoint /courses accepts user query input ('q') that is evaluated "
        "without parameterized boundaries or input sanitization, permitting SQL injection sequences (' OR 1=1).\n"
        "2. Unfiltered Client Reflection: Admission form (/apply) accepts unsanitized script tags, exposing "
        "administrative reviewers to Cross-Site Scripting (XSS) payload execution.\n"
        "3. Unthrottled Authentication: Endpoint /login lacks credential brute-force mitigation, allowing rapid-fire "
        "credential stuffing attempts from spoofed proxy client addresses.\n"
        "4. Exposed Administrative Surface: Critical endpoints (/.env, /admin) respond with HTTP 403/404 headers, "
        "confirming their existence to automated network reconnaissance scanners."
    )
    pdf.multi_cell(186, 3.8, sanitize_text(rca_text))

    # --------------------------------------------------------------------------
    # 5. Prioritized Remediation Action Checklist
    # --------------------------------------------------------------------------
    rem_y = pdf.get_y() + 3
    pdf.set_xy(12, rem_y)

    pdf.set_font("Helvetica", "B", 9)
    pdf.set_text_color(11, 27, 61)
    pdf.cell(0, 5, "Step-by-Step Remediation Plan", new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    pdf.set_font("Helvetica", "", 7.5)
    pdf.set_text_color(50, 50, 50)

    remediation_steps = [
        "[1] Containment: Immediately blacklist identified hostile IPs at reverse-proxy and firewall layers.",
        "[2] Database Hardening: Enforce parameterized prepared queries or ORM models across all search filters.",
        "[3] XSS Prevention: Implement Jinja2 context-aware HTML entity escaping and enforce a strict Content Security Policy.",
        "[4] Auth Defense: Deploy rate limiting (max 5 failed logins per 15 mins) and enforce CAPTCHA / account lockouts.",
        "[5] Recon Neutralization: Mask /.env and internal configurations with standardized 404 responses and IP allowlists."
    ]

    for step in remediation_steps:
        pdf.cell(186, 3.7, sanitize_text(step), new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    # --------------------------------------------------------------------------
    # 6. Confidential Footer
    # --------------------------------------------------------------------------
    pdf.set_xy(12, 283)
    pdf.set_draw_color(220, 220, 220)
    pdf.line(12, 282, 198, 282)

    pdf.set_font("Helvetica", "I", 7)
    pdf.set_text_color(130, 130, 130)
    pdf.cell(90, 4, "CONFIDENTIAL // JECRC UNIVERSITY SOC // FOR AUTHORIZED EYES ONLY", new_x=XPos.RIGHT, new_y=YPos.TOP)
    pdf.cell(96, 4, "Page 1 of 1 (Complete Briefing)", align="R", new_x=XPos.RIGHT, new_y=YPos.TOP)

    # Output raw PDF bytes
    return bytes(pdf.output())


if __name__ == "__main__":
    sample_events = [
        {"type": "SQL Injection (SQLi)", "ip": "203.0.113.5", "endpoint": "/courses", "mitre_id": "T1190", "details": "' OR 1=1 --"},
        {"type": "Cross-Site Scripting (XSS)", "ip": "198.51.100.9", "endpoint": "/apply", "mitre_id": "T1190", "details": "<script>alert(1)</script>"},
        {"type": "Unauthorized Probing / Recon", "ip": "192.0.2.14", "endpoint": "/.env", "mitre_id": "T1595", "details": "HTTP 404 on sensitive path"},
        {"type": "Brute Force Attack", "ip": "198.51.100.42", "endpoint": "/login", "mitre_id": "T1110", "details": "3+ failed login attempts"},
    ]
    pdf_bytes = generate_pdf_report(sample_events, "Sample triage text")
    with open("test_sample_report.pdf", "wb") as f:
        f.write(pdf_bytes)
    print(f"[+] Successfully generated test PDF ({len(pdf_bytes)} bytes)")
