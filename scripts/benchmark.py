"""
Lab-Simulated Benchmark Runner for AI-Soc-Incident-Triage (scripts/benchmark.py).
Runs each supported scenario N=5 times against isolated temporary log/state files,
measuring exact timestamps and durations for:
- event generated -> alert raised (time to detect)
- offline-fallback triage vs Gemini-assisted triage
- human-approved block -> block executed
- case closed

All results are strictly lab-simulated and written to docs/metrics/results.csv
and docs/metrics/README.md.
"""

import csv
import os
import platform
import shutil
import statistics
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

from dotenv import load_dotenv
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

load_dotenv(ROOT / ".env")

import app as portal_app
import blocklist
import engine_api


SCENARIOS = [
    ("--normal", "192.168.1.105", False),
    ("--benign", "192.168.1.110", False),
    ("--bruteforce", "198.51.100.42", True),
    ("--sqli", "203.0.113.88", True),
    ("--xss", "192.0.2.77", True),
    ("--probe", "198.51.100.199", True),
]

N_RUNS = 5


def utc_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def dispatch_scenario(client, opt: str) -> int:
    """Dispatches the exact HTTP requests for each attack_simulator.py scenario."""
    if opt == "--normal":
        h = {"X-Forwarded-For": "192.168.1.105"}
        client.get("/", headers=h)
        client.get("/courses", headers=h)
        client.get("/courses?q=Cybersecurity", headers=h)
        client.post(
            "/apply",
            data={
                "name": "Aarav Sharma",
                "email": "aarav.sharma@jecrcu.edu.in",
                "course": "B.Tech in CSE (Cybersecurity & Digital Forensics)",
                "message": "I have completed Class 12 Science and am keen to join JECRC University.",
            },
            headers=h,
        )
        return 4

    if opt == "--benign":
        h = {"X-Forwarded-For": "192.168.1.110"}
        client.get("/courses?q=O'Reilly", headers=h)
        client.post("/login", data={"username": "admin", "password": "passwrd_typo"}, headers=h)
        client.post(
            "/apply",
            data={
                "name": "Mary-Jane Watson",
                "email": "mary-jane@student.edu",
                "course": "B.Tech in Computer Science & Engineering",
                "message": "Applying with dual-major interest.",
            },
            headers=h,
        )
        return 3

    if opt == "--bruteforce":
        h = {"X-Forwarded-For": "198.51.100.42"}
        for pwd in ("123456", "admin", "letmein", "welcome2026", "jecrc123"):
            client.post("/login", data={"username": "admin", "password": pwd}, headers=h)
        client.post("/login", data={"username": "admin", "password": "password123"}, headers=h)
        return 6

    if opt == "--sqli":
        h = {"X-Forwarded-For": "203.0.113.88"}
        client.get("/courses?q=' OR 1=1 --", headers=h)
        client.get("/courses?q=admin' UNION SELECT null, null, null--", headers=h)
        client.post(
            "/apply",
            data={
                "name": "Attacker ' OR '1'='1",
                "email": "injected@sqli-test.org",
                "course": "B.Tech in Computer Science & Engineering",
                "message": "Testing payload: '; DROP TABLE applicants; --",
            },
            headers=h,
        )
        return 3

    if opt == "--xss":
        h = {"X-Forwarded-For": "192.0.2.77"}
        for payload in (
            "<script>alert('JECRC-Pwned-XSS')</script>",
            "<img src=x onerror=alert(document.cookie)>",
            "<!-- comment wrapper --><script>alert('Comment-Wrapped-XSS')</script>",
            "javascript:/*--></title></style></textarea></script><svg/onload=alert('XSS')>",
        ):
            client.post(
                "/apply",
                data={
                    "name": "Malicious Student",
                    "email": "xss.tester@evil-corp.net",
                    "course": "B.Tech in CSE (Cybersecurity & Digital Forensics)",
                    "message": payload,
                },
                headers=h,
            )
        return 4

    if opt == "--probe":
        h = {"X-Forwarded-For": "198.51.100.199"}
        for ep in ("/admin", "/.env", "/wp-admin", "/config", "/.git", "/phpmyadmin"):
            client.get(ep, headers=h)
        return 6

    raise ValueError(f"Unknown scenario: {opt}")


def fmt_stats(values: list) -> str:
    clean = [v for v in values if v is not None]
    if not clean:
        return "N/A"
    return f"{min(clean):.2f} / {statistics.median(clean):.2f} / {max(clean):.2f}"


def main() -> None:
    tmp_dir = Path(tempfile.mkdtemp(prefix="jecrc_bench_"))
    orig_portal_log = portal_app.LOG_FILE
    orig_engine_log = engine_api.LOG_FILE
    orig_engine_inc = engine_api.INCIDENTS_FILE
    orig_block_file = blocklist.BLOCKED_IPS_FILE
    orig_gemini_key = os.getenv("GEMINI_API_KEY", "")
    orig_engine_key = os.getenv("ENGINE_API_KEY", "")

    if not orig_engine_key:
        os.environ["ENGINE_API_KEY"] = "benchmark-local-api-key-0123456789abcdef"
    api_headers = {"X-API-Key": os.environ["ENGINE_API_KEY"]}

    rows = []
    try:
        log_file = tmp_dir / "live_server.log"
        inc_file = tmp_dir / "incidents.json"
        blk_file = tmp_dir / "blocked_ips.json"

        portal_app.LOG_FILE = log_file
        engine_api.LOG_FILE = log_file
        engine_api.INCIDENTS_FILE = inc_file
        blocklist.BLOCKED_IPS_FILE = blk_file

        portal_client = portal_app.app.test_client()

        with TestClient(engine_api.app) as api_client:
            for opt, ip_addr, is_attack in SCENARIOS:
                for run_idx in range(1, N_RUNS + 1):
                    log_file.write_text("", encoding="utf-8")
                    inc_file.write_text("{}", encoding="utf-8")
                    blk_file.write_text("[]", encoding="utf-8")

                    # 1. Event generated
                    t_gen0 = time.perf_counter()
                    sent_count = dispatch_scenario(portal_client, opt)
                    event_generated_ts = utc_iso()

                    # 2. Alert raised (time to detect)
                    t_det0 = time.perf_counter()
                    flg_res = api_client.get("/api/flagged?limit=500", headers=api_headers)
                    flg_res.raise_for_status()
                    time_to_detect_ms = (time.perf_counter() - t_det0) * 1000.0
                    alert_raised_ts = utc_iso()
                    flagged_count = flg_res.json().get("count", 0)

                    # 3. Offline-fallback triage
                    os.environ["GEMINI_API_KEY"] = ""
                    t_off0 = time.perf_counter()
                    off_res = api_client.post("/api/triage", headers=api_headers, json={})
                    off_res.raise_for_status()
                    triage_offline_ms = (time.perf_counter() - t_off0) * 1000.0
                    triage_offline_ts = utc_iso()

                    # 4. Gemini-assisted triage (only if GEMINI_API_KEY is configured)
                    triage_gemini_ts = "N/A"
                    triage_gemini_ms = None
                    gemini_is_ai = False
                    if orig_gemini_key.strip() and not orig_gemini_key.startswith("replace-with-"):
                        os.environ["GEMINI_API_KEY"] = orig_gemini_key
                        t_gem0 = time.perf_counter()
                        gem_res = api_client.post("/api/triage", headers=api_headers, json={})
                        gem_res.raise_for_status()
                        triage_gemini_ms = (time.perf_counter() - t_gem0) * 1000.0
                        triage_gemini_ts = utc_iso()
                        gemini_is_ai = bool(gem_res.json().get("is_ai"))

                    # 5. Human-approved block & execution (attack scenarios only)
                    block_approved_ts = "N/A"
                    block_executed_ts = "N/A"
                    block_ms = None
                    case_closed_ts = "N/A"
                    case_close_ms = None

                    if is_attack:
                        block_approved_ts = utc_iso()
                        t_blk0 = time.perf_counter()
                        blk_res = api_client.post(
                            "/api/blocklist",
                            headers=api_headers,
                            json={"ip": ip_addr, "reason": f"Benchmark {opt}", "blocked_by": "benchmark"},
                        )
                        blk_res.raise_for_status()
                        block_ms = (time.perf_counter() - t_blk0) * 1000.0
                        block_executed_ts = utc_iso()

                        # 6. Case closed
                        inc_res = api_client.get("/api/incidents", headers=api_headers)
                        inc_res.raise_for_status()
                        inc_list = inc_res.json().get("incidents", [])
                        if inc_list:
                            inc_id = inc_list[0]["id"]
                            t_cls0 = time.perf_counter()
                            cls_res = api_client.patch(
                                f"/api/incidents/{inc_id}",
                                headers=api_headers,
                                json={"status": "Closed", "notes": f"Benchmark closed {opt}"},
                            )
                            cls_res.raise_for_status()
                            case_close_ms = (time.perf_counter() - t_cls0) * 1000.0
                            case_closed_ts = utc_iso()

                    rows.append(
                        {
                            "scenario": opt,
                            "run": run_idx,
                            "sent_requests": sent_count,
                            "flagged_events": flagged_count,
                            "event_generated_ts": event_generated_ts,
                            "alert_raised_ts": alert_raised_ts,
                            "time_to_detect_ms": round(time_to_detect_ms, 3),
                            "triage_offline_ts": triage_offline_ts,
                            "triage_offline_ms": round(triage_offline_ms, 3),
                            "triage_gemini_ts": triage_gemini_ts,
                            "triage_gemini_ms": round(triage_gemini_ms, 3) if triage_gemini_ms is not None else "N/A",
                            "gemini_is_ai": gemini_is_ai,
                            "block_approved_ts": block_approved_ts,
                            "block_executed_ts": block_executed_ts,
                            "block_ms": round(block_ms, 3) if block_ms is not None else "N/A",
                            "case_closed_ts": case_closed_ts,
                            "case_close_ms": round(case_close_ms, 3) if case_close_ms is not None else "N/A",
                        }
                    )
    finally:
        portal_app.LOG_FILE = orig_portal_log
        engine_api.LOG_FILE = orig_engine_log
        engine_api.INCIDENTS_FILE = orig_engine_inc
        blocklist.BLOCKED_IPS_FILE = orig_block_file
        os.environ["GEMINI_API_KEY"] = orig_gemini_key
        os.environ["ENGINE_API_KEY"] = orig_engine_key
        shutil.rmtree(tmp_dir, ignore_errors=True)

    metrics_dir = ROOT / "docs" / "metrics"
    metrics_dir.mkdir(parents=True, exist_ok=True)
    csv_path = metrics_dir / "results.csv"

    fieldnames = list(rows[0].keys())
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

    # Build docs/metrics/README.md
    md = [
        "# Lab-Simulated Benchmark Metrics (`N = 5` Runs per Scenario)",
        "",
        "> **Note:** All measurements below are **lab-simulated** on localhost using isolated temporary log, blocklist, and incident files via `scripts/benchmark.py`.",
        "",
        "## Test Environment",
        f"- **OS:** {platform.system()} {platform.release()} ({platform.machine()})",
        f"- **Python:** {platform.python_version()}",
        f"- **Runs per scenario:** {N_RUNS}",
        "- **Harness:** Flask `app.test_client()` + FastAPI `TestClient(engine_api.app)`",
        "",
        "## Summary Table (Min / Median / Max in ms)",
        "",
        "| Scenario | Flagged | Detect (ms) | Offline Triage (ms) | Gemini Triage (ms) | Block Exec (ms) | Case Close (ms) |",
        "|---|---:|---|---|---|---|---|",
    ]
    for opt, _, _ in SCENARIOS:
        srows = [r for r in rows if r["scenario"] == opt]
        det = [r["time_to_detect_ms"] for r in srows]
        off = [r["triage_offline_ms"] for r in srows]
        gem = [r["triage_gemini_ms"] for r in srows if isinstance(r["triage_gemini_ms"], float)]
        blk = [r["block_ms"] for r in srows if isinstance(r["block_ms"], float)]
        cls = [r["case_close_ms"] for r in srows if isinstance(r["case_close_ms"], float)]
        md.append(
            f"| `{opt}` | {srows[0]['flagged_events']} | {fmt_stats(det)} | {fmt_stats(off)} | {fmt_stats(gem)} | {fmt_stats(blk)} | {fmt_stats(cls)} |"
        )

    md += [
        "",
        "## How to Reproduce",
        "",
        "```powershell",
        ".\\venv\\Scripts\\python.exe scripts\\benchmark.py",
        "```",
        "",
        "Raw per-run timestamps and durations are stored in [results.csv](results.csv).",
    ]
    (metrics_dir / "README.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    print(f"BENCHMARK COMPLETE: {len(rows)} rows written.")


if __name__ == "__main__":
    main()
