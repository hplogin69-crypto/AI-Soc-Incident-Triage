"""
Safe local verification script for JECRC SOC Console (scripts/verify_live.py).
Verifies target portal (5000), attack_simulator.py, blocklist 403 enforcement,
log_analyzer.py, FastAPI engine_api, Node.js console (Home + Live Threat Monitor),
3-way KPI parity (Engine /api/summary == Node Monitor == Streamlit KPI logic),
and Streamlit dashboard HTTP 200 without printing .env secrets or killing user processes.
"""

import http.cookiejar
import json
import os
import re
import secrets
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from dotenv import load_dotenv

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from log_analyzer import analyze_logs, read_logs_from_file  # noqa: E402

load_dotenv()


def is_port_open(port: int, host: str = "127.0.0.1") -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.5)
        return s.connect_ex((host, port)) == 0


def kill_proc_tree(proc):
    """Terminates a subprocess and its Windows venv child processes cleanly."""
    if proc is None or proc.poll() is not None:
        return
    if os.name == "nt":
        subprocess.run(
            ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
            capture_output=True,
            timeout=5,
        )
    else:
        proc.terminate()
    try:
        proc.wait(timeout=3)
    except subprocess.TimeoutExpired:
        proc.kill()


def main():
    flask_proc = None
    if is_port_open(5000):
        print("--- 1. Reusing already-running app.py (127.0.0.1:5000) ---")
    else:
        print("--- 1. Starting app.py (127.0.0.1:5000) ---")
        flask_proc = subprocess.Popen(
            [sys.executable, "app.py"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        time.sleep(2)

    test_block_ip = "203.0.113.250"
    blocked_during_test = False
    engine_port = 8002 if is_port_open(8000) else 8000
    console_port = 3002

    try:
        with urllib.request.urlopen(urllib.request.Request("http://127.0.0.1:5000/"), timeout=3) as resp:
            print(f"Flask portal reachable: HTTP {resp.status}")
            assert resp.status == 200

        portal_has_healthz = False
        try:
            with urllib.request.urlopen(urllib.request.Request("http://127.0.0.1:5000/healthz"), timeout=2) as hresp:
                portal_has_healthz = hresp.status == 200 and hresp.read().decode("utf-8") == "ok"
        except urllib.error.HTTPError:
            portal_has_healthz = False
        print(f"Portal /healthz available on :5000: {portal_has_healthz}")

        print("--- 2. Running attack_simulator.py --all ---")
        sim_res = subprocess.run(
            [sys.executable, "attack_simulator.py", "--all"],
            capture_output=True,
            text=True,
            timeout=20,
        )
        print(f"Simulator exit code: {sim_res.returncode}")
        assert sim_res.returncode == 0, f"Simulator failed: {sim_res.stderr}"

        print("--- 3. Verifying live SOAR blocklist 403 enforcement ---")
        blk_res = subprocess.run(
            [
                sys.executable,
                "blocklist.py",
                "block",
                test_block_ip,
                "--reason",
                "Live verification test",
                "--blocked-by",
                "verify_live",
            ],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if blk_res.returncode == 0:
            blocked_during_test = True

        blocked_req = urllib.request.Request(
            "http://127.0.0.1:5000/admin",
            headers={"X-Forwarded-For": test_block_ip},
        )
        try:
            urllib.request.urlopen(blocked_req, timeout=3)
            raise AssertionError("Expected HTTP 403 for blocked IP, but request succeeded")
        except urllib.error.HTTPError as err:
            body = err.read().decode("utf-8", errors="replace")
            print(f"Blocked IP check: HTTP {err.code}")
            assert err.code == 403
            assert "403 Forbidden: Blocked by JECRC SOC" in body
        finally:
            if blocked_during_test:
                subprocess.run(
                    [sys.executable, "blocklist.py", "unblock", test_block_ip],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                blocked_during_test = False
                print(f"Cleaned up temporary blocklist entry for {test_block_ip}.")

        print("--- 4. Running log_analyzer.py ---")
        la_res = subprocess.run(
            [sys.executable, "log_analyzer.py"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        print(f"Log analyzer exit code: {la_res.returncode}")
        assert la_res.returncode == 0, f"Log analyzer failed: {la_res.stderr}"

        print(f"--- 5. Verifying FastAPI engine_api (127.0.0.1:{engine_port}) ---")
        engine_key = os.getenv("ENGINE_API_KEY", "").strip()
        assert engine_key, "ENGINE_API_KEY must be set in .env before running live check"
        engine_proc = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "uvicorn",
                "engine_api:app",
                "--host",
                "127.0.0.1",
                "--port",
                str(engine_port),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            time.sleep(2)
            base_engine = f"http://127.0.0.1:{engine_port}"
            try:
                urllib.request.urlopen(urllib.request.Request(f"{base_engine}/api/health"), timeout=2)
                raise AssertionError("Expected HTTP 401 when X-API-Key is omitted")
            except urllib.error.HTTPError as err:
                print(f"Engine API unauthenticated check: HTTP {err.code}")
                assert err.code == 401

            for path in ("/api/health", "/api/portal-status", "/api/summary", "/api/logs?limit=5"):
                auth_req = urllib.request.Request(
                    f"{base_engine}{path}",
                    headers={"X-API-Key": engine_key},
                )
                with urllib.request.urlopen(auth_req, timeout=3) as resp:
                    assert resp.status == 200
                    payload = json.loads(resp.read().decode("utf-8"))
                    print(f"Engine API {path}: HTTP {resp.status} (keys={list(payload.keys())[:4]})")

            with urllib.request.urlopen(f"{base_engine}/docs", timeout=3) as docs_resp:
                print(f"Engine API /docs: HTTP {docs_resp.status}")
                assert docs_resp.status == 200

            print(f"--- 5B. Verifying Node.js Console (127.0.0.1:{console_port}) ---")
            eph_pass = secrets.token_urlsafe(16)
            hash_res = subprocess.run(
                [
                    "node",
                    "-e",
                    "const b=require('./console/node_modules/bcryptjs'); process.stdout.write(b.hashSync(process.env.EPH_PW, 8));",
                ],
                env={**os.environ, "EPH_PW": eph_pass},
                capture_output=True,
                text=True,
                timeout=10,
                check=True,
            )
            console_env = {
                **os.environ,
                "ENGINE_URL": base_engine,
                "ENGINE_API_KEY": engine_key,
                "SESSION_SECRET": secrets.token_hex(32),
                "CONSOLE_USER": "verify_admin",
                "CONSOLE_PASSWORD_HASH": hash_res.stdout.strip(),
                "CONSOLE_PORT": str(console_port),
            }
            console_proc = subprocess.Popen(
                ["node", "server.js"],
                cwd=str(ROOT_DIR / "console"),
                env=console_env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            try:
                time.sleep(2)
                assert console_proc.poll() is None, "Node console exited prematurely"
                base_console = f"http://127.0.0.1:{console_port}"
                jar = http.cookiejar.CookieJar()
                opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))

                with opener.open(f"{base_console}/login", timeout=3) as lresp:
                    login_html = lresp.read().decode("utf-8")
                    assert lresp.status == 200
                csrf_match = re.search(r'name="_csrf"\s+value="([^"]+)"', login_html)
                assert csrf_match, "Missing CSRF token on /login page"

                form_data = urllib.parse.urlencode(
                    {
                        "_csrf": csrf_match.group(1),
                        "username": "verify_admin",
                        "password": eph_pass,
                    }
                ).encode("utf-8")
                login_post = urllib.request.Request(
                    f"{base_console}/login",
                    data=form_data,
                    method="POST",
                )
                with opener.open(login_post, timeout=3) as hresp:
                    home_html = hresp.read().decode("utf-8")
                    assert hresp.status == 200
                    assert "JECRC SOC Console" in home_html
                    assert "Student Demo Lab" in home_html

                summary_req = urllib.request.Request(
                    f"{base_engine}/api/summary",
                    headers={"X-API-Key": engine_key},
                )
                # Fetch /api/summary BEFORE /console-api/monitor-data (which runs /api/summary BEFORE /api/portal-status)
                with urllib.request.urlopen(summary_req, timeout=3) as sresp_before:
                    engine_sum_before = json.loads(sresp_before.read().decode("utf-8"))
                parsed = read_logs_from_file(ROOT_DIR / "logs" / "live_server.log")
                flagged = analyze_logs(parsed)

                with opener.open(f"{base_console}/console-api/monitor-data", timeout=3) as mdresp:
                    mon_data = json.loads(mdresp.read().decode("utf-8"))

                st_total = len(parsed)
                st_flagged = len(flagged)
                st_sqli = sum(1 for e in flagged if "SQL Injection" in e.get("type", ""))
                st_xss = sum(1 for e in flagged if "Cross-Site Scripting" in e.get("type", ""))
                st_bf = sum(1 for e in flagged if "Brute Force" in e.get("type", ""))
                st_probe = sum(1 for e in flagged if "Probing" in e.get("type", ""))
                st_comp = sum(1 for e in flagged if "Account Compromise" in e.get("type", ""))

                assert mon_data["engineOnline"] is True
                if portal_has_healthz:
                    assert mon_data["portalOnline"] is True
                else:
                    print("Note: Skipping portalOnline=True assertion because existing :5000 app.py predates /healthz (restart app.py to enable).")
                assert mon_data["totalRequests"] == engine_sum_before["total_requests"] == st_total
                assert mon_data["flaggedCount"] == engine_sum_before["flagged_count"] == st_flagged
                assert mon_data["blockedCount"] == engine_sum_before["blocked_count"]
                assert mon_data["sqliCount"] == engine_sum_before["per_type_counts"].get("SQL Injection (SQLi)", 0) == st_sqli
                assert mon_data["xssCount"] == engine_sum_before["per_type_counts"].get("Cross-Site Scripting (XSS)", 0) == st_xss
                assert mon_data["bruteForceCount"] == engine_sum_before["per_type_counts"].get("Brute Force Attack", 0) == st_bf
                assert mon_data["probingCount"] == engine_sum_before["per_type_counts"].get("Unauthorized Probing / Recon", 0) == st_probe
                assert mon_data["compromiseCount"] == engine_sum_before["per_type_counts"].get("Possible Account Compromise", 0) == st_comp
                print(
                    f"Exact 3-way parity verified (Streamlit == Engine /api/summary == Node Monitor): "
                    f"total={st_total}, flagged={st_flagged}, sqli={st_sqli}, xss={st_xss}, "
                    f"bf={st_bf}, probing={st_probe}, compromise={st_comp}"
                )

                with opener.open(f"{base_console}/live-monitor", timeout=3) as mresp:
                    monitor_html = mresp.read().decode("utf-8")
                    assert mresp.status == 200
                    assert "Live Threat Monitor" in monitor_html
                    assert "/vendor/plotly.min.js" in monitor_html
                    assert "/js/time-format.js" in monitor_html
                    assert "Attack Vector Distribution" in monitor_html
                    assert 'aria-label="JECRC SOC Console, go to Home"' in monitor_html
                    assert 'aria-controls="console-sidebar"' in monitor_html
                    if mon_data["flaggedCount"] > 0:
                        assert "IST" in monitor_html

                with opener.open(f"{base_console}/triage", timeout=3) as tresp:
                    assert tresp.status == 200
                    triage_html = tresp.read().decode("utf-8")
                    assert "AI Incident Triage" in triage_html
                    assert "SOAR Active Response" in triage_html

                triage_csrf_match = re.search(r'name="csrf-token"\s+content="([^"]+)"', triage_html)
                assert triage_csrf_match, "Missing CSRF meta token on /triage"
                triage_csrf = triage_csrf_match.group(1)

                # 5C. Verify Phase M4: 127.0.0.1 refusal, AI triage (no auto-block), block -> 403 -> unblock -> 200, PDF stream
                e2e_ip = "203.0.113.251"
                e2e_blocked = False
                try:
                    # Refusal check on 127.0.0.1
                    refusal_req = urllib.request.Request(
                        f"{base_console}/console-api/blocklist",
                        data=json.dumps({"ip": "127.0.0.1", "reason": "Verify refusal"}).encode("utf-8"),
                        headers={"Content-Type": "application/json", "X-CSRF-Token": triage_csrf},
                        method="POST",
                    )
                    try:
                        opener.open(refusal_req, timeout=5)
                        raise AssertionError("Expected HTTP 400 when blocking 127.0.0.1")
                    except urllib.error.HTTPError as herr:
                        assert herr.code == 400
                        refusal_body = json.loads(herr.read().decode("utf-8"))
                        assert "Self-lockout" in refusal_body.get("error", "")

                    # Run triage (must NOT auto-block any IP)
                    blk_before_req = urllib.request.Request(
                        f"{base_engine}/api/blocklist",
                        headers={"X-API-Key": engine_key},
                    )
                    with urllib.request.urlopen(blk_before_req, timeout=3) as bres:
                        blk_before = json.loads(bres.read().decode("utf-8"))["blocked"]

                    tri_req = urllib.request.Request(
                        f"{base_console}/console-api/triage",
                        data=json.dumps({"limit": 10}).encode("utf-8"),
                        headers={"Content-Type": "application/json", "X-CSRF-Token": triage_csrf},
                        method="POST",
                    )
                    with opener.open(tri_req, timeout=185) as tri_resp:
                        assert tri_resp.status == 200
                        tri_json = json.loads(tri_resp.read().decode("utf-8"))
                        assert tri_json.get("ok") is True
                        assert len(tri_json["triage"]["reportMarkdown"]) > 20
                        print(f"Triage verified via {tri_json['triage']['modeLabel']} ({tri_json['triage']['eventCount']} events).")

                    with urllib.request.urlopen(blk_before_req, timeout=3) as bres_after:
                        blk_after = json.loads(bres_after.read().decode("utf-8"))["blocked"]
                    assert len(blk_after) == len(blk_before), "AI triage must never auto-block IPs"

                    # Home should now show recorded triage run (replacing "Not run yet")
                    with opener.open(f"{base_console}/console-api/home-data", timeout=3) as hd_resp:
                        home_data = json.loads(hd_resp.read().decode("utf-8"))
                        assert home_data["lastTriageRun"] != "Not run yet"

                    # Block e2e_ip via console -> confirm 403 + blocked=true in log -> unblock -> confirm 200
                    blk_req = urllib.request.Request(
                        f"{base_console}/console-api/blocklist",
                        data=json.dumps({"ip": e2e_ip, "reason": "M4 end-to-end verification"}).encode("utf-8"),
                        headers={"Content-Type": "application/json", "X-CSRF-Token": triage_csrf},
                        method="POST",
                    )
                    with opener.open(blk_req, timeout=5) as bpost:
                        assert bpost.status == 201
                        e2e_blocked = True

                    try:
                        urllib.request.urlopen(
                            urllib.request.Request("http://127.0.0.1:5000/", headers={"X-Forwarded-For": e2e_ip}),
                            timeout=3,
                        )
                        raise AssertionError(f"Expected HTTP 403 for quarantined IP {e2e_ip}")
                    except urllib.error.HTTPError as p403:
                        assert p403.code == 403
                        body_403 = p403.read().decode("utf-8")
                        assert "Access Denied" in body_403 or "403" in body_403

                    log_tail_records = read_logs_from_file(ROOT_DIR / "logs" / "live_server.log")
                    assert any(
                        e.get("ip") == e2e_ip and e.get("blocked") is True
                        for e, _ in log_tail_records[-5:]
                    ), f"Expected blocked=true log record for {e2e_ip}"

                    unblk_req = urllib.request.Request(
                        f"{base_console}/console-api/unblock",
                        data=json.dumps({"ip": e2e_ip}).encode("utf-8"),
                        headers={"Content-Type": "application/json", "X-CSRF-Token": triage_csrf},
                        method="POST",
                    )
                    with opener.open(unblk_req, timeout=5) as uresp:
                        assert uresp.status == 200
                        e2e_blocked = False

                    with urllib.request.urlopen(
                        urllib.request.Request("http://127.0.0.1:5000/", headers={"X-Forwarded-For": e2e_ip}),
                        timeout=3,
                    ) as p200:
                        assert p200.status == 200

                    # Stream PDF report through console
                    pdf_form = urllib.parse.urlencode({"_csrf": triage_csrf}).encode("utf-8")
                    pdf_req = urllib.request.Request(
                        f"{base_console}/console-api/report-pdf",
                        data=pdf_form,
                        method="POST",
                    )
                    with opener.open(pdf_req, timeout=65) as pdf_resp:
                        assert pdf_resp.status == 200
                        assert "application/pdf" in pdf_resp.headers.get("Content-Type", "")
                        pdf_bytes = pdf_resp.read()
                        assert pdf_bytes.startswith(b"%PDF-")

                    print("Phase M4 E2E verified (127.0.0.1 refusal, triage without auto-block, block->403->unblock->200, PDF export).")
                finally:
                    if e2e_blocked:
                        subprocess.run(
                            [sys.executable, "blocklist.py", "unblock", e2e_ip],
                            capture_output=True,
                            text=True,
                            timeout=5,
                        )
            finally:
                kill_proc_tree(console_proc)
                print("Node Console process terminated cleanly.")
        finally:
            kill_proc_tree(engine_proc)
            print("Engine API process terminated cleanly.")

    finally:
        if blocked_during_test:
            subprocess.run(
                [sys.executable, "blocklist.py", "unblock", test_block_ip],
                capture_output=True,
                text=True,
                timeout=5,
            )
            print(f"Cleaned up temporary blocklist entry for {test_block_ip}.")

        if flask_proc is not None:
            kill_proc_tree(flask_proc)
            print("Flask portal process terminated cleanly.")

    print("--- 6. Verifying Streamlit dashboard load (127.0.0.1:8502) ---")
    dash_proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "streamlit",
            "run",
            "dashboard.py",
            "--server.headless",
            "true",
            "--server.address",
            "127.0.0.1",
            "--server.port",
            "8502",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    time.sleep(3)
    try:
        with urllib.request.urlopen(urllib.request.Request("http://127.0.0.1:8502/"), timeout=3) as resp:
            print(f"Dashboard reachable: HTTP {resp.status}")
            assert resp.status == 200
    finally:
        kill_proc_tree(dash_proc)
        print("Dashboard process terminated cleanly.")

    print("ALL VERIFICATION CHECKS PASSED.")


if __name__ == "__main__":
    main()
