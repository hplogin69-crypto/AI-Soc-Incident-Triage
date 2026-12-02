"""
Safe local verification script for JECRC SOC Console (scripts/verify_live.py).
Starts local services bound strictly to 127.0.0.1, runs the local attack simulator,
verifies SOAR blocklist 403 enforcement + cleanup, runs log_analyzer.py, confirms
the Streamlit dashboard loads, and terminates all started processes cleanly.
Does not print, log, or expose .env values or API keys.
"""

import http.cookiejar
import json
import os
import re
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dotenv import load_dotenv

load_dotenv()


def main():
    print("--- 1. Starting app.py (127.0.0.1:5000) ---")
    flask_proc = subprocess.Popen(
        [sys.executable, "app.py"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    time.sleep(2)

    test_block_ip = "203.0.113.250"
    blocked_during_test = False

    try:
        req = urllib.request.Request("http://127.0.0.1:5000/")
        with urllib.request.urlopen(req, timeout=3) as resp:
            print(f"Flask portal reachable: HTTP {resp.status}")
            assert resp.status == 200, f"Expected HTTP 200, got {resp.status}"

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
            assert err.code == 403, f"Expected HTTP 403, got {err.code}"
            assert "403 Forbidden: Blocked by JECRC SOC" in body

        print("--- 4. Running log_analyzer.py ---")
        la_res = subprocess.run(
            [sys.executable, "log_analyzer.py"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        print(f"Log analyzer exit code: {la_res.returncode}")
        assert la_res.returncode == 0, f"Log analyzer failed: {la_res.stderr}"

        print("--- 5. Verifying FastAPI engine_api (127.0.0.1:8000) ---")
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
                "8000",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            time.sleep(2)
            # Confirm unauthorized without X-API-Key
            unauth_req = urllib.request.Request("http://127.0.0.1:8000/api/health")
            try:
                urllib.request.urlopen(unauth_req, timeout=2)
                raise AssertionError("Expected HTTP 401 when X-API-Key is omitted")
            except urllib.error.HTTPError as err:
                print(f"Engine API unauthenticated check: HTTP {err.code}")
                assert err.code == 401

            # Confirm authenticated /api/health, /api/portal-status, /api/summary, /docs
            for path in ("/api/health", "/api/portal-status", "/api/summary", "/api/logs?limit=5"):
                auth_req = urllib.request.Request(
                    f"http://127.0.0.1:8000{path}",
                    headers={"X-API-Key": engine_key},
                )
                with urllib.request.urlopen(auth_req, timeout=3) as resp:
                    assert resp.status == 200
                    payload = json.loads(resp.read().decode("utf-8"))
                    print(f"Engine API {path}: HTTP {resp.status} (keys={list(payload.keys())[:4]})")

            with urllib.request.urlopen("http://127.0.0.1:8000/docs", timeout=3) as docs_resp:
                print(f"Engine API /docs: HTTP {docs_resp.status}")
                assert docs_resp.status == 200

            print("--- 5B. Verifying Node.js Console (127.0.0.1:3000) ---")
            summary_req = urllib.request.Request(
                "http://127.0.0.1:8000/api/summary",
                headers={"X-API-Key": engine_key},
            )
            with urllib.request.urlopen(summary_req, timeout=3) as sresp:
                engine_summary = json.loads(sresp.read().decode("utf-8"))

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
                "ENGINE_URL": "http://127.0.0.1:8000",
                "ENGINE_API_KEY": engine_key,
                "SESSION_SECRET": secrets.token_hex(32),
                "CONSOLE_USER": "verify_admin",
                "CONSOLE_PASSWORD_HASH": hash_res.stdout.strip(),
                "CONSOLE_PORT": "3000",
            }
            console_proc = subprocess.Popen(
                ["node", "server.js"],
                cwd=os.path.join(os.getcwd(), "console"),
                env=console_env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            try:
                time.sleep(2)
                jar = http.cookiejar.CookieJar()
                opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))

                with opener.open("http://127.0.0.1:3000/login", timeout=3) as lresp:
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
                    "http://127.0.0.1:3000/login",
                    data=form_data,
                    method="POST",
                )
                with opener.open(login_post, timeout=3) as hresp:
                    home_html = hresp.read().decode("utf-8")
                    assert hresp.status == 200
                    assert "JECRC SOC Console" in home_html
                    assert "Student Demo Lab" in home_html

                with opener.open("http://127.0.0.1:3000/console-api/home-data", timeout=3) as dresp:
                    home_data = json.loads(dresp.read().decode("utf-8"))
                    assert home_data["engineOnline"] is True
                    assert home_data["portalOnline"] is True
                    assert home_data["flaggedCount"] == engine_summary["flagged_count"]
                    assert home_data["blockedCount"] == engine_summary["blocked_count"]
                    print(
                        f"Node Console Home verified: portalOnline={home_data['portalOnline']}, "
                        f"flaggedCount={home_data['flaggedCount']}, blockedCount={home_data['blockedCount']}"
                    )

                with opener.open("http://127.0.0.1:3000/live-monitor", timeout=3) as mresp:
                    assert mresp.status == 200
                    assert "Coming soon" in mresp.read().decode("utf-8")
            finally:
                console_proc.terminate()
                try:
                    console_proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    console_proc.kill()
                print("Node Console process terminated cleanly.")
        finally:
            engine_proc.terminate()
            try:
                engine_proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                engine_proc.kill()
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

        flask_proc.terminate()
        try:
            flask_proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            flask_proc.kill()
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
        req_dash = urllib.request.Request("http://127.0.0.1:8502/")
        with urllib.request.urlopen(req_dash, timeout=3) as resp:
            print(f"Dashboard reachable: HTTP {resp.status}")
            assert resp.status == 200, f"Expected HTTP 200, got {resp.status}"
    finally:
        dash_proc.terminate()
        try:
            dash_proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            dash_proc.kill()
        print("Dashboard process terminated cleanly.")

    print("ALL VERIFICATION CHECKS PASSED.")


if __name__ == "__main__":
    main()
