"""
JECRC University, Jaipur - College Admission Portal (app.py)
A realistic, modern academic web portal for JECRC University (Jaipur, Rajasthan, India)
serving as the target system for the AI-Driven Incident Triage & Root Cause Analysis (RCA) System.
Runs on Port 5000 with comprehensive JSON Lines telemetry logging.
"""

import os
import json
from datetime import datetime, timezone
from pathlib import Path
from dotenv import load_dotenv
from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    session,
    flash,
    abort,
    g
)
from blocklist import get_block_info as is_ip_blocked

# Load environment configuration
load_dotenv()

app = Flask(__name__)
flask_secret = os.getenv("FLASK_SECRET_KEY")
if not flask_secret:
    raise RuntimeError("FLASK_SECRET_KEY environment variable is required in .env")
app.secret_key = flask_secret

# Telemetry log configuration
LOG_DIR = Path(__file__).resolve().parent / "logs"
LOG_FILE = LOG_DIR / "live_server.log"

# Ensure logs directory exists
LOG_DIR.mkdir(parents=True, exist_ok=True)

# Academic Course Directory (10 Courses for JECRC University, Jaipur)
DUMMY_COURSES = [
    {
        "id": "JU-CSE-101",
        "title": "B.Tech in CSE (Cybersecurity & Digital Forensics)",
        "degree_type": "B.Tech Engineering",
        "duration": "4 Years (8 Sems)",
        "credits": 160,
        "department": "Department of Computer Science & IT",
        "description": "Comprehensive program covering SOC telemetry monitoring, ethical hacking, network defense, digital forensics, cryptography, and cloud security architectures.",
        "image": "https://images.unsplash.com/photo-1550751827-4bd374c3f58b?auto=format&fit=crop&w=600&q=80"
    },
    {
        "id": "JU-CSE-102",
        "title": "B.Tech in Computer Science & Engineering",
        "degree_type": "B.Tech Engineering",
        "duration": "4 Years (8 Sems)",
        "credits": 160,
        "department": "Department of Computer Science & IT",
        "description": "Flagship engineering degree covering data structures, OS kernels, cloud architectures, database management, compiler theory, and full-stack software development.",
        "image": "https://images.unsplash.com/photo-1517694712202-14dd9538aa97?auto=format&fit=crop&w=600&q=80"
    },
    {
        "id": "JU-AI-201",
        "title": "M.Tech in Artificial Intelligence & Machine Learning",
        "degree_type": "M.Tech Postgraduate",
        "duration": "2 Years (4 Sems)",
        "credits": 72,
        "department": "School of Computer Applications & AI",
        "description": "Advanced neural networks, deep learning, computer vision, natural language processing, LLM alignment, and autonomous intelligent systems.",
        "image": "https://images.unsplash.com/photo-1620712943543-bcc4688e7485?auto=format&fit=crop&w=600&q=80"
    },
    {
        "id": "JU-DS-103",
        "title": "B.Tech in CSE (Data Science & Analytics)",
        "degree_type": "B.Tech Engineering",
        "duration": "4 Years (8 Sems)",
        "credits": 160,
        "department": "Department of Computer Science & IT",
        "description": "Statistical inference, big data computing with Apache Spark, predictive analytics, enterprise visualization, and business intelligence.",
        "image": "https://images.unsplash.com/photo-1551288049-bebda4e38f71?auto=format&fit=crop&w=600&q=80"
    },
    {
        "id": "JU-CC-202",
        "title": "M.Tech in Cloud Computing & DevOps",
        "degree_type": "M.Tech Postgraduate",
        "duration": "2 Years (4 Sems)",
        "credits": 70,
        "department": "Department of Computer Science & IT",
        "description": "Cloud-native infrastructure, Kubernetes microservices, infrastructure-as-code with Terraform, CI/CD pipelines, and enterprise cloud migration.",
        "image": "https://images.unsplash.com/photo-1451187580459-43490279c0fa?auto=format&fit=crop&w=600&q=80"
    },
    {
        "id": "JU-ECE-104",
        "title": "B.Tech in Electronics & Computer Engineering (IoT)",
        "degree_type": "B.Tech Engineering",
        "duration": "4 Years (8 Sems)",
        "credits": 160,
        "department": "Department of Electronics & Communication",
        "description": "Microcontrollers, embedded firmware, real-time operating systems, industrial IoT mesh networks, and sensor interface electronics.",
        "image": "https://images.unsplash.com/photo-1518770660439-4636190af475?auto=format&fit=crop&w=600&q=80"
    },
    {
        "id": "JU-SEC-203",
        "title": "M.Tech in Information & Cyber Network Security",
        "degree_type": "M.Tech Postgraduate",
        "duration": "2 Years (4 Sems)",
        "credits": 72,
        "department": "Department of Computer Science & IT",
        "description": "Enterprise security governance, incident response management, zero-trust network design, penetration testing, and digital forensics.",
        "image": "https://images.unsplash.com/photo-1563986768609-322da13575f3?auto=format&fit=crop&w=600&q=80"
    },
    {
        "id": "JU-MCA-105",
        "title": "Master of Computer Applications (MCA)",
        "degree_type": "Postgraduate Degree",
        "duration": "2 Years (4 Sems)",
        "credits": 80,
        "department": "School of Computer Applications",
        "description": "Enterprise software engineering, modern web applications, mobile computing, database architecture, and agile software development.",
        "image": "https://images.unsplash.com/photo-1498050108023-c5249f4df085?auto=format&fit=crop&w=600&q=80"
    },
    {
        "id": "JU-BCA-204",
        "title": "Bachelor of Computer Applications (BCA - Cloud & Cyber)",
        "degree_type": "Undergraduate Degree",
        "duration": "3 Years (6 Sems)",
        "credits": 120,
        "department": "School of Computer Applications",
        "description": "Foundational programming in Python, Java, web technologies, database management, and basic cybersecurity principles.",
        "image": "https://images.unsplash.com/photo-1635070041078-e363dbe005cb?auto=format&fit=crop&w=600&q=80"
    },
    {
        "id": "JU-ROB-106",
        "title": "B.Tech in Robotics & Autonomous Automation",
        "degree_type": "B.Tech Engineering",
        "duration": "4 Years (8 Sems)",
        "credits": 160,
        "department": "Department of Mechanical & Mechatronics",
        "description": "Kinematics, dynamics, computer vision for robots, LiDAR sensing, ROS2 robot programming, and industrial robotic automation.",
        "image": "https://images.unsplash.com/photo-1485827404703-89b55fcc595e?auto=format&fit=crop&w=600&q=80"
    }
]

# Dummy Admissions Records for JECRC University Admin Portal
DUMMY_APPLICATIONS = [
    {
        "id": "JU-2026-1042",
        "name": "Aarav Sharma",
        "email": "aarav.sharma@gmail.com",
        "course": "B.Tech in CSE (Cybersecurity & Digital Forensics)",
        "date": "2026-10-14",
        "status": "Admitted",
        "gpa": "94.2% (Class XII)"
    },
    {
        "id": "JU-2026-1088",
        "name": "Ananya Verma",
        "email": "ananya.verma@outlook.com",
        "course": "M.Tech in Artificial Intelligence & Machine Learning",
        "date": "2026-10-18",
        "status": "Under Review",
        "gpa": "8.85 CGPA"
    },
    {
        "id": "JU-2026-1120",
        "name": "Rohan Patel",
        "email": "rohan.patel.tech@gmail.com",
        "course": "B.Tech in Computer Science & Engineering",
        "date": "2026-10-21",
        "status": "Shortlisted",
        "gpa": "96.4% (JEE Main)"
    },
    {
        "id": "JU-2026-1155",
        "name": "Priya Iyer",
        "email": "priya.iyer@yahoo.com",
        "course": "M.Tech in Cloud Computing & DevOps",
        "date": "2026-10-25",
        "status": "Under Review",
        "gpa": "8.40 CGPA"
    },
    {
        "id": "JU-2026-1194",
        "name": "Vikram Singh Rathore",
        "email": "vikram.rathore@icloud.com",
        "course": "B.Tech in CSE (Data Science & Analytics)",
        "date": "2026-10-29",
        "status": "Admitted",
        "gpa": "92.8% (Class XII)"
    },
    {
        "id": "JU-2026-1230",
        "name": "Sneha Kulkarni",
        "email": "sneha.kulkarni@protonmail.com",
        "course": "B.Tech in Electronics & Computer Engineering (IoT)",
        "date": "2026-11-02",
        "status": "Under Review",
        "gpa": "89.6% (Class XII)"
    }
]


# ==============================================================================
# Security Telemetry Logging Hook
# ==============================================================================

@app.before_request
def initialize_request_telemetry():
    """Initializes per-request telemetry data container and enforces SOAR quarantine."""
    # Skip processing static assets, favicon, and unlogged health check
    if (
        request.path.startswith("/static/")
        or request.path == "/favicon.ico"
        or request.path == "/healthz"
    ):
        return None

    g.telemetry_inputs = {}
    g.is_blocked = False

    # Capture GET query parameters (e.g. course search)
    if request.args:
        for k, v in request.args.items():
            if k.lower() == "q":
                g.telemetry_inputs["query"] = str(v)[:200]
            else:
                g.telemetry_inputs[k] = str(v)[:200]

    # Capture POST form parameters (sanitize and truncate to 200 chars)
    if request.form:
        for k, v in request.form.items():
            k_lower = k.lower()
            # NEVER log passwords under any circumstance!
            if "password" in k_lower or "pass" in k_lower or "secret" in k_lower:
                continue
            g.telemetry_inputs[k] = str(v)[:200]

    # Determine IP address: priority to X-Forwarded-For (for testing & simulations)
    x_forwarded_for = (request.headers.get("X-Forwarded-For") or "").strip()
    if x_forwarded_for:
        forwarded_first = x_forwarded_for.split(",")[0].strip()
        client_ip = forwarded_first or (request.remote_addr or "127.0.0.1")
    else:
        client_ip = request.remote_addr or "127.0.0.1"

    g.client_ip = client_ip

    # Enforce SOAR Active Response Blocklist
    blocked, block_info = is_ip_blocked(client_ip)
    if blocked:
        g.is_blocked = True
        return render_template(
            "403_blocked.html",
            client_ip=client_ip,
            block_info=block_info or {
                "reason": "Flagged for malicious security events",
                "blocked_at": datetime.now(timezone.utc).isoformat(),
                "blocked_by": "JECRC SOC Console"
            }
        ), 403


@app.after_request
def write_telemetry_log(response):
    """
    Appends a structured JSON Line to logs/live_server.log for every incoming request.
    Extracts origin IP with X-Forwarded-For support to allow simulator tests.
    Skips static assets (/static/) and /favicon.ico.
    Includes 'blocked' boolean field (default False).
    """
    # Skip logging static assets, favicon noise, and unlogged health check
    if (
        request.path.startswith("/static/")
        or request.path == "/favicon.ico"
        or request.path == "/healthz"
    ):
        return response

    try:
        # Reuse client_ip resolved in before_request when available
        client_ip = getattr(g, "client_ip", None)
        if not client_ip:
            x_forwarded_for = (request.headers.get("X-Forwarded-For") or "").strip()
            if x_forwarded_for:
                client_ip = x_forwarded_for.split(",")[0].strip() or (request.remote_addr or "127.0.0.1")
            else:
                client_ip = request.remote_addr or "127.0.0.1"

        # Telemetry inputs collected during request execution
        inputs_data = getattr(g, "telemetry_inputs", {})
        is_blocked = getattr(g, "is_blocked", False)

        log_record = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "ip": client_ip,
            "method": request.method,
            "endpoint": request.path,
            "status": response.status_code,
            "inputs": inputs_data,
            "blocked": is_blocked
        }

        # Thread-safe atomic append using json.dumps for proper escaping
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(json.dumps(log_record, ensure_ascii=False) + "\n")

    except Exception as e:
        app.logger.error(f"Telemetry logging error: {e}")

    return response


# ==============================================================================
# Routes & Controllers
# ==============================================================================

@app.route("/healthz", methods=["GET"])
def healthz():
    """Lightweight unlogged health endpoint for local monitoring probes."""
    return "ok", 200, {"Content-Type": "text/plain; charset=utf-8"}


@app.route("/")
def index():
    """JECRC University Admission Portal Landing Page."""
    return render_template("index.html")


@app.route("/courses")
def courses():
    """
    Academic Course Catalog with live keyword filter.
    Query parameter 'q' is logged in inputs for SQLi / reconnaissance detection.
    """
    query = request.args.get("q", "").strip()
    if query:
        filtered = [
            c for c in DUMMY_COURSES
            if query.lower() in c["title"].lower()
            or query.lower() in c["department"].lower()
            or query.lower() in c["description"].lower()
        ]
    else:
        filtered = DUMMY_COURSES

    return render_template("courses.html", courses=filtered, query=query)


@app.route("/apply", methods=["GET", "POST"])
def apply():
    """
    Admission Application Form and Submission Processing.
    Form inputs are logged (and monitored for XSS / SQLi payloads).
    """
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip()
        course = request.form.get("course", "").strip()
        message = request.form.get("message", "").strip()

        # Simulated application persistence
        app_id = str(abs(hash(f"{name}-{email}-{datetime.now(timezone.utc)}")) % 90000 + 10000)

        # Show styled confirmation page
        return render_template(
            "apply.html",
            submitted=True,
            applicant_name=name or "Applicant",
            applicant_email=email,
            applicant_course=course,
            app_id=app_id
        )

    # Pre-select course from query parameter if provided
    selected_course = request.args.get("course", "")
    return render_template(
        "apply.html",
        submitted=False,
        available_courses=DUMMY_COURSES,
        selected_course=selected_course
    )


@app.route("/login", methods=["GET", "POST"])
def login():
    """
    Faculty & Staff Authentication Portal.
    Credentials: admin / password123
    Failed logins record inputs.login_result = 'FAILED' for brute force detection.
    """
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        g.telemetry_inputs["username"] = username[:200]

        if username == "admin" and password == "password123":
            g.telemetry_inputs["login_result"] = "SUCCESS"
            session["logged_in"] = True
            session["username"] = "admin"
            flash("Welcome back, Administrator. Session authorized.", "success")
            return redirect(url_for("admin"))
        else:
            g.telemetry_inputs["login_result"] = "FAILED"
            flash("Invalid staff credentials. Authentication failed.", "danger")
            return render_template("login.html"), 401

    if session.get("logged_in"):
        return redirect(url_for("admin"))

    return render_template("login.html")


@app.route("/admin")
def admin():
    """
    Protected Administration Panel.
    Requires active session; returns HTTP 403 Forbidden if not authenticated.
    """
    if not session.get("logged_in"):
        abort(403)

    return render_template("admin.html", applications=DUMMY_APPLICATIONS)


@app.route("/logout")
def logout():
    """Terminates administrative session."""
    session.clear()
    flash("You have been signed out successfully.", "info")
    return redirect(url_for("login"))


# ==============================================================================
# Custom Error Handlers (403 Forbidden & 404 Not Found)
# ==============================================================================

@app.errorhandler(403)
def forbidden_handler(error):
    """Custom styled 403 Forbidden handler."""
    return render_template("403.html"), 403


@app.errorhandler(404)
def not_found_handler(error):
    """Custom styled 404 Not Found handler."""
    return render_template("404.html"), 404


# ==============================================================================
# Server Execution
# ==============================================================================

if __name__ == "__main__":
    print(f"[*] Starting JECRC University Admission Portal (Jaipur, Rajasthan, India) on http://127.0.0.1:5000")
    print(f"[*] Telemetry live log target: {LOG_FILE}")
    print(f"[*] Production mode: debug=False")
    app.run(host="127.0.0.1", port=5000, debug=False)
