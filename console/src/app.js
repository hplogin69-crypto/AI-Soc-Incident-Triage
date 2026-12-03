/**
 * JECRC SOC Console Express application factory (console/src/app.js).
 * Security highlights:
 * - Strict helmet CSP (self-hosted fonts/CSS/JS only; no inline scripts/styles)
 * - express-session (httpOnly, sameSite=strict)
 * - csrf-csrf Double Submit Cookie protection on all state-changing requests
 * - Rate-limited login with bcryptjs comparison & generic error messages
 * - Server-to-server engine calls only; browser never touches :8000 or sees keys
 */

const crypto = require("node:crypto");
const path = require("node:path");
const bcrypt = require("bcryptjs");
const cookieParser = require("cookie-parser");
const { doubleCsrf } = require("csrf-csrf");
const express = require("express");
const rateLimit = require("express-rate-limit");
const session = require("express-session");
const helmet = require("helmet");

const {
  buildDashboardViewModel,
  buildMonitorViewModel,
  buildTriageViewModel,
  buildIncidentsViewModel,
  buildPlaybooksViewModel,
  normalizeOsintProfile,
  buildOsintViewModel,
  formatDisplayTimestamp,
  MODULES,
} = require("./posture");

// Precomputed dummy hash to keep failed username checks constant-work against timing leaks
const DUMMY_BCRYPT_HASH = bcrypt.hashSync("dummy-timing-guard-value", 10);

function timingSafeUserEqual(inputUser, expectedUser) {
  const a = Buffer.from(String(inputUser || ""), "utf8");
  const b = Buffer.from(String(expectedUser || ""), "utf8");
  if (a.length !== b.length) {
    return false;
  }
  return crypto.timingSafeEqual(a, b);
}

function createApp({ config, engineClient, loginRateLimitMax = 20 }) {
  const app = express();
  const rootDir = path.resolve(__dirname, "..");
  // Scoped per app instance so Home tracks the latest triage run cleanly without cross-test leakage
  let latestTriageMeta = null;

  app.set("trust proxy", false);
  app.set("view engine", "ejs");
  app.set("views", path.join(rootDir, "views"));

  // Strict security headers & Content-Security-Policy:
  // - scriptSrc remains strictly 'self' (no inline scripts, no external CDN)
  // - styleSrc allows 'unsafe-inline' solely for Plotly.js chart/modebar style injection
  app.use(
    helmet({
      contentSecurityPolicy: {
        directives: {
          defaultSrc: ["'self'"],
          scriptSrc: ["'self'"],
          styleSrc: ["'self'", "'unsafe-inline'"],
          fontSrc: ["'self'"],
          imgSrc: ["'self'", "data:"],
          connectSrc: ["'self'"],
          objectSrc: ["'none'"],
          frameAncestors: ["'none'"],
          baseUri: ["'self'"],
          formAction: ["'self'"],
        },
      },
    })
  );

  app.use(express.static(path.join(rootDir, "public")));
  app.use(express.urlencoded({ extended: false }));
  app.use(express.json({ limit: "64kb" }));
  app.use(cookieParser(config.sessionSecret));

  app.use(
    session({
      name: "jecrc_soc.sid",
      secret: config.sessionSecret,
      resave: false,
      saveUninitialized: false,
      cookie: {
        httpOnly: true,
        sameSite: "strict",
        secure: false, // Console binds strictly to localhost http://127.0.0.1:3000
        maxAge: 8 * 60 * 60 * 1000,
      },
    })
  );

  const { invalidCsrfTokenError, generateCsrfToken, doubleCsrfProtection } = doubleCsrf({
    getSecret: () => config.sessionSecret,
    getSessionIdentifier: (req) => req.sessionID || "",
    cookieName: "jecrc_soc.csrf",
    cookieOptions: {
      sameSite: "strict",
      path: "/",
      secure: false,
      httpOnly: true,
    },
    getCsrfTokenFromRequest: (req) =>
      req.headers["x-csrf-token"] || (req.body && req.body._csrf),
  });

  function getUserInitials(username) {
    const clean = String(username || "").trim();
    if (!clean) return "SO";
    const parts = clean.split(/[\s._-]+/).filter(Boolean);
    if (parts.length >= 2) {
      return (parts[0][0] + parts[1][0]).toUpperCase();
    }
    return clean.slice(0, 2).toUpperCase();
  }

  // Expose session, path, initials, and timezone config safely to every rendered page
  app.use((req, res, next) => {
    const username = req.session && req.session.user ? req.session.user.username : null;
    res.locals.currentUser = username;
    res.locals.userInitials = getUserInitials(username);
    res.locals.currentPath = req.path;
    res.locals.consoleTimezone = config.consoleTimezone || "Asia/Kolkata";
    next();
  });

  const loginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: loginRateLimitMax,
    standardHeaders: true,
    legacyHeaders: false,
    handler: (req, res) => {
      req.session.csrfInit = true;
      const csrfToken = generateCsrfToken(req, res);
      res.status(429).render("login", {
        csrfToken,
        errorMessage: "Too many login attempts. Please wait and try again later.",
      });
    },
  });

  function requireAuth(req, res, next) {
    if (req.session && req.session.user) {
      return next();
    }
    if (req.path.startsWith("/console-api/")) {
      return res.status(401).json({ error: "Authentication required." });
    }
    return res.redirect("/login");
  }

  // ==========================================================================
  // Authentication Routes
  // ==========================================================================

  app.get("/login", (req, res) => {
    if (req.session && req.session.user) {
      return res.redirect("/");
    }
    // Persist pre-auth session so CSRF session identifier stays consistent on POST /login
    req.session.csrfInit = true;
    const csrfToken = generateCsrfToken(req, res);
    return res.render("login", {
      csrfToken,
      errorMessage: null,
    });
  });

  app.post("/login", loginLimiter, doubleCsrfProtection, async (req, res, next) => {
    try {
      const username = String((req.body && req.body.username) || "").trim();
      const password = String((req.body && req.body.password) || "");

      const userMatches = timingSafeUserEqual(username, config.consoleUser);
      const hashToCheck = userMatches ? config.consolePasswordHash : DUMMY_BCRYPT_HASH;
      const passwordMatches = await bcrypt.compare(password, hashToCheck);

      if (!userMatches || !passwordMatches) {
        req.session.csrfInit = true;
        const csrfToken = generateCsrfToken(req, res, { overwrite: true });
        return res.status(401).render("login", {
          csrfToken,
          errorMessage: "Invalid username or password.",
        });
      }

      return req.session.regenerate((regenErr) => {
        if (regenErr) {
          return next(regenErr);
        }
        req.session.user = { username: config.consoleUser };
        return res.redirect(303, "/");
      });
    } catch (err) {
      return next(err);
    }
  });

  app.post("/logout", requireAuth, doubleCsrfProtection, (req, res, next) => {
    req.session.destroy((err) => {
      if (err) {
        return next(err);
      }
      res.clearCookie("jecrc_soc.sid");
      res.clearCookie("jecrc_soc.csrf");
      return res.redirect(303, "/login");
    });
  });

  // ==========================================================================
  // Protected Console Pages
  // ==========================================================================

  app.get("/", requireAuth, async (req, res) => {
    const snapshot = await engineClient.fetchHomeSnapshot();
    const effectiveTriageMeta =
      latestTriageMeta || (req.session && req.session.lastTriage ? req.session.lastTriage : null);
    const viewModel = buildDashboardViewModel(snapshot, config.consoleTimezone, effectiveTriageMeta);
    const csrfToken = generateCsrfToken(req, res, { overwrite: true });

    res.render("home", {
      csrfToken,
      vm: viewModel,
    });
  });

  app.get("/live-monitor", requireAuth, async (req, res) => {
    const snapshot = await engineClient.fetchMonitorSnapshot();
    const monitorVm = buildMonitorViewModel(snapshot, config.consoleTimezone);
    const csrfToken = generateCsrfToken(req, res, { overwrite: true });

    res.render("live-monitor", {
      csrfToken,
      vm: monitorVm,
      navModules: MODULES,
    });
  });

  app.get("/triage", requireAuth, async (req, res) => {
    const snapshot = await engineClient.fetchTriageSnapshot();
    const triageVm = buildTriageViewModel(
      snapshot,
      config.consoleTimezone,
      (req.session && req.session.lastTriage) || null
    );
    const csrfToken = generateCsrfToken(req, res, { overwrite: true });

    res.render("triage", {
      csrfToken,
      vm: triageVm,
      navModules: MODULES,
    });
  });

  app.get("/incidents", requireAuth, async (req, res) => {
    const snapshot = await engineClient.fetchIncidentsSnapshot();
    const incidentsVm = buildIncidentsViewModel(snapshot, config.consoleTimezone);
    const csrfToken = generateCsrfToken(req, res, { overwrite: true });

    res.render("incidents", {
      csrfToken,
      vm: incidentsVm,
      navModules: MODULES,
    });
  });

  app.get("/playbooks", requireAuth, async (req, res) => {
    const snapshot = await engineClient.fetchPlaybooksSnapshot();
    const playbooksVm = buildPlaybooksViewModel(snapshot, config.consoleTimezone, req.query);
    const csrfToken = generateCsrfToken(req, res, { overwrite: true });

    res.render("playbooks", {
      csrfToken,
      vm: playbooksVm,
      navModules: MODULES,
    });
  });

  app.get("/osint", requireAuth, async (req, res) => {
    const requestedIp = req.query && typeof req.query.ip === "string" ? req.query.ip.trim() : "";
    const snapshot = await engineClient.fetchOsintSnapshot();
    let selectedProfile = null;
    let lookupError = null;
    if (requestedIp && snapshot.engineOnline) {
      try {
        selectedProfile = await engineClient.lookupOsintIp(requestedIp);
      } catch (err) {
        lookupError = (err && err.detail) || "Invalid IP address or lookup unavailable.";
      }
    }
    const osintVm = buildOsintViewModel(snapshot, config.consoleTimezone, selectedProfile);
    const csrfToken = generateCsrfToken(req, res, { overwrite: true });

    res.render("osint", {
      csrfToken,
      vm: osintVm,
      navModules: MODULES,
      lookupError,
    });
  });

  // ==========================================================================
  // Authenticated Browser-to-Express API (for Refresh / Auto-Refresh / Clear Logs)
  // ==========================================================================

  app.get("/console-api/home-data", requireAuth, async (req, res) => {
    const snapshot = await engineClient.fetchHomeSnapshot();
    const effectiveTriageMeta =
      latestTriageMeta || (req.session && req.session.lastTriage ? req.session.lastTriage : null);
    const viewModel = buildDashboardViewModel(snapshot, config.consoleTimezone, effectiveTriageMeta);
    res.json(viewModel);
  });

  app.get("/console-api/monitor-data", requireAuth, async (req, res) => {
    const snapshot = await engineClient.fetchMonitorSnapshot();
    const monitorVm = buildMonitorViewModel(snapshot, config.consoleTimezone);
    res.json(monitorVm);
  });

  app.get("/console-api/triage-data", requireAuth, async (req, res) => {
    const snapshot = await engineClient.fetchTriageSnapshot();
    const triageVm = buildTriageViewModel(
      snapshot,
      config.consoleTimezone,
      (req.session && req.session.lastTriage) || null
    );
    res.json(triageVm);
  });

  app.get("/console-api/incidents-data", requireAuth, async (req, res) => {
    const snapshot = await engineClient.fetchIncidentsSnapshot();
    const incidentsVm = buildIncidentsViewModel(snapshot, config.consoleTimezone);
    res.json(incidentsVm);
  });

  app.patch("/console-api/incidents/:id", requireAuth, doubleCsrfProtection, async (req, res) => {
    const incidentId = String((req.params && req.params.id) || "").trim();
    const status = req.body && typeof req.body.status === "string" ? req.body.status.trim() : "";
    const notes = req.body && req.body.notes !== undefined && req.body.notes !== null ? String(req.body.notes) : "";

    if (!incidentId) {
      return res.status(400).json({ ok: false, error: "Incident ID is required." });
    }
    if (!status) {
      return res.status(400).json({ ok: false, error: "Incident status is required." });
    }

    try {
      const result = await engineClient.updateIncident(incidentId, { status, notes });
      const snapshot = await engineClient.fetchIncidentsSnapshot();
      const incidentsVm = buildIncidentsViewModel(snapshot, config.consoleTimezone);
      return res.json({
        ok: true,
        incident: result.incident,
        incidentsVm,
      });
    } catch (err) {
      const code =
        err && (err.status === 400 || err.status === 404 || err.status === 422) ? err.status : 502;
      return res.status(code).json({
        ok: false,
        error:
          (err && err.detail) ||
          "Unable to update incident case: Engine API is unreachable or rejected the update.",
      });
    }
  });

  app.get("/console-api/playbooks-data", requireAuth, async (req, res) => {
    const snapshot = await engineClient.fetchPlaybooksSnapshot();
    const playbooksVm = buildPlaybooksViewModel(snapshot, config.consoleTimezone, req.query);
    res.json(playbooksVm);
  });

  app.get("/console-api/osint-data", requireAuth, async (req, res) => {
    const requestedIp = req.query && typeof req.query.ip === "string" ? req.query.ip.trim() : "";
    const snapshot = await engineClient.fetchOsintSnapshot();
    let selectedProfile = null;
    if (requestedIp && snapshot.engineOnline) {
      try {
        selectedProfile = await engineClient.lookupOsintIp(requestedIp);
      } catch (_err) {
        selectedProfile = null;
      }
    }
    const osintVm = buildOsintViewModel(snapshot, config.consoleTimezone, selectedProfile);
    res.json(osintVm);
  });

  app.post(
    "/console-api/osint/lookup",
    requireAuth,
    doubleCsrfProtection,
    async (req, res) => {
      const rawIp = req.body && typeof req.body.ip === "string" ? req.body.ip.trim() : "";
      if (!rawIp) {
        return res.status(400).json({ ok: false, error: "IP address cannot be empty." });
      }
      if (rawIp.length > 64) {
        return res.status(400).json({ ok: false, error: "IP address exceeds maximum length." });
      }
      try {
        const result = await engineClient.lookupOsintIp(rawIp);
        const profile = normalizeOsintProfile(result);
        return res.json({
          ok: true,
          profile,
        });
      } catch (err) {
        const code =
          err && (err.status === 400 || err.status === 422) ? err.status : 502;
        return res.status(code).json({
          ok: false,
          error:
            (err && err.detail) ||
            "Unable to look up IP: invalid IP format or Engine API unreachable.",
        });
      }
    }
  );

  app.patch(
    "/console-api/incidents/:id/playbook",
    requireAuth,
    doubleCsrfProtection,
    async (req, res) => {
      const incidentId = String((req.params && req.params.id) || "").trim();
      const playbookId =
        req.body && typeof req.body.playbookId === "string" ? req.body.playbookId.trim() : "";
      const checkedSteps = req.body && req.body.checkedSteps;

      if (!incidentId) {
        return res.status(400).json({ ok: false, error: "Incident ID is required." });
      }
      if (!playbookId) {
        return res.status(400).json({ ok: false, error: "Playbook ID is required." });
      }
      if (!Array.isArray(checkedSteps) || checkedSteps.some((s) => typeof s !== "string")) {
        return res
          .status(400)
          .json({ ok: false, error: "checkedSteps must be an array of step IDs." });
      }

      try {
        const result = await engineClient.updateIncidentPlaybook(incidentId, {
          playbookId,
          checkedSteps,
        });
        return res.json({
          ok: true,
          incident: result.incident,
        });
      } catch (err) {
        const code =
          err && (err.status === 400 || err.status === 404 || err.status === 422)
            ? err.status
            : 502;
        return res.status(code).json({
          ok: false,
          error:
            (err && err.detail) ||
            "Unable to save playbook progress: Engine API rejected the request or is unreachable.",
        });
      }
    }
  );

  app.post(
    "/console-api/playbooks/handover",
    requireAuth,
    doubleCsrfProtection,
    (req, res) => {
      const body = req.body || {};
      const notes = body.notes === undefined || body.notes === null ? "" : String(body.notes);
      if (notes.length > 2000) {
        return res.status(400).json({
          ok: false,
          error: "Shift notes exceed maximum length of 2000 characters.",
        });
      }

      const sanitizeSingleLine = (val, fallback) =>
        String(val || fallback || "")
          .replace(/[\r\n]+/g, " ")
          .trim()
          .slice(0, 120);

      const sessionUser =
        (req.session && req.session.user && req.session.user.username) || "SOC Analyst";
      const analystName = sanitizeSingleLine(body.analystName, sessionUser);
      const shiftWindow = sanitizeSingleLine(body.shiftWindow, "Current SOC Shift");
      const activeIncidentId = sanitizeSingleLine(body.activeIncidentId, "Practice Mode (None)");
      const activePlaybookTitle = sanitizeSingleLine(body.activePlaybookTitle, "N/A");
      const progressText = sanitizeSingleLine(body.progressText, "N/A");

      const shiftChecklistDefs = [
        ["chk_alerts", "Review active alerts in Live Threat Monitor (/live-monitor)"],
        ["chk_incidents", "Triage correlated incidents and case statuses (/incidents)"],
        ["chk_blocked", "Audit quarantined IPs and SOAR rules (/triage)"],
        ["chk_health", "Verify portal health status (Port 5000)"],
        ["chk_triage", "Confirm AI Incident Triage / PDF briefings completed (/triage)"],
      ];

      let checklistLines;
      if (Array.isArray(body.checklist)) {
        checklistLines = body.checklist
          .slice(0, 12)
          .map((item) => {
            const lbl = sanitizeSingleLine(item && item.label, "Checklist item");
            const mark = item && item.checked ? "[X] DONE" : "[ ] PENDING";
            return `- ${lbl}: ${mark}`;
          });
      } else {
        checklistLines = shiftChecklistDefs.map(([field, label]) => {
          const checked = body[field] === "on" || body[field] === "true" || body[field] === true;
          return `- ${label}: ${checked ? "[X] DONE" : "[ ] PENDING"}`;
        });
      }

      const nowIso = new Date().toISOString();
      const nowDisplay = formatDisplayTimestamp(nowIso, config.consoleTimezone) || nowIso;

      const lines = [
        "=======================================================",
        "JECRC SOC CONSOLE - DAILY SHIFT HANDOVER REPORT",
        "=======================================================",
        `Generated: ${nowDisplay} (${nowIso})`,
        `Analyst: ${analystName}`,
        `Shift Window: ${shiftWindow}`,
        `Active Incident: ${activeIncidentId}`,
        `Active Playbook: ${activePlaybookTitle} (${progressText})`,
        "",
        "SHIFT CHECKLIST:",
        ...checklistLines,
        "",
        "ANALYST SHIFT NOTES:",
        notes.trim() ? notes.trim() : "No special shift anomalies recorded.",
        "",
        "=======================================================",
        "Phases follow the classic incident-handling lifecycle; see NIST SP 800-61 Rev. 3 (2025).",
        "=======================================================",
        "",
      ];

      res.setHeader("Content-Type", "text/plain; charset=utf-8");
      res.setHeader(
        "Content-Disposition",
        'attachment; filename="jecrc_soc_shift_handover.txt"'
      );
      res.setHeader("X-Content-Type-Options", "nosniff");
      return res.status(200).send(lines.join("\n"));
    }
  );

  app.post("/console-api/triage", requireAuth, doubleCsrfProtection, async (req, res) => {
    try {
      const rawLimit = req.body && req.body.limit !== undefined ? Number(req.body.limit) : 200;
      const limit = Math.min(200, Math.max(1, Number.isFinite(rawLimit) ? rawLimit : 200));
      const eventType =
        req.body && typeof req.body.eventType === "string" ? req.body.eventType.trim() : "";
      const ip = req.body && typeof req.body.ip === "string" ? req.body.ip.trim() : "";

      // Strictly calls engine /api/triage; NEVER performs automated IP blocking
      const result = await engineClient.runTriage({
        limit,
        eventType: eventType || null,
        ip: ip || null,
      });

      const triageRecord = {
        ranAt: new Date().toISOString(),
        isAi: Boolean(result && result.is_ai),
        statusMessage: String((result && result.status_message) || ""),
        eventCount: Number((result && result.event_count) || 0),
        reportMarkdown: String((result && result.report_markdown) || ""),
      };

      req.session.lastTriage = triageRecord;
      latestTriageMeta = {
        ranAt: triageRecord.ranAt,
        isAi: triageRecord.isAi,
        eventCount: triageRecord.eventCount,
      };

      const snapshot = await engineClient.fetchTriageSnapshot();
      const triageVm = buildTriageViewModel(snapshot, config.consoleTimezone, triageRecord);
      return res.json({
        ok: true,
        triage: triageVm.triage,
        triageVm,
      });
    } catch (err) {
      const code = err && err.status >= 400 && err.status < 500 ? err.status : 502;
      return res.status(code).json({
        ok: false,
        error:
          (err && err.detail) ||
          "Unable to run AI incident triage: Engine API is unreachable or returned an error.",
      });
    }
  });

  app.post("/console-api/blocklist", requireAuth, doubleCsrfProtection, async (req, res) => {
    const ip = String((req.body && req.body.ip) || "").trim();
    const reason = String((req.body && req.body.reason) || "").trim();
    if (!ip) {
      return res.status(400).json({ ok: false, error: "IP address cannot be empty." });
    }

    try {
      const analystName = (req.session && req.session.user && req.session.user.username) || "SOC Console";
      const result = await engineClient.blockIp({
        ip,
        reason: reason || "Flagged by JECRC SOC Analyst",
        blockedBy: analystName,
      });
      const snapshot = await engineClient.fetchTriageSnapshot();
      const triageVm = buildTriageViewModel(
        snapshot,
        config.consoleTimezone,
        (req.session && req.session.lastTriage) || null
      );
      return res.status(201).json({
        ok: true,
        status: result.status,
        ip: result.ip,
        message: result.message,
        triageVm,
      });
    } catch (err) {
      const code = err && (err.status === 400 || err.status === 409) ? err.status : 502;
      return res.status(code).json({
        ok: false,
        error:
          (err && err.detail) ||
          "Unable to quarantine IP: Engine API is unreachable or refused the request.",
      });
    }
  });

  app.post("/console-api/unblock", requireAuth, doubleCsrfProtection, async (req, res) => {
    const ip = String((req.body && req.body.ip) || "").trim();
    if (!ip) {
      return res.status(400).json({ ok: false, error: "IP address is required to unblock." });
    }

    try {
      const result = await engineClient.unblockIp(ip);
      const snapshot = await engineClient.fetchTriageSnapshot();
      const triageVm = buildTriageViewModel(
        snapshot,
        config.consoleTimezone,
        (req.session && req.session.lastTriage) || null
      );
      return res.json({
        ok: true,
        status: result.status,
        ip: result.ip,
        message: result.message,
        triageVm,
      });
    } catch (err) {
      const code = err && (err.status === 400 || err.status === 404) ? err.status : 502;
      return res.status(code).json({
        ok: false,
        error:
          (err && err.detail) ||
          "Unable to unblock IP: Engine API is unreachable or refused the request.",
      });
    }
  });

  app.post("/console-api/report-pdf", requireAuth, doubleCsrfProtection, async (req, res) => {
    try {
      const bodyText =
        req.body && typeof req.body.triage_text === "string" ? req.body.triage_text.trim() : "";
      const sessionText =
        req.session && req.session.lastTriage && req.session.lastTriage.reportMarkdown
          ? String(req.session.lastTriage.reportMarkdown).trim()
          : "";
      const pdfResult = await engineClient.generatePdfReport({
        triageText: bodyText || sessionText || null,
        targetName: "JECRC University Admission Portal",
      });

      res.setHeader("Content-Type", pdfResult.contentType || "application/pdf");
      res.setHeader(
        "Content-Disposition",
        pdfResult.contentDisposition || 'attachment; filename="jecrc_soc_incident_report.pdf"'
      );
      res.setHeader("X-Content-Type-Options", "nosniff");
      return res.status(200).send(pdfResult.buffer);
    } catch (err) {
      return res.status(502).json({
        ok: false,
        error:
          (err && err.detail) ||
          "Unable to generate PDF report: Engine API is unreachable or returned an error.",
      });
    }
  });

  app.post("/console-api/clear-logs", requireAuth, doubleCsrfProtection, async (req, res) => {
    try {
      const result = await engineClient.clearLogs();
      return res.json({ ok: true, message: result.message || "Telemetry logs cleared." });
    } catch (err) {
      return res.status(502).json({
        ok: false,
        error: "Unable to clear logs: Engine API unreachable or refused request.",
      });
    }
  });

  // ==========================================================================
  // Error Handlers (CSRF + Generic)
  // ==========================================================================

  app.use((err, req, res, next) => {
    if (err === invalidCsrfTokenError || err.code === "EBADCSRFTOKEN") {
      if (req.path.startsWith("/console-api/")) {
        return res.status(403).json({ error: "Invalid or missing CSRF token." });
      }
      return res.status(403).send("403 Forbidden: Invalid or missing CSRF token.");
    }
    return next(err);
  });

  app.use((err, req, res, _next) => {
    console.error("[console] Unhandled error:", err.message);
    if (req.path.startsWith("/console-api/")) {
      return res.status(500).json({ error: "Internal server error." });
    }
    return res.status(500).send("500 Internal Server Error.");
  });

  return app;
}

module.exports = {
  createApp,
};
