/**
 * Integration and security tests for JECRC SOC Console (Node.js + Supertest).
 * Covers: fail-fast config, auth redirects, generic login errors, CSRF rejection,
 * strict CSP headers, offline/empty graceful states, and XSS escaping of log text.
 */

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { describe, it } = require("node:test");
const bcrypt = require("bcryptjs");
const request = require("supertest");

const { loadConfig } = require("../src/config");
const { createApp } = require("../src/app");
const { createEngineClient } = require("../src/engineClient");
const { deriveThreatLevel, formatDisplayTimestamp, getNeedsAttention } = require("../src/posture");
const { formatPlotlyLocalTime } = require("../public/js/time-format");

const TEST_PASSWORD = "UnitTest!Password#2026";
const TEST_CONFIG = {
  host: "127.0.0.1",
  port: 3000,
  engineUrl: "http://127.0.0.1:8000",
  engineApiKey: "unit-test-engine-key-not-used-over-network",
  sessionSecret: "unit-test-session-secret-0123456789abcdef0123456789abcdef",
  consoleUser: "analyst",
  consolePasswordHash: bcrypt.hashSync(TEST_PASSWORD, 8),
  consoleTimezone: "Asia/Kolkata",
};

function makeMockEngineClient(overrides = {}) {
  const blockedState = Array.isArray(overrides.initialBlocked)
    ? [...overrides.initialBlocked]
    : [
        {
          ip: "198.51.100.77",
          reason: "Initial test quarantine",
          blocked_at: "2026-12-02T09:30:00Z",
          blocked_by: "analyst",
        },
      ];
  const blockCalls = [];
  const unblockCalls = [];
  const caseState = { ...(overrides.initialCases || {}) };
  const baseIncidents = Array.isArray(overrides.incidents)
    ? overrides.incidents
    : [
        {
          id: "INC-20261202-a1b2",
          ip: "203.0.113.88",
          local_test_traffic: false,
          traffic_label: "External / Simulated IP",
          severity: "Critical",
          stage_chain: ["Recon", "Injection/XSS"],
          mitre_ids: ["T1595", "T1190"],
          endpoints: ["/.env", "/courses"],
          event_count: 2,
          first_seen: "2026-12-02T10:00:00Z",
          last_seen: "2026-12-02T10:05:00Z",
          blocked: false,
          containment_state: "Uncontained",
          status: "New",
          notes: "",
          updated_at: null,
          recommended_playbook_id: "sqli",
          playbook_progress: {},
          events: [
            {
              timestamp: "2026-12-02T10:00:00Z",
              type: "Unauthorized Probing / Recon",
              severity: "Medium",
              mitre_id: "T1595",
              method: "GET",
              endpoint: "/.env",
              status: 404,
              details: "Probed sensitive resource '/.env'",
            },
            {
              timestamp: "2026-12-02T10:05:00Z",
              type: "SQL Injection (SQLi)",
              severity: "High",
              mitre_id: "T1190",
              method: "GET",
              endpoint: "/courses",
              status: 200,
              details: "Field 'query' matched SQLi: ' OR 1=1 --",
            },
          ],
        },
        {
          id: "INC-20261202-c3d4",
          ip: "127.0.0.1",
          local_test_traffic: true,
          traffic_label: "Local test traffic",
          severity: "Medium",
          stage_chain: ["Recon"],
          mitre_ids: ["T1595"],
          endpoints: ["/.env"],
          event_count: 1,
          first_seen: "2026-12-02T10:06:00Z",
          last_seen: "2026-12-02T10:06:00Z",
          blocked: false,
          containment_state: "Local / Protected",
          status: "New",
          notes: "",
          updated_at: null,
          recommended_playbook_id: "recon",
          playbook_progress: {},
          events: [],
        },
      ];
  const mockPlaybooksCatalog = [
    {
      id: "bruteforce",
      title: "Brute Force Attack (T1110)",
      mitre_id: "T1110",
      severity: "High",
      summary: "Contain brute force login attempts.",
      phases: [
        { name: "Detection & Analysis", steps: [{ id: "bf-det-1", label: "Check Live Threat Monitor (/live-monitor)" }] },
        { name: "Containment", steps: [{ id: "bf-con-1", label: "Click Quarantine IP on Incidents (/incidents)" }] },
      ],
    },
    {
      id: "sqli",
      title: "SQL Injection (T1190)",
      mitre_id: "T1190",
      severity: "Critical",
      summary: "Contain SQLi probes.",
      phases: [
        { name: "Detection & Analysis", steps: [{ id: "sqli-det-1", label: "Review SQLi Flagged Events on /live-monitor" }] },
        { name: "Containment", steps: [{ id: "sqli-con-1", label: "Click Quarantine IP on Incidents (/incidents)" }] },
        { name: "Post-Incident", steps: [{ id: "sqli-post-1", label: "Run AI Incident Triage and Download 1-Page PDF on /triage" }] },
      ],
    },
    {
      id: "xss",
      title: "Cross-Site Scripting (T1190)",
      mitre_id: "T1190",
      severity: "High",
      summary: "Contain XSS payloads.",
      phases: [{ name: "Detection & Analysis", steps: [{ id: "xss-det-1", label: "Inspect XSS payloads" }] }],
    },
    {
      id: "recon",
      title: "Reconnaissance / Probing (T1595)",
      mitre_id: "T1595",
      severity: "Medium",
      summary: "Triage recon scans.",
      phases: [{ name: "Detection & Analysis", steps: [{ id: "rec-det-1", label: "Check recon hits" }] }],
    },
    {
      id: "account-compromise",
      title: "Possible Account Compromise (T1078 / T1110)",
      mitre_id: "T1078 / T1110",
      severity: "Critical",
      summary: "Respond to login success after brute force.",
      phases: [{ name: "Containment", steps: [{ id: "comp-con-1", label: "Quarantine attacker IP" }] }],
    },
  ];

  const client = {
    blockCalls,
    unblockCalls,
    async fetchHomeSnapshot() {
      const flaggedObj = overrides.flagged || {
        count: 2,
        events: [
          {
            severity: "High",
            ip: "203.0.113.88",
            type: "SQL Injection (SQLi)",
            timestamp: "2026-12-02T10:00:05Z",
            method: "GET",
            endpoint: "/courses",
            status: 200,
            mitre_id: "T1190",
            details: "Field 'query' matched SQLi pattern",
          },
        ],
      };
      return {
        engineOnline: true,
        engineError: null,
        health: { status: "ok", gemini_model: "gemini-3.6-flash", blocked_count: blockedState.length },
        portalStatus: {
          online: true,
          status_code: 200,
          url: "http://127.0.0.1:5000/",
          checked_at: "2026-12-02T10:00:00Z",
        },
        summary: {
          total_requests: 12,
          flagged_count: flaggedObj.count || 0,
          per_type_counts: { "SQL Injection (SQLi)": flaggedObj.count || 0 },
          unique_attacker_ips: 1,
          blocked_count: blockedState.length,
          dropped_requests_count: 3,
        },
        flagged: flaggedObj,
        ...overrides,
      };
    },
    async fetchMonitorSnapshot() {
      return {
        engineOnline: true,
        engineError: null,
        portalStatus: {
          online: true,
          status_code: 200,
          url: "http://127.0.0.1:5000/",
          checked_at: "2026-12-02T10:00:00Z",
        },
        summary: {
          total_requests: 12,
          flagged_count: 1,
          per_type_counts: { "SQL Injection (SQLi)": 1 },
          unique_attacker_ips: 1,
          blocked_count: blockedState.length,
          dropped_requests_count: 0,
        },
        flagged: {
          count: 1,
          events: [
            {
              severity: "High",
              ip: "203.0.113.88",
              type: "SQL Injection (SQLi)",
              timestamp: "2026-12-02T10:00:05Z",
              method: "GET",
              endpoint: "/courses",
              status: 200,
              mitre_id: "T1190",
              details: "Field 'query' matched SQLi pattern",
            },
          ],
        },
        logs: {
          count: 1,
          limit: 100,
          logs: [
            {
              timestamp: "2026-12-02T10:00:05Z",
              ip: "203.0.113.88",
              method: "GET",
              endpoint: "/courses",
              status: 200,
              inputs: { query: "' OR 1=1 --" },
              blocked: false,
            },
          ],
        },
        ...overrides,
      };
    },
    async fetchTriageSnapshot() {
      const home = await client.fetchHomeSnapshot();
      return {
        ...home,
        blocklist: {
          count: blockedState.length,
          blocked: [...blockedState],
        },
        ...overrides,
      };
    },
    async blockIp({ ip, reason, blockedBy }) {
      blockCalls.push({ ip, reason, blockedBy });
      const cleanIp = String(ip || "").trim();
      if (cleanIp === "127.0.0.1" || cleanIp === "::1" || cleanIp.toLowerCase() === "localhost") {
        const err = new Error("Action Refused");
        err.status = 400;
        err.detail = `Action Refused: Cannot block ${cleanIp} - Self-lockout protection active.`;
        throw err;
      }
      if (blockedState.some((r) => r.ip === cleanIp)) {
        const err = new Error("Conflict");
        err.status = 409;
        err.detail = `IP ${cleanIp} is already quarantined in active blocklist.`;
        throw err;
      }
      blockedState.push({
        ip: cleanIp,
        reason: reason || "Flagged by JECRC SOC Analyst",
        blocked_at: "2026-12-02T10:15:00Z",
        blocked_by: blockedBy || "analyst",
      });
      return { status: "blocked", ip: cleanIp, message: `IP ${cleanIp} quarantined.` };
    },
    async unblockIp(ip) {
      unblockCalls.push(ip);
      const cleanIp = String(ip || "").trim();
      const idx = blockedState.findIndex((r) => r.ip === cleanIp);
      if (idx === -1) {
        const err = new Error("Not found");
        err.status = 404;
        err.detail = `IP ${cleanIp} is not in blocklist.`;
        throw err;
      }
      blockedState.splice(idx, 1);
      return { status: "unblocked", ip: cleanIp, message: `IP ${cleanIp} unblocked.` };
    },
    async runTriage() {
      if (overrides.triageResponse) {
        return overrides.triageResponse;
      }
      return {
        event_count: 2,
        is_ai: false,
        status_message: "GEMINI_API_KEY missing. Used deterministic offline fallback.",
        report_markdown:
          "> [!NOTE]\n> Offline Fallback Active\n\n### 1. Incident Type(s) & Severity\n- **Overall Severity Rating**: **[High]**\n\n### 2. Attacker Profile\n- **203.0.113.88**: SQL Injection against `/courses`",
      };
    },
    async generatePdfReport() {
      return {
        buffer: Buffer.from("%PDF-1.4\n%Mock JECRC Report\n%%EOF\n", "utf-8"),
        contentType: "application/pdf",
        contentDisposition: 'attachment; filename="jecrc_soc_incident_report.pdf"',
      };
    },
    async clearLogs() {
      return { status: "cleared", message: "Logs cleared." };
    },
    async fetchIncidentsSnapshot() {
      const merged = baseIncidents.map((inc) => {
        const saved = caseState[inc.id] || {};
        const isBlocked = blockedState.some((b) => b.ip === inc.ip);
        return {
          ...inc,
          blocked: isBlocked,
          containment_state: isBlocked
            ? "Quarantined"
            : inc.local_test_traffic
              ? "Local / Protected"
              : "Uncontained",
          status: saved.status || inc.status,
          notes: saved.notes !== undefined ? saved.notes : inc.notes,
          updated_at: saved.updated_at || inc.updated_at,
          recommended_playbook_id: inc.recommended_playbook_id || "recon",
          playbook_progress: saved.playbook_progress || inc.playbook_progress || {},
        };
      });
      return {
        engineOnline: true,
        engineError: null,
        portalStatus: {
          online: true,
          status_code: 200,
          url: "http://127.0.0.1:5000/",
          checked_at: "2026-12-02T10:00:00Z",
        },
        incidentsPayload: {
          count: merged.length,
          total_events: merged.reduce((sum, i) => sum + i.event_count, 0),
          incidents: merged,
        },
      };
    },
    async updateIncident(id, { status, notes }) {
      const target = baseIncidents.find((i) => i.id === id);
      if (!target) {
        const err = new Error("Not found");
        err.status = 404;
        err.detail = `Incident '${id}' not found.`;
        throw err;
      }
      if (!["New", "Investigating", "Contained", "Closed"].includes(status)) {
        const err = new Error("Invalid status");
        err.status = 400;
        err.detail = `Invalid status '${status}'.`;
        throw err;
      }
      if (String(notes || "").length > 1000) {
        const err = new Error("Notes too long");
        err.status = 400;
        err.detail = "Analyst notes exceed maximum length of 1000 characters.";
        throw err;
      }
      caseState[id] = {
        ...(caseState[id] || {}),
        status,
        notes: String(notes || ""),
        updated_at: "2026-12-02T10:20:00Z",
      };
      const snap = await client.fetchIncidentsSnapshot();
      const updated = snap.incidentsPayload.incidents.find((i) => i.id === id);
      return { status: "updated", incident: updated };
    },
    async fetchPlaybooksSnapshot() {
      const incSnap = await client.fetchIncidentsSnapshot();
      return {
        engineOnline: true,
        engineError: null,
        portalStatus: incSnap.portalStatus,
        playbooksPayload: {
          nist_note:
            "Phases follow the classic incident-handling lifecycle; see NIST SP 800-61 Rev. 3 (2025), which supersedes Rev. 2 and aligns incident response with CSF 2.0.",
          playbooks: mockPlaybooksCatalog,
        },
        incidentsPayload: incSnap.incidentsPayload,
      };
    },
    async updateIncidentPlaybook(id, { playbookId, checkedSteps }) {
      const target = baseIncidents.find((i) => i.id === id);
      if (!target) {
        const err = new Error("Not found");
        err.status = 404;
        err.detail = `Incident '${id}' not found.`;
        throw err;
      }
      const pb = mockPlaybooksCatalog.find((p) => p.id === playbookId);
      if (!pb) {
        const err = new Error("Invalid playbook");
        err.status = 400;
        err.detail = `Unknown playbook '${playbookId}'.`;
        throw err;
      }
      const validIds = pb.phases.flatMap((ph) => ph.steps.map((s) => s.id));
      const cleanList = Array.isArray(checkedSteps) ? checkedSteps.map(String) : [];
      for (const sid of cleanList) {
        if (!validIds.includes(sid)) {
          const err = new Error("Invalid step");
          err.status = 400;
          err.detail = `Invalid step ID '${sid}' for playbook '${playbookId}'.`;
          throw err;
        }
      }
      const prevCase = caseState[id] || {};
      const nextProgress = {
        ...(prevCase.playbook_progress || target.playbook_progress || {}),
        [playbookId]: validIds.filter((sid) => cleanList.includes(sid)),
      };
      caseState[id] = {
        ...prevCase,
        status: prevCase.status || target.status,
        notes: prevCase.notes !== undefined ? prevCase.notes : target.notes,
        updated_at: "2026-12-02T10:25:00Z",
        playbook_progress: nextProgress,
      };
      const snap = await client.fetchIncidentsSnapshot();
      const updated = snap.incidentsPayload.incidents.find((i) => i.id === id);
      return {
        status: "updated",
        playbook_id: playbookId,
        checked_steps: nextProgress[playbookId],
        incident: updated,
      };
    },
    async fetchOsintSnapshot() {
      const incSnap = await client.fetchIncidentsSnapshot();
      const attackerProfiles = await Promise.all(
        incSnap.incidentsPayload.incidents.map((inc) => client.lookupOsintIp(inc.ip))
      );
      return {
        engineOnline: true,
        engineError: null,
        portalStatus: incSnap.portalStatus,
        osintOverview: {
          jecrc_soc: {
            name: "JECRC SOC (Jaipur)",
            city: "Jaipur",
            country: "India",
            lat: 26.7755,
            lon: 75.8775,
          },
          live_lookup_enabled: false,
          attacker_count: attackerProfiles.length,
          attackers: attackerProfiles,
        },
      };
    },
    async lookupOsintIp(ip) {
      const cleanIp = String(ip || "").trim();
      if (cleanIp === "not-an-ip" || cleanIp === "999.999.999.999") {
        const err = new Error("Invalid IP");
        err.status = 400;
        err.detail = "Enter a valid IPv4 or IPv6 address.";
        throw err;
      }
      const inc = baseIncidents.find((i) => i.ip === cleanIp);
      const isBlocked = blockedState.some((b) => b.ip === cleanIp);
      const simMap = {
        "198.51.100.42": { city: "Ashburn", country: "United States", lat: 39.0438, lon: -77.4874 },
        "203.0.113.88": { city: "Frankfurt", country: "Germany", lat: 50.1109, lon: 8.6821 },
        "192.0.2.77": { city: "Moscow", country: "Russia", lat: 55.7558, lon: 37.6173 },
        "198.51.100.199": { city: "Singapore", country: "Singapore", lat: 1.3521, lon: 103.8198 },
        "127.0.0.1": { city: "Jaipur", country: "India", lat: 26.9124, lon: 75.7873 },
      };
      const simGeo = simMap[cleanIp];
      const netClass =
        cleanIp === "127.0.0.1"
          ? "Loopback / Local Test Traffic"
          : simGeo
            ? "Documentation / Simulator Range (RFC 5737)"
            : "Public Routable";
      return {
        ip: cleanIp,
        network_class: netClass,
        geo: simGeo
          ? {
              has_location: true,
              location_label: `${simGeo.city}, ${simGeo.country}`,
              city: simGeo.city,
              country: simGeo.country,
              lat: simGeo.lat,
              lon: simGeo.lon,
              isp: "Lab Simulator Range",
              simulated: true,
              source: "lab_simulator_table",
            }
          : {
              has_location: false,
              location_label: "No location data",
              city: null,
              country: null,
              lat: null,
              lon: null,
              isp: null,
              simulated: false,
              source: "offline",
            },
        simulated: Boolean(simGeo),
        total_requests: inc ? inc.event_count + 1 : 0,
        event_count: inc ? inc.event_count : 0,
        attack_types: inc ? ["SQL Injection (SQLi)"] : [],
        mitre_ids: inc ? inc.mitre_ids : [],
        targeted_endpoints: inc ? inc.endpoints : [],
        related_incident_ids: inc ? [inc.id] : [],
        related_incidents: inc
          ? [
              {
                id: inc.id,
                severity: inc.severity,
                status: inc.status,
                stage_chain: inc.stage_chain,
                event_count: inc.event_count,
              },
            ]
          : [],
        is_blocked: isBlocked,
        quarantine_status:
          cleanIp === "127.0.0.1" ? "Protected (Localhost)" : isBlocked ? "Quarantined" : "Not Blocked",
      };
    },
  };

  return client;
}

function extractCsrfToken(html) {
  const match = html.match(/name="_csrf"\s+value="([^"]+)"/) || html.match(/name="csrf-token"\s+content="([^"]+)"/);
  return match ? match[1] : "";
}

async function loginAgent(app) {
  const agent = request.agent(app);
  const loginPage = await agent.get("/login").expect(200);
  const csrf = extractCsrfToken(loginPage.text);
  assert.ok(csrf.length > 10, "Login page should include CSRF token");

  await agent
    .post("/login")
    .type("form")
    .send({ _csrf: csrf, username: TEST_CONFIG.consoleUser, password: TEST_PASSWORD })
    .expect(303)
    .expect("Location", "/");

  return agent;
}

describe("JECRC SOC Console Phase M2", () => {
  it("fails clearly at startup if required env variables are missing or placeholders", () => {
    const prev = {};
    for (const key of ["ENGINE_URL", "ENGINE_API_KEY", "SESSION_SECRET", "CONSOLE_USER", "CONSOLE_PASSWORD_HASH"]) {
      prev[key] = process.env[key];
      delete process.env[key];
    }
    try {
      assert.throws(() => loadConfig({ loadEnvFile: false }), /Startup aborted: missing or placeholder/);
    } finally {
      for (const [key, val] of Object.entries(prev)) {
        if (val !== undefined) process.env[key] = val;
      }
    }
  });

  it("redirects unauthenticated page requests to /login and rejects unauthenticated API calls", async () => {
    const app = createApp({ config: TEST_CONFIG, engineClient: makeMockEngineClient() });
    for (const route of ["/", "/live-monitor", "/triage", "/incidents", "/playbooks", "/osint"]) {
      const res = await request(app).get(route);
      assert.equal(res.status, 302, `${route} should redirect`);
      assert.equal(res.headers.location, "/login");
    }

    const apiRes = await request(app).get("/console-api/home-data");
    assert.equal(apiRes.status, 401);
  });

  it("rejects wrong password with generic 401 message", async () => {
    const app = createApp({ config: TEST_CONFIG, engineClient: makeMockEngineClient() });
    const agent = request.agent(app);
    const loginPage = await agent.get("/login").expect(200);
    const csrf = extractCsrfToken(loginPage.text);

    const res = await agent
      .post("/login")
      .type("form")
      .send({ _csrf: csrf, username: TEST_CONFIG.consoleUser, password: "wrong-password" });

    assert.equal(res.status, 401);
    assert.match(res.text, /Invalid username or password\./);
  });

  it("rejects forged POST requests missing valid CSRF token", async () => {
    const app = createApp({ config: TEST_CONFIG, engineClient: makeMockEngineClient() });
    const agent = await loginAgent(app);

    // Forged POST to clear-logs without X-CSRF-Token header
    const clearRes = await agent.post("/console-api/clear-logs").send({ confirm: true });
    assert.equal(clearRes.status, 403);

    // Forged POST to logout without _csrf field
    const logoutRes = await agent.post("/logout").type("form").send({});
    assert.equal(logoutRes.status, 403);
  });

  it("enforces strict CSP headers and escapes XSS payloads in log-derived HTML output", async () => {
    const xssPayloadEngine = makeMockEngineClient({
      flagged: {
        count: 1,
        events: [
          {
            severity: "Critical",
            ip: '<img src=x onerror="alert(1)">',
            type: "<script>alert('xss')</script>",
            timestamp: '2026-12-02T10:05:00Z" onclick="alert(2)',
            endpoint: "/courses",
            mitre_id: "T1190",
          },
        ],
      },
    });
    const app = createApp({ config: TEST_CONFIG, engineClient: xssPayloadEngine });
    const agent = await loginAgent(app);

    const homeRes = await agent.get("/").expect(200);
    const csp = homeRes.headers["content-security-policy"] || "";
    assert.match(csp, /script-src 'self'/);
    assert.doesNotMatch(csp, /script-src[^;]*'unsafe-inline'/);

    // Raw XSS payloads must NOT appear unescaped in HTML
    assert.equal(homeRes.text.includes("<script>alert('xss')</script>"), false);
    assert.equal(homeRes.text.includes('<img src=x onerror="alert(1)">'), false);
    // Escaped equivalents MUST appear
    assert.equal(homeRes.text.includes("&lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt;"), true);
    assert.equal(homeRes.text.includes("&lt;img src=x onerror=&#34;alert(1)&#34;&gt;"), true);
    // Gemini model rendered from real health response
    assert.equal(homeRes.text.includes("Gemini (gemini-3.6-flash)"), true);
  });

  it("handles engine-offline and empty-log states gracefully without crashing", async () => {
    const offlineClient = createEngineClient({
      engineUrl: "http://127.0.0.1:8000",
      engineApiKey: "unused",
      fetchImpl: async () => {
        throw new Error("connect ECONNREFUSED 127.0.0.1:8000");
      },
    });
    const app = createApp({ config: TEST_CONFIG, engineClient: offlineClient });
    const agent = await loginAgent(app);

    const homeRes = await agent.get("/").expect(200);
    assert.match(homeRes.text, /Engine offline/);
    assert.match(homeRes.text, /venv\\Scripts\\activate then python -m uvicorn engine_api:app --host 127\.0\.0\.1 --port 8000/);
    assert.match(homeRes.text, /Not run yet/);
  });

  it("formats IST timestamps (including midnight rollover), groups Needs attention, and hides links for unbuilt modules", async () => {
    assert.equal(formatDisplayTimestamp("2026-12-02T13:12:50Z", "Asia/Kolkata"), "02 Dec, 18:42:50 IST");
    assert.equal(formatDisplayTimestamp("2026-12-02T18:30:00Z", "Asia/Kolkata"), "03 Dec, 00:00:00 IST");
    assert.equal(formatPlotlyLocalTime("2026-12-02T18:30:00Z", "Asia/Kolkata"), "2026-12-03 00:00:00");
    assert.equal(deriveThreatLevel([], true).label, "Low");
    assert.equal(deriveThreatLevel([{ severity: "Medium" }], true).label, "Elevated");
    assert.equal(deriveThreatLevel([{ severity: "High" }], true).label, "High");
    assert.equal(deriveThreatLevel([{ severity: "Critical" }], true).label, "Critical");

    const grouped = getNeedsAttention([
      { severity: "High", ip: "203.0.113.88", type: "SQL Injection (SQLi)", timestamp: "2026-12-02T10:00:00Z" },
      { severity: "High", ip: "203.0.113.88", type: "SQL Injection (SQLi)", timestamp: "2026-12-02T13:12:50Z" },
      { severity: "Critical", ip: "198.51.100.42", type: "Possible Account Compromise", timestamp: "2026-12-02T10:01:00Z" },
      { severity: "High", ip: "192.0.2.77", type: "Cross-Site Scripting (XSS)", timestamp: "2026-12-02T10:02:00Z" },
      { severity: "Medium", ip: "198.51.100.199", type: "Unauthorized Probing / Recon", timestamp: "2026-12-02T10:03:00Z" },
    ], 3, "Asia/Kolkata");
    assert.equal(grouped.length, 3);
    assert.equal(grouped[0].ip, "198.51.100.42");
    assert.equal(grouped[1].ip, "203.0.113.88");
    assert.equal(grouped[1].count, 2);
    assert.equal(grouped[1].timestampDisplay, "02 Dec, 18:42:50 IST");

    const app = createApp({ config: TEST_CONFIG, engineClient: makeMockEngineClient() });
    const agent = await loginAgent(app);
    const homeRes = await agent.get("/").expect(200);
    assert.equal(homeRes.text.includes('title="2026-12-02T10:00:05Z"'), true);
    assert.equal(homeRes.text.includes("02 Dec, 15:30:05 IST"), true);
    // All 5 console modules (Monitor, Triage, Incidents, Playbooks, OSINT) are Ready and linked on Home
    assert.equal(homeRes.text.includes('href="/live-monitor"'), true);
    assert.equal(homeRes.text.includes('href="/triage" class="module-card"'), true);
    assert.equal(homeRes.text.includes('href="/incidents" class="module-card"'), true);
    assert.equal(homeRes.text.includes('href="/playbooks" class="module-card"'), true);
    assert.equal(homeRes.text.includes('href="/osint" class="module-card"'), true);
  });

  it("renders Live Threat Monitor with empty logs cleanly and escapes XSS payloads in logs/events", async () => {
    // 1. Unauthenticated /console-api/monitor-data returns 401
    const unauthApp = createApp({ config: TEST_CONFIG, engineClient: makeMockEngineClient() });
    const unauthApi = await request(unauthApp).get("/console-api/monitor-data");
    assert.equal(unauthApi.status, 401);

    // 2. Empty logs state renders cleanly without crashing
    const emptyClient = makeMockEngineClient({
      summary: {
        total_requests: 0,
        flagged_count: 0,
        per_type_counts: {},
        unique_attacker_ips: 0,
        blocked_count: 0,
        dropped_requests_count: 0,
      },
      flagged: { count: 0, events: [] },
      logs: { count: 0, limit: 100, logs: [] },
    });
    const emptyApp = createApp({ config: TEST_CONFIG, engineClient: emptyClient });
    const emptyAgent = await loginAgent(emptyApp);
    const emptyRes = await emptyAgent.get("/live-monitor").expect(200);
    assert.match(emptyRes.text, /No flagged events found in telemetry/);
    assert.match(emptyRes.text, /No log entries recorded yet/);

    // 3. XSS payloads in flagged details, endpoint, IP, and telemetry inputs are escaped
    const xssClient = makeMockEngineClient({
      flagged: {
        count: 1,
        events: [
          {
            severity: "High",
            ip: '<img src=x onerror="alert(1)">',
            type: "Cross-Site Scripting (XSS)",
            timestamp: "2026-12-02T10:12:00Z",
            method: "POST",
            endpoint: "/apply?bad=<script>alert(2)</script>",
            status: 200,
            mitre_id: "T1190",
            details: "Payload: <script>alert('xss')</script>",
          },
        ],
      },
      logs: {
        count: 1,
        limit: 100,
        logs: [
          {
            timestamp: "2026-12-02T10:12:00Z",
            ip: '<img src=x onerror="alert(1)">',
            method: "POST",
            endpoint: "/apply",
            status: 200,
            inputs: { message: "<script>alert('xss')</script>" },
            blocked: false,
          },
        ],
      },
    });
    const xssApp = createApp({ config: TEST_CONFIG, engineClient: xssClient });
    const xssAgent = await loginAgent(xssApp);
    const xssRes = await xssAgent.get("/live-monitor").expect(200);
    assert.equal(xssRes.text.includes("<script>alert('xss')</script>"), false);
    assert.equal(xssRes.text.includes("<script>alert(2)</script>"), false);
    assert.equal(xssRes.text.includes('<img src=x onerror="alert(1)">'), false);
    assert.equal(xssRes.text.includes("&lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt;"), true);
    assert.equal(xssRes.text.includes("&lt;img src=x onerror=&#34;alert(1)&#34;&gt;"), true);
    assert.equal(xssRes.text.includes('src="/vendor/plotly.min.js"'), true);

    const apiMonitor = await xssAgent.get("/console-api/monitor-data").expect(200);
    assert.equal(apiMonitor.body.engineOnline, true);
    assert.equal(apiMonitor.body.flaggedEvents.length, 1);
    assert.equal(apiMonitor.body.recentLogs.length, 1);
  });

  it("renders accessible brand link to '/' on all pages and syncs sidebar toggle aria attributes", async () => {
    const app = createApp({ config: TEST_CONFIG, engineClient: makeMockEngineClient() });
    const agent = await loginAgent(app);

    // Home page topbar brand link
    const homeRes = await agent.get("/").expect(200);
    assert.match(
      homeRes.text,
      /<a href="\/"[^>]*class="brand-lockup brand-link"[^>]*aria-label="JECRC SOC Console, go to Home"/
    );

    // Inner page (/live-monitor and placeholder /triage): brand link + icon toggle + aria-expanded + backdrop
    for (const route of ["/live-monitor", "/triage"]) {
      const res = await agent.get(route).expect(200);
      assert.match(
        res.text,
        /<a href="\/"[^>]*class="brand-lockup brand-link"[^>]*aria-label="JECRC SOC Console, go to Home"/
      );
      assert.equal(res.text.includes('id="console-sidebar"'), true);
      assert.equal(res.text.includes('id="sidebar-backdrop"'), true);
      assert.equal(res.text.includes('id="btn-toggle-sidebar"'), true);
      assert.equal(res.text.includes('aria-controls="console-sidebar"'), true);
      assert.equal(res.text.includes('aria-expanded="true"'), true);
      assert.equal(res.text.includes("<svg"), true);
      assert.equal(res.text.includes(">Toggle Sidebar<"), false);
    }
  });

  it("places Logout only inside CSRF-protected user menu, moves Reset demo logs to Demo tools modal, and renders header on empty log", async () => {
    const emptyClient = makeMockEngineClient({
      summary: {
        total_requests: 0,
        flagged_count: 0,
        per_type_counts: {},
        unique_attacker_ips: 0,
        blocked_count: 0,
        dropped_requests_count: 0,
      },
      flagged: { count: 0, events: [] },
      logs: { count: 0, limit: 100, logs: [] },
    });
    const app = createApp({ config: TEST_CONFIG, engineClient: emptyClient });
    const agent = await loginAgent(app);

    // 1. Home header with empty log
    const homeRes = await agent.get("/").expect(200);
    assert.equal(homeRes.text.includes('id="btn-user-menu"'), true);
    assert.equal(homeRes.text.includes(">AN<"), true); // Initials for "analyst"
    assert.equal(homeRes.text.includes('aria-haspopup="true"'), true);
    assert.equal(homeRes.text.includes('id="btn-mobile-nav"'), true);
    assert.equal(homeRes.text.includes('id="btn-refresh"'), false); // Refresh only on live-data pages
    assert.equal(homeRes.text.includes("Clear Logs"), false);

    // Logout appears exactly once and strictly inside #user-menu-dropdown using POST + _csrf
    const logoutMatches = homeRes.text.match(/action="\/logout"/g) || [];
    assert.equal(logoutMatches.length, 1);
    const userMenuSection = homeRes.text.split('id="user-menu-dropdown"')[1].split("</header>")[0];
    assert.match(userMenuSection, /method="POST"\s+action="\/logout"/);
    assert.match(userMenuSection, /name="_csrf"/);

    // Demo tools & confirmation dialog warning copy
    assert.equal(homeRes.text.includes('id="btn-demo-tools"'), true);
    assert.equal(homeRes.text.includes("Reset demo logs"), true);
    assert.match(homeRes.text, /deletes the current log file.*cannot be undone/i);
    assert.equal(userMenuSection.includes("Reset demo logs"), false); // Never adjacent to Logout

    // 2. Live Monitor header & sidebar controls
    const monRes = await agent.get("/live-monitor").expect(200);
    assert.equal(monRes.text.includes('id="btn-refresh"'), true);
    assert.equal(monRes.text.includes('id="toggle-auto-refresh"'), true);
    assert.match(monRes.text, /Updated \d{2}:\d{2}:\d{2} IST/);

    const sidebarHtml = monRes.text.split('id="console-sidebar"')[1].split("</aside>")[0];
    assert.equal(sidebarHtml.includes('action="/logout"'), false);
    assert.equal(sidebarHtml.includes('id="btn-demo-tools"'), true);

    // 3. Forged POST /logout rejected without CSRF; valid CSRF succeeds
    await agent.post("/logout").type("form").send({}).expect(403);
    const monFresh = await agent.get("/live-monitor").expect(200);
    const logoutCsrf = extractCsrfToken(monFresh.text);
    await agent.post("/logout").type("form").send({ _csrf: logoutCsrf }).expect(303).expect("Location", "/login");
  });

  it("enforces auth and CSRF on Phase M4 triage/blocklist/PDF routes, refuses 127.0.0.1, never auto-blocks, escapes AI output, and updates Home", async () => {
    const mockClient = makeMockEngineClient({
      triageResponse: {
        event_count: 2,
        is_ai: false,
        status_message: "GEMINI_API_KEY missing. Offline Fallback Active.",
        report_markdown:
          "> [!NOTE]\n> **Offline Fallback Active**\n\n### 1. Incident Type & Severity\n- Payload probe: <script>alert('ai-xss')</script> and <img src=x onerror=\"alert(1)\">\n\n### 2. Recommended Action\n- Quarantine **203.0.113.88** after analyst approval.",
      },
    });
    const app = createApp({ config: TEST_CONFIG, engineClient: mockClient });

    // 1. Unauthenticated requests rejected
    await request(app).get("/triage").expect(302).expect("Location", "/login");
    await request(app).get("/console-api/triage-data").expect(401);
    await request(app).post("/console-api/blocklist").send({ ip: "203.0.113.88" }).expect(401);
    await request(app).post("/console-api/triage").send({}).expect(401);
    await request(app).post("/console-api/report-pdf").send({}).expect(401);

    const agent = await loginAgent(app);
    const triagePage = await agent.get("/triage").expect(200);
    const csrf = extractCsrfToken(triagePage.text);

    // 2. Forged POST requests missing CSRF rejected with 403
    await agent.post("/console-api/blocklist").send({ ip: "203.0.113.88" }).expect(403);
    await agent.post("/console-api/unblock").send({ ip: "198.51.100.77" }).expect(403);
    await agent.post("/console-api/triage").send({}).expect(403);
    await agent.post("/console-api/report-pdf").type("form").send({}).expect(403);

    // 3. Running AI triage NEVER blocks any IP automatically
    const triageRes = await agent
      .post("/console-api/triage")
      .set("X-CSRF-Token", csrf)
      .send({ limit: 200 })
      .expect(200);
    assert.equal(triageRes.body.ok, true);
    assert.equal(mockClient.blockCalls.length, 0);
    assert.equal(triageRes.body.triage.modeLabel, "Offline Fallback Used");
    assert.equal(
      triageRes.body.triage.recommendedIps.some((r) => r.ip === "203.0.113.88" && !r.alreadyBlocked),
      true
    );

    // 4. Refuses 127.0.0.1 self-lockout cleanly with 400
    const loopbackRes = await agent
      .post("/console-api/blocklist")
      .set("X-CSRF-Token", csrf)
      .send({ ip: "127.0.0.1", reason: "Accidental self block" })
      .expect(400);
    assert.match(loopbackRes.body.error, /Self-lockout protection active/i);
    mockClient.blockCalls.length = 0; // Reset after refusal test before explicit approval assertion

    // 5. Report persists after page reload, renders XSS escaped, and surfaces "Approve block" button
    const reloadedTriage = await agent.get("/triage").expect(200);
    assert.equal(reloadedTriage.text.includes("Offline Fallback Used"), true);
    assert.equal(reloadedTriage.text.includes("Approve block"), true);
    assert.equal(reloadedTriage.text.includes("<script>alert('ai-xss')</script>"), false);
    assert.equal(reloadedTriage.text.includes('<img src=x onerror="alert(1)">'), false);
    assert.equal(
      reloadedTriage.text.includes("&lt;script&gt;alert(&#39;ai-xss&#39;)&lt;/script&gt;"),
      true
    );

    // 6. Home displays real "Last AI Triage Run" (no longer "Not run yet") and real blocked count
    const homeAfterTriage = await agent.get("/").expect(200);
    assert.equal(homeAfterTriage.text.includes("Not run yet"), false);
    assert.match(homeAfterTriage.text, /Mode: Offline Fallback/);
    const csrfAfterHome1 = extractCsrfToken(homeAfterTriage.text);

    // 7. Human-approved block -> updates blocked list & count -> unblock works
    const blkRes = await agent
      .post("/console-api/blocklist")
      .set("X-CSRF-Token", csrfAfterHome1)
      .send({ ip: "203.0.113.88", reason: "<script>bad</script> SQLi" })
      .expect(201);
    assert.equal(blkRes.body.ok, true);
    assert.equal(mockClient.blockCalls.length, 1);
    assert.equal(mockClient.blockCalls[0].blockedBy, "analyst");
    assert.equal(blkRes.body.triageVm.blockedCount, 2);

    const homeAfterBlock = await agent.get("/").expect(200);
    assert.match(homeAfterBlock.text, /id="kpi-blocked-count"[^>]*>2</);
    const csrfAfterHome2 = extractCsrfToken(homeAfterBlock.text);

    const unblkRes = await agent
      .post("/console-api/unblock")
      .set("X-CSRF-Token", csrfAfterHome2)
      .send({ ip: "198.51.100.77" })
      .expect(200);
    assert.equal(unblkRes.body.ok, true);
    assert.equal(unblkRes.body.triageVm.blockedCount, 1);

    // 8. PDF report streams cleanly with application/pdf
    const pdfRes = await agent
      .post("/console-api/report-pdf")
      .type("form")
      .send({ _csrf: csrfAfterHome2 })
      .expect(200)
      .expect("Content-Type", /application\/pdf/);
    assert.equal(pdfRes.body.slice(0, 5).toString("utf-8"), "%PDF-");
  });

  it("places live controls in sticky top strip, shows summary-first report with collapsed <details>, renders Markdown tables/code blocks, and escapes XSS in tables/code", async () => {
    const richClient = makeMockEngineClient({
      triageResponse: {
        event_count: 2,
        is_ai: false,
        status_message: "Rule-Based Fallback Mode Active.",
        report_markdown: [
          "### Executive Summary",
          "- **Overall Severity:** **[Critical]** across 2 flagged events targeting `/courses` and `/login`.",
          "- **Main Attack Types:** Telemetry indicates SQL Injection (SQLi) and possible account compromise.",
          "- **Primary Root Cause:** Unparameterized query input handling and unthrottled `/login` attempts.",
          "",
          "### 1. Incident Type(s) & Severity",
          "- **Overall Severity Rating**: **[Critical]**",
          "",
          "### 2. Attacker Profile & Attribution",
          "| Attacker IP | Vector | Raw Evidence |",
          "| --- | --- | --- |",
          "| 203.0.113.88 | SQL Injection | <script>alert('tbl')</script> |",
          "| 198.51.100.42 | Possible Compromise | <img src=x onerror=\"alert(2)\"> |",
          "",
          "### 3. Step-by-Step Remediation Plan",
          "```python",
          "cursor.execute('SELECT * FROM courses WHERE name = ?', (q,))",
          "# <script>alert('code')</script>",
          "```",
        ].join("\n"),
      },
    });
    const app = createApp({ config: TEST_CONFIG, engineClient: richClient });
    const agent = await loginAgent(app);

    // 1. Live Monitor & Triage place Updated/Refresh/Live controls inside .inner-topbar
    for (const route of ["/live-monitor", "/triage"]) {
      const pageRes = await agent.get(route).expect(200);
      const topbarHtml = pageRes.text.split('class="inner-topbar"')[1].split('id="engine-offline-banner"')[0];
      assert.equal(topbarHtml.includes('id="btn-toggle-sidebar"'), true);
      assert.equal(topbarHtml.includes("Portal:"), true);
      assert.equal(topbarHtml.includes('id="btn-refresh"'), true);
      assert.equal(topbarHtml.includes('id="toggle-auto-refresh"'), true);
      assert.equal(topbarHtml.includes('id="btn-user-menu"'), true);
      assert.match(topbarHtml, /Updated \d{2}:\d{2}:\d{2} IST/);
    }

    // 2. Run triage and reload to verify server-rendered summary-first hierarchy + sanitization
    const triageStart = await agent.get("/triage").expect(200);
    const csrf = extractCsrfToken(triageStart.text);
    await agent.post("/console-api/triage").set("X-CSRF-Token", csrf).send({ limit: 200 }).expect(200);

    const rendered = await agent.get("/triage").expect(200);
    // Visible Severity badge, Executive Summary, and Approve block buttons (outside <details>)
    assert.equal(rendered.text.includes("Severity: Critical"), true);
    assert.equal(rendered.text.includes('class="triage-summary-box"'), true);
    assert.equal(rendered.text.includes("possible account compromise"), true);
    assert.equal(rendered.text.includes('id="btn-toggle-report-details"'), true);
    assert.equal(rendered.text.includes("Expand all"), true);
    assert.equal(rendered.text.includes("Approve block"), true);

    // Detailed sections use native <details> collapsed by default (no open attribute)
    assert.equal(rendered.text.includes('<details class="report-details">'), true);
    assert.equal(rendered.text.includes('<details class="report-details" open'), false);
    assert.equal(rendered.text.includes("2. Attacker Profile &amp; Attribution"), true);

    // Real HTML table and fenced code block rendered
    assert.equal(rendered.text.includes('<table class="soc-table report-table">'), true);
    assert.equal(rendered.text.includes('<pre class="report-code"><code>'), true);

    // Attacker payloads inside tables and code blocks rendered strictly escaped as inert text
    assert.equal(rendered.text.includes("<script>alert('tbl')</script>"), false);
    assert.equal(rendered.text.includes("<script>alert('code')</script>"), false);
    assert.equal(rendered.text.includes('<img src=x onerror="alert(2)">'), false);
    assert.equal(rendered.text.includes("&lt;script&gt;alert(&#39;tbl&#39;)&lt;/script&gt;"), true);
    assert.equal(rendered.text.includes("&lt;script&gt;alert(&#39;code&#39;)&lt;/script&gt;"), true);
    assert.equal(rendered.text.includes("&lt;img src=x onerror=&#34;alert(2)&#34;&gt;"), true);
  });

  it("wires Reset demo logs cleanly once per page on every inner page including Triage with RESET gate and evidence notice", async () => {
    const app = createApp({ config: TEST_CONFIG, engineClient: makeMockEngineClient() });
    const agent = await loginAgent(app);

    const innerRoutes = ["/live-monitor", "/triage", "/incidents", "/playbooks", "/osint"];
    for (const route of ["/", ...innerRoutes]) {
      const res = await agent.get(route).expect(200);
      // Shared console.js and time-format.js must load exactly once (preventing double-toggle bug)
      const consoleScripts = res.text.match(/src="\/js\/console\.js"/g) || [];
      const timeScripts = res.text.match(/src="\/js\/time-format\.js"/g) || [];
      assert.equal(consoleScripts.length, 1, `Expected exactly 1 /js/console.js script on ${route}`);
      assert.equal(timeScripts.length, 1, `Expected exactly 1 /js/time-format.js script on ${route}`);

      // Shared Demo tools control + Reset confirmation dialog with RESET input
      assert.equal(res.text.includes('id="btn-demo-tools"'), true, `Missing #btn-demo-tools on ${route}`);
      assert.equal(res.text.includes('id="btn-open-clear-modal"'), true, `Missing #btn-open-clear-modal on ${route}`);
      assert.equal(res.text.includes('id="clear-logs-modal"'), true, `Missing #clear-logs-modal on ${route}`);
      assert.equal(res.text.includes('id="clear-confirm-input"'), true, `Missing #clear-confirm-input on ${route}`);
      assert.equal(res.text.includes('id="btn-cancel-clear"'), true, `Missing #btn-cancel-clear on ${route}`);
      assert.match(res.text, /id="btn-confirm-clear"[^>]*disabled/);
      assert.equal(
        res.text.includes(
          "This also deletes the evidence this report is based on. The report stays on screen, but its source events will no longer exist."
        ),
        true,
        `Missing triage evidence note element on ${route}`
      );
    }

    // Forged POST /console-api/clear-logs without CSRF fails 403; valid CSRF succeeds 200
    await agent.post("/console-api/clear-logs").send({ confirm: true }).expect(403);
    const triagePage = await agent.get("/triage").expect(200);
    const csrf = extractCsrfToken(triagePage.text);
    const clearOk = await agent
      .post("/console-api/clear-logs")
      .set("X-CSRF-Token", csrf)
      .send({ confirm: true })
      .expect(200);
    assert.equal(clearOk.body.ok, true);
  });

  it("renders single-view /incidents (max 3 KPIs, no tabs/duplicate block form), enforces auth/CSRF on case updates, and escapes notes/XSS", async () => {
    const xssClient = makeMockEngineClient({
      incidents: [
        {
          id: "INC-20261202-9f8e",
          ip: "203.0.113.88",
          local_test_traffic: false,
          traffic_label: "External / Simulated IP",
          severity: "Critical",
          stage_chain: ["Recon", "Injection/XSS"],
          mitre_ids: ["T1595", "T1190"],
          endpoints: ["/courses"],
          event_count: 1,
          first_seen: "2026-12-02T10:00:00Z",
          last_seen: "2026-12-02T10:05:00Z",
          blocked: false,
          containment_state: "Uncontained",
          status: "Investigating",
          notes: "<script>alert('note-xss')</script>",
          updated_at: "2026-12-02T10:15:00Z",
          events: [
            {
              timestamp: "2026-12-02T10:05:00Z",
              type: "Cross-Site Scripting (XSS)",
              severity: "High",
              mitre_id: "T1190",
              method: "POST",
              endpoint: "/apply",
              status: 200,
              details: '<img src=x onerror="alert(9)">',
            },
          ],
        },
        {
          id: "INC-20261202-c3d4",
          ip: "127.0.0.1",
          local_test_traffic: true,
          traffic_label: "Local test traffic",
          severity: "Medium",
          stage_chain: ["Recon"],
          mitre_ids: ["T1595"],
          endpoints: ["/.env"],
          event_count: 1,
          first_seen: "2026-12-02T10:06:00Z",
          last_seen: "2026-12-02T10:06:00Z",
          blocked: false,
          containment_state: "Local / Protected",
          status: "New",
          notes: "",
          updated_at: null,
          recommended_playbook_id: "sqli",
          playbook_progress: {},
          events: [],
        },
      ],
    });
    const app = createApp({ config: TEST_CONFIG, engineClient: xssClient });

    // Unauthenticated requests blocked
    await request(app).get("/incidents").expect(302).expect("Location", "/login");
    await request(app).get("/console-api/incidents-data").expect(401);
    await request(app).patch("/console-api/incidents/INC-20261202-9f8e").send({ status: "Closed" }).expect(401);

    const agent = await loginAgent(app);
    const page = await agent.get("/incidents").expect(200);
    const csrf = extractCsrfToken(page.text);

    // At most 3 KPI cards, no self-lockout KPI, no extra tabs, no duplicate blocklist form
    const kpiCards = page.text.match(/class="kpi-card\b/g) || [];
    assert.equal(kpiCards.length <= 3, true);
    assert.equal(page.text.includes("Self-Lockout"), false);
    assert.equal(page.text.includes('role="tablist"'), false);
    assert.equal(page.text.includes('id="soar-block-form"'), false);

    // Expected elements: IST timestamps, Local test traffic tag, Quarantine IP, Triage link, <details> timeline
    assert.equal(page.text.includes("INC-20261202-9f8e"), true);
    assert.equal(page.text.includes("Local test traffic"), true);
    assert.equal(page.text.includes("Quarantine IP"), true);
    assert.equal(page.text.includes('href="/triage"'), true);
    assert.equal(page.text.includes("inc-timeline-details"), true);
    assert.equal(page.text.includes("15:35:00 IST"), true);

    // XSS payloads in saved notes and timeline details rendered strictly escaped
    assert.equal(page.text.includes("<script>alert('note-xss')</script>"), false);
    assert.equal(page.text.includes('<img src=x onerror="alert(9)">'), false);
    assert.equal(page.text.includes("&lt;script&gt;alert(&#39;note-xss&#39;)&lt;/script&gt;"), true);
    assert.equal(page.text.includes("&lt;img src=x onerror=&#34;alert(9)&#34;&gt;"), true);

    // CSRF rejects forged PATCH
    await agent
      .patch("/console-api/incidents/INC-20261202-9f8e")
      .send({ status: "Contained", notes: "forged" })
      .expect(403);

    // Valid CSRF PATCH updates case and rejects invalid status / >1000-char notes
    await agent
      .patch("/console-api/incidents/INC-20261202-9f8e")
      .set("X-CSRF-Token", csrf)
      .send({ status: "BadState", notes: "ok" })
      .expect(400);

    await agent
      .patch("/console-api/incidents/INC-20261202-9f8e")
      .set("X-CSRF-Token", csrf)
      .send({ status: "Investigating", notes: "z".repeat(1001) })
      .expect(400);

    const saved = await agent
      .patch("/console-api/incidents/INC-20261202-9f8e")
      .set("X-CSRF-Token", csrf)
      .send({ status: "Contained", notes: "Blocked & verified" })
      .expect(200);
    assert.equal(saved.body.ok, true);
    assert.equal(saved.body.incident.status, "Contained");
    assert.equal(saved.body.incident.notes, "Blocked & verified");
  });

  it("wires Playbooks page with Start playbook link, saved progress, NIST Rev. 3 note, no localStorage, and handover export headers", async () => {
    const customIncidents = [
      {
        id: "INC-20261202-sq11",
        ip: "203.0.113.44",
        local_test_traffic: false,
        traffic_label: "External / Simulated IP",
        severity: "Critical",
        stage_chain: ["Recon", "Injection/XSS"],
        mitre_ids: ["T1595", "T1190"],
        endpoints: ["/.env", "/courses"],
        event_count: 2,
        first_seen: "2026-12-02T10:00:00Z",
        last_seen: "2026-12-02T10:05:00Z",
        blocked: false,
        containment_state: "Uncontained",
        status: "Investigating",
        notes: "",
        updated_at: null,
        recommended_playbook_id: "sqli",
        playbook_progress: { sqli: ["sqli-det-1"] },
        events: [],
      },
    ];
    const app = createApp({
      config: TEST_CONFIG,
      engineClient: makeMockEngineClient({ incidents: customIncidents }),
    });

    // Unauthenticated access checks
    await request(app).get("/playbooks").expect(302);
    await request(app).get("/console-api/playbooks-data").expect(401);
    await request(app)
      .patch("/console-api/incidents/INC-20261202-sq11/playbook")
      .send({ playbookId: "sqli", checkedSteps: ["sqli-det-1"] })
      .expect(401);
    await request(app)
      .post("/console-api/playbooks/handover")
      .send({ notes: "Shift note" })
      .expect(401);

    const agent = await loginAgent(app);

    // 1. Incidents page has "Start playbook" link pointing to matching playbook + incident
    const incPage = await agent.get("/incidents").expect(200);
    assert.equal(
      incPage.text.includes('href="/playbooks?incident=INC-20261202-sq11&playbook=sqli"'),
      true
    );
    assert.equal(incPage.text.includes("Start playbook"), true);

    // 2. Opening Start playbook target renders NIST SP 800-61 Rev. 3 note, progress bar, daily checklist, and saved progress
    const pbPage = await agent
      .get("/playbooks?incident=INC-20261202-sq11&playbook=sqli")
      .expect(200);
    const csrf = extractCsrfToken(pbPage.text);
    assert.equal(pbPage.text.includes("NIST SP 800-61 Rev. 3 (2025)"), true);
    assert.equal(pbPage.text.includes("which supersedes Rev. 2"), true);
    assert.equal(pbPage.text.includes("Daily Shift Checklist"), true);
    assert.equal(pbPage.text.includes('role="progressbar"'), true);
    assert.equal(pbPage.text.includes("INC-20261202-sq11"), true);
    assert.equal(pbPage.text.includes("SQL Injection (T1190)"), true);

    // 3. CSRF and step validation on playbook progress PATCH
    await agent
      .patch("/console-api/incidents/INC-20261202-sq11/playbook")
      .send({ playbookId: "sqli", checkedSteps: ["sqli-det-1", "sqli-con-1"] })
      .expect(403);

    await agent
      .patch("/console-api/incidents/INC-20261202-sq11/playbook")
      .set("X-CSRF-Token", csrf)
      .send({ playbookId: "sqli", checkedSteps: ["invalid-step-id"] })
      .expect(400);

    const saved = await agent
      .patch("/console-api/incidents/INC-20261202-sq11/playbook")
      .set("X-CSRF-Token", csrf)
      .send({ playbookId: "sqli", checkedSteps: ["sqli-det-1", "sqli-con-1"] })
      .expect(200);
    assert.equal(saved.body.ok, true);
    assert.deepEqual(saved.body.incident.playbook_progress.sqli, ["sqli-det-1", "sqli-con-1"]);

    const pbApi = await agent.get("/console-api/playbooks-data").expect(200);
    assert.deepEqual(pbApi.body.incidents[0].playbookProgress.sqli, ["sqli-det-1", "sqli-con-1"]);

    // 4. Shift handover export validates CSRF + 2000-char cap + plain text download headers
    await agent
      .post("/console-api/playbooks/handover")
      .send({ notes: "Forged", checklist: [] })
      .expect(403);

    await agent
      .post("/console-api/playbooks/handover")
      .set("X-CSRF-Token", csrf)
      .send({ notes: "x".repeat(2001), checklist: [] })
      .expect(400);

    const handoverRes = await agent
      .post("/console-api/playbooks/handover")
      .set("X-CSRF-Token", csrf)
      .send({
        activeIncidentId: "INC-20261202-sq11",
        activePlaybookTitle: "SQL Injection (T1190)",
        progressText: "2/3 steps (67%)",
        chk_health: "on",
        notes: "Handover note <script>alert(1)</script> & clean follow-up.",
      })
      .expect(200);
    assert.match(String(handoverRes.headers["content-type"] || ""), /^text\/plain/i);
    assert.equal(
      handoverRes.headers["content-disposition"],
      'attachment; filename="jecrc_soc_shift_handover.txt"'
    );
    assert.equal(handoverRes.headers["x-content-type-options"], "nosniff");
    assert.equal(handoverRes.text.includes("NIST SP 800-61 Rev. 3 (2025)"), true);
    assert.equal(handoverRes.text.includes("INC-20261202-sq11"), true);
    assert.equal(handoverRes.text.includes("[X] DONE"), true);

    // 5. Client-side playbooks.js code (excluding comments) must never call localStorage or assign innerHTML
    const clientJs = fs
      .readFileSync(path.join(__dirname, "..", "public", "js", "playbooks.js"), "utf8")
      .replace(/\/\*[\s\S]*?\*\//g, "")
      .replace(/\/\/.*$/gm, "");
    assert.equal(clientJs.includes("localStorage"), false);
    assert.equal(clientJs.includes("innerHTML"), false);
  });

  it("renders OSINT Threat Intel with local Plotly globe, enforces auth/CSRF, shows simulated badge, and escapes XSS telemetry", async () => {
    const xssIncidents = [
      {
        id: "INC-20261202-xss1",
        ip: "203.0.113.88",
        local_test_traffic: false,
        traffic_label: "External / Simulated IP",
        severity: "High",
        stage_chain: ["Recon", "<script>alert('stage')</script>"],
        mitre_ids: ["T1595", "T1190"],
        endpoints: ["/<img src=x onerror=\"alert(7)\">"],
        event_count: 2,
        first_seen: "2026-12-02T10:00:00Z",
        last_seen: "2026-12-02T10:05:00Z",
        blocked: false,
        containment_state: "Uncontained",
        status: "New",
        notes: "",
        updated_at: null,
        recommended_playbook_id: "sqli",
        playbook_progress: {},
        events: [],
      },
    ];
    const app = createApp({
      config: TEST_CONFIG,
      engineClient: makeMockEngineClient({ incidents: xssIncidents }),
    });

    // Unauthenticated requests blocked
    await request(app).get("/osint").expect(302);
    await request(app).get("/console-api/osint-data").expect(401);
    await request(app).post("/console-api/osint/lookup").send({ ip: "203.0.113.88" }).expect(401);

    const agent = await loginAgent(app);

    // Home marks OSINT Threat Intel as Ready with link to /osint
    const homeRes = await agent.get("/").expect(200);
    assert.equal(homeRes.text.includes('href="/osint" class="module-card"'), true);

    // /osint page renders local Plotly, globe controls, Simulated Threat Origin badge, linked incidents, and escaped telemetry XSS
    const osintRes = await agent.get("/osint").expect(200);
    const csrf = extractCsrfToken(osintRes.text);
    assert.equal(osintRes.text.includes('src="/vendor/plotly.min.js"'), true);
    assert.equal(osintRes.text.includes('src="/js/osint.js"'), true);
    assert.equal(osintRes.text.includes('id="osint-threat-globe"'), true);
    assert.equal(osintRes.text.includes('id="btn-globe-selected"'), true);
    assert.equal(osintRes.text.includes('id="btn-globe-all"'), true);
    assert.equal(osintRes.text.includes("Simulated Threat Origin"), true);
    assert.equal(osintRes.text.includes("Documentation / Simulator Range (RFC 5737)"), true);
    assert.equal(osintRes.text.includes("Frankfurt, Germany"), true);
    assert.equal(osintRes.text.includes("INC-20261202-xss1"), true);

    // Strict XSS escaping of attacker telemetry strings on SSR
    assert.equal(osintRes.text.includes("<script>alert('stage')</script>"), false);
    assert.equal(osintRes.text.includes('<img src=x onerror="alert(7)">'), false);
    assert.equal(osintRes.text.includes("&lt;script&gt;alert(&#39;stage&#39;)&lt;/script&gt;"), true);
    assert.equal(osintRes.text.includes("&lt;img src=x onerror=&#34;alert(7)&#34;&gt;"), true);

    // CSRF + IP validation on POST /console-api/osint/lookup
    await agent.post("/console-api/osint/lookup").send({ ip: "8.8.8.8" }).expect(403);
    const badIpRes = await agent
      .post("/console-api/osint/lookup")
      .set("X-CSRF-Token", csrf)
      .send({ ip: "not-an-ip" })
      .expect(400);
    assert.equal(badIpRes.body.error, "Enter a valid IPv4 or IPv6 address.");

    // engineClient never turns non-string/array error details into "[object Object]"
    const rawDetailClient = createEngineClient({
      engineUrl: "http://127.0.0.1:8000",
      engineApiKey: "unused",
      fetchImpl: async () =>
        new Response(JSON.stringify({ detail: [{ msg: "raw pydantic trace" }] }), {
          status: 422,
          headers: { "Content-Type": "application/json" },
        }),
    });
    await assert.rejects(
      () => rawDetailClient.lookupOsintIp("8.8.8.8"),
      (err) => err.status === 422 && err.detail === "HTTP 422"
    );

    const pubRes = await agent
      .post("/console-api/osint/lookup")
      .set("X-CSRF-Token", csrf)
      .send({ ip: "8.8.8.8" })
      .expect(200);
    assert.equal(pubRes.body.ok, true);
    assert.equal(pubRes.body.profile.networkClass, "Public Routable");
    assert.equal(pubRes.body.profile.simulated, false);
    assert.equal(pubRes.body.profile.locationLabel, "No location data");

    // Client-side osint.js must never use innerHTML or external CDNs, and must wire JecrcResizeCharts
    const osintJs = fs
      .readFileSync(path.join(__dirname, "..", "public", "js", "osint.js"), "utf8")
      .replace(/\/\*[\s\S]*?\*\//g, "")
      .replace(/\/\/.*$/gm, "");
    assert.equal(osintJs.includes("innerHTML"), false);
    assert.equal(osintJs.includes("https://"), false);
    assert.equal(osintJs.includes("http://"), false);
    assert.equal(osintJs.includes("JecrcResizeCharts"), true);
    assert.equal(osintJs.includes("orthographic"), true);
    assert.equal(osintJs.includes('topojsonURL: "/vendor/"'), true);
    assert.equal(osintJs.includes("#0B0F19"), true);
    assert.equal(osintJs.includes("#1E293B"), true);
  });
});
