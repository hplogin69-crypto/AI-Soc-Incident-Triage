/**
 * Integration and security tests for JECRC SOC Console (Node.js + Supertest).
 * Covers: fail-fast config, auth redirects, generic login errors, CSRF rejection,
 * strict CSP headers, offline/empty graceful states, and XSS escaping of log text.
 */

const assert = require("node:assert/strict");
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
  return {
    async fetchHomeSnapshot() {
      return {
        engineOnline: true,
        engineError: null,
        health: { status: "ok", gemini_model: "gemini-3.6-flash", blocked_count: 1 },
        portalStatus: {
          online: true,
          status_code: 200,
          url: "http://127.0.0.1:5000/",
          checked_at: "2026-12-02T10:00:00Z",
        },
        summary: {
          total_requests: 12,
          flagged_count: 2,
          per_type_counts: { "SQL Injection (SQLi)": 2 },
          unique_attacker_ips: 1,
          blocked_count: 1,
          dropped_requests_count: 3,
        },
        flagged: {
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
        },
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
          blocked_count: 1,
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
    async clearLogs() {
      return { status: "cleared", message: "Logs cleared." };
    },
  };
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
    // Built Live Threat Monitor module has link; unbuilt modules stay "Coming soon" without links
    assert.equal(homeRes.text.includes('href="/live-monitor"'), true);
    assert.equal(homeRes.text.includes('href="/triage" class="module-card"'), false);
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
});
