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

const TEST_PASSWORD = "UnitTest!Password#2026";
const TEST_CONFIG = {
  host: "127.0.0.1",
  port: 3000,
  engineUrl: "http://127.0.0.1:8000",
  engineApiKey: "unit-test-engine-key-not-used-over-network",
  sessionSecret: "unit-test-session-secret-0123456789abcdef0123456789abcdef",
  consoleUser: "analyst",
  consolePasswordHash: bcrypt.hashSync(TEST_PASSWORD, 8),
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
              endpoint: "/courses",
              mitre_id: "T1190",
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
    assert.doesNotMatch(csp, /unsafe-inline/);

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
    assert.match(homeRes.text, /Not run yet/);
  });
});
