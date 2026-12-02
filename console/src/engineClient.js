/**
 * Server-to-server HTTP client calling the local FastAPI engine (127.0.0.1:8000).
 * The browser never talks directly to the engine and never sees ENGINE_API_KEY.
 */

function createEngineClient({ engineUrl, engineApiKey, timeoutMs = 2500, fetchImpl = fetch }) {
  async function requestJson(path, options = {}) {
    const url = `${engineUrl}${path}`;
    const res = await fetchImpl(url, {
      method: options.method || "GET",
      headers: {
        "X-API-Key": engineApiKey,
        Accept: "application/json",
        ...(options.headers || {}),
      },
      body: options.body,
      signal: AbortSignal.timeout(timeoutMs),
    });

    if (!res.ok) {
      let detail = `HTTP ${res.status}`;
      try {
        const errBody = await res.json();
        if (errBody && errBody.detail) {
          detail = String(errBody.detail);
        }
      } catch {
        // Ignore body parse errors
      }
      const err = new Error(`Engine request failed (${path}): ${detail}`);
      err.status = res.status;
      throw err;
    }

    return res.json();
  }

  async function fetchHomeSnapshot() {
    const [healthRes, portalRes, summaryRes, flaggedRes] = await Promise.allSettled([
      requestJson("/api/health"),
      requestJson("/api/portal-status"),
      requestJson("/api/summary"),
      requestJson("/api/flagged?limit=500"),
    ]);

    const anyReachable =
      healthRes.status === "fulfilled" ||
      portalRes.status === "fulfilled" ||
      summaryRes.status === "fulfilled" ||
      flaggedRes.status === "fulfilled";

    if (!anyReachable) {
      return {
        engineOnline: false,
        engineError: "Engine offline (127.0.0.1:8000 is unreachable).",
        health: null,
        portalStatus: null,
        summary: null,
        flagged: null,
      };
    }

    return {
      engineOnline: true,
      engineError: null,
      health: healthRes.status === "fulfilled" ? healthRes.value : null,
      portalStatus: portalRes.status === "fulfilled" ? portalRes.value : null,
      summary: summaryRes.status === "fulfilled" ? summaryRes.value : null,
      flagged: flaggedRes.status === "fulfilled" ? flaggedRes.value : null,
    };
  }

  async function clearLogs() {
    return requestJson("/api/logs?confirm=true", { method: "DELETE" });
  }

  return {
    fetchHomeSnapshot,
    clearLogs,
    getHealth: () => requestJson("/api/health"),
    getPortalStatus: () => requestJson("/api/portal-status"),
    getSummary: () => requestJson("/api/summary"),
    getFlagged: (limit = 500) => requestJson(`/api/flagged?limit=${encodeURIComponent(limit)}`),
  };
}

module.exports = {
  createEngineClient,
};
