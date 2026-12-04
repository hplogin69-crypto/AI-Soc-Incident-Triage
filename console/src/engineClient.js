/**
 * Server-to-server HTTP client calling the local FastAPI engine (127.0.0.1:8000).
 * The browser never talks directly to the engine and never sees ENGINE_API_KEY.
 */

function createEngineClient({ engineUrl, engineApiKey, timeoutMs = 2500, fetchImpl = fetch }) {
  async function requestResponse(path, options = {}) {
    const url = `${engineUrl}${path}`;
    const effectiveTimeout = Number(options.timeoutMs) > 0 ? Number(options.timeoutMs) : timeoutMs;
    const res = await fetchImpl(url, {
      method: options.method || "GET",
      headers: {
        "X-API-Key": engineApiKey,
        Accept: options.accept || "application/json",
        ...(options.headers || {}),
      },
      body: options.body,
      signal: AbortSignal.timeout(effectiveTimeout),
    });

    if (!res.ok) {
      let detail = `HTTP ${res.status}`;
      try {
        const errBody = await res.json();
        if (errBody && typeof errBody.detail === "string" && errBody.detail.trim()) {
          detail = errBody.detail.trim();
        }
      } catch {
        // Ignore body parse errors
      }
      const err = new Error(`Engine request failed (${path}): ${detail}`);
      err.status = res.status;
      err.detail = detail;
      throw err;
    }

    return res;
  }

  async function requestJson(path, options = {}) {
    const res = await requestResponse(path, options);
    return res.json();
  }

  async function fetchHomeSnapshot() {
    // Query read-only engine analytics first so /api/portal-status ping does not race with /api/summary
    const [healthRes, summaryRes, flaggedRes] = await Promise.allSettled([
      requestJson("/api/health"),
      requestJson("/api/summary"),
      requestJson("/api/flagged?limit=500"),
    ]);
    const [portalRes] = await Promise.allSettled([requestJson("/api/portal-status")]);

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

  async function fetchMonitorSnapshot() {
    // Query read-only analytics first so /api/portal-status ping never races with summary/logs
    const [summaryRes, flaggedRes, logsRes] = await Promise.allSettled([
      requestJson("/api/summary"),
      requestJson("/api/flagged?limit=500"),
      requestJson("/api/logs?limit=100"),
    ]);
    const [portalRes] = await Promise.allSettled([requestJson("/api/portal-status")]);

    const anyReachable =
      portalRes.status === "fulfilled" ||
      summaryRes.status === "fulfilled" ||
      flaggedRes.status === "fulfilled" ||
      logsRes.status === "fulfilled";

    if (!anyReachable) {
      return {
        engineOnline: false,
        engineError: "Engine offline (127.0.0.1:8000 is unreachable).",
        portalStatus: null,
        summary: null,
        flagged: null,
        logs: null,
      };
    }

    return {
      engineOnline: true,
      engineError: null,
      portalStatus: portalRes.status === "fulfilled" ? portalRes.value : null,
      summary: summaryRes.status === "fulfilled" ? summaryRes.value : null,
      flagged: flaggedRes.status === "fulfilled" ? flaggedRes.value : null,
      logs: logsRes.status === "fulfilled" ? logsRes.value : null,
    };
  }

  async function fetchTriageSnapshot() {
    const [healthRes, summaryRes, flaggedRes, blocklistRes] = await Promise.allSettled([
      requestJson("/api/health"),
      requestJson("/api/summary"),
      requestJson("/api/flagged?limit=500"),
      requestJson("/api/blocklist"),
    ]);
    const [portalRes] = await Promise.allSettled([requestJson("/api/portal-status")]);

    const anyReachable =
      healthRes.status === "fulfilled" ||
      portalRes.status === "fulfilled" ||
      summaryRes.status === "fulfilled" ||
      flaggedRes.status === "fulfilled" ||
      blocklistRes.status === "fulfilled";

    if (!anyReachable) {
      return {
        engineOnline: false,
        engineError: "Engine offline (127.0.0.1:8000 is unreachable).",
        health: null,
        portalStatus: null,
        summary: null,
        flagged: null,
        blocklist: null,
      };
    }

    return {
      engineOnline: true,
      engineError: null,
      health: healthRes.status === "fulfilled" ? healthRes.value : null,
      portalStatus: portalRes.status === "fulfilled" ? portalRes.value : null,
      summary: summaryRes.status === "fulfilled" ? summaryRes.value : null,
      flagged: flaggedRes.status === "fulfilled" ? flaggedRes.value : null,
      blocklist: blocklistRes.status === "fulfilled" ? blocklistRes.value : null,
    };
  }

  async function blockIp({ ip, reason, blockedBy }) {
    return requestJson("/api/blocklist", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        ip: String(ip || "").trim(),
        reason: String(reason || "").trim() || "Flagged by JECRC SOC Analyst",
        blocked_by: String(blockedBy || "").trim() || "JECRC SOC Console",
      }),
    });
  }

  async function unblockIp(ip) {
    return requestJson(`/api/blocklist?ip=${encodeURIComponent(String(ip || "").trim())}`, {
      method: "DELETE",
    });
  }

  async function runTriage({ limit = 200, eventType = null, ip = null } = {}) {
    const payload = {
      limit: Math.min(200, Math.max(1, Number(limit) || 200)),
    };
    if (eventType && String(eventType).trim()) {
      payload.event_type = String(eventType).trim();
    }
    if (ip && String(ip).trim()) {
      payload.ip = String(ip).trim();
    }
    return requestJson("/api/triage", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
      timeoutMs: Math.max(timeoutMs, 180000),
    });
  }

  async function generatePdfReport({
    triageText = null,
    targetName = "JECRC University Admission Portal",
  } = {}) {
    const payload = {
      target_name: String(targetName || "JECRC University Admission Portal").trim(),
    };
    if (triageText && String(triageText).trim()) {
      payload.triage_text = String(triageText).trim();
    }
    const res = await requestResponse("/api/report/pdf", {
      method: "POST",
      accept: "application/pdf",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
      timeoutMs: Math.max(timeoutMs, 60000),
    });
    const arrBuf = await res.arrayBuffer();
    return {
      buffer: Buffer.from(arrBuf),
      contentType: res.headers.get("content-type") || "application/pdf",
      contentDisposition:
        res.headers.get("content-disposition") ||
        'attachment; filename="jecrc_soc_incident_report.pdf"',
    };
  }

  async function fetchIncidentsSnapshot() {
    const [incRes] = await Promise.allSettled([
      requestJson("/api/incidents", { timeoutMs: Math.max(timeoutMs, 5000) }),
    ]);
    const [portalRes] = await Promise.allSettled([requestJson("/api/portal-status")]);

    const anyReachable =
      incRes.status === "fulfilled" || portalRes.status === "fulfilled";

    if (!anyReachable) {
      return {
        engineOnline: false,
        engineError: "Engine offline (127.0.0.1:8000 is unreachable).",
        portalStatus: null,
        incidentsPayload: null,
      };
    }

    return {
      engineOnline: true,
      engineError: null,
      portalStatus: portalRes.status === "fulfilled" ? portalRes.value : null,
      incidentsPayload: incRes.status === "fulfilled" ? incRes.value : null,
    };
  }

  async function updateIncident(incidentId, { status, notes }) {
    return requestJson(`/api/incidents/${encodeURIComponent(String(incidentId || "").trim())}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        status: String(status || "").trim(),
        notes: notes === undefined || notes === null ? "" : String(notes),
      }),
    });
  }

  async function fetchPlaybooksSnapshot() {
    const [pbRes, incRes] = await Promise.allSettled([
      requestJson("/api/playbooks"),
      requestJson("/api/incidents", { timeoutMs: Math.max(timeoutMs, 5000) }),
    ]);
    const [portalRes] = await Promise.allSettled([requestJson("/api/portal-status")]);

    const anyReachable =
      pbRes.status === "fulfilled" ||
      incRes.status === "fulfilled" ||
      portalRes.status === "fulfilled";

    if (!anyReachable) {
      return {
        engineOnline: false,
        engineError: "Engine offline (127.0.0.1:8000 is unreachable).",
        portalStatus: null,
        playbooksPayload: null,
        incidentsPayload: null,
      };
    }

    return {
      engineOnline: true,
      engineError: null,
      portalStatus: portalRes.status === "fulfilled" ? portalRes.value : null,
      playbooksPayload: pbRes.status === "fulfilled" ? pbRes.value : null,
      incidentsPayload: incRes.status === "fulfilled" ? incRes.value : null,
    };
  }

  async function updateIncidentPlaybook(incidentId, { playbookId, checkedSteps }) {
    return requestJson(
      `/api/incidents/${encodeURIComponent(String(incidentId || "").trim())}/playbook`,
      {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          playbook_id: String(playbookId || "").trim(),
          checked_steps: Array.isArray(checkedSteps) ? checkedSteps.map(String) : [],
        }),
      }
    );
  }

  async function fetchOsintSnapshot() {
    const [osintRes] = await Promise.allSettled([
      requestJson("/api/osint/overview", { timeoutMs: Math.max(timeoutMs, 5000) }),
    ]);
    const [portalRes] = await Promise.allSettled([requestJson("/api/portal-status")]);

    const anyReachable =
      osintRes.status === "fulfilled" || portalRes.status === "fulfilled";

    if (!anyReachable) {
      return {
        engineOnline: false,
        engineError: "Engine offline (127.0.0.1:8000 is unreachable).",
        portalStatus: null,
        osintOverview: null,
      };
    }

    return {
      engineOnline: true,
      engineError: null,
      portalStatus: portalRes.status === "fulfilled" ? portalRes.value : null,
      osintOverview: osintRes.status === "fulfilled" ? osintRes.value : null,
    };
  }

  async function lookupOsintIp(ip) {
    const cleanIp = String(ip || "").trim();
    return requestJson(`/api/osint/ip/${encodeURIComponent(cleanIp)}`, {
      timeoutMs: Math.max(timeoutMs, 5000),
    });
  }

  async function clearLogs() {
    return requestJson("/api/logs?confirm=true", { method: "DELETE" });
  }

  return {
    fetchHomeSnapshot,
    fetchMonitorSnapshot,
    fetchTriageSnapshot,
    fetchIncidentsSnapshot,
    fetchPlaybooksSnapshot,
    fetchOsintSnapshot,
    lookupOsintIp,
    blockIp,
    unblockIp,
    updateIncident,
    updateIncidentPlaybook,
    runTriage,
    generatePdfReport,
    clearLogs,
    getHealth: () => requestJson("/api/health"),
    getPortalStatus: () => requestJson("/api/portal-status"),
    getSummary: () => requestJson("/api/summary"),
    getFlagged: (limit = 500) => requestJson(`/api/flagged?limit=${encodeURIComponent(limit)}`),
    getLogs: (limit = 100) => requestJson(`/api/logs?limit=${encodeURIComponent(limit)}`),
    getBlocklist: () => requestJson("/api/blocklist"),
    getIncidents: () => requestJson("/api/incidents", { timeoutMs: Math.max(timeoutMs, 5000) }),
    getPlaybooks: () => requestJson("/api/playbooks"),
    getOsintOverview: () => requestJson("/api/osint/overview", { timeoutMs: Math.max(timeoutMs, 5000) }),
    getOsintIp: (ip) => requestJson(`/api/osint/ip/${encodeURIComponent(String(ip || "").trim())}`),
  };
}

module.exports = {
  createEngineClient,
};
