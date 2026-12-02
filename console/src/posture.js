/**
 * Derives honest Home & posture view models strictly from real engine responses.
 * Never fabricates metrics or hardcoded model versions.
 */

const SEVERITY_RANK = {
  critical: 4,
  high: 3,
  medium: 2,
  info: 1,
  low: 1,
};

const MODULES = [
  {
    id: "live-monitor",
    href: "/live-monitor",
    name: "Live Threat Monitor",
    tag: "SIEM",
    status: "Coming soon",
    description: "Real-time JSONL telemetry stream, threat distribution, and event filtering.",
  },
  {
    id: "triage",
    href: "/triage",
    name: "AI Incident Triage",
    tag: "RCA",
    status: "Coming soon",
    description: "Gemini-powered root cause analysis with deterministic fallback and 1-page PDF export.",
  },
  {
    id: "incidents",
    href: "/incidents",
    name: "Incidents & SOAR",
    tag: "SOAR",
    status: "Coming soon",
    description: "Active IP quarantine controls, incident grouping, and shift response tracking.",
  },
  {
    id: "playbooks",
    href: "/playbooks",
    name: "SOC Playbooks",
    tag: "SOP",
    status: "Coming soon",
    description: "Interactive MITRE ATT&CK standard operating procedures and analyst checklists.",
  },
  {
    id: "osint",
    href: "/osint",
    name: "OSINT Threat Intel",
    tag: "INTEL",
    status: "Coming soon",
    description: "IP lookup, origin context, and external indicator enrichment workspace.",
  },
];

const PIPELINE_STEPS = [
  { num: "01", title: "Collect", detail: "Flask target portal writes structured JSONL telemetry." },
  { num: "02", title: "Detect", detail: "Rule engine classifies SQLi, XSS, Brute Force, and Recon." },
  { num: "03", title: "Triage", detail: "Gemini AI + fallback engine produces structured RCA." },
  { num: "04", title: "Respond", detail: "SOAR blocklist enforces atomic 403 IP quarantine." },
  { num: "05", title: "Document", detail: "1-page executive PDF briefing ready for review." },
];

function severityRank(severity) {
  const key = String(severity || "").trim().toLowerCase();
  return SEVERITY_RANK[key] || 0;
}

function severityBadgeClass(severity) {
  const key = String(severity || "").trim().toLowerCase();
  if (key === "critical") return "sev-critical";
  if (key === "high") return "sev-high";
  if (key === "medium") return "sev-medium";
  return "sev-info";
}

/**
 * Simple documented rule for Threat Level:
 * Critical if any Critical flagged event exists,
 * High if any High flagged event exists,
 * Elevated if any Medium flagged event exists,
 * Normal when no Medium+ flagged events are present,
 * Offline when the engine is unreachable.
 */
function deriveThreatLevel(events, engineOnline) {
  if (!engineOnline) {
    return { label: "Offline", badgeClass: "sev-offline" };
  }
  let maxRank = 0;
  for (const ev of events) {
    const rank = severityRank(ev && ev.severity);
    if (rank > maxRank) {
      maxRank = rank;
    }
  }
  if (maxRank >= 4) return { label: "Critical", badgeClass: "sev-critical" };
  if (maxRank === 3) return { label: "High", badgeClass: "sev-high" };
  if (maxRank === 2) return { label: "Elevated", badgeClass: "sev-medium" };
  return { label: "Normal", badgeClass: "sev-info" };
}

function getNeedsAttention(events, limit = 3) {
  if (!Array.isArray(events) || events.length === 0) {
    return [];
  }
  const sorted = [...events].sort((a, b) => {
    const rankDiff = severityRank(b && b.severity) - severityRank(a && a.severity);
    if (rankDiff !== 0) {
      return rankDiff;
    }
    const tsA = String((a && a.timestamp) || "");
    const tsB = String((b && b.timestamp) || "");
    return tsB.localeCompare(tsA);
  });

  return sorted.slice(0, limit).map((ev) => ({
    severity: String((ev && ev.severity) || "Info"),
    badgeClass: severityBadgeClass(ev && ev.severity),
    ip: String((ev && ev.ip) || "unknown"),
    type: String((ev && ev.type) || "Unknown"),
    timestamp: String((ev && ev.timestamp) || ""),
    endpoint: String((ev && ev.endpoint) || ""),
    mitre_id: String((ev && ev.mitre_id) || ""),
  }));
}

function getLastDetectionTime(events, engineOnline) {
  if (!engineOnline) {
    return "Engine offline";
  }
  if (!Array.isArray(events) || events.length === 0) {
    return "No detections yet";
  }
  let latest = "";
  for (const ev of events) {
    const ts = String((ev && ev.timestamp) || "");
    if (ts > latest) {
      latest = ts;
    }
  }
  return latest || "No detections yet";
}

function buildDashboardViewModel(snapshot) {
  const engineOnline = Boolean(snapshot && snapshot.engineOnline);
  const health = (snapshot && snapshot.health) || null;
  const portal = (snapshot && snapshot.portalStatus) || null;
  const summary = (snapshot && snapshot.summary) || null;
  const events =
    snapshot && snapshot.flagged && Array.isArray(snapshot.flagged.events)
      ? snapshot.flagged.events
      : [];

  const portalOnline = Boolean(engineOnline && portal && portal.online);
  const portalCheckedAt =
    engineOnline && portal && portal.checked_at ? String(portal.checked_at) : "Unavailable";

  const flaggedCount = engineOnline && summary ? Number(summary.flagged_count || 0) : 0;
  const totalRequests = engineOnline && summary ? Number(summary.total_requests || 0) : 0;
  const blockedCount = engineOnline && summary ? Number(summary.blocked_count || 0) : 0;
  const droppedCount =
    engineOnline && summary ? Number(summary.dropped_requests_count || 0) : 0;
  const uniqueAttackers =
    engineOnline && summary ? Number(summary.unique_attacker_ips || 0) : 0;

  const geminiModel =
    engineOnline && health && health.gemini_model ? String(health.gemini_model) : "";
  const aiEngineLabel = engineOnline
    ? geminiModel
      ? `Gemini (${geminiModel})`
      : "Gemini"
    : "Engine offline";

  const threatLevel = deriveThreatLevel(events, engineOnline);
  const needsAttention = getNeedsAttention(events, 3);
  const lastDetectionTime = getLastDetectionTime(events, engineOnline);

  return {
    engineOnline,
    engineError: (snapshot && snapshot.engineError) || null,
    portalOnline,
    portalLabel: !engineOnline ? "Engine Offline" : portalOnline ? "Online" : "Offline",
    portalCheckedAt,
    portalUrl: portal && portal.url ? String(portal.url) : "http://127.0.0.1:5000/",
    totalRequests,
    flaggedCount,
    blockedCount,
    droppedCount,
    uniqueAttackers,
    lastDetectionTime,
    lastTriageRun: "Not run yet",
    aiEngineLabel,
    activeDefenseLabel: !engineOnline
      ? "Engine offline"
      : blockedCount > 0
        ? `Active (${blockedCount} blocked)`
        : "Ready (0 blocked)",
    threatLevel,
    needsAttention,
    modules: MODULES,
    pipelineSteps: PIPELINE_STEPS,
  };
}

module.exports = {
  MODULES,
  PIPELINE_STEPS,
  deriveThreatLevel,
  getNeedsAttention,
  buildDashboardViewModel,
};
