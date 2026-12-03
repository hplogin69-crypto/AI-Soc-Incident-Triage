/**
 * Derives honest Home & posture view models strictly from real engine responses.
 * Never fabricates metrics or hardcoded model versions.
 */

const {
  DEFAULT_TIMEZONE,
  formatDisplayTimestamp,
  formatTimeOnly,
  getZoneAbbreviation,
} = require("../public/js/time-format");
const {
  structureTriageReport,
  extractReportSeverity,
  extractRecommendedIps,
} = require("../public/js/triage-format");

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
    exists: true,
    status: "Ready",
    description: "Real-time JSONL telemetry stream, threat distribution, and event filtering.",
  },
  {
    id: "triage",
    href: "/triage",
    name: "AI Incident Triage",
    tag: "RCA",
    exists: true,
    status: "Ready",
    description: "Gemini-powered root cause analysis with deterministic fallback and 1-page PDF export.",
  },
  {
    id: "incidents",
    href: "/incidents",
    name: "Incidents & SOAR",
    tag: "SOAR",
    exists: true,
    status: "Ready",
    description: "Correlated multi-stage incidents, case status workflow, and one-click quarantine.",
  },
  {
    id: "playbooks",
    href: "/playbooks",
    name: "SOC Playbooks",
    tag: "SOP",
    exists: true,
    status: "Ready",
    description: "Classic 5-phase response playbooks with per-incident tracking and shift handover export.",
  },
  {
    id: "osint",
    href: "/osint",
    name: "OSINT Threat Intel",
    tag: "INTEL",
    exists: true,
    status: "Ready",
    description: "IP classification, telemetry enrichment, simulated geo mapping, and 3D threat globe.",
  },
];

const PIPELINE_STEPS = [
  { num: "01", title: "Collect", detail: "Flask target portal writes structured JSONL telemetry." },
  { num: "02", title: "Detect", detail: "Rule engine classifies SQLi, XSS, Brute Force, and Recon." },
  { num: "03", title: "Triage", detail: "Gemini AI + fallback engine produces structured RCA." },
  { num: "04", title: "Respond", detail: "SOAR blocklist enforces atomic 403 IP quarantine." },
  { num: "05", title: "Document", detail: "1-page executive PDF briefing ready for review." },
];

/**
 * Formats an ISO 8601 timestamp in the configured display timezone (default Asia/Kolkata -> IST).
 * Falls back cleanly to the input text when not a valid date.
 */
function formatUtcTimestamp(isoStr, timeZone = DEFAULT_TIMEZONE) {
  return formatDisplayTimestamp(isoStr, timeZone);
}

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
 * Current Threat Level rule (derived strictly from real /api/flagged event severities & counts):
 * - Offline:  Engine API (127.0.0.1:8000) is unreachable.
 * - Critical: >= 1 flagged event has severity "Critical" (e.g., Possible Account Compromise).
 * - High:     0 Critical events, and >= 1 flagged event has severity "High" (e.g., SQLi, XSS, Brute Force).
 * - Elevated: 0 Critical/High events, and >= 1 flagged event has severity "Medium" (e.g., Unauthorized Recon).
 * - Low:      0 Critical/High/Medium events (0 flagged events, or Info-only blocked attempts).
 */
function deriveThreatLevel(events, engineOnline) {
  if (!engineOnline) {
    return { label: "Offline", badgeClass: "sev-offline" };
  }
  let criticalCount = 0;
  let highCount = 0;
  let mediumCount = 0;

  for (const ev of events) {
    const rank = severityRank(ev && ev.severity);
    if (rank >= 4) criticalCount += 1;
    else if (rank === 3) highCount += 1;
    else if (rank === 2) mediumCount += 1;
  }

  if (criticalCount >= 1) return { label: "Critical", badgeClass: "sev-critical" };
  if (highCount >= 1) return { label: "High", badgeClass: "sev-high" };
  if (mediumCount >= 1) return { label: "Elevated", badgeClass: "sev-medium" };
  return { label: "Low", badgeClass: "sev-info" };
}

/**
 * Groups flagged events by (ip, type) into one row each with a total count,
 * highest severity, and latest timestamp; keeps the top `limit` rows.
 */
function getNeedsAttention(events, limit = 3, timeZone = DEFAULT_TIMEZONE) {
  if (!Array.isArray(events) || events.length === 0) {
    return [];
  }

  const grouped = new Map();
  for (const ev of events) {
    const ip = String((ev && ev.ip) || "unknown");
    const type = String((ev && ev.type) || "Unknown");
    const sev = String((ev && ev.severity) || "Info");
    const ts = String((ev && ev.timestamp) || "");
    const key = `${ip}\u0000${type}`;

    const existing = grouped.get(key);
    if (!existing) {
      grouped.set(key, {
        ip,
        type,
        severity: sev,
        maxRank: severityRank(sev),
        count: 1,
        timestamp: ts,
        endpoint: String((ev && ev.endpoint) || ""),
        mitre_id: String((ev && ev.mitre_id) || ""),
      });
    } else {
      existing.count += 1;
      const rank = severityRank(sev);
      if (rank > existing.maxRank) {
        existing.maxRank = rank;
        existing.severity = sev;
      }
      if (ts > existing.timestamp) {
        existing.timestamp = ts;
      }
    }
  }

  const sorted = [...grouped.values()].sort((a, b) => {
    const rankDiff = b.maxRank - a.maxRank;
    if (rankDiff !== 0) {
      return rankDiff;
    }
    const tsDiff = b.timestamp.localeCompare(a.timestamp);
    if (tsDiff !== 0) {
      return tsDiff;
    }
    return b.count - a.count;
  });

  return sorted.slice(0, limit).map((item) => ({
    severity: item.severity,
    badgeClass: severityBadgeClass(item.severity),
    ip: item.ip,
    type: item.type,
    count: item.count,
    timestamp: item.timestamp,
    timestampDisplay: formatDisplayTimestamp(item.timestamp, timeZone) || "Unknown",
    endpoint: item.endpoint,
    mitre_id: item.mitre_id,
  }));
}

function getLastDetectionRaw(events, engineOnline) {
  if (!engineOnline) {
    return "";
  }
  if (!Array.isArray(events) || events.length === 0) {
    return "";
  }
  let latest = "";
  for (const ev of events) {
    const ts = String((ev && ev.timestamp) || "");
    if (ts > latest) {
      latest = ts;
    }
  }
  return latest;
}

function buildDashboardViewModel(snapshot, timeZone = DEFAULT_TIMEZONE, lastTriageMeta = null) {
  const engineOnline = Boolean(snapshot && snapshot.engineOnline);
  const health = (snapshot && snapshot.health) || null;
  const portal = (snapshot && snapshot.portalStatus) || null;
  const summary = (snapshot && snapshot.summary) || null;
  const events =
    snapshot && snapshot.flagged && Array.isArray(snapshot.flagged.events)
      ? snapshot.flagged.events
      : [];

  const portalOnline = Boolean(engineOnline && portal && portal.online);
  const portalCheckedRaw =
    engineOnline && portal && portal.checked_at ? String(portal.checked_at) : "";
  const portalCheckedAtDisplay = portalCheckedRaw
    ? formatDisplayTimestamp(portalCheckedRaw, timeZone)
    : "Unavailable";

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
  const needsAttention = getNeedsAttention(events, 3, timeZone);
  const lastDetectionRaw = getLastDetectionRaw(events, engineOnline);
  const lastDetectionDisplay = !engineOnline
    ? "Engine offline"
    : lastDetectionRaw
      ? formatDisplayTimestamp(lastDetectionRaw, timeZone)
      : "No detections yet";

  const updatedRaw = portalCheckedRaw || new Date().toISOString();
  const updatedTimeDisplay = formatTimeOnly(updatedRaw, timeZone);

  const hasLastTriage = Boolean(lastTriageMeta && lastTriageMeta.ranAt);
  const lastTriageRaw = hasLastTriage ? String(lastTriageMeta.ranAt) : "";
  const lastTriageMode = hasLastTriage
    ? lastTriageMeta.isAi
      ? "Gemini AI"
      : "Offline Fallback"
    : "";
  const lastTriageRun = hasLastTriage
    ? formatDisplayTimestamp(lastTriageRaw, timeZone) || lastTriageRaw
    : "Not run yet";
  const lastTriageMetaText = hasLastTriage
    ? `Mode: ${lastTriageMode} \u2022 ${Number(lastTriageMeta.eventCount || 0)} events`
    : `Engine: ${aiEngineLabel}`;

  return {
    engineOnline,
    engineError: (snapshot && snapshot.engineError) || null,
    consoleTimezone: timeZone,
    timeZoneAbbr: getZoneAbbreviation(timeZone),
    updatedAtRaw: updatedRaw,
    updatedAtTimeOnly: updatedTimeDisplay,
    portalOnline,
    portalLabel: !engineOnline ? "Engine Offline" : portalOnline ? "Online" : "Offline",
    portalCheckedAt: portalCheckedRaw,
    portalCheckedAtDisplay,
    portalUrl: portal && portal.url ? String(portal.url) : "http://127.0.0.1:5000/",
    totalRequests,
    flaggedCount,
    blockedCount,
    droppedCount,
    uniqueAttackers,
    lastDetectionRaw,
    lastDetectionTime: lastDetectionDisplay,
    lastTriageRun,
    lastTriageRaw,
    lastTriageMode,
    lastTriageMetaText,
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

function buildMonitorViewModel(snapshot, timeZone = DEFAULT_TIMEZONE) {
  const engineOnline = Boolean(snapshot && snapshot.engineOnline);
  const portal = (snapshot && snapshot.portalStatus) || null;
  const summary = (snapshot && snapshot.summary) || null;
  const rawEvents =
    snapshot && snapshot.flagged && Array.isArray(snapshot.flagged.events)
      ? snapshot.flagged.events
      : [];
  const rawLogs =
    snapshot && snapshot.logs && Array.isArray(snapshot.logs.logs)
      ? snapshot.logs.logs
      : [];

  const portalOnline = Boolean(engineOnline && portal && portal.online);
  const portalCheckedAt =
    engineOnline && portal && portal.checked_at ? String(portal.checked_at) : "";
  const portalCheckedAtDisplay = portalCheckedAt
    ? formatDisplayTimestamp(portalCheckedAt, timeZone)
    : "Unavailable";

  const perTypeCounts =
    engineOnline && summary && summary.per_type_counts ? summary.per_type_counts : {};

  const flaggedEvents = rawEvents.map((ev) => {
    const ts = String((ev && ev.timestamp) || "");
    const sev = String((ev && ev.severity) || "Info");
    return {
      type: String((ev && ev.type) || "Unknown"),
      mitre_id: String((ev && ev.mitre_id) || "N/A"),
      severity: sev,
      severityRank: severityRank(sev),
      badgeClass: severityBadgeClass(sev),
      ip: String((ev && ev.ip) || "unknown"),
      timestamp: ts,
      timestampDisplay: formatDisplayTimestamp(ts, timeZone) || "Unknown",
      method: String((ev && ev.method) || "GET"),
      endpoint: String((ev && ev.endpoint) || "/"),
      status: Number((ev && ev.status) || 0),
      details: String((ev && ev.details) || ""),
    };
  });

  const recentLogs = rawLogs.slice(0, 100).map((entry) => {
    const ts = String((entry && entry.timestamp) || "");
    return {
      timestamp: ts,
      timestampDisplay: formatDisplayTimestamp(ts, timeZone) || "Unknown",
      ip: String((entry && entry.ip) || "unknown"),
      method: String((entry && entry.method) || "GET"),
      endpoint: String((entry && entry.endpoint) || "/"),
      status: Number((entry && entry.status) || 0),
      blocked: Boolean(entry && entry.blocked === true),
      inputsJson: JSON.stringify((entry && entry.inputs) || {}),
    };
  });

  const distinctTypes = [...new Set(flaggedEvents.map((e) => e.type))].sort();
  const distinctIps = [...new Set(flaggedEvents.map((e) => e.ip))].sort();

  const updatedRaw = portalCheckedAt || new Date().toISOString();
  const updatedTimeDisplay = formatTimeOnly(updatedRaw, timeZone);

  return {
    engineOnline,
    engineError: (snapshot && snapshot.engineError) || null,
    consoleTimezone: timeZone,
    timeZoneAbbr: getZoneAbbreviation(timeZone),
    updatedAtRaw: updatedRaw,
    updatedAtTimeOnly: updatedTimeDisplay,
    portalOnline,
    portalLabel: !engineOnline ? "Engine Offline" : portalOnline ? "Online" : "Offline",
    portalCheckedAt,
    portalCheckedAtDisplay,
    totalRequests: engineOnline && summary ? Number(summary.total_requests || 0) : 0,
    flaggedCount: engineOnline && summary ? Number(summary.flagged_count || 0) : 0,
    uniqueAttackers: engineOnline && summary ? Number(summary.unique_attacker_ips || 0) : 0,
    blockedCount: engineOnline && summary ? Number(summary.blocked_count || 0) : 0,
    droppedCount:
      engineOnline && summary ? Number(summary.dropped_requests_count || 0) : 0,
    perTypeCounts,
    compromiseCount: Number(perTypeCounts["Possible Account Compromise"] || 0),
    bruteForceCount: Number(perTypeCounts["Brute Force Attack"] || 0),
    sqliCount: Number(perTypeCounts["SQL Injection (SQLi)"] || 0),
    xssCount: Number(perTypeCounts["Cross-Site Scripting (XSS)"] || 0),
    probingCount: Number(perTypeCounts["Unauthorized Probing / Recon"] || 0),
    blockedEventCount: Number(perTypeCounts["Blocked Attempt (SOAR Enforced)"] || 0),
    flaggedEvents,
    recentLogs,
    distinctTypes,
    distinctIps,
  };
}

function buildTriageViewModel(snapshot, timeZone = DEFAULT_TIMEZONE, lastTriageSession = null) {
  const engineOnline = Boolean(snapshot && snapshot.engineOnline);
  const health = (snapshot && snapshot.health) || null;
  const portal = (snapshot && snapshot.portalStatus) || null;
  const summary = (snapshot && snapshot.summary) || null;
  const rawEvents =
    snapshot && snapshot.flagged && Array.isArray(snapshot.flagged.events)
      ? snapshot.flagged.events
      : [];
  const rawBlocked =
    snapshot && snapshot.blocklist && Array.isArray(snapshot.blocklist.blocked)
      ? snapshot.blocklist.blocked
      : [];

  const portalOnline = Boolean(engineOnline && portal && portal.online);
  const portalCheckedAt =
    engineOnline && portal && portal.checked_at ? String(portal.checked_at) : "";
  const updatedRaw = portalCheckedAt || new Date().toISOString();
  const updatedTimeDisplay = formatTimeOnly(updatedRaw, timeZone);

  const blockedSet = new Set(
    rawBlocked.map((rec) => String((rec && rec.ip) || "").trim()).filter(Boolean)
  );

  const attackerMap = new Map();
  for (const ev of rawEvents) {
    const ip = String((ev && ev.ip) || "").trim();
    const evType = String((ev && ev.type) || "").trim();
    if (!ip || ip === "127.0.0.1" || ip === "::1" || evType === "Blocked Attempt (SOAR Enforced)") {
      continue;
    }
    const existing = attackerMap.get(ip);
    if (!existing) {
      attackerMap.set(ip, {
        ip,
        count: 1,
        types: evType ? new Set([evType]) : new Set(),
        alreadyBlocked: blockedSet.has(ip),
      });
    } else {
      existing.count += 1;
      if (evType) {
        existing.types.add(evType);
      }
    }
  }

  const attackerIpOptions = [...attackerMap.values()]
    .sort((a, b) => b.count - a.count || a.ip.localeCompare(b.ip))
    .map((entry) => ({
      ip: entry.ip,
      count: entry.count,
      vectors: [...entry.types],
      alreadyBlocked: entry.alreadyBlocked,
    }));

  const blockedList = rawBlocked.map((rec) => {
    const blockedAt = String((rec && rec.blocked_at) || "");
    return {
      ip: String((rec && rec.ip) || ""),
      reason: String((rec && rec.reason) || ""),
      blockedBy: String((rec && rec.blocked_by) || "JECRC SOC"),
      blockedAt,
      blockedAtDisplay: blockedAt ? formatDisplayTimestamp(blockedAt, timeZone) : "Unknown",
    };
  });

  const distinctTypes = [
    ...new Set(
      rawEvents
        .map((e) => String((e && e.type) || "").trim())
        .filter((t) => t && t !== "Blocked Attempt (SOAR Enforced)")
    ),
  ].sort();

  const geminiModel =
    engineOnline && health && health.gemini_model ? String(health.gemini_model) : "";
  const aiEngineLabel = engineOnline
    ? geminiModel
      ? `Gemini (${geminiModel})`
      : "Gemini"
    : "Engine offline";

  const hasReport = Boolean(lastTriageSession && lastTriageSession.reportMarkdown);
  const reportMarkdown = hasReport ? String(lastTriageSession.reportMarkdown) : "";
  const ranAt = hasReport && lastTriageSession.ranAt ? String(lastTriageSession.ranAt) : "";
  const isAi = hasReport ? Boolean(lastTriageSession.isAi) : false;
  const structured = hasReport
    ? structureTriageReport(reportMarkdown)
    : { blocks: [], preambleBlocks: [], summarySection: null, detailSections: [] };
  const detectedSeverity = hasReport
    ? extractReportSeverity(reportMarkdown, rawEvents)
    : { label: "N/A", badgeClass: "sev-info" };

  return {
    engineOnline,
    engineError: (snapshot && snapshot.engineError) || null,
    consoleTimezone: timeZone,
    timeZoneAbbr: getZoneAbbreviation(timeZone),
    updatedAtRaw: updatedRaw,
    updatedAtTimeOnly: updatedTimeDisplay,
    portalOnline,
    portalLabel: !engineOnline ? "Engine Offline" : portalOnline ? "Online" : "Offline",
    aiEngineLabel,
    totalRequests: engineOnline && summary ? Number(summary.total_requests || 0) : 0,
    flaggedCount: engineOnline && summary ? Number(summary.flagged_count || 0) : 0,
    uniqueAttackers: engineOnline && summary ? Number(summary.unique_attacker_ips || 0) : 0,
    blockedCount: engineOnline
      ? rawBlocked.length || Number((summary && summary.blocked_count) || 0)
      : 0,
    droppedCount:
      engineOnline && summary ? Number(summary.dropped_requests_count || 0) : 0,
    attackerIpOptions,
    distinctTypes,
    blockedList,
    triage: {
      hasReport,
      isAi,
      modeLabel: hasReport ? (isAi ? "Gemini AI" : "Offline Fallback Used") : "Not run yet",
      statusMessage: hasReport ? String(lastTriageSession.statusMessage || "") : "",
      eventCount: hasReport ? Number(lastTriageSession.eventCount || 0) : 0,
      ranAt,
      ranAtDisplay: ranAt ? formatDisplayTimestamp(ranAt, timeZone) || ranAt : "Not run yet",
      detectedSeverity,
      reportMarkdown,
      reportBlocks: structured.blocks,
      structured,
      recommendedIps: hasReport
        ? extractRecommendedIps(reportMarkdown, rawEvents, rawBlocked)
        : [],
    },
  };
}

const VALID_INCIDENT_STATUSES = ["New", "Investigating", "Contained", "Closed"];

function buildIncidentsViewModel(snapshot, timeZone = DEFAULT_TIMEZONE) {
  const engineOnline = Boolean(snapshot && snapshot.engineOnline);
  const portal = (snapshot && snapshot.portalStatus) || null;
  const payload = (snapshot && snapshot.incidentsPayload) || null;
  const rawIncidents =
    engineOnline && payload && Array.isArray(payload.incidents) ? payload.incidents : [];

  const portalOnline = Boolean(engineOnline && portal && portal.online);
  const portalCheckedAt =
    engineOnline && portal && portal.checked_at ? String(portal.checked_at) : "";
  const updatedRaw = portalCheckedAt || new Date().toISOString();
  const updatedTimeDisplay = formatTimeOnly(updatedRaw, timeZone);

  const incidentsList = rawIncidents.map((inc) => {
    const severity = String((inc && inc.severity) || "Info");
    const stageChain = Array.isArray(inc && inc.stage_chain) ? inc.stage_chain.map(String) : [];
    const mitreIds = Array.isArray(inc && inc.mitre_ids) ? inc.mitre_ids.map(String) : [];
    const endpoints = Array.isArray(inc && inc.endpoints) ? inc.endpoints.map(String) : [];
    const firstSeen = String((inc && inc.first_seen) || "");
    const lastSeen = String((inc && inc.last_seen) || "");
    const updatedAt = inc && inc.updated_at ? String(inc.updated_at) : "";
    const blocked = Boolean(inc && inc.blocked);
    const localTestTraffic = Boolean(inc && inc.local_test_traffic);

    const events = Array.isArray(inc && inc.events)
      ? inc.events.map((ev) => {
          const evTs = String((ev && ev.timestamp) || "");
          const evSev = String((ev && ev.severity) || "Info");
          return {
            timestamp: evTs,
            timestampDisplay: formatDisplayTimestamp(evTs, timeZone) || "Unknown",
            type: String((ev && ev.type) || "Unknown"),
            severity: evSev,
            badgeClass: severityBadgeClass(evSev),
            mitreId: String((ev && ev.mitre_id) || "N/A"),
            method: String((ev && ev.method) || "GET"),
            endpoint: String((ev && ev.endpoint) || "/"),
            status: Number((ev && ev.status) || 0),
            details: String((ev && ev.details) || ""),
          };
        })
      : [];

    return {
      id: String((inc && inc.id) || ""),
      ip: String((inc && inc.ip) || "unknown"),
      localTestTraffic,
      trafficLabel: localTestTraffic ? "Local test traffic" : "External / Simulated IP",
      severity,
      badgeClass: severityBadgeClass(severity),
      stageChain,
      stageChainDisplay: stageChain.length ? stageChain.join(" \u2192 ") : "Observed",
      recommendedPlaybookId: String((inc && inc.recommended_playbook_id) || "recon"),
      mitreIds,
      endpoints,
      eventCount: Number((inc && inc.event_count) || events.length),
      firstSeen,
      firstSeenDisplay: formatDisplayTimestamp(firstSeen, timeZone) || "Unknown",
      lastSeen,
      lastSeenDisplay: formatDisplayTimestamp(lastSeen, timeZone) || "Unknown",
      blocked,
      containmentState: String(
        (inc && inc.containment_state) ||
          (blocked ? "Quarantined" : localTestTraffic ? "Local / Protected" : "Uncontained")
      ),
      status: VALID_INCIDENT_STATUSES.includes(String((inc && inc.status) || ""))
        ? String(inc.status)
        : "New",
      notes: String((inc && inc.notes) || ""),
      playbookProgress:
        inc && inc.playbook_progress && typeof inc.playbook_progress === "object"
          ? inc.playbook_progress
          : {},
      updatedAt,
      updatedAtDisplay: updatedAt ? formatDisplayTimestamp(updatedAt, timeZone) : "",
      events,
    };
  });

  const criticalHighCount = incidentsList.filter(
    (inc) => inc.severity === "Critical" || inc.severity === "High"
  ).length;
  const containedCount = incidentsList.filter(
    (inc) => inc.blocked || inc.status === "Contained" || inc.status === "Closed"
  ).length;

  return {
    engineOnline,
    engineError: (snapshot && snapshot.engineError) || null,
    consoleTimezone: timeZone,
    timeZoneAbbr: getZoneAbbreviation(timeZone),
    updatedAtRaw: updatedRaw,
    updatedAtTimeOnly: updatedTimeDisplay,
    portalOnline,
    portalLabel: !engineOnline ? "Engine Offline" : portalOnline ? "Online" : "Offline",
    validStatuses: VALID_INCIDENT_STATUSES,
    totalIncidents: incidentsList.length,
    criticalHighCount,
    containedCount,
    incidents: incidentsList,
  };
}

const DEFAULT_NIST_NOTE =
  "Phases follow the classic incident-handling lifecycle; see NIST SP 800-61 Rev. 3 (2025), which supersedes Rev. 2 and aligns incident response with CSF 2.0.";

function buildPlaybooksViewModel(snapshot, timeZone = DEFAULT_TIMEZONE, queryParams = {}) {
  const engineOnline = Boolean(snapshot && snapshot.engineOnline);
  const portal = (snapshot && snapshot.portalStatus) || null;
  const playbooksPayload = (snapshot && snapshot.playbooksPayload) || null;
  const incidentsPayload = (snapshot && snapshot.incidentsPayload) || null;

  const portalOnline = Boolean(engineOnline && portal && portal.online);
  const portalCheckedAt =
    engineOnline && portal && portal.checked_at ? String(portal.checked_at) : "";
  const updatedRaw = portalCheckedAt || new Date().toISOString();
  const updatedTimeDisplay = formatTimeOnly(updatedRaw, timeZone);

  const rawPlaybooks =
    playbooksPayload && Array.isArray(playbooksPayload.playbooks)
      ? playbooksPayload.playbooks
      : [];
  const playbooks = rawPlaybooks.map((pb) => ({
    id: String((pb && pb.id) || ""),
    title: String((pb && pb.title) || ""),
    mitreId: String((pb && pb.mitre_id) || ""),
    severity: String((pb && pb.severity) || "Medium"),
    badgeClass: severityBadgeClass(pb && pb.severity),
    summary: String((pb && pb.summary) || ""),
    phases: Array.isArray(pb && pb.phases)
      ? pb.phases.map((ph) => ({
          name: String((ph && ph.name) || ""),
          steps: Array.isArray(ph && ph.steps)
            ? ph.steps.map((st) => ({
                id: String((st && st.id) || ""),
                label: String((st && st.label) || ""),
              }))
            : [],
        }))
      : [],
  }));

  const rawIncidents =
    engineOnline && incidentsPayload && Array.isArray(incidentsPayload.incidents)
      ? incidentsPayload.incidents
      : [];
  const incidentsList = rawIncidents.map((inc) => {
    const firstSeen = String((inc && inc.first_seen) || "");
    return {
      id: String((inc && inc.id) || ""),
      ip: String((inc && inc.ip) || "unknown"),
      severity: String((inc && inc.severity) || "Info"),
      badgeClass: severityBadgeClass(inc && inc.severity),
      status: String((inc && inc.status) || "New"),
      stageChainDisplay: Array.isArray(inc && inc.stage_chain)
        ? inc.stage_chain.join(" \u2192 ")
        : "Observed",
      recommendedPlaybookId: String((inc && inc.recommended_playbook_id) || "recon"),
      playbookProgress:
        inc && inc.playbook_progress && typeof inc.playbook_progress === "object"
          ? inc.playbook_progress
          : {},
      firstSeenDisplay: formatDisplayTimestamp(firstSeen, timeZone) || "Unknown",
    };
  });

  const reqIncident = String((queryParams && queryParams.incident) || "").trim();
  const matchedIncident = incidentsList.find((i) => i.id === reqIncident) || null;
  const selectedIncidentId = matchedIncident ? matchedIncident.id : "";

  const reqPlaybook = String((queryParams && queryParams.playbook) || "").trim();
  const validPlaybookIds = new Set(playbooks.map((p) => p.id));
  let selectedPlaybookId = "";
  if (reqPlaybook && validPlaybookIds.has(reqPlaybook)) {
    selectedPlaybookId = reqPlaybook;
  } else if (matchedIncident && validPlaybookIds.has(matchedIncident.recommendedPlaybookId)) {
    selectedPlaybookId = matchedIncident.recommendedPlaybookId;
  } else if (playbooks.length > 0) {
    selectedPlaybookId = playbooks[0].id;
  }

  return {
    engineOnline,
    engineError: (snapshot && snapshot.engineError) || null,
    consoleTimezone: timeZone,
    timeZoneAbbr: getZoneAbbreviation(timeZone),
    updatedAtRaw: updatedRaw,
    updatedAtTimeOnly: updatedTimeDisplay,
    portalOnline,
    portalLabel: !engineOnline ? "Engine Offline" : portalOnline ? "Online" : "Offline",
    nistNote: String((playbooksPayload && playbooksPayload.nist_note) || DEFAULT_NIST_NOTE),
    playbooks,
    incidents: incidentsList,
    selectedIncidentId,
    selectedPlaybookId,
  };
}

function normalizeOsintProfile(raw) {
  if (!raw || typeof raw !== "object") {
    return null;
  }
  const geo = raw.geo && typeof raw.geo === "object" ? raw.geo : {};
  const hasLocation = Boolean(geo.has_location && typeof geo.lat === "number" && typeof geo.lon === "number");
  const related = Array.isArray(raw.related_incidents) ? raw.related_incidents : [];
  return {
    ip: String(raw.ip || ""),
    networkClass: String(raw.network_class || "Unknown"),
    simulated: Boolean(raw.simulated || geo.simulated),
    hasLocation,
    locationLabel: String(geo.location_label || "No location data"),
    city: geo.city ? String(geo.city) : null,
    country: geo.country ? String(geo.country) : null,
    lat: hasLocation ? Number(geo.lat) : null,
    lon: hasLocation ? Number(geo.lon) : null,
    isp: geo.isp ? String(geo.isp) : null,
    geoSource: String(geo.source || "offline"),
    lookupNote: geo.lookup_note ? String(geo.lookup_note) : null,
    totalRequests: Number(raw.total_requests) || 0,
    eventCount: Number(raw.event_count) || 0,
    attackTypes: Array.isArray(raw.attack_types) ? raw.attack_types.map(String) : [],
    mitreIds: Array.isArray(raw.mitre_ids) ? raw.mitre_ids.map(String) : [],
    targetedEndpoints: Array.isArray(raw.targeted_endpoints) ? raw.targeted_endpoints.map(String) : [],
    relatedIncidentIds: Array.isArray(raw.related_incident_ids) ? raw.related_incident_ids.map(String) : [],
    relatedIncidents: related.map((inc) => ({
      id: String((inc && inc.id) || ""),
      severity: String((inc && inc.severity) || "Info"),
      badgeClass: severityBadgeClass(inc && inc.severity),
      status: String((inc && inc.status) || "New"),
      stageChainDisplay: Array.isArray(inc && inc.stage_chain)
        ? inc.stage_chain.join(" \u2192 ")
        : "Observed",
      eventCount: Number(inc && inc.event_count) || 0,
    })),
    isBlocked: Boolean(raw.is_blocked),
    quarantineStatus: String(raw.quarantine_status || "Not Blocked"),
  };
}

function buildOsintViewModel(snapshot, timeZone = DEFAULT_TIMEZONE, selectedProfileRaw = null) {
  const engineOnline = Boolean(snapshot && snapshot.engineOnline);
  const portal = (snapshot && snapshot.portalStatus) || null;
  const overview = (snapshot && snapshot.osintOverview) || null;

  const portalOnline = Boolean(engineOnline && portal && portal.online);
  const portalCheckedAt =
    engineOnline && portal && portal.checked_at ? String(portal.checked_at) : "";
  const updatedRaw = portalCheckedAt || new Date().toISOString();
  const updatedTimeDisplay = formatTimeOnly(updatedRaw, timeZone);

  const jecrcSoc =
    overview && overview.jecrc_soc && typeof overview.jecrc_soc === "object"
      ? {
          name: String(overview.jecrc_soc.name || "JECRC SOC (Jaipur)"),
          city: String(overview.jecrc_soc.city || "Jaipur"),
          country: String(overview.jecrc_soc.country || "India"),
          lat: Number(overview.jecrc_soc.lat) || 26.7755,
          lon: Number(overview.jecrc_soc.lon) || 75.8775,
        }
      : {
          name: "JECRC SOC (Jaipur)",
          city: "Jaipur",
          country: "India",
          lat: 26.7755,
          lon: 75.8775,
        };

  const attackers =
    engineOnline && overview && Array.isArray(overview.attackers)
      ? overview.attackers.map(normalizeOsintProfile).filter(Boolean)
      : [];

  const activeProfile =
    normalizeOsintProfile(selectedProfileRaw) || (attackers.length > 0 ? attackers[0] : null);

  return {
    engineOnline,
    engineError: (snapshot && snapshot.engineError) || null,
    consoleTimezone: timeZone,
    timeZoneAbbr: getZoneAbbreviation(timeZone),
    updatedAtRaw: updatedRaw,
    updatedAtTimeOnly: updatedTimeDisplay,
    portalOnline,
    portalLabel: !engineOnline ? "Engine Offline" : portalOnline ? "Online" : "Offline",
    liveLookupEnabled: Boolean(overview && overview.live_lookup_enabled),
    jecrcSoc,
    attackerCount: attackers.length,
    attackers,
    activeProfile,
  };
}

module.exports = {
  MODULES,
  PIPELINE_STEPS,
  VALID_INCIDENT_STATUSES,
  formatUtcTimestamp,
  formatDisplayTimestamp,
  deriveThreatLevel,
  getNeedsAttention,
  buildDashboardViewModel,
  buildMonitorViewModel,
  buildTriageViewModel,
  buildIncidentsViewModel,
  buildPlaybooksViewModel,
  normalizeOsintProfile,
  buildOsintViewModel,
};
