/**
 * Shared AI Triage markdown structuring & recommended-IP extraction helper (Node.js + browser UMD).
 * IMPORTANT SECURITY RULE:
 * - Never generates or outputs raw HTML strings.
 * - Callers MUST render parsed block/segment text exclusively via EJS `<%= %>` or DOM `.textContent`.
 */
(function (root, factory) {
  if (typeof module === "object" && module.exports) {
    module.exports = factory();
  } else {
    root.JecrcTriageFormat = factory();
  }
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";

  /**
   * Splits inline **bold** and `code` spans into plain typed text segments.
   * All untrusted characters remain literal text for XSS-safe rendering.
   */
  function parseInlineSegments(text) {
    var input = String(text || "");
    if (!input) {
      return [{ type: "text", value: "" }];
    }

    var segments = [];
    var pattern = /(\*\*[^*]+\*\*|`[^`]+`)/g;
    var lastIdx = 0;
    var match;

    while ((match = pattern.exec(input)) !== null) {
      if (match.index > lastIdx) {
        segments.push({ type: "text", value: input.slice(lastIdx, match.index) });
      }
      var token = match[0];
      if (token.slice(0, 2) === "**" && token.slice(-2) === "**") {
        segments.push({ type: "bold", value: token.slice(2, -2) });
      } else if (token[0] === "`" && token.slice(-1) === "`") {
        segments.push({ type: "code", value: token.slice(1, -1) });
      } else {
        segments.push({ type: "text", value: token });
      }
      lastIdx = pattern.lastIndex;
    }

    if (lastIdx < input.length) {
      segments.push({ type: "text", value: input.slice(lastIdx) });
    }

    return segments.length ? segments : [{ type: "text", value: input }];
  }

  /**
   * Parses untrusted Gemini or fallback Markdown into structured plain-text blocks.
   */
  function parseTriageMarkdown(markdown) {
    var raw = String(markdown || "").replace(/\r\n/g, "\n").trim();
    if (!raw) {
      return [];
    }

    var lines = raw.split("\n");
    var blocks = [];
    var currentList = null;

    function flushList() {
      if (currentList) {
        blocks.push(currentList);
        currentList = null;
      }
    }

    for (var i = 0; i < lines.length; i += 1) {
      var line = lines[i].trim();
      if (!line) {
        flushList();
        continue;
      }

      if (/^---+$/.test(line)) {
        flushList();
        blocks.push({ kind: "divider" });
        continue;
      }

      if (line.indexOf(">") === 0) {
        flushList();
        var noteText = line.replace(/^>\s*/, "").replace(/^\[![A-Z]+\]\s*/i, "").trim();
        if (noteText) {
          blocks.push({
            kind: "note",
            segments: parseInlineSegments(noteText),
          });
        }
        continue;
      }

      var hMatch = line.match(/^(#{1,4})\s+(.*)$/);
      if (hMatch) {
        flushList();
        var level = hMatch[1].length;
        blocks.push({
          kind: level <= 2 ? "heading" : "subheading",
          level: level,
          segments: parseInlineSegments(hMatch[2].trim()),
        });
        continue;
      }

      var olMatch = line.match(/^(\d+)\.\s+(.*)$/);
      if (olMatch) {
        if (!currentList || currentList.ordered !== true) {
          flushList();
          currentList = { kind: "list", ordered: true, items: [] };
        }
        currentList.items.push(parseInlineSegments(olMatch[2].trim()));
        continue;
      }

      var ulMatch = line.match(/^[-*]\s+(.*)$/);
      if (ulMatch) {
        if (!currentList || currentList.ordered !== false) {
          flushList();
          currentList = { kind: "list", ordered: false, items: [] };
        }
        currentList.items.push(parseInlineSegments(ulMatch[1].trim()));
        continue;
      }

      flushList();
      blocks.push({
        kind: "paragraph",
        segments: parseInlineSegments(line),
      });
    }

    flushList();
    return blocks;
  }

  function isValidPublicOrTestIpv4(candidate) {
    var parts = String(candidate || "").split(".");
    if (parts.length !== 4) {
      return false;
    }
    var nums = [];
    for (var i = 0; i < 4; i += 1) {
      if (!/^\d{1,3}$/.test(parts[i])) {
        return false;
      }
      var n = Number(parts[i]);
      if (!Number.isInteger(n) || n < 0 || n > 255) {
        return false;
      }
      nums.push(n);
    }
    var joined = nums.join(".");
    // Exclude loopback (127.0.0.0/8) and unspecified (0.0.0.0)
    if (nums[0] === 127 || joined === "0.0.0.0") {
      return false;
    }
    return joined;
  }

  /**
   * Extracts distinct non-loopback IPv4 addresses referenced in a triage report.
   * Marks which ones are already in `blockedRecords` and annotates vectors seen in `flaggedEvents`.
   * Never executes any automatic blocking action.
   */
  function extractRecommendedIps(markdown, flaggedEvents, blockedRecords) {
    var text = String(markdown || "");
    var events = Array.isArray(flaggedEvents) ? flaggedEvents : [];
    var blocked = Array.isArray(blockedRecords) ? blockedRecords : [];

    var blockedSet = {};
    for (var b = 0; b < blocked.length; b += 1) {
      var bIp = String((blocked[b] && blocked[b].ip) || "").trim();
      if (bIp) {
        blockedSet[bIp] = true;
      }
    }

    var vectorsByIp = {};
    for (var e = 0; e < events.length; e += 1) {
      var ev = events[e] || {};
      var evIp = String(ev.ip || "").trim();
      var evType = String(ev.type || "").trim();
      if (!evIp || evType === "Blocked Attempt (SOAR Enforced)") {
        continue;
      }
      if (!vectorsByIp[evIp]) {
        vectorsByIp[evIp] = { count: 0, types: {} };
      }
      vectorsByIp[evIp].count += 1;
      if (evType) {
        vectorsByIp[evIp].types[evType] = true;
      }
    }

    var matches = text.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || [];
    var seen = {};
    var recommended = [];

    for (var i = 0; i < matches.length; i += 1) {
      var normalized = isValidPublicOrTestIpv4(matches[i]);
      if (!normalized || seen[normalized]) {
        continue;
      }
      seen[normalized] = true;
      var meta = vectorsByIp[normalized];
      var vectorList = meta ? Object.keys(meta.types) : [];
      recommended.push({
        ip: normalized,
        alreadyBlocked: Boolean(blockedSet[normalized]),
        eventCount: meta ? meta.count : 0,
        vectors: vectorList,
        defaultReason: vectorList.length
          ? "AI triage recommended quarantine: " + vectorList.join(", ")
          : "AI triage recommended quarantine",
      });
    }

    return recommended;
  }

  return {
    parseInlineSegments: parseInlineSegments,
    parseTriageMarkdown: parseTriageMarkdown,
    extractRecommendedIps: extractRecommendedIps,
  };
});
