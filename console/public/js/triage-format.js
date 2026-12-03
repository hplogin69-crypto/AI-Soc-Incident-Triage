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
   * Splits inline **bold**, `code`, and *italic* spans into plain typed text segments.
   * All untrusted characters remain literal text for XSS-safe rendering.
   */
  function parseInlineSegments(text) {
    var input = String(text || "");
    if (!input) {
      return [{ type: "text", value: "" }];
    }

    var segments = [];
    var pattern = /(\*\*[^*\n]+\*\*|`[^`\n]+`|\*[^*\n]+\*)/g;
    var lastIdx = 0;
    var match;

    while ((match = pattern.exec(input)) !== null) {
      if (match.index > lastIdx) {
        segments.push({ type: "text", value: input.slice(lastIdx, match.index) });
      }
      var token = match[0];
      if (token.slice(0, 2) === "**" && token.slice(-2) === "**" && token.length > 4) {
        segments.push({ type: "bold", value: token.slice(2, -2) });
      } else if (token[0] === "`" && token.slice(-1) === "`" && token.length > 2) {
        segments.push({ type: "code", value: token.slice(1, -1) });
      } else if (token[0] === "*" && token.slice(-1) === "*" && token.length > 2) {
        segments.push({ type: "italic", value: token.slice(1, -1) });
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

  function segmentsToPlainText(segments) {
    var list = Array.isArray(segments) ? segments : [];
    var out = "";
    for (var i = 0; i < list.length; i += 1) {
      out += String(list[i].value || "");
    }
    return out;
  }

  function isTableSeparatorLine(line) {
    var trimmed = String(line || "").trim();
    if (!trimmed || trimmed.indexOf("|") === -1) {
      return false;
    }
    var stripped = trimmed.replace(/^\|/, "").replace(/\|$/, "");
    var parts = stripped.split("|");
    if (parts.length < 2) {
      return false;
    }
    for (var i = 0; i < parts.length; i += 1) {
      if (!/^\s*:?-{3,}:?\s*$/.test(parts[i])) {
        return false;
      }
    }
    return true;
  }

  function splitTableCells(line) {
    var trimmed = String(line || "").trim();
    if (trimmed[0] === "|") {
      trimmed = trimmed.slice(1);
    }
    if (trimmed.slice(-1) === "|") {
      trimmed = trimmed.slice(0, -1);
    }
    var rawCells = [];
    var cur = "";
    for (var i = 0; i < trimmed.length; i += 1) {
      if (trimmed[i] === "\\" && i + 1 < trimmed.length && trimmed[i + 1] === "|") {
        cur += "|";
        i += 1;
      } else if (trimmed[i] === "|") {
        rawCells.push(cur.trim());
        cur = "";
      } else {
        cur += trimmed[i];
      }
    }
    rawCells.push(cur.trim());
    return rawCells;
  }

  function parseTableAlignments(sepLine) {
    var cells = splitTableCells(sepLine);
    return cells.map(function (c) {
      var left = c.indexOf(":") === 0;
      var right = c.slice(-1) === ":";
      if (left && right) return "center";
      if (right) return "right";
      return "left";
    });
  }

  /**
   * Parses untrusted Gemini or fallback Markdown into structured plain-text blocks,
   * including GFM pipe tables, fenced code blocks, headings, notes, lists, and paragraphs.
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
      var rawLine = lines[i];
      var line = rawLine.trim();

      // Fenced code block (```lang ... ```)
      if (line.indexOf("```") === 0) {
        flushList();
        var lang = line.slice(3).trim();
        var codeLines = [];
        i += 1;
        while (i < lines.length && lines[i].trim().indexOf("```") !== 0) {
          codeLines.push(lines[i]);
          i += 1;
        }
        blocks.push({
          kind: "codeblock",
          lang: lang,
          text: codeLines.join("\n"),
        });
        continue;
      }

      if (!line) {
        flushList();
        continue;
      }

      // GFM pipe table: header row + separator row
      if (line.indexOf("|") !== -1 && i + 1 < lines.length && isTableSeparatorLine(lines[i + 1])) {
        flushList();
        var headerCells = splitTableCells(line);
        var alignments = parseTableAlignments(lines[i + 1]);
        var colCount = headerCells.length;
        var rows = [];
        i += 2;
        while (i < lines.length) {
          var rowLine = lines[i].trim();
          if (!rowLine || rowLine.indexOf("|") === -1 || rowLine.indexOf("```") === 0) {
            i -= 1;
            break;
          }
          var parsedRow = splitTableCells(rowLine);
          while (parsedRow.length < colCount) {
            parsedRow.push("");
          }
          rows.push(
            parsedRow.slice(0, colCount).map(function (cell) {
              return parseInlineSegments(cell);
            })
          );
          i += 1;
        }
        blocks.push({
          kind: "table",
          headers: headerCells.map(function (h) {
            return parseInlineSegments(h);
          }),
          alignments: alignments,
          rows: rows,
        });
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

  /**
   * Groups parsed Markdown blocks into:
   * - preambleBlocks: top note / report title / metadata before Executive Summary
   * - summarySection: { title, blocks } for the always-visible Executive Summary
   * - detailSections: array of { title, blocks, badgeText } rendered collapsed in <details>
   */
  function structureTriageReport(markdown) {
    var blocks = parseTriageMarkdown(markdown);
    var preambleBlocks = [];
    var summarySection = null;
    var detailSections = [];
    var currentTarget = "preamble"; // "preamble" | "summary" | "detail"
    var currentDetail = null;

    for (var i = 0; i < blocks.length; i += 1) {
      var b = blocks[i];
      var isSectionHeading =
        (b.kind === "heading" || b.kind === "subheading") && (b.level === 2 || b.level === 3);

      if (isSectionHeading) {
        var titleText = segmentsToPlainText(b.segments).trim();
        if (titleText.toLowerCase().indexOf("executive summary") !== -1) {
          summarySection = { title: titleText || "Executive Summary", blocks: [] };
          currentTarget = "summary";
          currentDetail = null;
          continue;
        }
        currentDetail = { title: titleText, blocks: [] };
        detailSections.push(currentDetail);
        currentTarget = "detail";
        continue;
      }

      if (currentTarget === "summary" && summarySection) {
        summarySection.blocks.push(b);
      } else if (currentTarget === "detail" && currentDetail) {
        currentDetail.blocks.push(b);
      } else {
        preambleBlocks.push(b);
      }
    }

    // Annotate collapsible sections with a concise item hint for <summary>
    for (var s = 0; s < detailSections.length; s += 1) {
      var sec = detailSections[s];
      var tableCount = 0;
      var codeCount = 0;
      for (var k = 0; k < sec.blocks.length; k += 1) {
        if (sec.blocks[k].kind === "table") tableCount += 1;
        if (sec.blocks[k].kind === "codeblock") codeCount += 1;
      }
      var hints = [];
      if (tableCount > 0) hints.push(tableCount + (tableCount === 1 ? " table" : " tables"));
      if (codeCount > 0) hints.push(codeCount + (codeCount === 1 ? " code snippet" : " code snippets"));
      sec.hint = hints.join(" \u2022 ");
    }

    return {
      blocks: blocks,
      preambleBlocks: preambleBlocks,
      summarySection: summarySection,
      detailSections: detailSections,
    };
  }

  /**
   * Extracts overall severity label & CSS badge class from triage Markdown (or flagged events).
   */
  function extractReportSeverity(markdown, flaggedEvents) {
    var text = String(markdown || "");
    var bracketMatch = text.match(/\[(Critical|High|Medium|Low)\]/i);
    var labelMatch =
      bracketMatch ||
      text.match(/Overall Severity(?:\s+Rating)?[:*\s]+\**(Critical|High|Medium|Low)\**/i);

    var label = "";
    if (labelMatch) {
      var raw = labelMatch[1].toLowerCase();
      label = raw.charAt(0).toUpperCase() + raw.slice(1);
    } else if (Array.isArray(flaggedEvents) && flaggedEvents.length > 0) {
      var hasCrit = false;
      var hasHigh = false;
      var hasMed = false;
      for (var i = 0; i < flaggedEvents.length; i += 1) {
        var sev = String((flaggedEvents[i] && flaggedEvents[i].severity) || "").toLowerCase();
        if (sev === "critical") hasCrit = true;
        else if (sev === "high") hasHigh = true;
        else if (sev === "medium") hasMed = true;
      }
      label = hasCrit ? "Critical" : hasHigh ? "High" : hasMed ? "Medium" : "Low";
    } else {
      label = "Low";
    }

    var badgeMap = {
      Critical: "sev-critical",
      High: "sev-high",
      Medium: "sev-medium",
      Low: "sev-info",
    };

    return {
      label: label,
      badgeClass: badgeMap[label] || "sev-info",
    };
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
    structureTriageReport: structureTriageReport,
    extractReportSeverity: extractReportSeverity,
    extractRecommendedIps: extractRecommendedIps,
  };
});
