/**
 * Shared timestamp formatter for JECRC SOC Console (Node.js server + browser UMD).
 * Converts stored UTC ISO timestamps into CONSOLE_TIMEZONE (default Asia/Kolkata / IST)
 * as "DD Mon, HH:MM:SS IST", plus local YYYY-MM-DD HH:MM:SS for Plotly chart axes.
 */
(function (root, factory) {
  if (typeof module === "object" && module.exports) {
    module.exports = factory();
  } else {
    root.JecrcTimeFormat = factory();
  }
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";

  var DEFAULT_TIMEZONE = "Asia/Kolkata";

  function isValidTimeZone(tz) {
    if (!tz || typeof tz !== "string") {
      return false;
    }
    try {
      new Intl.DateTimeFormat("en-US", { timeZone: tz.trim() });
      return true;
    } catch (_err) {
      return false;
    }
  }

  function resolveTimeZone(tz) {
    var candidate = typeof tz === "string" ? tz.trim() : "";
    return isValidTimeZone(candidate) ? candidate : DEFAULT_TIMEZONE;
  }

  function getZoneAbbreviation(tz, date) {
    var zone = resolveTimeZone(tz);
    if (zone === "Asia/Kolkata" || zone === "Asia/Calcutta") {
      return "IST";
    }
    if (zone === "UTC" || zone === "Etc/UTC" || zone === "GMT") {
      return "UTC";
    }
    try {
      var parts = new Intl.DateTimeFormat("en-US", {
        timeZone: zone,
        timeZoneName: "short",
      }).formatToParts(date || new Date());
      for (var i = 0; i < parts.length; i += 1) {
        if (parts[i].type === "timeZoneName" && parts[i].value) {
          return parts[i].value;
        }
      }
    } catch (_err) {
      // Fallback below
    }
    return zone;
  }

  function extractParts(date, timeZone) {
    var fmt = new Intl.DateTimeFormat("en-GB", {
      timeZone: resolveTimeZone(timeZone),
      year: "numeric",
      month: "short",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
      hourCycle: "h23",
    });
    var parts = fmt.formatToParts(date);
    var map = {};
    for (var i = 0; i < parts.length; i += 1) {
      map[parts[i].type] = parts[i].value;
    }
    return map;
  }

  /**
   * Formats an ISO timestamp string into "DD Mon, HH:MM:SS <ZONE>" (e.g. "02 Dec, 18:42:50 IST").
   */
  function formatDisplayTimestamp(isoStr, timeZone) {
    if (!isoStr || typeof isoStr !== "string") {
      return "";
    }
    var trimmed = isoStr.trim();
    if (!trimmed) {
      return "";
    }
    var dt = new Date(trimmed);
    if (Number.isNaN(dt.getTime())) {
      return trimmed;
    }
    var zone = resolveTimeZone(timeZone);
    var parts = extractParts(dt, zone);
    var abbr = getZoneAbbreviation(zone, dt);
    return (
      parts.day +
      " " +
      parts.month +
      ", " +
      parts.hour +
      ":" +
      parts.minute +
      ":" +
      parts.second +
      " " +
      abbr
    );
  }

  /**
   * Formats an ISO timestamp as a local wall-clock string "YYYY-MM-DD HH:MM:SS"
   * in the target timezone so Plotly renders axis ticks in IST/local clock time.
   */
  function formatPlotlyLocalTime(isoStr, timeZone) {
    if (!isoStr || typeof isoStr !== "string") {
      return "";
    }
    var dt = new Date(isoStr.trim());
    if (Number.isNaN(dt.getTime())) {
      return isoStr;
    }
    var zone = resolveTimeZone(timeZone);
    var fmt = new Intl.DateTimeFormat("en-CA", {
      timeZone: zone,
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
      hourCycle: "h23",
    });
    var parts = fmt.formatToParts(dt);
    var map = {};
    for (var i = 0; i < parts.length; i += 1) {
      map[parts[i].type] = parts[i].value;
    }
    return (
      map.year +
      "-" +
      map.month +
      "-" +
      map.day +
      " " +
      map.hour +
      ":" +
      map.minute +
      ":" +
      map.second
    );
  }

  /**
   * Formats an ISO timestamp string into time-only "HH:MM:SS <ZONE>" (e.g. "18:42:50 IST").
   */
  function formatTimeOnly(isoStr, timeZone) {
    if (!isoStr || typeof isoStr !== "string") {
      return "";
    }
    var trimmed = isoStr.trim();
    if (!trimmed) {
      return "";
    }
    var dt = new Date(trimmed);
    if (Number.isNaN(dt.getTime())) {
      return trimmed;
    }
    var zone = resolveTimeZone(timeZone);
    var parts = extractParts(dt, zone);
    var abbr = getZoneAbbreviation(zone, dt);
    return parts.hour + ":" + parts.minute + ":" + parts.second + " " + abbr;
  }

  return {
    DEFAULT_TIMEZONE: DEFAULT_TIMEZONE,
    isValidTimeZone: isValidTimeZone,
    resolveTimeZone: resolveTimeZone,
    getZoneAbbreviation: getZoneAbbreviation,
    formatDisplayTimestamp: formatDisplayTimestamp,
    formatTimeOnly: formatTimeOnly,
    formatPlotlyLocalTime: formatPlotlyLocalTime,
  };
});
