/**
 * Client-side controller for Live Threat Monitor (/live-monitor).
 * - Preserves active tab, type/IP filters, sort order, and scroll position across refreshes
 * - Uses textContent / createElement exclusively (never innerHTML)
 * - Uses local self-hosted Plotly.js (/vendor/plotly.min.js)
 */

(function () {
  "use strict";

  var SEVERITY_COLORS = {
    critical: "#EF4444",
    high: "#F97316",
    medium: "#EAB308",
    info: "#06B6D4",
  };

  var DONUT_PALETTE = ["#EF4444", "#F97316", "#EAB308", "#06B6D4", "#84CC16", "#A78BFA"];

  var state = {
    activeTab: "tab-charts",
    monitorVm: null,
    sortKey: "timestamp",
    sortDir: "desc",
  };

  function getUtils() {
    return window.JecrcConsole || {};
  }

  function getTimeZone() {
    var utils = getUtils();
    return utils.getConsoleTimeZone ? utils.getConsoleTimeZone() : "Asia/Kolkata";
  }

  function formatTs(isoStr) {
    if (window.JecrcTimeFormat && typeof window.JecrcTimeFormat.formatDisplayTimestamp === "function") {
      return window.JecrcTimeFormat.formatDisplayTimestamp(isoStr, getTimeZone());
    }
    return isoStr || "";
  }

  function formatPlotlyTime(isoStr) {
    if (window.JecrcTimeFormat && typeof window.JecrcTimeFormat.formatPlotlyLocalTime === "function") {
      return window.JecrcTimeFormat.formatPlotlyLocalTime(isoStr, getTimeZone());
    }
    return isoStr || "";
  }

  function getZoneAbbr() {
    if (window.JecrcTimeFormat && typeof window.JecrcTimeFormat.getZoneAbbreviation === "function") {
      return window.JecrcTimeFormat.getZoneAbbreviation(getTimeZone());
    }
    return "IST";
  }

  function severityColor(sev) {
    var key = String(sev || "").trim().toLowerCase();
    return SEVERITY_COLORS[key] || "#06B6D4";
  }

  function switchTab(targetId) {
    state.activeTab = targetId;
    var buttons = document.querySelectorAll(".tab-btn");
    buttons.forEach(function (btn) {
      var isActive = btn.getAttribute("data-tab-target") === targetId;
      btn.classList.toggle("active", isActive);
      btn.setAttribute("aria-selected", isActive ? "true" : "false");
    });

    var panels = document.querySelectorAll(".tab-panel");
    panels.forEach(function (panel) {
      panel.classList.toggle("hidden", panel.id !== targetId);
    });

    if (targetId === "tab-charts" && state.monitorVm) {
      renderCharts(state.monitorVm);
      resizeVisibleCharts();
    }
  }

  function resizeVisibleCharts() {
    if (state.activeTab !== "tab-charts" || typeof window.Plotly === "undefined" || !window.Plotly.Plots) {
      return;
    }
    var grid = document.getElementById("charts-grid");
    if (!grid || grid.classList.contains("hidden")) {
      return;
    }
    ["chart-vector-donut", "chart-threat-timeline"].forEach(function (id) {
      var el = document.getElementById(id);
      if (el && el.data) {
        window.Plotly.Plots.resize(el);
      }
    });
  }

  function initTabs() {
    var buttons = document.querySelectorAll(".tab-btn");
    buttons.forEach(function (btn) {
      btn.addEventListener("click", function () {
        var target = btn.getAttribute("data-tab-target");
        if (target) {
          switchTab(target);
        }
      });
    });
  }

  function updateKpis(vm) {
    var utils = getUtils();
    if (utils.updatePortalBadges) {
      utils.updatePortalBadges(vm);
    }
    if (utils.updateText) {
      utils.updateText("mon-total-requests", String(vm.totalRequests));
      utils.updateText("mon-flagged-count", String(vm.flaggedCount));
      utils.updateText("mon-unique-ips", String(vm.uniqueAttackers));
      utils.updateText("mon-blocked-ips", String(vm.blockedCount));
      utils.updateText("mon-vec-compromise", String(vm.compromiseCount));
      utils.updateText("mon-vec-bruteforce", String(vm.bruteForceCount));
      utils.updateText("mon-vec-sqli", String(vm.sqliCount));
      utils.updateText("mon-vec-xss", String(vm.xssCount));
      utils.updateText("mon-vec-probing", String(vm.probingCount));
      utils.updateText("mon-blocked-event-count", String(vm.blockedEventCount));
      utils.updateText("mon-dropped-count", String(vm.droppedCount));
      utils.updateText("tab-flagged-badge", String((vm.flaggedEvents || []).length));
      utils.updateText("tab-telemetry-badge", String((vm.recentLogs || []).length));
      var updatedStr =
        vm.updatedAtTimeOnly ||
        (utils.formatTimeOnly ? utils.formatTimeOnly(vm.updatedAtRaw) : "");
      if (updatedStr) {
        utils.updateText("mon-updated-at", "Updated " + updatedStr);
      }
    }
    if (utils.updateTitle) {
      utils.updateTitle("mon-updated-at", vm.updatedAtRaw || "");
    }

    var banner = document.getElementById("engine-offline-banner");
    if (banner) {
      banner.classList.toggle("hidden", Boolean(vm.engineOnline));
      if (!vm.engineOnline && utils.updateText) {
        utils.updateText(
          "engine-offline-text",
          vm.engineError || "Engine offline (127.0.0.1:8000 is unreachable)."
        );
      }
    }
  }

  function renderCharts(vm) {
    var emptyEl = document.getElementById("charts-empty-state");
    var gridEl = document.getElementById("charts-grid");
    var events = vm.flaggedEvents || [];

    if (!vm.engineOnline || events.length === 0) {
      if (emptyEl) {
        emptyEl.classList.remove("hidden");
        emptyEl.textContent = !vm.engineOnline
          ? vm.engineError || "Engine offline (127.0.0.1:8000 is unreachable)."
          : "No flagged threat events in the log stream yet. Run the attack simulator to generate detections.";
      }
      if (gridEl) {
        gridEl.classList.add("hidden");
      }
      return;
    }

    if (emptyEl) emptyEl.classList.add("hidden");
    if (gridEl) gridEl.classList.remove("hidden");

    if (typeof window.Plotly === "undefined") {
      return;
    }

    // 1. Donut Chart: Attack Vector Distribution by type with MITRE ID
    var countsByLabel = new Map();
    events.forEach(function (ev) {
      var label = ev.type + " [" + (ev.mitre_id || "N/A") + "]";
      countsByLabel.set(label, (countsByLabel.get(label) || 0) + 1);
    });

    var donutLabels = Array.from(countsByLabel.keys());
    var donutValues = Array.from(countsByLabel.values());

    var donutTrace = [
      {
        type: "pie",
        labels: donutLabels,
        values: donutValues,
        hole: 0.48,
        marker: {
          colors: donutLabels.map(function (_lbl, idx) {
            return DONUT_PALETTE[idx % DONUT_PALETTE.length];
          }),
          line: { color: "#111827", width: 2 },
        },
        textinfo: "percent+value",
        textfont: { color: "#F8FAFC", family: "JetBrains Mono, monospace", size: 12 },
      },
    ];

    var donutLayout = {
      paper_bgcolor: "#111827",
      plot_bgcolor: "#0B0F19",
      font: { color: "#CBD5E1", family: "Inter, sans-serif", size: 12 },
      margin: { t: 16, r: 16, b: 16, l: 16 },
      legend: { orientation: "h", y: -0.15, font: { size: 11, color: "#CBD5E1" } },
      height: 360,
    };

    window.Plotly.react("chart-vector-donut", donutTrace, donutLayout, {
      responsive: true,
      displaylogo: false,
    });

    // 2. Timeline Scatter: Flagged events over time converted to CONSOLE_TIMEZONE local clock
    var bySeverity = {};
    events.forEach(function (ev) {
      var sev = ev.severity || "Info";
      if (!bySeverity[sev]) {
        bySeverity[sev] = { x: [], y: [], text: [] };
      }
      var localPlotTime = formatPlotlyTime(ev.timestamp);
      var displayTs = ev.timestampDisplay || formatTs(ev.timestamp);
      bySeverity[sev].x.push(localPlotTime);
      bySeverity[sev].y.push(ev.type);
      bySeverity[sev].text.push(displayTs + " | " + ev.ip + " (" + ev.endpoint + ")");
    });

    var timelineTraces = Object.keys(bySeverity).map(function (sev) {
      return {
        type: "scatter",
        mode: "markers",
        name: sev,
        x: bySeverity[sev].x,
        y: bySeverity[sev].y,
        text: bySeverity[sev].text,
        hoverinfo: "text+name",
        marker: {
          size: 10,
          color: severityColor(sev),
          line: { color: "#0B0F19", width: 1 },
        },
      };
    });

    var timelineLayout = {
      paper_bgcolor: "#111827",
      plot_bgcolor: "#0B0F19",
      font: { color: "#CBD5E1", family: "Inter, sans-serif", size: 12 },
      margin: { t: 16, r: 18, b: 48, l: 170 },
      xaxis: {
        gridcolor: "#1F2937",
        title: "Time (" + getZoneAbbr() + ")",
        tickformat: "%d %b, %H:%M:%S",
      },
      yaxis: { gridcolor: "#1F2937", automargin: true },
      legend: { orientation: "h", y: -0.22 },
      height: 360,
    };

    window.Plotly.react("chart-threat-timeline", timelineTraces, timelineLayout, {
      responsive: true,
      displaylogo: false,
    });
  }

  function syncFilterOptions(vm) {
    var selectEl = document.getElementById("filter-type");
    if (selectEl) {
      var currentVal = selectEl.value;
      while (selectEl.options.length > 1) {
        selectEl.remove(1);
      }
      (vm.distinctTypes || []).forEach(function (t) {
        var opt = document.createElement("option");
        opt.value = t;
        opt.textContent = t;
        selectEl.appendChild(opt);
      });
      selectEl.value = currentVal;
    }

    var datalist = document.getElementById("flagged-ip-options");
    if (datalist) {
      while (datalist.firstChild) {
        datalist.removeChild(datalist.firstChild);
      }
      (vm.distinctIps || []).forEach(function (ip) {
        var opt = document.createElement("option");
        opt.value = ip;
        datalist.appendChild(opt);
      });
    }
  }

  function renderFlaggedTable(vm) {
    var tbody = document.getElementById("flagged-table-body");
    if (!tbody) {
      return;
    }

    while (tbody.firstChild) {
      tbody.removeChild(tbody.firstChild);
    }

    var utils = getUtils();
    if (!vm.engineOnline) {
      var offTr = document.createElement("tr");
      var offTd = document.createElement("td");
      offTd.colSpan = 9;
      offTd.className = "empty-state";
      offTd.textContent = vm.engineError || "Engine offline (127.0.0.1:8000 is unreachable).";
      offTr.appendChild(offTd);
      tbody.appendChild(offTr);
      if (utils.updateText) utils.updateText("flagged-filter-count", "Engine offline");
      return;
    }

    var typeFilter = (document.getElementById("filter-type") || {}).value || "";
    var ipFilter = ((document.getElementById("filter-ip") || {}).value || "").trim().toLowerCase();

    var allEvents = vm.flaggedEvents || [];
    var filtered = allEvents.filter(function (ev) {
      if (typeFilter && ev.type !== typeFilter) return false;
      if (ipFilter && ev.ip.toLowerCase().indexOf(ipFilter) === -1) return false;
      return true;
    });

    filtered.sort(function (a, b) {
      var key = state.sortKey;
      var valA = a[key];
      var valB = b[key];
      var cmp = 0;
      if (typeof valA === "number" && typeof valB === "number") {
        cmp = valA - valB;
      } else {
        cmp = String(valA || "").localeCompare(String(valB || ""));
      }
      return state.sortDir === "asc" ? cmp : -cmp;
    });

    if (utils.updateText) {
      utils.updateText(
        "flagged-filter-count",
        "Showing " + filtered.length + " of " + allEvents.length
      );
    }

    if (filtered.length === 0) {
      var emptyTr = document.createElement("tr");
      var emptyTd = document.createElement("td");
      emptyTd.colSpan = 9;
      emptyTd.className = "empty-state";
      emptyTd.textContent =
        allEvents.length === 0
          ? "No flagged events found in telemetry."
          : "No events match the active filter.";
      emptyTr.appendChild(emptyTd);
      tbody.appendChild(emptyTr);
      return;
    }

    filtered.forEach(function (ev) {
      var tr = document.createElement("tr");

      var tdType = document.createElement("td");
      tdType.textContent = ev.type;

      var tdMitre = document.createElement("td");
      tdMitre.className = "mono";
      tdMitre.textContent = ev.mitre_id;

      var tdSev = document.createElement("td");
      var sevSpan = document.createElement("span");
      sevSpan.className = "sev-badge " + ev.badgeClass;
      sevSpan.textContent = ev.severity;
      tdSev.appendChild(sevSpan);

      var tdIp = document.createElement("td");
      tdIp.className = "mono";
      tdIp.textContent = ev.ip;

      var tdTs = document.createElement("td");
      tdTs.className = "mono ts-nowrap";
      tdTs.textContent = ev.timestampDisplay || formatTs(ev.timestamp);
      if (ev.timestamp) {
        tdTs.setAttribute("title", ev.timestamp);
      }

      var tdMethod = document.createElement("td");
      tdMethod.className = "mono";
      tdMethod.textContent = ev.method;

      var tdEndpoint = document.createElement("td");
      tdEndpoint.className = "mono";
      tdEndpoint.textContent = ev.endpoint;

      var tdStatus = document.createElement("td");
      tdStatus.className = "mono";
      tdStatus.textContent = String(ev.status);

      var tdDetails = document.createElement("td");
      tdDetails.className = "evidence-cell";
      tdDetails.textContent = ev.details;

      tr.appendChild(tdType);
      tr.appendChild(tdMitre);
      tr.appendChild(tdSev);
      tr.appendChild(tdIp);
      tr.appendChild(tdTs);
      tr.appendChild(tdMethod);
      tr.appendChild(tdEndpoint);
      tr.appendChild(tdStatus);
      tr.appendChild(tdDetails);
      tbody.appendChild(tr);
    });
  }

  function renderTelemetryTable(vm) {
    var tbody = document.getElementById("telemetry-table-body");
    if (!tbody) {
      return;
    }

    while (tbody.firstChild) {
      tbody.removeChild(tbody.firstChild);
    }

    if (!vm.engineOnline) {
      var offTr = document.createElement("tr");
      var offTd = document.createElement("td");
      offTd.colSpan = 7;
      offTd.className = "empty-state";
      offTd.textContent = vm.engineError || "Engine offline (127.0.0.1:8000 is unreachable).";
      offTr.appendChild(offTd);
      tbody.appendChild(offTr);
      return;
    }

    var logs = vm.recentLogs || [];
    if (logs.length === 0) {
      var emptyTr = document.createElement("tr");
      var emptyTd = document.createElement("td");
      emptyTd.colSpan = 7;
      emptyTd.className = "empty-state";
      emptyTd.textContent = "No log entries recorded yet.";
      emptyTr.appendChild(emptyTd);
      tbody.appendChild(emptyTr);
      return;
    }

    logs.forEach(function (entry) {
      var tr = document.createElement("tr");

      var tdTs = document.createElement("td");
      tdTs.className = "mono ts-nowrap";
      tdTs.textContent = entry.timestampDisplay || formatTs(entry.timestamp);
      if (entry.timestamp) {
        tdTs.setAttribute("title", entry.timestamp);
      }

      var tdIp = document.createElement("td");
      tdIp.className = "mono";
      tdIp.textContent = entry.ip;

      var tdMethod = document.createElement("td");
      tdMethod.className = "mono";
      tdMethod.textContent = entry.method;

      var tdEndpoint = document.createElement("td");
      tdEndpoint.className = "mono";
      tdEndpoint.textContent = entry.endpoint;

      var tdStatus = document.createElement("td");
      tdStatus.className = "mono";
      tdStatus.textContent = String(entry.status);

      var tdBlocked = document.createElement("td");
      var blkSpan = document.createElement("span");
      blkSpan.className = entry.blocked ? "sev-badge sev-critical" : "sev-badge sev-info";
      blkSpan.textContent = entry.blocked ? "Blocked" : "Allowed";
      tdBlocked.appendChild(blkSpan);

      var tdInputs = document.createElement("td");
      tdInputs.className = "inputs-cell mono";
      tdInputs.textContent = entry.inputsJson || "{}";

      tr.appendChild(tdTs);
      tr.appendChild(tdIp);
      tr.appendChild(tdMethod);
      tr.appendChild(tdEndpoint);
      tr.appendChild(tdStatus);
      tr.appendChild(tdBlocked);
      tr.appendChild(tdInputs);
      tbody.appendChild(tr);
    });
  }

  function applyMonitorSnapshot(vm) {
    var prevScrollX = window.scrollX;
    var prevScrollY = window.scrollY;

    state.monitorVm = vm;
    updateKpis(vm);
    syncFilterOptions(vm);
    renderCharts(vm);
    renderFlaggedTable(vm);
    renderTelemetryTable(vm);

    window.scrollTo(prevScrollX, prevScrollY);
  }

  async function refreshMonitorData() {
    var utils = getUtils();
    if (utils.updateText) {
      utils.updateText("refresh-feedback", "Refreshing...");
    }
    try {
      var res = await fetch("/console-api/monitor-data", {
        headers: { Accept: "application/json" },
        credentials: "same-origin",
      });
      if (res.status === 401) {
        window.location.assign("/login");
        return;
      }
      if (!res.ok) {
        throw new Error("HTTP " + res.status);
      }
      var vm = await res.json();
      applyMonitorSnapshot(vm);
      if (utils.updateText) {
        utils.updateText("refresh-feedback", "Updated");
      }
    } catch (_err) {
      if (utils.updateText) {
        utils.updateText("refresh-feedback", "Refresh failed");
      }
    }
  }

  function initFiltersAndSorting() {
    var typeEl = document.getElementById("filter-type");
    var ipEl = document.getElementById("filter-ip");
    var resetBtn = document.getElementById("btn-reset-filters");

    if (typeEl) {
      typeEl.addEventListener("change", function () {
        if (state.monitorVm) renderFlaggedTable(state.monitorVm);
      });
    }
    if (ipEl) {
      ipEl.addEventListener("input", function () {
        if (state.monitorVm) renderFlaggedTable(state.monitorVm);
      });
    }
    if (resetBtn) {
      resetBtn.addEventListener("click", function () {
        if (typeEl) typeEl.value = "";
        if (ipEl) ipEl.value = "";
        if (state.monitorVm) renderFlaggedTable(state.monitorVm);
      });
    }

    var sortBtns = document.querySelectorAll(".sort-btn");
    sortBtns.forEach(function (btn) {
      btn.addEventListener("click", function () {
        var key = btn.getAttribute("data-sort-key");
        if (!key) return;
        if (state.sortKey === key) {
          state.sortDir = state.sortDir === "asc" ? "desc" : "asc";
        } else {
          state.sortKey = key;
          state.sortDir = "desc";
        }
        if (state.monitorVm) {
          renderFlaggedTable(state.monitorVm);
        }
      });
    });
  }

  window.JecrcRefreshMonitor = refreshMonitorData;
  window.JecrcResizeCharts = resizeVisibleCharts;

  document.addEventListener("DOMContentLoaded", function () {
    initTabs();
    initFiltersAndSorting();
    refreshMonitorData();
  });
})();
