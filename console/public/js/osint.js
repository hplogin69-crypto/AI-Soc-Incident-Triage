/**
 * Client-side controller for OSINT Threat Intel & 3D Threat Globe (/osint).
 * - Uses Plotly orthographic Scattergeo loaded locally (/vendor/plotly.min.js).
 * - Uses CSRF-protected POST /console-api/osint/lookup for manual/selected IP lookups.
 * - Strict XSS safety: textContent & DOM builders only (never innerHTML).
 */
(function () {
  "use strict";

  var JECRC_DEFAULT = {
    name: "JECRC SOC (Jaipur)",
    city: "Jaipur",
    country: "India",
    lat: 26.7755,
    lon: 75.8775,
  };

  var state = {
    overview: null,
    activeProfile: null,
    globeMode: "selected", // "selected" | "all"
  };

  function getUtils() {
    return window.JecrcConsole || {};
  }

  function cleanTooltipText(val) {
    // Strip angle brackets defensively in plain hover text
    return String(val || "").replace(/[<>]/g, "");
  }

  function updateStatusBadges(vm) {
    var utils = getUtils();
    if (utils.updatePortalBadges) {
      utils.updatePortalBadges(vm);
    }
    if (utils.updateText && vm.updatedAtTimeOnly) {
      utils.updateText("osint-updated-at", "Updated " + vm.updatedAtTimeOnly);
    }
    if (utils.updateTitle && vm.updatedAtRaw) {
      utils.updateTitle("osint-updated-at", vm.updatedAtRaw);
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
    var modeBadge = document.getElementById("osint-live-mode-badge");
    if (modeBadge) {
      modeBadge.textContent = vm.liveLookupEnabled
        ? "Geo Mode: Live Public Lookup Enabled (ip-api.com HTTP, Public IPs Only)"
        : "Geo Mode: Offline Lab Mode (Simulator Geo Table Only)";
    }
  }

  function syncIpDropdown(vm) {
    var selectEl = document.getElementById("osint-ip-select");
    if (!selectEl) return;

    var prevVal = state.activeProfile ? state.activeProfile.ip : selectEl.value;
    selectEl.textContent = "";

    var attackers = (vm && vm.attackers) || [];
    if (attackers.length === 0) {
      var emptyOpt = document.createElement("option");
      emptyOpt.value = "";
      emptyOpt.textContent = "No flagged attacker IPs yet";
      selectEl.appendChild(emptyOpt);
      return;
    }

    var matched = false;
    attackers.forEach(function (att) {
      var opt = document.createElement("option");
      opt.value = att.ip;
      opt.textContent = att.ip + " (" + att.eventCount + " events \u2022 " + att.locationLabel + ")";
      if (att.ip === prevVal) {
        opt.selected = true;
        matched = true;
      }
      selectEl.appendChild(opt);
    });

    if (!matched && state.activeProfile) {
      // Manual non-telemetry IP active: keep option index unset without forcing overwrite
      selectEl.selectedIndex = -1;
    }
  }

  function renderProfilePanel(profile) {
    var emptyEl = document.getElementById("osint-empty-state");
    var bodyEl = document.getElementById("osint-profile-body");
    var targetIpEl = document.getElementById("osint-target-ip");

    if (!profile || !profile.ip) {
      if (targetIpEl) targetIpEl.textContent = "No IP Selected";
      if (emptyEl) emptyEl.classList.remove("hidden");
      if (bodyEl) bodyEl.classList.add("hidden");
      return;
    }

    if (targetIpEl) targetIpEl.textContent = profile.ip;
    if (emptyEl) emptyEl.classList.add("hidden");
    if (bodyEl) bodyEl.classList.remove("hidden");

    var netEl = document.getElementById("osint-network-class");
    if (netEl) netEl.textContent = profile.networkClass || "Unknown";

    var quarEl = document.getElementById("osint-quarantine-badge");
    if (quarEl) {
      quarEl.textContent = profile.quarantineStatus || "Not Blocked";
      var badgeCls = profile.isBlocked
        ? "sev-critical"
        : profile.quarantineStatus === "Protected (Localhost)"
          ? "sev-info"
          : "sev-medium";
      quarEl.className = "sev-badge " + badgeCls;
    }

    var simEl = document.getElementById("osint-simulated-badge");
    if (simEl) {
      simEl.classList.toggle("hidden", !profile.simulated);
    }

    var locEl = document.getElementById("osint-location-text");
    if (locEl) locEl.textContent = profile.locationLabel || "No location data";

    var srcEl = document.getElementById("osint-geo-source");
    if (srcEl) {
      srcEl.textContent = profile.isp
        ? profile.isp + " \u2022 Source: " + (profile.geoSource || "offline")
        : "Source: " + (profile.geoSource || "offline");
    }

    var evEl = document.getElementById("osint-event-count");
    if (evEl) evEl.textContent = String(profile.eventCount || 0);

    var reqEl = document.getElementById("osint-total-requests");
    if (reqEl) reqEl.textContent = String(profile.totalRequests || 0);

    var mitreEl = document.getElementById("osint-mitre-list");
    if (mitreEl) {
      mitreEl.textContent =
        profile.mitreIds && profile.mitreIds.length
          ? profile.mitreIds.join(", ")
          : "None observed in current logs";
    }

    var typesEl = document.getElementById("osint-attack-types");
    if (typesEl) {
      typesEl.textContent =
        profile.attackTypes && profile.attackTypes.length
          ? profile.attackTypes.join(", ")
          : "None flagged";
    }

    var epEl = document.getElementById("osint-endpoints");
    if (epEl) {
      epEl.textContent =
        profile.targetedEndpoints && profile.targetedEndpoints.length
          ? "Endpoints: " + profile.targetedEndpoints.join(", ")
          : "Endpoints: \u2014";
    }

    var incContainer = document.getElementById("osint-linked-incidents");
    if (incContainer) {
      incContainer.textContent = "";
      var related = Array.isArray(profile.relatedIncidents) ? profile.relatedIncidents : [];
      if (related.length === 0) {
        var noneSpan = document.createElement("span");
        noneSpan.className = "kpi-meta";
        noneSpan.textContent = "No correlated incidents recorded for this IP.";
        incContainer.appendChild(noneSpan);
      } else {
        related.forEach(function (inc) {
          var link = document.createElement("a");
          link.href = "/incidents";
          link.className = "osint-inc-link";

          var left = document.createElement("span");
          left.className = "mono";
          left.textContent = inc.id + " (" + (inc.stageChainDisplay || "Observed") + ")";

          var right = document.createElement("span");
          var sevKey = String(inc.severity || "info").toLowerCase();
          right.className = "sev-badge sev-" + (sevKey === "critical" || sevKey === "high" || sevKey === "medium" || sevKey === "info" ? sevKey : "info");
          right.textContent = inc.severity + " \u2022 " + inc.status;

          link.appendChild(left);
          link.appendChild(right);
          incContainer.appendChild(link);
        });
      }
    }
  }

  function renderGlobe() {
    var el = document.getElementById("osint-threat-globe");
    var captionEl = document.getElementById("osint-globe-caption");
    if (!el || typeof window.Plotly === "undefined") {
      return;
    }

    var soc = (state.overview && state.overview.jecrcSoc) || JECRC_DEFAULT;
    var candidates = [];

    if (state.globeMode === "all") {
      var allAttackers = (state.overview && state.overview.attackers) || [];
      candidates = allAttackers.slice();
      // Include manual active profile if not already in overview
      if (
        state.activeProfile &&
        state.activeProfile.ip &&
        !candidates.some(function (a) {
          return a.ip === state.activeProfile.ip;
        })
      ) {
        candidates.unshift(state.activeProfile);
      }
    } else if (state.activeProfile) {
      candidates = [state.activeProfile];
    }

    var mapped = candidates.filter(function (item) {
      return item && item.hasLocation && typeof item.lat === "number" && typeof item.lon === "number";
    });

    if (captionEl) {
      if (state.globeMode === "all") {
        captionEl.textContent =
          "Showing " +
          mapped.length +
          " mapped attacker origin(s) across " +
          candidates.length +
          " flagged IP(s) targeting JECRC SOC Jaipur.";
      } else if (state.activeProfile && !state.activeProfile.hasLocation) {
        captionEl.textContent =
          "Selected IP (" +
          state.activeProfile.ip +
          ") has No location data \u2014 centered on JECRC SOC Jaipur.";
      } else if (state.activeProfile) {
        captionEl.textContent =
          "Origin arc from " +
          state.activeProfile.locationLabel +
          " (" +
          state.activeProfile.ip +
          ") to JECRC SOC Jaipur.";
      } else {
        captionEl.textContent =
          "Orthographic threat projection centered on JECRC SOC Jaipur (26.7755, 75.8775).";
      }
    }

    var traces = [];

    // Great-circle arcs from mapped attacker origins to JECRC SOC Jaipur
    mapped.forEach(function (att) {
      traces.push({
        type: "scattergeo",
        mode: "lines",
        lat: [att.lat, soc.lat],
        lon: [att.lon, soc.lon],
        line: {
          width: state.activeProfile && att.ip === state.activeProfile.ip ? 2.5 : 1.75,
          color: "rgba(239, 68, 68, 0.72)",
        },
        hoverinfo: "skip",
        showlegend: false,
      });
    });

    // Red attacker markers with explicit IP, city, country, attack type tooltip
    if (mapped.length > 0) {
      traces.push({
        type: "scattergeo",
        name: "Threat Origin",
        mode: "markers",
        lat: mapped.map(function (a) {
          return a.lat;
        }),
        lon: mapped.map(function (a) {
          return a.lon;
        }),
        marker: {
          size: mapped.map(function (a) {
            return Math.min(18, Math.max(10, 9 + Number(a.eventCount || 0)));
          }),
          color: "#EF4444",
          line: { width: 1.5, color: "#FCA5A5" },
        },
        text: mapped.map(function (a) {
          var attacks =
            a.attackTypes && a.attackTypes.length ? a.attackTypes.join(", ") : "Telemetry Lookup";
          return (
            "IP: " +
            cleanTooltipText(a.ip) +
            "<br>City: " +
            cleanTooltipText(a.city || "Unknown") +
            "<br>Country: " +
            cleanTooltipText(a.country || "Unknown") +
            "<br>Attack Type: " +
            cleanTooltipText(attacks)
          );
        }),
        hoverinfo: "text",
      });
    }

    // Cyan JECRC SOC Jaipur target marker
    traces.push({
      type: "scattergeo",
      name: "JECRC SOC Jaipur",
      mode: "markers",
      lat: [soc.lat],
      lon: [soc.lon],
      marker: {
        size: 13,
        color: "#06B6D4",
        symbol: "diamond",
        line: { width: 1.5, color: "#A5F3FC" },
      },
      text: [
        "JECRC SOC Jaipur<br>City: Jaipur<br>Country: India<br>Coordinates: " +
          soc.lat +
          ", " +
          soc.lon,
      ],
      hoverinfo: "text",
    });

    var focusLat = soc.lat;
    var focusLon = soc.lon;
    if (state.globeMode === "selected" && mapped.length === 1) {
      focusLat = (mapped[0].lat + soc.lat) / 2;
      focusLon = (mapped[0].lon + soc.lon) / 2;
    }

    var layout = {
      margin: { t: 10, r: 10, b: 10, l: 10 },
      paper_bgcolor: "rgba(0,0,0,0)",
      plot_bgcolor: "rgba(0,0,0,0)",
      font: { color: "#E2E8F0", family: "Inter, system-ui, sans-serif", size: 12 },
      showlegend: true,
      legend: {
        orientation: "h",
        x: 0.5,
        xanchor: "center",
        y: -0.02,
        font: { color: "#CBD5E1", size: 11 },
      },
      geo: {
        projection: {
          type: "orthographic",
          rotation: {
            lat: focusLat,
            lon: focusLon,
          },
        },
        showocean: true,
        oceancolor: "#0B0F19",
        showland: true,
        landcolor: "#1E293B",
        showcountries: true,
        countrycolor: "#334155",
        showcoastlines: true,
        coastlinecolor: "#475569",
        showlakes: false,
        showframe: false,
        lonaxis: { showgrid: true, gridcolor: "rgba(148, 163, 184, 0.14)", gridwidth: 0.6 },
        lataxis: { showgrid: true, gridcolor: "rgba(148, 163, 184, 0.14)", gridwidth: 0.6 },
        bgcolor: "rgba(0,0,0,0)",
      },
    };

    window.Plotly.react(el, traces, layout, {
      responsive: true,
      displayModeBar: false,
      topojsonURL: "/vendor/",
    });
  }

  function resizeGlobe() {
    var el = document.getElementById("osint-threat-globe");
    if (el && el.data && typeof window.Plotly !== "undefined" && window.Plotly.Plots) {
      window.Plotly.Plots.resize(el);
    }
  }

  async function lookupIpPost(ip) {
    var utils = getUtils();
    var csrf = utils.getCsrfToken ? utils.getCsrfToken() : "";
    var feedbackEl = document.getElementById("osint-lookup-feedback");
    if (feedbackEl) feedbackEl.textContent = "Looking up " + ip + "...";

    try {
      var res = await fetch("/console-api/osint/lookup", {
        method: "POST",
        credentials: "same-origin",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": csrf,
        },
        body: JSON.stringify({ ip: ip }),
      });
      if (res.status === 401) {
        window.location.assign("/login");
        return;
      }
      var body = await res.json();
      if (!res.ok || !body.ok) {
        if (feedbackEl) {
          feedbackEl.textContent = (body && body.error) || "Lookup failed.";
        }
        return;
      }
      state.activeProfile = body.profile;
      var manualInput = document.getElementById("osint-manual-ip");
      if (manualInput && body.profile) {
        manualInput.value = body.profile.ip;
      }
      syncIpDropdown(state.overview);
      renderProfilePanel(state.activeProfile);
      renderGlobe();
      if (feedbackEl) feedbackEl.textContent = "Lookup ready";
    } catch (_err) {
      if (feedbackEl) feedbackEl.textContent = "Unable to reach console server.";
    }
  }

  async function refreshOsintData() {
    var utils = getUtils();
    var activeIp = state.activeProfile ? state.activeProfile.ip : "";
    var query = activeIp ? "?ip=" + encodeURIComponent(activeIp) : "";
    try {
      var res = await fetch("/console-api/osint-data" + query, {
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
      state.overview = vm;
      state.activeProfile = vm.activeProfile || null;
      updateStatusBadges(vm);
      syncIpDropdown(vm);
      renderProfilePanel(state.activeProfile);
      renderGlobe();
    } catch (_err) {
      if (utils.updateText) {
        utils.updateText("osint-lookup-feedback", "Refresh failed");
      }
    }
  }

  function initControls() {
    var selectEl = document.getElementById("osint-ip-select");
    if (selectEl) {
      selectEl.addEventListener("change", function () {
        var ip = String(selectEl.value || "").trim();
        if (!ip) return;
        var manualInput = document.getElementById("osint-manual-ip");
        if (manualInput) manualInput.value = ip;
        lookupIpPost(ip);
      });
    }

    var formEl = document.getElementById("osint-lookup-form");
    if (formEl) {
      formEl.addEventListener("submit", function (ev) {
        ev.preventDefault();
        var manualInput = document.getElementById("osint-manual-ip");
        var ip = manualInput ? String(manualInput.value || "").trim() : "";
        if (!ip) {
          var feedbackEl = document.getElementById("osint-lookup-feedback");
          if (feedbackEl) feedbackEl.textContent = "Enter an IPv4 or IPv6 address.";
          return;
        }
        lookupIpPost(ip);
      });
    }

    var btnSel = document.getElementById("btn-globe-selected");
    var btnAll = document.getElementById("btn-globe-all");
    function setMode(nextMode) {
      state.globeMode = nextMode;
      if (btnSel) {
        var isSel = nextMode === "selected";
        btnSel.classList.toggle("active", isSel);
        btnSel.setAttribute("aria-pressed", isSel ? "true" : "false");
      }
      if (btnAll) {
        var isAll = nextMode === "all";
        btnAll.classList.toggle("active", isAll);
        btnAll.setAttribute("aria-pressed", isAll ? "true" : "false");
      }
      renderGlobe();
    }

    if (btnSel) {
      btnSel.addEventListener("click", function () {
        setMode("selected");
      });
    }
    if (btnAll) {
      btnAll.addEventListener("click", function () {
        setMode("all");
      });
    }
  }

  window.JecrcRefreshOsint = refreshOsintData;
  window.JecrcResizeCharts = resizeGlobe;

  document.addEventListener("DOMContentLoaded", function () {
    initControls();
    refreshOsintData();
  });
})();
