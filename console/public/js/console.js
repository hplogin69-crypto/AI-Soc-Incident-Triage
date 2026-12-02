/**
 * Client-side controller for JECRC SOC Console (strict CSP, zero inline scripts).
 * Uses textContent strictly (never innerHTML) for all telemetry/log-derived updates.
 */

(function () {
  "use strict";

  var UTC_MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

  function pad2(n) {
    return String(n).padStart(2, "0");
  }

  function formatUtcTimestamp(isoStr) {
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
    return (
      pad2(dt.getUTCDate()) +
      " " +
      UTC_MONTHS[dt.getUTCMonth()] +
      ", " +
      pad2(dt.getUTCHours()) +
      ":" +
      pad2(dt.getUTCMinutes()) +
      ":" +
      pad2(dt.getUTCSeconds()) +
      " UTC"
    );
  }

  function getCsrfToken() {
    var meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.getAttribute("content") || "" : "";
  }

  function initScrollReveal() {
    var items = document.querySelectorAll(".reveal");
    if (!items.length) {
      return;
    }

    var reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (reducedMotion || typeof IntersectionObserver !== "function") {
      items.forEach(function (el) {
        el.classList.add("is-visible");
      });
      return;
    }

    var observer = new IntersectionObserver(
      function (entries) {
        entries.forEach(function (entry) {
          if (entry.isIntersecting) {
            entry.target.classList.add("is-visible");
            observer.unobserve(entry.target);
          }
        });
      },
      { threshold: 0.08 }
    );

    items.forEach(function (el) {
      observer.observe(el);
    });
  }

  function updateText(id, value) {
    var el = document.getElementById(id);
    if (el) {
      el.textContent = value;
    }
  }

  function updateTitle(id, value) {
    var el = document.getElementById(id);
    if (el) {
      if (value) {
        el.setAttribute("title", value);
      } else {
        el.removeAttribute("title");
      }
    }
  }

  function updatePortalBadges(vm) {
    var labelText = "Portal: " + vm.portalLabel;
    updateText("nav-portal-label", labelText);
    updateText("strip-portal-label", vm.portalLabel);
    updateText("kpi-portal-label", vm.portalLabel);

    var dots = document.querySelectorAll(".portal-dot");
    dots.forEach(function (dot) {
      dot.classList.remove("online", "offline");
      dot.classList.add(vm.portalOnline ? "online" : "offline");
    });
  }

  function updateNeedsAttention(vm) {
    var container = document.getElementById("needs-attention-list");
    if (!container) {
      return;
    }

    while (container.firstChild) {
      container.removeChild(container.firstChild);
    }

    if (!vm.engineOnline) {
      var offlineMsg = document.createElement("div");
      offlineMsg.className = "empty-state";
      offlineMsg.textContent = vm.engineError || "Engine offline (127.0.0.1:8000 is unreachable).";
      container.appendChild(offlineMsg);
      return;
    }

    if (!vm.needsAttention || vm.needsAttention.length === 0) {
      var emptyMsg = document.createElement("div");
      emptyMsg.className = "empty-state";
      emptyMsg.textContent = "No flagged security events yet. System telemetry is normal.";
      container.appendChild(emptyMsg);
      return;
    }

    vm.needsAttention.forEach(function (ev) {
      var row = document.createElement("div");
      row.className = "attention-row";

      var sev = document.createElement("span");
      sev.className = "sev-badge " + ev.badgeClass;
      sev.textContent = ev.severity;

      var ip = document.createElement("span");
      ip.className = "attention-ip mono";
      ip.textContent = ev.ip;

      var typeEl = document.createElement("span");
      typeEl.className = "attention-type";
      typeEl.textContent = ev.type;

      var countEl = document.createElement("span");
      countEl.className = "attention-count";
      countEl.textContent = "\u00d7" + String(ev.count || 1);

      var ts = document.createElement("span");
      ts.className = "attention-ts mono ts-nowrap";
      ts.textContent = ev.timestampDisplay || formatUtcTimestamp(ev.timestamp);
      if (ev.timestamp) {
        ts.setAttribute("title", ev.timestamp);
      }

      row.appendChild(sev);
      row.appendChild(ip);
      row.appendChild(typeEl);
      row.appendChild(countEl);
      row.appendChild(ts);
      container.appendChild(row);
    });
  }

  function applyDashboardSnapshot(vm) {
    var banner = document.getElementById("engine-offline-banner");
    if (banner) {
      if (vm.engineOnline) {
        banner.classList.add("hidden");
      } else {
        banner.classList.remove("hidden");
        updateText(
          "engine-offline-text",
          vm.engineError || "Engine offline (127.0.0.1:8000 is unreachable)."
        );
      }
    }

    updatePortalBadges(vm);
    updateText("strip-last-detection", vm.lastDetectionTime);
    updateTitle("strip-last-detection", vm.lastDetectionRaw || "");
    updateText("strip-flagged-count", String(vm.flaggedCount));
    updateText("strip-blocked-count", String(vm.blockedCount));

    updateText("hero-ai-engine", vm.aiEngineLabel);
    updateText("hero-active-defense", vm.activeDefenseLabel);

    updateText("kpi-portal-checked", "Last check: " + (vm.portalCheckedAtDisplay || vm.portalCheckedAt));
    updateTitle("kpi-portal-checked", vm.portalCheckedAt || "");

    var threatBadge = document.getElementById("kpi-threat-badge");
    if (threatBadge && vm.threatLevel) {
      threatBadge.className = "sev-badge " + vm.threatLevel.badgeClass;
      threatBadge.textContent = vm.threatLevel.label;
    }
    updateText(
      "kpi-threat-meta",
      vm.flaggedCount + " flagged events \u2022 " + vm.uniqueAttackers + " unique attacker IPs"
    );

    updateText("kpi-blocked-count", String(vm.blockedCount));
    updateText("kpi-dropped-meta", vm.droppedCount + " blocked requests logged");
    updateText("kpi-last-triage", vm.lastTriageRun);
    updateText("kpi-triage-engine", "Engine: " + vm.aiEngineLabel);

    updateNeedsAttention(vm);
  }

  async function refreshHomeData() {
    var statusEl = document.getElementById("refresh-feedback");
    if (statusEl) {
      statusEl.textContent = "Refreshing...";
    }
    try {
      var res = await fetch("/console-api/home-data", {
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
      applyDashboardSnapshot(vm);
      if (statusEl) {
        statusEl.textContent = "Updated";
      }
    } catch (_err) {
      if (statusEl) {
        statusEl.textContent = "Refresh failed";
      }
    }
  }

  function triggerActiveRefresh() {
    if (typeof window.JecrcRefreshMonitor === "function") {
      return window.JecrcRefreshMonitor();
    }
    return refreshHomeData();
  }

  function initRefreshAndAutoRefresh() {
    var refreshBtn = document.getElementById("btn-refresh");
    if (refreshBtn) {
      refreshBtn.addEventListener("click", function () {
        triggerActiveRefresh();
      });
    }

    var toggle = document.getElementById("toggle-auto-refresh");
    var timerId = null;
    if (toggle) {
      toggle.checked = false; // OFF by default
      toggle.addEventListener("change", function () {
        if (toggle.checked) {
          triggerActiveRefresh();
          timerId = window.setInterval(triggerActiveRefresh, 5000);
        } else if (timerId !== null) {
          window.clearInterval(timerId);
          timerId = null;
        }
      });
    }
  }

  function initSidebarToggle() {
    var toggleBtn = document.getElementById("btn-toggle-sidebar");
    var shell = document.getElementById("console-shell");
    if (toggleBtn && shell) {
      toggleBtn.addEventListener("click", function () {
        shell.classList.toggle("sidebar-collapsed");
      });
    }
  }

  function initClearLogsModal() {
    var openBtn = document.getElementById("btn-open-clear-modal");
    var modal = document.getElementById("clear-logs-modal");
    var cancelBtn = document.getElementById("btn-cancel-clear");
    var confirmBtn = document.getElementById("btn-confirm-clear");
    var modalStatus = document.getElementById("clear-modal-status");

    if (!openBtn || !modal) {
      return;
    }

    openBtn.addEventListener("click", function () {
      if (modalStatus) {
        modalStatus.textContent = "";
      }
      modal.classList.remove("hidden");
    });

    if (cancelBtn) {
      cancelBtn.addEventListener("click", function () {
        modal.classList.add("hidden");
      });
    }

    if (confirmBtn) {
      confirmBtn.addEventListener("click", async function () {
        confirmBtn.disabled = true;
        try {
          var res = await fetch("/console-api/clear-logs", {
            method: "POST",
            credentials: "same-origin",
            headers: {
              "Content-Type": "application/json",
              "X-CSRF-Token": getCsrfToken(),
            },
            body: JSON.stringify({ confirm: true }),
          });
          var body = await res.json();
          if (!res.ok) {
            if (modalStatus) {
              modalStatus.textContent = body.error || "Failed to clear logs.";
            }
            return;
          }
          modal.classList.add("hidden");
          await triggerActiveRefresh();
        } catch (_err) {
          if (modalStatus) {
            modalStatus.textContent = "Unable to contact console server.";
          }
        } finally {
          confirmBtn.disabled = false;
        }
      });
    }
  }

  window.JecrcConsole = {
    formatUtcTimestamp: formatUtcTimestamp,
    getCsrfToken: getCsrfToken,
    updateText: updateText,
    updateTitle: updateTitle,
    updatePortalBadges: updatePortalBadges,
  };

  document.addEventListener("DOMContentLoaded", function () {
    initScrollReveal();
    initRefreshAndAutoRefresh();
    initSidebarToggle();
    initClearLogsModal();
  });
})();
