/**
 * Client-side controller for JECRC SOC Console (strict CSP, zero inline scripts).
 * Uses textContent strictly (never innerHTML) for all telemetry/log-derived updates.
 */

(function () {
  "use strict";

  if (window.__jecrcConsoleInitialized) {
    return;
  }
  window.__jecrcConsoleInitialized = true;

  function getConsoleTimeZone() {
    var meta = document.querySelector('meta[name="console-timezone"]');
    return (meta && meta.getAttribute("content")) || "Asia/Kolkata";
  }

  function formatDisplayTimestamp(isoStr) {
    if (window.JecrcTimeFormat && typeof window.JecrcTimeFormat.formatDisplayTimestamp === "function") {
      return window.JecrcTimeFormat.formatDisplayTimestamp(isoStr, getConsoleTimeZone());
    }
    return isoStr || "";
  }

  function formatTimeOnly(isoStr) {
    if (window.JecrcTimeFormat && typeof window.JecrcTimeFormat.formatTimeOnly === "function") {
      return window.JecrcTimeFormat.formatTimeOnly(isoStr, getConsoleTimeZone());
    }
    return isoStr || "";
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
      ts.textContent = ev.timestampDisplay || formatDisplayTimestamp(ev.timestamp);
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
    updateTitle("kpi-last-triage", vm.lastTriageRaw || "");
    updateText("kpi-triage-engine", vm.lastTriageMetaText || "Engine: " + vm.aiEngineLabel);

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
    if (typeof window.JecrcRefreshTriage === "function") {
      return window.JecrcRefreshTriage();
    }
    if (typeof window.JecrcRefreshIncidents === "function") {
      return window.JecrcRefreshIncidents();
    }
    if (typeof window.JecrcRefreshPlaybooks === "function") {
      return window.JecrcRefreshPlaybooks();
    }
    if (typeof window.JecrcRefreshOsint === "function") {
      return window.JecrcRefreshOsint();
    }
    return refreshHomeData();
  }

  var LIVE_SESSION_KEY = "jecrc_soc_live_refresh";

  function safeSessionGet(key) {
    try {
      return window.sessionStorage.getItem(key);
    } catch (_err) {
      return null;
    }
  }

  function safeSessionSet(key, value) {
    try {
      window.sessionStorage.setItem(key, value);
    } catch (_err) {
      // Ignore storage errors in restricted environments
    }
  }

  function initRefreshAndAutoRefresh() {
    var refreshBtn = document.getElementById("btn-refresh");
    if (refreshBtn) {
      refreshBtn.addEventListener("click", function () {
        triggerActiveRefresh();
      });
    }

    var logoutForm = document.querySelector('#user-menu-dropdown form[action="/logout"]');
    if (logoutForm) {
      logoutForm.addEventListener("submit", function () {
        try {
          window.sessionStorage.removeItem(LIVE_SESSION_KEY);
        } catch (_err) {
          // Ignore storage errors
        }
      });
    }

    var toggle = document.getElementById("toggle-auto-refresh");
    var timerId = null;

    function startPolling() {
      if (timerId !== null) {
        window.clearInterval(timerId);
      }
      timerId = window.setInterval(triggerActiveRefresh, 5000);
    }

    function stopPolling() {
      if (timerId !== null) {
        window.clearInterval(timerId);
        timerId = null;
      }
    }

    if (toggle) {
      // OFF by default in a new session, but preserved across page switches once enabled
      var savedLive = safeSessionGet(LIVE_SESSION_KEY) === "true";
      toggle.checked = savedLive;
      if (savedLive) {
        startPolling();
      }

      toggle.addEventListener("change", function () {
        if (toggle.checked) {
          safeSessionSet(LIVE_SESSION_KEY, "true");
          triggerActiveRefresh();
          startPolling();
        } else {
          safeSessionSet(LIVE_SESSION_KEY, "false");
          stopPolling();
        }
      });
    }
  }

  var SIDEBAR_STORAGE_KEY = "jecrc_soc_sidebar_open";

  function safeStorageGet(key) {
    try {
      return window.localStorage.getItem(key);
    } catch (_err) {
      return null;
    }
  }

  function safeStorageSet(key, value) {
    try {
      window.localStorage.setItem(key, value);
    } catch (_err) {
      // Ignore storage failures when private mode or storage policies restrict localStorage
    }
  }

  function getInitialSidebarOpen() {
    var stored = safeStorageGet(SIDEBAR_STORAGE_KEY);
    if (stored === "true") return true;
    if (stored === "false") return false;
    return window.innerWidth >= 1024;
  }

  function initSidebarToggle() {
    var toggleBtn = document.getElementById("btn-toggle-sidebar");
    var shell = document.getElementById("console-shell");
    var sidebar = document.getElementById("console-sidebar");
    var backdrop = document.getElementById("sidebar-backdrop");

    if (!toggleBtn || !shell || !sidebar) {
      return;
    }

    var isOpen = getInitialSidebarOpen();
    var reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

    function isNarrowScreen() {
      return window.innerWidth < 900;
    }

    function syncBackdrop() {
      if (!backdrop) return;
      var showBackdrop = isOpen && isNarrowScreen();
      backdrop.classList.toggle("hidden", !showBackdrop);
      backdrop.setAttribute("aria-hidden", showBackdrop ? "false" : "true");
    }

    function getSidebarFocusable() {
      return Array.prototype.slice.call(
        sidebar.querySelectorAll('a[href], button:not([disabled]), input:not([disabled]), [tabindex]:not([tabindex="-1"])')
      );
    }

    function applySidebarState(nextOpen, opts) {
      var options = opts || {};
      var animate = options.animate !== false && !reducedMotion;
      isOpen = Boolean(nextOpen);

      if (animate) {
        sidebar.classList.add("is-animating");
      } else {
        sidebar.classList.remove("is-animating");
      }

      shell.classList.toggle("sidebar-collapsed", !isOpen);
      toggleBtn.setAttribute("aria-expanded", isOpen ? "true" : "false");
      sidebar.setAttribute("aria-hidden", isOpen ? "false" : "true");
      syncBackdrop();

      if (options.persist !== false) {
        safeStorageSet(SIDEBAR_STORAGE_KEY, isOpen ? "true" : "false");
      }

      if (isOpen && isNarrowScreen() && options.focusSidebar) {
        var items = getSidebarFocusable();
        if (items.length > 0) {
          items[0].focus();
        }
      } else if (!isOpen && options.restoreFocus) {
        toggleBtn.focus();
      }

      if (!animate && typeof window.JecrcResizeCharts === "function") {
        window.JecrcResizeCharts();
      }
    }

    // Apply initial state immediately without animation on page load
    applySidebarState(isOpen, { animate: false, persist: false });

    toggleBtn.addEventListener("click", function () {
      applySidebarState(!isOpen, {
        animate: true,
        focusSidebar: true,
        restoreFocus: true,
      });
    });

    sidebar.addEventListener("transitionend", function (ev) {
      if (ev.target === sidebar && ev.propertyName === "transform") {
        sidebar.classList.remove("is-animating");
        if (typeof window.JecrcResizeCharts === "function") {
          window.JecrcResizeCharts();
        }
      }
    });

    if (backdrop) {
      backdrop.addEventListener("click", function () {
        if (isOpen) {
          applySidebarState(false, { animate: true, restoreFocus: true });
        }
      });
    }

    // Close overlay drawer after selecting any nav link on narrow screens
    var navLinks = sidebar.querySelectorAll(".sidebar-link");
    navLinks.forEach(function (link) {
      link.addEventListener("click", function () {
        if (isNarrowScreen() && isOpen) {
          applySidebarState(false, { animate: false });
        }
      });
    });

    // Escape closes mobile overlay drawer; Tab traps focus inside open mobile drawer
    document.addEventListener("keydown", function (ev) {
      if (!isOpen || !isNarrowScreen()) {
        return;
      }
      if (ev.key === "Escape") {
        ev.preventDefault();
        applySidebarState(false, { animate: true, restoreFocus: true });
        return;
      }
      if (ev.key === "Tab") {
        var focusables = getSidebarFocusable();
        if (!focusables.length) return;
        var first = focusables[0];
        var last = focusables[focusables.length - 1];
        if (ev.shiftKey && document.activeElement === first) {
          ev.preventDefault();
          last.focus();
        } else if (!ev.shiftKey && document.activeElement === last) {
          ev.preventDefault();
          first.focus();
        } else if (!sidebar.contains(document.activeElement)) {
          ev.preventDefault();
          first.focus();
        }
      }
    });

    var resizeTimer = null;
    window.addEventListener("resize", function () {
      syncBackdrop();
      if (resizeTimer !== null) {
        window.clearTimeout(resizeTimer);
      }
      resizeTimer = window.setTimeout(function () {
        if (typeof window.JecrcResizeCharts === "function") {
          window.JecrcResizeCharts();
        }
      }, 120);
    });
  }

  function initDropdownMenus() {
    var roots = Array.prototype.slice.call(document.querySelectorAll("[data-menu-root]"));
    if (!roots.length) {
      return;
    }

    function closeAll(restoreTrigger) {
      roots.forEach(function (root) {
        var btn = root.querySelector("button[aria-controls]");
        var menuId = btn ? btn.getAttribute("aria-controls") : null;
        var menu = menuId ? document.getElementById(menuId) : null;
        var wasOpen = menu && !menu.classList.contains("hidden");
        if (menu) menu.classList.add("hidden");
        if (btn) btn.setAttribute("aria-expanded", "false");
        if (wasOpen && restoreTrigger && btn) {
          btn.focus();
        }
      });
    }

    roots.forEach(function (root) {
      var btn = root.querySelector("button[aria-controls]");
      var menuId = btn ? btn.getAttribute("aria-controls") : null;
      var menu = menuId ? document.getElementById(menuId) : null;
      if (!btn || !menu) return;

      btn.addEventListener("click", function (ev) {
        ev.stopPropagation();
        var willOpen = menu.classList.contains("hidden");
        closeAll(false);
        if (willOpen) {
          menu.classList.remove("hidden");
          btn.setAttribute("aria-expanded", "true");
          var firstItem = menu.querySelector('[role="menuitem"]');
          if (firstItem && ev.detail === 0) {
            firstItem.focus();
          }
        }
      });

      menu.addEventListener("keydown", function (ev) {
        var items = Array.prototype.slice.call(menu.querySelectorAll('[role="menuitem"]'));
        if (!items.length) return;
        var idx = items.indexOf(document.activeElement);
        if (ev.key === "ArrowDown") {
          ev.preventDefault();
          items[(idx + 1) % items.length].focus();
        } else if (ev.key === "ArrowUp") {
          ev.preventDefault();
          items[(idx - 1 + items.length) % items.length].focus();
        }
      });

      // Close mobile anchor dropdown after choosing a section link
      var links = menu.querySelectorAll("a[href^='#']");
      links.forEach(function (a) {
        a.addEventListener("click", function () {
          closeAll(false);
        });
      });
    });

    document.addEventListener("click", function (ev) {
      var insideAny = roots.some(function (root) {
        return root.contains(ev.target);
      });
      if (!insideAny) {
        closeAll(false);
      }
    });

    document.addEventListener("keydown", function (ev) {
      if (ev.key === "Escape") {
        closeAll(true);
      }
    });
  }

  function initClearLogsModal() {
    var openBtn = document.getElementById("btn-open-clear-modal");
    var modal = document.getElementById("clear-logs-modal");
    var cancelBtn = document.getElementById("btn-cancel-clear");
    var confirmBtn = document.getElementById("btn-confirm-clear");
    var confirmInput = document.getElementById("clear-confirm-input");
    var triageNote = document.getElementById("clear-modal-triage-note");
    var modalStatus = document.getElementById("clear-modal-status");

    if (!openBtn || !modal) {
      return;
    }

    function hasDisplayedTriageReport() {
      var container = document.getElementById("triage-report-container");
      if (!container) {
        return false;
      }
      return Boolean(
        container.querySelector(".triage-summary-box, .report-details-stack, .report-h1, .report-p")
      );
    }

    function syncConfirmState() {
      if (!confirmBtn) return;
      var typed = confirmInput ? confirmInput.value.trim() : "";
      confirmBtn.disabled = typed !== "RESET";
    }

    function closeModal() {
      modal.classList.add("hidden");
      if (confirmInput) {
        confirmInput.value = "";
      }
      if (confirmBtn) {
        confirmBtn.disabled = true;
      }
      if (modalStatus) {
        modalStatus.textContent = "";
      }
      var demoBtn = document.getElementById("btn-demo-tools");
      if (demoBtn) {
        demoBtn.focus();
      } else {
        openBtn.focus();
      }
    }

    openBtn.addEventListener("click", function () {
      var demoMenu = document.getElementById("demo-tools-menu");
      var demoBtn = document.getElementById("btn-demo-tools");
      if (demoMenu) demoMenu.classList.add("hidden");
      if (demoBtn) demoBtn.setAttribute("aria-expanded", "false");
      if (triageNote) {
        triageNote.classList.toggle("hidden", !hasDisplayedTriageReport());
      }
      if (confirmInput) {
        confirmInput.value = "";
      }
      syncConfirmState();
      if (modalStatus) {
        modalStatus.textContent = "";
      }
      modal.classList.remove("hidden");
      if (confirmInput) {
        confirmInput.focus();
      } else if (cancelBtn) {
        cancelBtn.focus();
      }
    });

    if (confirmInput) {
      confirmInput.addEventListener("input", syncConfirmState);
    }

    if (cancelBtn) {
      cancelBtn.addEventListener("click", closeModal);
    }

    document.addEventListener("keydown", function (ev) {
      if (ev.key === "Escape" && !modal.classList.contains("hidden")) {
        closeModal();
      }
    });

    if (confirmBtn) {
      confirmBtn.addEventListener("click", async function () {
        if (confirmInput && confirmInput.value.trim() !== "RESET") {
          if (modalStatus) {
            modalStatus.textContent = "Please type RESET to confirm.";
          }
          syncConfirmState();
          return;
        }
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
              modalStatus.textContent = body.error || "Failed to reset logs.";
            }
            syncConfirmState();
            return;
          }
          if (confirmInput) {
            confirmInput.value = "";
          }
          modal.classList.add("hidden");
          await triggerActiveRefresh();
        } catch (_err) {
          if (modalStatus) {
            modalStatus.textContent = "Unable to contact console server.";
          }
          syncConfirmState();
        }
      });
    }
  }

  window.JecrcConsole = {
    getConsoleTimeZone: getConsoleTimeZone,
    formatDisplayTimestamp: formatDisplayTimestamp,
    formatTimeOnly: formatTimeOnly,
    formatUtcTimestamp: formatDisplayTimestamp,
    getCsrfToken: getCsrfToken,
    updateText: updateText,
    updateTitle: updateTitle,
    updatePortalBadges: updatePortalBadges,
  };

  document.addEventListener("DOMContentLoaded", function () {
    initScrollReveal();
    initRefreshAndAutoRefresh();
    initSidebarToggle();
    initDropdownMenus();
    initClearLogsModal();
  });
})();
