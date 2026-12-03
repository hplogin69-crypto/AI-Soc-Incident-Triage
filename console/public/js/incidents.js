/**
 * Client-side controller for Correlated Incidents & Case Management (/incidents).
 * Obeys strict CSP (no inline scripts) and XSS safety (textContent only, never innerHTML).
 * Live polling preserves open <details> timelines and dirty status/notes edits.
 */
(function () {
  "use strict";

  var cachedVm = null;
  var dirtyCases = {}; // { [incidentId]: { status, notes } }
  var pendingQuarantine = null; // { ip, reason, triggerEl }

  function setBanner(message, variant) {
    var banner = document.getElementById("inc-action-feedback");
    if (!banner) return;
    if (!message) {
      banner.classList.add("hidden");
      banner.classList.remove("alert-offline", "alert-success");
      banner.textContent = "";
      return;
    }
    banner.classList.remove("hidden", "alert-offline", "alert-success");
    if (variant === "error") banner.classList.add("alert-offline");
    else if (variant === "success") banner.classList.add("alert-success");
    banner.textContent = message;
  }

  function getOpenTimelineIds() {
    var container = document.getElementById("incidents-list-container");
    var openIds = {};
    if (!container) return openIds;
    var details = container.querySelectorAll("details.inc-timeline-details[open]");
    for (var i = 0; i < details.length; i += 1) {
      var id = details[i].getAttribute("data-incident-id");
      if (id) openIds[id] = true;
    }
    return openIds;
  }

  function snapshotDirtyInputs() {
    var container = document.getElementById("incidents-list-container");
    if (!container) return;
    var cards = container.querySelectorAll(".incident-card[data-incident-id]");
    for (var i = 0; i < cards.length; i += 1) {
      var card = cards[i];
      var id = card.getAttribute("data-incident-id");
      if (!id || !dirtyCases[id]) continue;
      var sel = card.querySelector(".inc-status-select");
      var notes = card.querySelector(".inc-notes-input");
      if (sel && notes) {
        dirtyCases[id] = { status: sel.value, notes: notes.value };
      }
    }
  }

  function filterIncidents(list) {
    var statusFilter = (document.getElementById("inc-filter-status") || {}).value || "";
    var sevFilter = (document.getElementById("inc-filter-severity") || {}).value || "";
    return (Array.isArray(list) ? list : []).filter(function (inc) {
      if (statusFilter && inc.status !== statusFilter) return false;
      if (sevFilter && inc.severity !== sevFilter) return false;
      return true;
    });
  }

  function buildIncidentCard(inc, validStatuses, openIds) {
    var card = document.createElement("article");
    card.className = "incident-card";
    card.setAttribute("data-incident-id", inc.id);

    // Header
    var head = document.createElement("div");
    head.className = "incident-card-head";

    var headLeft = document.createElement("div");
    headLeft.className = "incident-head-left";

    var sevSpan = document.createElement("span");
    sevSpan.className = "sev-badge " + (inc.badgeClass || "sev-info");
    sevSpan.textContent = inc.severity;
    headLeft.appendChild(sevSpan);

    var idSpan = document.createElement("span");
    idSpan.className = "mono incident-id";
    idSpan.textContent = inc.id;
    headLeft.appendChild(idSpan);

    var ipSpan = document.createElement("span");
    ipSpan.className = "mono incident-ip";
    ipSpan.textContent = inc.ip;
    headLeft.appendChild(ipSpan);

    if (inc.localTestTraffic) {
      var localBadge = document.createElement("span");
      localBadge.className = "badge-pill badge-local-test";
      localBadge.textContent = "Local test traffic";
      headLeft.appendChild(localBadge);
    }

    var headRight = document.createElement("div");
    headRight.className = "incident-head-right";

    var contBadge = document.createElement("span");
    contBadge.className =
      "sev-badge " + (inc.blocked ? "sev-info" : inc.localTestTraffic ? "sev-offline" : "sev-medium");
    contBadge.textContent = inc.containmentState;
    headRight.appendChild(contBadge);

    var evCountSpan = document.createElement("span");
    evCountSpan.className = "kpi-meta mono";
    evCountSpan.textContent = inc.eventCount + " event(s)";
    headRight.appendChild(evCountSpan);

    head.appendChild(headLeft);
    head.appendChild(headRight);
    card.appendChild(head);

    // Meta row
    var metaRow = document.createElement("div");
    metaRow.className = "incident-meta-row";

    var chainWrap = document.createElement("div");
    var chainLbl = document.createElement("span");
    chainLbl.className = "kpi-meta";
    chainLbl.textContent = "Stage chain: ";
    var chainVal = document.createElement("strong");
    chainVal.className = "incident-chain";
    chainVal.textContent = inc.stageChainDisplay || "Observed";
    chainWrap.appendChild(chainLbl);
    chainWrap.appendChild(chainVal);
    metaRow.appendChild(chainWrap);

    var firstEl = document.createElement("div");
    firstEl.className = "kpi-meta mono ts-nowrap";
    if (inc.firstSeen) firstEl.setAttribute("title", inc.firstSeen);
    firstEl.textContent = "First: " + (inc.firstSeenDisplay || "Unknown");
    metaRow.appendChild(firstEl);

    var lastEl = document.createElement("div");
    lastEl.className = "kpi-meta mono ts-nowrap";
    if (inc.lastSeen) lastEl.setAttribute("title", inc.lastSeen);
    lastEl.textContent = "Last: " + (inc.lastSeenDisplay || "Unknown");
    metaRow.appendChild(lastEl);

    if (inc.mitreIds && inc.mitreIds.length) {
      var mitreEl = document.createElement("div");
      mitreEl.className = "kpi-meta mono";
      mitreEl.textContent = "MITRE: " + inc.mitreIds.join(", ");
      metaRow.appendChild(mitreEl);
    }
    card.appendChild(metaRow);

    // Case controls grid
    var grid = document.createElement("div");
    grid.className = "incident-case-grid";

    var statusField = document.createElement("div");
    statusField.className = "filter-field inc-status-field";
    var statusLabel = document.createElement("label");
    statusLabel.setAttribute("for", "status-" + inc.id);
    statusLabel.textContent = "Case Status";
    var select = document.createElement("select");
    select.id = "status-" + inc.id;
    select.className = "inc-status-select";
    select.setAttribute("data-incident-id", inc.id);

    var draft = dirtyCases[inc.id];
    var activeStatus = draft ? draft.status : inc.status;
    (validStatuses || ["New", "Investigating", "Contained", "Closed"]).forEach(function (st) {
      var opt = document.createElement("option");
      opt.value = st;
      opt.textContent = st;
      if (st === activeStatus) opt.selected = true;
      select.appendChild(opt);
    });
    statusField.appendChild(statusLabel);
    statusField.appendChild(select);
    grid.appendChild(statusField);

    var notesField = document.createElement("div");
    notesField.className = "filter-field inc-notes-field";
    var notesLabel = document.createElement("label");
    notesLabel.setAttribute("for", "notes-" + inc.id);
    notesLabel.textContent = "Analyst Notes (max 1000 chars)";
    var textarea = document.createElement("textarea");
    textarea.id = "notes-" + inc.id;
    textarea.className = "inc-notes-input";
    textarea.setAttribute("data-incident-id", inc.id);
    textarea.maxLength = 1000;
    textarea.rows = 2;
    textarea.placeholder = "Record investigation context or containment notes...";
    textarea.value = draft ? draft.notes : inc.notes || "";
    notesField.appendChild(notesLabel);
    notesField.appendChild(textarea);
    grid.appendChild(notesField);

    var actions = document.createElement("div");
    actions.className = "inc-card-actions";

    var saveBtn = document.createElement("button");
    saveBtn.type = "button";
    saveBtn.className = "btn btn-lime btn-sm btn-save-case";
    saveBtn.setAttribute("data-incident-id", inc.id);
    saveBtn.textContent = "Save Case";
    actions.appendChild(saveBtn);

    if (!inc.blocked && !inc.localTestTraffic) {
      var quarBtn = document.createElement("button");
      quarBtn.type = "button";
      quarBtn.className = "btn btn-danger btn-sm btn-quarantine-ip";
      quarBtn.setAttribute("data-ip", inc.ip);
      quarBtn.setAttribute("data-incident-id", inc.id);
      quarBtn.setAttribute(
        "data-reason",
        "Incident " + inc.id + " (" + (inc.stageChainDisplay || "Attack") + ")"
      );
      quarBtn.textContent = "Quarantine IP";
      actions.appendChild(quarBtn);
    }

    var pbLink = document.createElement("a");
    pbLink.href =
      "/playbooks?incident=" +
      encodeURIComponent(inc.id) +
      "&playbook=" +
      encodeURIComponent(inc.recommendedPlaybookId || "recon");
    pbLink.className = "btn btn-secondary btn-sm btn-start-playbook";
    pbLink.textContent = "Start playbook";
    actions.appendChild(pbLink);

    var triageLink = document.createElement("a");
    triageLink.href = "/triage";
    triageLink.className = "btn btn-secondary btn-sm";
    triageLink.textContent = "Open Triage \u2192";
    actions.appendChild(triageLink);

    grid.appendChild(actions);
    card.appendChild(grid);

    var feedback = document.createElement("div");
    feedback.className = "inc-case-feedback kpi-meta mono";
    feedback.setAttribute("data-feedback-for", inc.id);
    feedback.textContent = inc.updatedAtDisplay ? "Last saved: " + inc.updatedAtDisplay : "";
    card.appendChild(feedback);

    // Expandable timeline <details> (preserving open state across live refresh)
    var details = document.createElement("details");
    details.className = "report-details inc-timeline-details";
    details.setAttribute("data-incident-id", inc.id);
    if (openIds[inc.id]) {
      details.setAttribute("open", "");
    }

    var summary = document.createElement("summary");
    summary.className = "report-details-summary";
    var sumTitle = document.createElement("span");
    sumTitle.className = "report-details-title";
    sumTitle.textContent = "Event Timeline (" + (inc.events || []).length + " events)";
    var sumHint = document.createElement("span");
    sumHint.className = "report-details-hint";
    sumHint.textContent = (inc.endpoints || []).join(", ");
    summary.appendChild(sumTitle);
    summary.appendChild(sumHint);
    details.appendChild(summary);

    var body = document.createElement("div");
    body.className = "report-details-body";
    var tableWrap = document.createElement("div");
    tableWrap.className = "table-scroll report-table-wrap";
    var table = document.createElement("table");
    table.className = "soc-table report-table";

    var thead = document.createElement("thead");
    var htr = document.createElement("tr");
    ["Time", "Type", "MITRE", "Endpoint", "Status", "Details"].forEach(function (col) {
      var th = document.createElement("th");
      th.textContent = col;
      htr.appendChild(th);
    });
    thead.appendChild(htr);
    table.appendChild(thead);

    var tbody = document.createElement("tbody");
    (inc.events || []).forEach(function (ev) {
      var tr = document.createElement("tr");

      var tdTime = document.createElement("td");
      tdTime.className = "mono ts-nowrap";
      if (ev.timestamp) tdTime.setAttribute("title", ev.timestamp);
      tdTime.textContent = ev.timestampDisplay || "Unknown";
      tr.appendChild(tdTime);

      var tdType = document.createElement("td");
      var evBadge = document.createElement("span");
      evBadge.className = "sev-badge " + (ev.badgeClass || "sev-info");
      evBadge.textContent = ev.type;
      tdType.appendChild(evBadge);
      tr.appendChild(tdType);

      var tdMitre = document.createElement("td");
      tdMitre.className = "mono";
      tdMitre.textContent = ev.mitreId || "N/A";
      tr.appendChild(tdMitre);

      var tdEp = document.createElement("td");
      tdEp.className = "mono";
      tdEp.textContent = (ev.method || "GET") + " " + (ev.endpoint || "/");
      tr.appendChild(tdEp);

      var tdStatus = document.createElement("td");
      tdStatus.className = "mono";
      tdStatus.textContent = String(ev.status || 0);
      tr.appendChild(tdStatus);

      var tdDetails = document.createElement("td");
      tdDetails.className = "evidence-cell";
      tdDetails.textContent = ev.details || "";
      tr.appendChild(tdDetails);

      tbody.appendChild(tr);
    });
    table.appendChild(tbody);
    tableWrap.appendChild(table);
    body.appendChild(tableWrap);
    details.appendChild(body);
    card.appendChild(details);

    return card;
  }

  function renderIncidentsList(vm) {
    var container = document.getElementById("incidents-list-container");
    if (!container) return;

    var openIds = getOpenTimelineIds();
    snapshotDirtyInputs();
    container.textContent = "";

    if (!vm.engineOnline) {
      var off = document.createElement("div");
      off.className = "empty-state";
      off.textContent = vm.engineError || "Engine offline (127.0.0.1:8000 is unreachable).";
      container.appendChild(off);
      return;
    }

    var filtered = filterIncidents(vm.incidents);
    if (filtered.length === 0) {
      var empty = document.createElement("div");
      empty.className = "empty-state";
      empty.textContent =
        vm.incidents && vm.incidents.length > 0
          ? "No incidents match the selected filters."
          : "No correlated incidents in telemetry yet. Run the attack simulator to generate detections.";
      container.appendChild(empty);
      return;
    }

    filtered.forEach(function (inc) {
      container.appendChild(buildIncidentCard(inc, vm.validStatuses, openIds));
    });
  }

  function applyIncidentsSnapshot(vm) {
    cachedVm = vm;
    var JecrcConsole = window.JecrcConsole;
    if (JecrcConsole) {
      JecrcConsole.updatePortalBadges(vm);
      JecrcConsole.updateText("inc-total-count", String(vm.totalIncidents || 0));
      JecrcConsole.updateText("inc-crit-high-count", String(vm.criticalHighCount || 0));
      JecrcConsole.updateText("inc-contained-count", String(vm.containedCount || 0));
      JecrcConsole.updateText("inc-updated-at", "Updated " + (vm.updatedAtTimeOnly || ""));
      JecrcConsole.updateTitle("inc-updated-at", vm.updatedAtRaw || "");
    }
    var offlineBanner = document.getElementById("engine-offline-banner");
    if (offlineBanner) {
      offlineBanner.classList.toggle("hidden", Boolean(vm.engineOnline));
    }
    renderIncidentsList(vm);
  }

  async function refreshIncidentsData() {
    try {
      var res = await fetch("/console-api/incidents-data", {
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
      applyIncidentsSnapshot(vm);
    } catch (_err) {
      // Ignore transient poll errors
    }
  }

  function openQuarantineModal(ip, reason, triggerEl) {
    var modal = document.getElementById("inc-quarantine-modal");
    var descEl = document.getElementById("inc-modal-desc");
    var metaEl = document.getElementById("inc-modal-meta");
    var errEl = document.getElementById("inc-modal-error");
    var cancelBtn = document.getElementById("btn-inc-cancel");
    if (!modal) return;

    pendingQuarantine = { ip: ip, reason: reason, triggerEl: triggerEl };
    if (descEl) {
      descEl.textContent =
        "Quarantine " +
        ip +
        "? Subsequent requests from this IP to the target portal will immediately receive HTTP 403 Forbidden.";
    }
    if (metaEl) metaEl.textContent = "Reason: " + reason;
    if (errEl) errEl.textContent = "";
    modal.classList.remove("hidden");
    if (cancelBtn) cancelBtn.focus();
  }

  function closeQuarantineModal() {
    var modal = document.getElementById("inc-quarantine-modal");
    if (modal) modal.classList.add("hidden");
    if (pendingQuarantine && pendingQuarantine.triggerEl && pendingQuarantine.triggerEl.focus) {
      pendingQuarantine.triggerEl.focus();
    }
    pendingQuarantine = null;
  }

  function initIncidentsWorkspace() {
    if (!document.getElementById("incidents-list-container")) {
      return;
    }

    window.JecrcRefreshIncidents = refreshIncidentsData;

    var statusFilter = document.getElementById("inc-filter-status");
    var sevFilter = document.getElementById("inc-filter-severity");
    if (statusFilter) {
      statusFilter.addEventListener("change", function () {
        if (cachedVm) renderIncidentsList(cachedVm);
        else refreshIncidentsData();
      });
    }
    if (sevFilter) {
      sevFilter.addEventListener("change", function () {
        if (cachedVm) renderIncidentsList(cachedVm);
        else refreshIncidentsData();
      });
    }

    // Track unsaved edits per card so auto-refresh doesn't clobber active typing
    document.addEventListener("input", function (ev) {
      var target = ev.target;
      if (target && target.classList && target.classList.contains("inc-notes-input")) {
        var id = target.getAttribute("data-incident-id");
        if (id) {
          var card = target.closest(".incident-card");
          var sel = card ? card.querySelector(".inc-status-select") : null;
          dirtyCases[id] = { status: sel ? sel.value : "New", notes: target.value };
        }
      }
    });

    document.addEventListener("change", function (ev) {
      var target = ev.target;
      if (target && target.classList && target.classList.contains("inc-status-select")) {
        var id = target.getAttribute("data-incident-id");
        if (id) {
          var card = target.closest(".incident-card");
          var notes = card ? card.querySelector(".inc-notes-input") : null;
          dirtyCases[id] = { status: target.value, notes: notes ? notes.value : "" };
        }
      }
    });

    document.addEventListener("click", async function (ev) {
      var saveBtn = ev.target.closest(".btn-save-case");
      if (saveBtn) {
        var id = saveBtn.getAttribute("data-incident-id");
        var card = saveBtn.closest(".incident-card");
        if (!id || !card) return;
        var sel = card.querySelector(".inc-status-select");
        var notesEl = card.querySelector(".inc-notes-input");
        var feedback = card.querySelector('[data-feedback-for="' + id + '"]');
        var csrfToken = window.JecrcConsole ? window.JecrcConsole.getCsrfToken() : "";

        saveBtn.disabled = true;
        if (feedback) feedback.textContent = "Saving case...";
        setBanner("", "");

        try {
          var res = await fetch("/console-api/incidents/" + encodeURIComponent(id), {
            method: "PATCH",
            credentials: "same-origin",
            headers: {
              "Content-Type": "application/json",
              "X-CSRF-Token": csrfToken,
            },
            body: JSON.stringify({
              status: sel ? sel.value : "New",
              notes: notesEl ? notesEl.value : "",
            }),
          });
          if (res.status === 401) {
            window.location.assign("/login");
            return;
          }
          var body = await res.json();
          if (!res.ok || !body.ok) {
            throw new Error((body && (body.error || body.detail)) || "Failed to save case.");
          }
          delete dirtyCases[id];
          if (body.incidentsVm) {
            applyIncidentsSnapshot(body.incidentsVm);
          }
          setBanner("Saved case " + id + ".", "success");
        } catch (err) {
          if (feedback) feedback.textContent = err.message || "Error saving case.";
          setBanner(err.message || "Unable to update incident case.", "error");
        } finally {
          saveBtn.disabled = false;
        }
        return;
      }

      var quarBtn = ev.target.closest(".btn-quarantine-ip");
      if (quarBtn) {
        setBanner("", "");
        openQuarantineModal(
          quarBtn.getAttribute("data-ip") || "",
          quarBtn.getAttribute("data-reason") || "Incident quarantine",
          quarBtn
        );
      }
    });

    var cancelBtn = document.getElementById("btn-inc-cancel");
    var confirmBtn = document.getElementById("btn-inc-confirm");
    var modal = document.getElementById("inc-quarantine-modal");
    var modalErr = document.getElementById("inc-modal-error");

    if (cancelBtn) cancelBtn.addEventListener("click", closeQuarantineModal);
    document.addEventListener("keydown", function (ev) {
      if (ev.key === "Escape" && modal && !modal.classList.contains("hidden")) {
        closeQuarantineModal();
      }
    });

    if (confirmBtn) {
      confirmBtn.addEventListener("click", async function () {
        if (!pendingQuarantine) return;
        var csrfToken = window.JecrcConsole ? window.JecrcConsole.getCsrfToken() : "";
        confirmBtn.disabled = true;
        if (modalErr) modalErr.textContent = "";

        try {
          var res = await fetch("/console-api/blocklist", {
            method: "POST",
            credentials: "same-origin",
            headers: {
              "Content-Type": "application/json",
              "X-CSRF-Token": csrfToken,
            },
            body: JSON.stringify({
              ip: pendingQuarantine.ip,
              reason: pendingQuarantine.reason,
            }),
          });
          if (res.status === 401) {
            window.location.assign("/login");
            return;
          }
          var body = await res.json();
          if (!res.ok || !body.ok) {
            var errMsg = (body && (body.error || body.detail)) || "Action refused by engine.";
            closeQuarantineModal();
            setBanner(errMsg, "error");
            return;
          }
          closeQuarantineModal();
          setBanner(body.message || "IP quarantined.", "success");
          await refreshIncidentsData();
        } catch (err) {
          if (modalErr) modalErr.textContent = err.message || "Unable to contact console server.";
        } finally {
          confirmBtn.disabled = false;
        }
      });
    }
  }

  document.addEventListener("DOMContentLoaded", initIncidentsWorkspace);
})();
