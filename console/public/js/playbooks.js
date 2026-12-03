/**
 * Client-side controller for SOC Playbooks (/playbooks).
 * - Practice mode (no incident selected) keeps progress in-memory ONLY (never localStorage).
 * - Incident-linked mode debounces full checked_steps saves (~300ms) via CSRF-protected PATCH,
 *   shows "Saved" or "Save failed, retry", and reverts checkboxes visually on failure.
 * - Strict XSS safety: textContent only, never innerHTML.
 */
(function () {
  "use strict";

  var cachedVm = null;
  var practiceProgress = {}; // In-memory only when no incident is selected
  var lastConfirmedSteps = [];
  var debounceTimer = null;

  function setSaveIndicator(text, variant) {
    var el = document.getElementById("pb-save-indicator");
    if (!el) return;
    el.textContent = text;
    el.className = "badge-pill";
    if (variant === "saved") {
      el.classList.add("badge-lime");
    } else if (variant === "error") {
      el.classList.add("sev-badge", "sev-critical");
    } else if (variant === "practice") {
      el.classList.add("badge-demo");
    }
  }

  function getDomCheckedStepIds() {
    var boxes = document.querySelectorAll("#pb-phases-container .pb-step-checkbox");
    var ids = [];
    for (var i = 0; i < boxes.length; i += 1) {
      if (boxes[i].checked) {
        ids.push(boxes[i].value);
      }
    }
    return ids;
  }

  function setDomCheckedStepIds(stepIds) {
    var set = {};
    (Array.isArray(stepIds) ? stepIds : []).forEach(function (id) {
      set[id] = true;
    });
    var boxes = document.querySelectorAll("#pb-phases-container .pb-step-checkbox");
    for (var i = 0; i < boxes.length; i += 1) {
      boxes[i].checked = Boolean(set[boxes[i].value]);
    }
  }

  function updateProgressBarFromDom() {
    var boxes = document.querySelectorAll("#pb-phases-container .pb-step-checkbox");
    var total = boxes.length;
    var done = 0;
    for (var i = 0; i < total; i += 1) {
      if (boxes[i].checked) done += 1;
    }
    var pct = total > 0 ? Math.round((done / total) * 100) : 0;

    var fill = document.getElementById("pb-progress-fill");
    var text = document.getElementById("pb-progress-text");
    var bar = document.getElementById("pb-progressbar");
    var hiddenProg = document.getElementById("handover-progress-text");
    if (fill) fill.style.width = pct + "%";
    if (text) text.textContent = pct + "% (" + done + "/" + total + " steps complete)";
    if (bar) bar.setAttribute("aria-valuenow", String(pct));
    if (hiddenProg) hiddenProg.value = pct + "% (" + done + "/" + total + ")";
  }

  function findPlaybook(vm, pbId) {
    var list = (vm && vm.playbooks) || [];
    for (var i = 0; i < list.length; i += 1) {
      if (list[i].id === pbId) return list[i];
    }
    return list[0] || null;
  }

  function findIncident(vm, incId) {
    if (!incId) return null;
    var list = (vm && vm.incidents) || [];
    for (var i = 0; i < list.length; i += 1) {
      if (list[i].id === incId) return list[i];
    }
    return null;
  }

  function getStoredStepsForSelection(vm, incId, pbId) {
    if (!incId) {
      return Array.isArray(practiceProgress[pbId]) ? practiceProgress[pbId].slice() : [];
    }
    var inc = findIncident(vm, incId);
    if (inc && inc.playbookProgress && Array.isArray(inc.playbookProgress[pbId])) {
      return inc.playbookProgress[pbId].slice();
    }
    return [];
  }

  function renderPlaybookView(vm, opts) {
    var options = opts || {};
    var incSelect = document.getElementById("pb-incident-select");
    var pbSelect = document.getElementById("pb-playbook-select");
    var phasesContainer = document.getElementById("pb-phases-container");

    var currentIncId = incSelect ? incSelect.value : vm.selectedIncidentId || "";
    var currentPbId = pbSelect ? pbSelect.value : vm.selectedPlaybookId || "";

    if (incSelect && options.syncSelectors) {
      incSelect.textContent = "";
      var pracOpt = document.createElement("option");
      pracOpt.value = "";
      pracOpt.textContent = "Practice Mode (In-Memory Only)";
      incSelect.appendChild(pracOpt);

      (vm.incidents || []).forEach(function (inc) {
        var o = document.createElement("option");
        o.value = inc.id;
        o.setAttribute("data-recommended", inc.recommendedPlaybookId || "recon");
        o.textContent =
          inc.id +
          " \u2022 " +
          inc.ip +
          " (" +
          inc.severity +
          " \u2014 " +
          inc.stageChainDisplay +
          ")";
        incSelect.appendChild(o);
      });
      incSelect.value = findIncident(vm, currentIncId) ? currentIncId : "";
      currentIncId = incSelect.value;
    }

    var pb = findPlaybook(vm, currentPbId);
    if (pbSelect && pb) {
      pbSelect.value = pb.id;
    }

    var sevBadge = document.getElementById("pb-sev-badge");
    var mitreLabel = document.getElementById("pb-mitre-label");
    var summaryText = document.getElementById("pb-summary-text");
    if (pb) {
      if (sevBadge) {
        sevBadge.className = "sev-badge " + (pb.badgeClass || "sev-medium");
        sevBadge.textContent = pb.severity;
      }
      if (mitreLabel) mitreLabel.textContent = "MITRE: " + pb.mitreId;
      if (summaryText) summaryText.textContent = pb.summary;
    }

    var hiddenInc = document.getElementById("handover-incident-id");
    var hiddenPb = document.getElementById("handover-playbook-title");
    if (hiddenInc) hiddenInc.value = currentIncId || "Practice Mode (None)";
    if (hiddenPb && pb) hiddenPb.value = pb.title;

    if (phasesContainer && pb) {
      var stepsToCheck = getStoredStepsForSelection(vm, currentIncId, pb.id);
      lastConfirmedSteps = stepsToCheck.slice();
      var checkedMap = {};
      stepsToCheck.forEach(function (sid) {
        checkedMap[sid] = true;
      });

      phasesContainer.textContent = "";
      (pb.phases || []).forEach(function (phase) {
        var card = document.createElement("article");
        card.className = "pb-phase-card";

        var h3 = document.createElement("h3");
        h3.className = "pb-phase-title";
        h3.textContent = phase.name;
        card.appendChild(h3);

        var list = document.createElement("div");
        list.className = "pb-steps-list";

        (phase.steps || []).forEach(function (step) {
          var lbl = document.createElement("label");
          lbl.className = "pb-step-row";
          lbl.setAttribute("for", "step-" + step.id);

          var cb = document.createElement("input");
          cb.type = "checkbox";
          cb.id = "step-" + step.id;
          cb.className = "pb-step-checkbox";
          cb.value = step.id;
          cb.checked = Boolean(checkedMap[step.id]);

          var span = document.createElement("span");
          span.textContent = step.label;

          lbl.appendChild(cb);
          lbl.appendChild(span);
          list.appendChild(lbl);
        });

        card.appendChild(list);
        phasesContainer.appendChild(card);
      });
    }

    updateProgressBarFromDom();
    if (!currentIncId) {
      setSaveIndicator("Practice mode (in-memory only)", "practice");
    } else if (!options.preserveIndicator) {
      setSaveIndicator("Saved", "saved");
    }
  }

  async function savePlaybookSteps(incId, pbId, checkedSteps, previousSteps) {
    var csrfToken = window.JecrcConsole ? window.JecrcConsole.getCsrfToken() : "";
    setSaveIndicator("Saving...", "neutral");

    try {
      var res = await fetch("/console-api/incidents/" + encodeURIComponent(incId) + "/playbook", {
        method: "PATCH",
        credentials: "same-origin",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": csrfToken,
        },
        body: JSON.stringify({
          playbookId: pbId,
          checkedSteps: checkedSteps,
        }),
      });
      if (res.status === 401) {
        window.location.assign("/login");
        return;
      }
      var body = await res.json();
      if (!res.ok || !body.ok) {
        throw new Error((body && (body.error || body.detail)) || "Save failed");
      }

      lastConfirmedSteps = checkedSteps.slice();
      if (cachedVm) {
        var inc = findIncident(cachedVm, incId);
        if (inc) {
          inc.playbookProgress =
            (body.incident && body.incident.playbook_progress) || inc.playbookProgress || {};
          if (!inc.playbookProgress[pbId] && checkedSteps.length) {
            inc.playbookProgress[pbId] = checkedSteps.slice();
          }
        }
      }
      setSaveIndicator("Saved", "saved");
    } catch (_err) {
      // Revert checkboxes visually to last confirmed server state if save fails
      var activeInc = (document.getElementById("pb-incident-select") || {}).value || "";
      var activePb = (document.getElementById("pb-playbook-select") || {}).value || "";
      if (activeInc === incId && activePb === pbId) {
        setDomCheckedStepIds(previousSteps);
        updateProgressBarFromDom();
      }
      setSaveIndicator("Save failed, retry", "error");
    }
  }

  function scheduleStepSave() {
    var incSelect = document.getElementById("pb-incident-select");
    var pbSelect = document.getElementById("pb-playbook-select");
    var incId = incSelect ? incSelect.value : "";
    var pbId = pbSelect ? pbSelect.value : "";
    var checkedSnapshot = getDomCheckedStepIds();

    updateProgressBarFromDom();

    if (!incId) {
      practiceProgress[pbId] = checkedSnapshot;
      lastConfirmedSteps = checkedSnapshot.slice();
      setSaveIndicator("Practice mode (in-memory only)", "practice");
      return;
    }

    if (debounceTimer !== null) {
      window.clearTimeout(debounceTimer);
      debounceTimer = null;
    }

    var previousSnapshot = lastConfirmedSteps.slice();
    setSaveIndicator("Saving...", "neutral");
    debounceTimer = window.setTimeout(function () {
      debounceTimer = null;
      savePlaybookSteps(incId, pbId, checkedSnapshot, previousSnapshot);
    }, 300);
  }

  async function refreshPlaybooksData() {
    try {
      var res = await fetch("/console-api/playbooks-data", {
        headers: { Accept: "application/json" },
        credentials: "same-origin",
      });
      if (res.status === 401) {
        window.location.assign("/login");
        return;
      }
      if (!res.ok) return;
      var vm = await res.json();
      cachedVm = vm;

      var JecrcConsole = window.JecrcConsole;
      if (JecrcConsole) {
        JecrcConsole.updatePortalBadges(vm);
        JecrcConsole.updateText("pb-updated-at", "Updated " + (vm.updatedAtTimeOnly || ""));
        JecrcConsole.updateTitle("pb-updated-at", vm.updatedAtRaw || "");
      }

      // Preserve checkboxes while user has an active unsaved debounce pending
      if (debounceTimer === null) {
        renderPlaybookView(vm, { syncSelectors: true, preserveIndicator: true });
      }
    } catch (_err) {
      // Non-fatal on background poll
    }
  }

  function initPlaybooksWorkspace() {
    var phasesContainer = document.getElementById("pb-phases-container");
    if (!phasesContainer) {
      return;
    }

    lastConfirmedSteps = getDomCheckedStepIds();
    window.JecrcRefreshPlaybooks = refreshPlaybooksData;

    // Fetch canonical JSON structure for interactive incident/playbook switching
    refreshPlaybooksData();

    var incSelect = document.getElementById("pb-incident-select");
    var pbSelect = document.getElementById("pb-playbook-select");
    var resetBtn = document.getElementById("btn-reset-playbook");
    var notesInput = document.getElementById("shift-notes-input");
    var notesCount = document.getElementById("shift-notes-count");

    if (incSelect) {
      incSelect.addEventListener("change", function () {
        if (debounceTimer !== null) {
          window.clearTimeout(debounceTimer);
          debounceTimer = null;
        }
        var selectedOpt = incSelect.options[incSelect.selectedIndex];
        var recPb = selectedOpt ? selectedOpt.getAttribute("data-recommended") : "";
        if (incSelect.value && recPb && pbSelect) {
          pbSelect.value = recPb;
        }
        if (cachedVm) {
          renderPlaybookView(cachedVm, { syncSelectors: false });
        } else {
          refreshPlaybooksData();
        }
      });
    }

    if (pbSelect) {
      pbSelect.addEventListener("change", function () {
        if (debounceTimer !== null) {
          window.clearTimeout(debounceTimer);
          debounceTimer = null;
        }
        if (cachedVm) {
          renderPlaybookView(cachedVm, { syncSelectors: false });
        } else {
          refreshPlaybooksData();
        }
      });
    }

    phasesContainer.addEventListener("change", function (ev) {
      if (ev.target && ev.target.classList && ev.target.classList.contains("pb-step-checkbox")) {
        scheduleStepSave();
      }
    });

    if (resetBtn) {
      resetBtn.addEventListener("click", function () {
        if (debounceTimer !== null) {
          window.clearTimeout(debounceTimer);
          debounceTimer = null;
        }
        var previousSnapshot = lastConfirmedSteps.slice();
        setDomCheckedStepIds([]);
        updateProgressBarFromDom();

        var incId = incSelect ? incSelect.value : "";
        var pbId = pbSelect ? pbSelect.value : "";
        if (!incId) {
          practiceProgress[pbId] = [];
          lastConfirmedSteps = [];
          setSaveIndicator("Practice mode (in-memory only)", "practice");
          return;
        }
        savePlaybookSteps(incId, pbId, [], previousSnapshot);
      });
    }

    if (notesInput && notesCount) {
      var syncNotesCounter = function () {
        notesCount.textContent = String(notesInput.value.length) + " / 2000";
      };
      syncNotesCounter();
      notesInput.addEventListener("input", syncNotesCounter);
    }
  }

  document.addEventListener("DOMContentLoaded", initPlaybooksWorkspace);
})();
