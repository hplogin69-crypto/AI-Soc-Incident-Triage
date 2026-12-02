/**
 * Client-side controller for AI Incident Triage & SOAR Response page (/triage).
 * Strictly obeys CSP (no inline scripts) and XSS safety (textContent only, never innerHTML).
 */

(function () {
  "use strict";

  var pendingAction = null; // { mode: "block" | "unblock", ip: string, reason: string }
  var lastFocusedBeforeModal = null;

  function setFeedback(el, message, variant) {
    if (!el) return;
    if (!message) {
      el.classList.add("hidden");
      el.textContent = "";
      el.classList.remove("alert-offline", "alert-success");
      return;
    }
    el.classList.remove("hidden", "alert-offline", "alert-success");
    if (variant === "error") {
      el.classList.add("alert-offline");
    } else if (variant === "success") {
      el.classList.add("alert-success");
    }
    el.textContent = message;
  }

  function appendInlineSegments(parent, segments) {
    var list = Array.isArray(segments) ? segments : [];
    list.forEach(function (seg) {
      if (seg.type === "bold") {
        var strong = document.createElement("strong");
        strong.textContent = seg.value;
        parent.appendChild(strong);
      } else if (seg.type === "code") {
        var code = document.createElement("code");
        code.textContent = seg.value;
        parent.appendChild(code);
      } else {
        parent.appendChild(document.createTextNode(seg.value));
      }
    });
  }

  function renderTriageReport(triageData) {
    var container = document.getElementById("triage-report-container");
    var modeBadge = document.getElementById("triage-mode-badge");
    var ranAtEl = document.getElementById("triage-ran-at");
    var eventCountEl = document.getElementById("triage-event-count");
    var statusMsgEl = document.getElementById("triage-status-msg");
    var recPanel = document.getElementById("triage-recommended-panel");
    var recList = document.getElementById("triage-recommended-list");

    if (modeBadge) {
      modeBadge.className =
        "sev-badge " +
        (!triageData.hasReport ? "sev-info" : triageData.isAi ? "sev-ai" : "sev-medium");
      modeBadge.textContent = triageData.modeLabel || "Not run yet";
    }
    if (ranAtEl) {
      ranAtEl.textContent = "Last run: " + (triageData.ranAtDisplay || "Not run yet");
      if (triageData.ranAt) {
        ranAtEl.setAttribute("title", triageData.ranAt);
      } else {
        ranAtEl.removeAttribute("title");
      }
    }
    if (eventCountEl) {
      eventCountEl.textContent = triageData.hasReport
        ? "Analyzed " + triageData.eventCount + " event(s)"
        : "";
    }
    if (statusMsgEl) {
      statusMsgEl.textContent = triageData.statusMessage || "";
    }

    if (container) {
      container.textContent = "";
      if (!triageData.hasReport) {
        var empty = document.createElement("div");
        empty.className = "empty-state";
        empty.textContent =
          "No triage report generated yet. Click Run AI Incident Triage above to produce an executive classification, attacker attribution, plain-English RCA, and remediation checklist.";
        container.appendChild(empty);
      } else {
        var blocks =
          Array.isArray(triageData.reportBlocks) && triageData.reportBlocks.length
            ? triageData.reportBlocks
            : window.JecrcTriageFormat
              ? window.JecrcTriageFormat.parseTriageMarkdown(triageData.reportMarkdown)
              : [];

        blocks.forEach(function (block) {
          if (block.kind === "divider") {
            var hr = document.createElement("hr");
            hr.className = "report-divider";
            container.appendChild(hr);
          } else if (block.kind === "note") {
            var note = document.createElement("div");
            note.className = "report-note";
            appendInlineSegments(note, block.segments);
            container.appendChild(note);
          } else if (block.kind === "heading") {
            var h3 = document.createElement("h3");
            h3.className = "report-h1";
            appendInlineSegments(h3, block.segments);
            container.appendChild(h3);
          } else if (block.kind === "subheading") {
            var h4 = document.createElement("h4");
            h4.className = "report-h3";
            appendInlineSegments(h4, block.segments);
            container.appendChild(h4);
          } else if (block.kind === "list") {
            var listEl = document.createElement(block.ordered ? "ol" : "ul");
            listEl.className = "report-list";
            (block.items || []).forEach(function (itemSegs) {
              var li = document.createElement("li");
              appendInlineSegments(li, itemSegs);
              listEl.appendChild(li);
            });
            container.appendChild(listEl);
          } else {
            var p = document.createElement("p");
            p.className = "report-p";
            appendInlineSegments(p, block.segments);
            container.appendChild(p);
          }
        });
      }
    }

    if (recPanel && recList) {
      recList.textContent = "";
      var recs = Array.isArray(triageData.recommendedIps) ? triageData.recommendedIps : [];
      if (!triageData.hasReport || recs.length === 0) {
        recPanel.classList.add("hidden");
      } else {
        recPanel.classList.remove("hidden");
        recs.forEach(function (rec) {
          var row = document.createElement("div");
          row.className = "recommended-row";

          var info = document.createElement("div");
          info.className = "recommended-info";

          var ipSpan = document.createElement("span");
          ipSpan.className = "mono recommended-ip";
          ipSpan.textContent = rec.ip;

          var metaSpan = document.createElement("span");
          metaSpan.className = "kpi-meta";
          metaSpan.textContent =
            rec.vectors && rec.vectors.length
              ? rec.eventCount + " event(s) \u2022 " + rec.vectors.join(", ")
              : "Referenced in triage report";

          info.appendChild(ipSpan);
          info.appendChild(metaSpan);

          var actionWrap = document.createElement("div");
          if (rec.alreadyBlocked) {
            var badge = document.createElement("span");
            badge.className = "sev-badge sev-info";
            badge.textContent = "Already Blocked";
            actionWrap.appendChild(badge);
          } else {
            var approveBtn = document.createElement("button");
            approveBtn.type = "button";
            approveBtn.className = "btn btn-danger btn-sm btn-approve-block";
            approveBtn.textContent = "Approve block";
            approveBtn.setAttribute("data-ip", rec.ip);
            approveBtn.setAttribute("data-reason", rec.defaultReason || "");
            actionWrap.appendChild(approveBtn);
          }

          row.appendChild(info);
          row.appendChild(actionWrap);
          recList.appendChild(row);
        });
      }
    }
  }

  function renderAttackerSelectors(vm) {
    var blockSelect = document.getElementById("block-ip-select");
    var scopeSelect = document.getElementById("triage-filter-ip");
    var typeSelect = document.getElementById("triage-filter-type");

    if (blockSelect) {
      var prevBlockVal = blockSelect.value;
      blockSelect.textContent = "";
      var defOpt = document.createElement("option");
      defOpt.value = "";
      defOpt.textContent = "Select flagged IP (or type below)...";
      blockSelect.appendChild(defOpt);
      (vm.attackerIpOptions || []).forEach(function (opt) {
        var o = document.createElement("option");
        o.value = opt.ip;
        o.textContent =
          opt.ip +
          " \u2014 " +
          opt.count +
          " events (" +
          (opt.vectors || []).join(", ") +
          ")" +
          (opt.alreadyBlocked ? " [Blocked]" : "");
        blockSelect.appendChild(o);
      });
      if (prevBlockVal) {
        blockSelect.value = prevBlockVal;
      }
    }

    if (scopeSelect) {
      var prevScopeIp = scopeSelect.value;
      scopeSelect.textContent = "";
      var allIpOpt = document.createElement("option");
      allIpOpt.value = "";
      allIpOpt.textContent = "All Attacker IPs";
      scopeSelect.appendChild(allIpOpt);
      (vm.attackerIpOptions || []).forEach(function (opt) {
        var o = document.createElement("option");
        o.value = opt.ip;
        o.textContent = opt.ip + " (" + opt.count + " events)";
        scopeSelect.appendChild(o);
      });
      if (prevScopeIp) {
        scopeSelect.value = prevScopeIp;
      }
    }

    if (typeSelect) {
      var prevType = typeSelect.value;
      typeSelect.textContent = "";
      var allTypeOpt = document.createElement("option");
      allTypeOpt.value = "";
      allTypeOpt.textContent = "All Flagged Events";
      typeSelect.appendChild(allTypeOpt);
      (vm.distinctTypes || []).forEach(function (t) {
        var o = document.createElement("option");
        o.value = t;
        o.textContent = t;
        typeSelect.appendChild(o);
      });
      if (prevType) {
        typeSelect.value = prevType;
      }
    }
  }

  function renderBlockedTable(vm) {
    var tbody = document.getElementById("blocked-ips-tbody");
    if (!tbody) return;
    tbody.textContent = "";

    if (!vm.engineOnline) {
      var trOff = document.createElement("tr");
      var tdOff = document.createElement("td");
      tdOff.colSpan = 5;
      tdOff.className = "empty-state";
      tdOff.textContent = vm.engineError || "Engine offline (127.0.0.1:8000 is unreachable).";
      trOff.appendChild(tdOff);
      tbody.appendChild(tdOff ? trOff : trOff);
      return;
    }

    var list = Array.isArray(vm.blockedList) ? vm.blockedList : [];
    if (list.length === 0) {
      var trEmpty = document.createElement("tr");
      var tdEmpty = document.createElement("td");
      tdEmpty.colSpan = 5;
      tdEmpty.className = "empty-state";
      tdEmpty.textContent = "No IP addresses are currently quarantined.";
      trEmpty.appendChild(tdEmpty);
      tbody.appendChild(trEmpty);
      return;
    }

    list.forEach(function (rec) {
      var tr = document.createElement("tr");

      var tdIp = document.createElement("td");
      tdIp.className = "mono";
      tdIp.textContent = rec.ip;
      tr.appendChild(tdIp);

      var tdReason = document.createElement("td");
      tdReason.textContent = rec.reason;
      tr.appendChild(tdReason);

      var tdBy = document.createElement("td");
      tdBy.className = "mono";
      tdBy.textContent = rec.blockedBy;
      tr.appendChild(tdBy);

      var tdAt = document.createElement("td");
      tdAt.className = "mono ts-nowrap";
      if (rec.blockedAt) {
        tdAt.setAttribute("title", rec.blockedAt);
      }
      tdAt.textContent = rec.blockedAtDisplay;
      tr.appendChild(tdAt);

      var tdAct = document.createElement("td");
      var btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn btn-secondary btn-sm btn-request-unblock";
      btn.textContent = "Unblock";
      btn.setAttribute("data-ip", rec.ip);
      tdAct.appendChild(btn);
      tr.appendChild(tdAct);

      tbody.appendChild(tr);
    });
  }

  function applyTriageSnapshot(vm, options) {
    var opts = options || {};
    var JecrcConsole = window.JecrcConsole;
    if (JecrcConsole) {
      JecrcConsole.updatePortalBadges(vm);
      JecrcConsole.updateText("tri-flagged-count", String(vm.flaggedCount));
      JecrcConsole.updateText("tri-unique-ips", String(vm.uniqueAttackers));
      JecrcConsole.updateText("tri-blocked-count", String(vm.blockedCount));
      JecrcConsole.updateText("tri-ai-engine", vm.aiEngineLabel || "Engine offline");
      JecrcConsole.updateText("triage-updated-at", "Updated " + (vm.updatedAtTimeOnly || ""));
      JecrcConsole.updateTitle("triage-updated-at", vm.updatedAtRaw || "");
    }

    var offlineBanner = document.getElementById("engine-offline-banner");
    if (offlineBanner) {
      offlineBanner.classList.toggle("hidden", Boolean(vm.engineOnline));
    }

    var runBtn = document.getElementById("btn-run-triage");
    var pdfBtn = document.getElementById("btn-download-pdf");
    var blockBtn = document.getElementById("btn-request-block");
    if (runBtn && !runBtn.dataset.loading) {
      runBtn.disabled = !vm.engineOnline;
    }
    if (pdfBtn) {
      pdfBtn.disabled = !vm.engineOnline;
    }
    if (blockBtn) {
      blockBtn.disabled = !vm.engineOnline;
    }

    renderAttackerSelectors(vm);
    renderBlockedTable(vm);
    if (opts.updateReport && vm.triage) {
      renderTriageReport(vm.triage);
    }
  }

  async function refreshTriageData() {
    try {
      var res = await fetch("/console-api/triage-data", {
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
      // Keep existing report untouched during auto-refresh, only refresh live KPIs, IP options & blocklist
      applyTriageSnapshot(vm, { updateReport: false });
      if (vm.triage) {
        // Refresh recommendation badges ("Approve block" vs "Already Blocked") cleanly
        renderTriageReport(vm.triage);
      }
    } catch (_err) {
      // Non-fatal on background poll
    }
  }

  function openConfirmModal(action, triggerEl) {
    var modal = document.getElementById("block-confirm-modal");
    var titleEl = document.getElementById("soar-modal-title");
    var descEl = document.getElementById("soar-modal-desc");
    var metaEl = document.getElementById("soar-modal-meta");
    var errEl = document.getElementById("soar-modal-error");
    var confirmBtn = document.getElementById("btn-soar-confirm");
    var cancelBtn = document.getElementById("btn-soar-cancel");

    if (!modal) return;
    pendingAction = action;
    lastFocusedBeforeModal = triggerEl || document.activeElement;
    if (errEl) errEl.textContent = "";

    if (action.mode === "block") {
      if (titleEl) titleEl.textContent = "Confirm IP Quarantine";
      if (descEl) {
        descEl.textContent =
          "Quarantine " +
          action.ip +
          "? Subsequent requests from this IP to the target portal will immediately receive HTTP 403 Forbidden.";
      }
      if (metaEl) {
        metaEl.textContent = "Reason: " + (action.reason || "Flagged by JECRC SOC Analyst");
      }
      if (confirmBtn) {
        confirmBtn.textContent = "Yes, Block IP";
        confirmBtn.className = "btn btn-danger btn-sm";
      }
    } else {
      if (titleEl) titleEl.textContent = "Confirm Unblock IP";
      if (descEl) {
        descEl.textContent =
          "Remove " + action.ip + " from the active SOAR blocklist and restore portal access?";
      }
      if (metaEl) {
        metaEl.textContent = "Target IP: " + action.ip;
      }
      if (confirmBtn) {
        confirmBtn.textContent = "Yes, Unblock IP";
        confirmBtn.className = "btn btn-lime btn-sm";
      }
    }

    modal.classList.remove("hidden");
    if (cancelBtn) {
      cancelBtn.focus();
    }
  }

  function closeConfirmModal() {
    var modal = document.getElementById("block-confirm-modal");
    if (modal) {
      modal.classList.add("hidden");
    }
    pendingAction = null;
    if (lastFocusedBeforeModal && typeof lastFocusedBeforeModal.focus === "function") {
      lastFocusedBeforeModal.focus();
    }
  }

  function initTriageWorkspace() {
    if (!document.getElementById("triage-report-container")) {
      return;
    }

    window.JecrcRefreshTriage = refreshTriageData;

    var runBtn = document.getElementById("btn-run-triage");
    var loadingBanner = document.getElementById("triage-loading-banner");
    var errorBanner = document.getElementById("triage-error-banner");
    var soarFeedback = document.getElementById("soar-action-feedback");
    var ipSelect = document.getElementById("block-ip-select");
    var ipInput = document.getElementById("block-ip-input");
    var reasonInput = document.getElementById("block-reason-input");
    var blockForm = document.getElementById("soar-block-form");
    var cancelBtn = document.getElementById("btn-soar-cancel");
    var confirmBtn = document.getElementById("btn-soar-confirm");
    var modal = document.getElementById("block-confirm-modal");
    var modalErr = document.getElementById("soar-modal-error");

    if (ipSelect && ipInput) {
      ipSelect.addEventListener("change", function () {
        if (ipSelect.value) {
          ipInput.value = ipSelect.value;
        }
      });
    }

    if (runBtn) {
      runBtn.addEventListener("click", async function () {
        var csrfToken = window.JecrcConsole ? window.JecrcConsole.getCsrfToken() : "";
        var eventType = (document.getElementById("triage-filter-type") || {}).value || "";
        var ip = (document.getElementById("triage-filter-ip") || {}).value || "";
        var limit = Number((document.getElementById("triage-limit") || {}).value || 200);

        runBtn.disabled = true;
        runBtn.dataset.loading = "1";
        runBtn.textContent = "Running AI Triage...";
        if (loadingBanner) loadingBanner.classList.remove("hidden");
        setFeedback(errorBanner, "", "");

        try {
          var res = await fetch("/console-api/triage", {
            method: "POST",
            credentials: "same-origin",
            headers: {
              "Content-Type": "application/json",
              "X-CSRF-Token": csrfToken,
            },
            body: JSON.stringify({ limit: limit, eventType: eventType, ip: ip }),
          });
          if (res.status === 401) {
            window.location.assign("/login");
            return;
          }
          var body = await res.json();
          if (!res.ok || !body.ok) {
            throw new Error((body && (body.error || body.detail)) || "Failed to run AI triage.");
          }
          if (body.triageVm) {
            applyTriageSnapshot(body.triageVm, { updateReport: true });
          } else if (body.triage) {
            renderTriageReport(body.triage);
          }
        } catch (err) {
          setFeedback(errorBanner, err.message || "AI triage request failed.", "error");
        } finally {
          delete runBtn.dataset.loading;
          runBtn.disabled = false;
          runBtn.textContent = "Run AI Incident Triage";
          if (loadingBanner) loadingBanner.classList.add("hidden");
        }
      });
    }

    if (blockForm) {
      blockForm.addEventListener("submit", function (ev) {
        ev.preventDefault();
        setFeedback(soarFeedback, "", "");
        var targetIp = ipInput ? ipInput.value.trim() : "";
        if (!targetIp && ipSelect) {
          targetIp = ipSelect.value.trim();
        }
        var reason = reasonInput ? reasonInput.value.trim() : "";
        if (!targetIp) {
          setFeedback(soarFeedback, "Please select or enter an IP address to block.", "error");
          return;
        }
        openConfirmModal(
          {
            mode: "block",
            ip: targetIp,
            reason: reason || "Flagged by JECRC SOC Analyst",
          },
          document.getElementById("btn-request-block")
        );
      });
    }

    // Delegate click handlers for Approve Block buttons and Blocked-IP Unblock buttons
    document.addEventListener("click", function (ev) {
      var approveBtn = ev.target.closest(".btn-approve-block");
      if (approveBtn) {
        setFeedback(soarFeedback, "", "");
        openConfirmModal(
          {
            mode: "block",
            ip: approveBtn.getAttribute("data-ip") || "",
            reason: approveBtn.getAttribute("data-reason") || "AI triage recommended quarantine",
          },
          approveBtn
        );
        return;
      }

      var unblockBtn = ev.target.closest(".btn-request-unblock");
      if (unblockBtn) {
        setFeedback(soarFeedback, "", "");
        openConfirmModal(
          {
            mode: "unblock",
            ip: unblockBtn.getAttribute("data-ip") || "",
            reason: "",
          },
          unblockBtn
        );
      }
    });

    if (cancelBtn) {
      cancelBtn.addEventListener("click", closeConfirmModal);
    }

    document.addEventListener("keydown", function (ev) {
      if (ev.key === "Escape" && modal && !modal.classList.contains("hidden")) {
        closeConfirmModal();
      }
    });

    if (confirmBtn) {
      confirmBtn.addEventListener("click", async function () {
        if (!pendingAction) return;
        var csrfToken = window.JecrcConsole ? window.JecrcConsole.getCsrfToken() : "";
        confirmBtn.disabled = true;
        if (modalErr) modalErr.textContent = "";

        var endpoint =
          pendingAction.mode === "block" ? "/console-api/blocklist" : "/console-api/unblock";
        var payload =
          pendingAction.mode === "block"
            ? { ip: pendingAction.ip, reason: pendingAction.reason }
            : { ip: pendingAction.ip };

        try {
          var res = await fetch(endpoint, {
            method: "POST",
            credentials: "same-origin",
            headers: {
              "Content-Type": "application/json",
              "X-CSRF-Token": csrfToken,
            },
            body: JSON.stringify(payload),
          });
          if (res.status === 401) {
            window.location.assign("/login");
            return;
          }
          var body = await res.json();
          if (!res.ok || !body.ok) {
            var errMsg = (body && (body.error || body.detail)) || "Action refused by engine.";
            closeConfirmModal();
            setFeedback(soarFeedback, errMsg, "error");
            return;
          }
          closeConfirmModal();
          setFeedback(soarFeedback, body.message || "SOAR blocklist updated.", "success");
          if (body.triageVm) {
            applyTriageSnapshot(body.triageVm, { updateReport: true });
          } else {
            await refreshTriageData();
          }
        } catch (err) {
          if (modalErr) {
            modalErr.textContent = err.message || "Unable to contact console server.";
          }
        } finally {
          confirmBtn.disabled = false;
        }
      });
    }
  }

  document.addEventListener("DOMContentLoaded", initTriageWorkspace);
})();
