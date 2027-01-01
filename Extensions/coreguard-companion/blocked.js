// SPDX-License-Identifier: Apache-2.0
"use strict";

(function () {
  const params = new URLSearchParams(location.search);
  const style = params.get("style") || "standard";
  const initialMode = params.get("mode") || "block";
  const blockId = params.get("id") || "";
  const legacyReason = params.get("reason") || "";
  const legacyURL = params.get("url") || "";

  let countdownTimer = null;

  function sendRuntimeMessage(msg, cb) {
    if (typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.sendMessage) {
      try {
        chrome.runtime.sendMessage(msg, cb);
      } catch (_err) {
        if (cb) cb(null);
      }
    } else if (cb) {
      cb(null);
    }
  }

  function closeTab() {
    sendRuntimeMessage({ type: "cg_close_current_tab" }, (res) => {
      if (!res || !res.ok) {
        try { window.close(); } catch (_err) {}
      }
    });
  }

  function goBackOrClose() {
    if (history.length > 1) {
      history.back();
    } else {
      closeTab();
    }
  }

  function applyCommitmentNote(noteText) {
    const noteEl = document.getElementById("commitment-note");
    if (!noteEl) return;
    const note = typeof noteText === "string" ? noteText.trim() : "";
    if (note) {
      noteEl.textContent = note;
      noteEl.hidden = false;
    }
  }

  function setupButtons(isBorderline, detail, serverOffsetMs) {
    const actionsEl = document.getElementById("actions");
    const btnPivot = document.getElementById("btn-pivot");
    const btnBack = document.getElementById("btn-back");
    const btnClose = document.getElementById("btn-close");
    const btnContinue = document.getElementById("btn-continue");
    const countdownEl = document.getElementById("countdown-note");
    if (!actionsEl || !btnBack || !btnClose || !btnContinue || !countdownEl) return;

    actionsEl.hidden = false;
    btnBack.textContent = isBorderline ? "Leave Page Safely" : "Go Back";
    btnBack.onclick = goBackOrClose;
    btnClose.onclick = closeTab;

    if (btnPivot) {
      sendRuntimeMessage({ type: "cg_find_safe_pivot_tab" }, (res) => {
        if (!res || chrome.runtime?.lastError || !res.ok || typeof res.tabId !== "number") {
          btnPivot.hidden = true;
          return;
        }
        const label = res.title || res.host || "previous tab";
        btnPivot.textContent = `Return to ${label.length > 28 ? label.slice(0, 27) + "…" : label}`;
        btnPivot.hidden = false;
        btnBack.classList.remove("primary");
        btnPivot.onclick = () => {
          sendRuntimeMessage({ type: "cg_pivot_to_tab", tabId: res.tabId }, () => {});
        };
      });
    }

    if (countdownTimer) {
      clearInterval(countdownTimer);
      countdownTimer = null;
    }

    if (!isBorderline || !detail || !detail.url) {
      btnContinue.hidden = true;
      countdownEl.hidden = true;
      return;
    }

    const totalSec = typeof detail.countdownSec === "number" ? detail.countdownSec : 15;
    const targetMs = (detail.createdAt || detail.ts || Date.now()) + totalSec * 1000;

    btnContinue.hidden = false;
    btnContinue.onclick = () => {
      btnContinue.disabled = true;
      btnContinue.textContent = "Opening…";
      sendRuntimeMessage({ type: "cg_complete_borderline_bump", id: blockId }, (res) => {
        if (chrome.runtime.lastError || !res || !res.ok) {
          btnContinue.disabled = false;
          btnContinue.textContent = (res && res.error) ? res.error : "Wait finished — retry";
        }
      });
    };

    const tick = () => {
      const approxNow = Date.now() + serverOffsetMs;
      const remainingSec = Math.max(0, Math.ceil((targetMs - approxNow) / 1000));
      if (remainingSec > 0) {
        btnContinue.disabled = true;
        btnContinue.textContent = `Continue Anyway (${remainingSec}s)`;
        countdownEl.hidden = false;
        countdownEl.textContent = `Taking a ${totalSec}-second breath reduces impulse clicks. Visual Shield will stay active if you continue.`;
      } else {
        btnContinue.disabled = false;
        btnContinue.textContent = "Continue Anyway";
        countdownEl.hidden = false;
        countdownEl.textContent = "Pause complete. Leave safely if this wasn't intentional.";
        if (countdownTimer) {
          clearInterval(countdownTimer);
          countdownTimer = null;
        }
      }
    };
    tick();
    countdownTimer = setInterval(tick, 250);
  }

  function renderBlock(effectiveStyle, reason, targetURL, fromOpaqueId, detail, serverOffsetMs) {
    const isBorderline = (detail && detail.mode === "borderline") || initialMode === "borderline";

    if (
      !fromOpaqueId &&
      !isBorderline &&
      !reason.startsWith("Blocked keyword") &&
      !reason.startsWith("Flee keyword")
    ) {
      sendRuntimeMessage({
        type: "cg_record_verdict",
        action: "redirect",
        reason: reason,
        url: targetURL,
        resourceType: "main_frame"
      });
    }

    if (!isBorderline && effectiveStyle === "blank") {
      document.title = "";
      document.body.className = "blank";
      return;
    }

    document.body.className = (!isBorderline && effectiveStyle === "simple") ? "simple" : "";
    const titleEl = document.getElementById("title");
    const messageEl = document.getElementById("message");
    const detailEl = document.getElementById("detail");

    if (isBorderline) {
      document.title = "Pause — CoreVeto";
      titleEl.textContent = "Pause — Borderline Page";
      messageEl.textContent = reason;
    } else if (effectiveStyle === "simple") {
      titleEl.textContent = "Blocked";
      messageEl.textContent = reason;
    } else if (String(reason || "").startsWith("Smart Shield blocked")) {
      titleEl.textContent = "Smart Shield";
      messageEl.textContent = reason;
    } else {
      titleEl.textContent = "Blocked by CoreVeto";
      messageEl.textContent = reason;
    }

    if (detailEl) {
      if (targetURL && (isBorderline || effectiveStyle !== "simple")) {
        detailEl.textContent = targetURL;
        detailEl.style.display = "";
      } else {
        detailEl.style.display = "none";
      }
    }

    setupButtons(isBorderline, detail, serverOffsetMs || 0);
  }

  if (blockId) {
    renderBlock(
      style,
      initialMode === "borderline" ? "Checking page pause timer…" : "Blocked by CoreVeto policy",
      "",
      true,
      null,
      0
    );
    sendRuntimeMessage({ type: "cg_get_block_detail", id: blockId }, (res) => {
      if (!res || chrome.runtime?.lastError) return;
      if (res.commitmentNote) applyCommitmentNote(res.commitmentNote);
      if (!res.detail) return;
      const offset = typeof res.nowMs === "number" ? res.nowMs - Date.now() : 0;
      renderBlock(
        res.detail.style || style,
        res.detail.reason || "Blocked by CoreVeto policy",
        res.detail.url || "",
        true,
        res.detail,
        offset
      );
    });
  } else {
    renderBlock(style, legacyReason || "CoreVeto policy rule", legacyURL, false, null, 0);
    sendRuntimeMessage({ type: "cg_get_policy" }, (res) => {
      if (!res || chrome.runtime?.lastError || !res.policy) return;
      applyCommitmentNote(res.policy.commitmentNote);
    });
  }
})();
