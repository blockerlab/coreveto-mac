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

  function openExternalLink(url) {
    try {
      if (typeof chrome !== "undefined" && chrome.tabs && chrome.tabs.create) {
        chrome.tabs.create({ url });
        return;
      }
    } catch (_err) {}
    window.open(url, "_blank");
  }

  /**
   * Quiet "False positive? Request Allow" helper: only for CoreVeto-App-managed desktop installs.
   * Picks the right exception (keyword vs site vs section) from the block attribution and hands it to the
   * macOS app via `coreveto://request-allow`, which queues it behind the cooldown delay.
   */
  function setupFalsePositive(res, effectiveStyle) {
    const toggle = document.getElementById("btn-fp-toggle");
    const panel = document.getElementById("fp-panel");
    const desc = document.getElementById("fp-desc");
    const buttons = document.getElementById("fp-buttons");
    if (!toggle || !panel || !desc || !buttons) return;
    const detail = res && res.detail;
    if (!detail || !res.managed || res.isMobile) return;
    if (effectiveStyle === "blank" || detail.mode === "borderline" || initialMode === "borderline") return;

    let parsed;
    try {
      parsed = new URL(detail.url || "");
    } catch (_err) {
      return;
    }
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return;
    const host = parsed.hostname.toLowerCase().replace(/^www\./, "");
    if (!host) return;

    const attr = detail.attribution || {};
    const reasonText = String(detail.reason || "");
    const isKeywordBlock =
      Boolean(attr.matched) &&
      (/keyword/i.test(String(attr.layer || "")) || /^(Blocked|Flee) keyword/i.test(reasonText));

    buttons.textContent = "";
    const addButton = (label, url) => {
      const b = document.createElement("button");
      b.type = "button";
      b.textContent = label;
      b.addEventListener("click", () => openExternalLink(url));
      buttons.appendChild(b);
    };

    if (isKeywordBlock) {
      desc.textContent = "Blocked by keyword protection. Pick the exception that fits:";
      addButton(
        "Request Ignore Matched Keyword",
        `coreveto://request-allow?kind=keyword&keyword=${encodeURIComponent(String(attr.matched).toLowerCase())}`
      );
    } else {
      desc.textContent = "Think this page was blocked by mistake? Pick the exception that fits:";
    }
    addButton(
      "Request Allow This Site",
      `coreveto://request-allow?kind=site&host=${encodeURIComponent(host)}`
    );
    const segs = parsed.pathname.split("/").filter(Boolean);
    if (segs.length > 0) {
      const depth = ["r", "channel", "c"].includes(segs[0].toLowerCase()) && segs.length >= 2 ? 2 : 1;
      const pattern = `${host}/${segs.slice(0, depth).join("/")}`;
      addButton(
        "Request Allow This Section",
        `coreveto://request-allow?kind=subpath&pattern=${encodeURIComponent(pattern)}`
      );
    }

    toggle.hidden = false;
    toggle.addEventListener("click", () => {
      panel.hidden = !panel.hidden;
    });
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

    function maskMatchedText(raw) {
      const s = String(raw || "").trim();
      if (!s) return "";
      if (s.length <= 2) return "***";
      return `${s[0]}***${s[s.length - 1]}`;
    }

    function sanitizeBlockedReason(rawReason, matched) {
      let text = String(rawReason || "");
      if (matched) {
        const masked = maskMatchedText(matched);
        if (masked) {
          text = text.split(String(matched)).join(masked);
        }
      }
      text = text.replace(/^Smart Shield blocked/i, "Context Text Filter blocked");
      return text;
    }

    function neutralBlockMessage(rawReason, attr) {
      const r = String(rawReason || "");
      const layer = String((attr && attr.layer) || "").toLowerCase();
      if (layer === "adult_media_cdn" || layer === "adult_feed_embed" || layer === "outbound_funnel" || /outbound|adult site embed|adult media cdn|cascade/i.test(r)) {
        return "Blocked because this page embeds, loads, or links to a protected domain.";
      }
      if (/keyword/i.test(layer) || /^(Blocked|Flee) keyword/i.test(r)) {
        return "Blocked by keyword protection.";
      }
      if (/^Smart Shield blocked|^Context Text Filter blocked/i.test(r)) {
        return "Blocked by Context Text Filter.";
      }
      if (/proxy/i.test(r)) {
        return "Blocked because this URL routes through a restricted proxy or bypass.";
      }
      return "This page matches an active CoreVeto protection rule.";
    }

    const attrForMsg = detail && detail.attribution ? detail.attribution : null;
    const safeReason = isBorderline ? reason : neutralBlockMessage(reason, attrForMsg);

    if (isBorderline) {
      document.title = "Pause — CoreVeto";
      titleEl.textContent = "Pause — Borderline Page";
      messageEl.textContent = safeReason;
    } else if (effectiveStyle === "simple") {
      titleEl.textContent = "Blocked";
      messageEl.textContent = safeReason;
    } else if (/^(Smart Shield blocked|Context Text Filter blocked)/i.test(String(reason || ""))) {
      titleEl.textContent = "Context Text Filter";
      messageEl.textContent = safeReason;
    } else {
      titleEl.textContent = "Blocked by CoreVeto";
      messageEl.textContent = safeReason;
    }

    // Keep the visible DOM neutral by default (no raw blocked domains, URLs, or keywords)
    // to stay clean across OSes and prevent double-triggering Android CoreDPC Accessibility scans.
    if (detailEl) {
      detailEl.textContent = "";
      detailEl.style.display = "none";
    }

    const attrEl = document.getElementById("attribution");
    if (attrEl) {
      const attr = detail && detail.attribution ? detail.attribution : null;
      if (attr && effectiveStyle !== "blank" && effectiveStyle !== "simple") {
        const parts = [];
        if (attr.layer) parts.push(`Layer: ${attr.layer}`);
        if (typeof attr.tier === "number") parts.push(`Tier ${attr.tier}`);
        if (parts.length > 0) {
          attrEl.textContent = parts.join(" · ");
          attrEl.hidden = false;
        } else {
          attrEl.hidden = true;
        }
      } else {
        attrEl.hidden = true;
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
      setupFalsePositive(res, res.detail.style || style);
    });
  } else {
    renderBlock(style, legacyReason || "CoreVeto policy rule", legacyURL, false, null, 0);
    sendRuntimeMessage({ type: "cg_get_policy" }, (res) => {
      if (!res || chrome.runtime?.lastError || !res.policy) return;
      applyCommitmentNote(res.policy.commitmentNote);
    });
  }
})();
