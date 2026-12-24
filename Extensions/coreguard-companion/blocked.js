// SPDX-License-Identifier: Apache-2.0
"use strict";

(function () {
  const params = new URLSearchParams(location.search);
  const style = params.get("style") || "standard";
  const reason = params.get("reason") || "CoreVeto policy rule";
  const targetURL = params.get("url") || "";

  // Record DNR-triggered redirects in the local Activity Log without
  // needing the unpacked-only `declarativeNetRequestFeedback` permission.
  // Skip keyword redirects because `background.js` logs those before redirecting.
  if (
    !reason.startsWith("Blocked keyword:") &&
    !reason.startsWith("Flee keyword:") &&
    typeof chrome !== "undefined" &&
    chrome.runtime &&
    chrome.runtime.sendMessage
  ) {
    try {
      chrome.runtime.sendMessage({
        type: "cg_record_verdict",
        action: "redirect",
        reason: reason,
        url: targetURL,
        resourceType: "main_frame",
      });
    } catch (_err) {
      // Ignore if background worker is unavailable.
    }
  }

  if (style === "blank") {
    document.title = "";
    document.body.className = "blank";
    return;
  }

  if (style === "simple") {
    document.body.className = "simple";
    document.getElementById("title").textContent = "Blocked";
    document.getElementById("message").textContent = reason;
    document.getElementById("detail").style.display = "none";
    return;
  }

  document.getElementById("message").textContent = reason;
  const detailEl = document.getElementById("detail");
  if (targetURL) {
    detailEl.textContent = targetURL;
  } else {
    detailEl.style.display = "none";
  }

  const noteEl = document.getElementById("commitment-note");
  if (noteEl && typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.sendMessage) {
    try {
      chrome.runtime.sendMessage({ type: "cg_get_policy" }, (res) => {
        if (chrome.runtime.lastError || !res || !res.policy) return;
        const note = typeof res.policy.commitmentNote === "string" ? res.policy.commitmentNote.trim() : "";
        if (note) {
          noteEl.textContent = note;
          noteEl.hidden = false;
        }
      });
    } catch (_err) {
      // Ignore if background worker is unavailable.
    }
  }
})();
