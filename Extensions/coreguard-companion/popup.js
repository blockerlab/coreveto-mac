// SPDX-License-Identifier: Apache-2.0
"use strict";

let currentTabId = null;
let allVerdicts = [];

function formatTime(ts) {
  try {
    return new Date(ts).toLocaleTimeString([], {
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
  } catch (_err) {
    return "";
  }
}

function renderVerdicts() {
  const listEl = document.getElementById("verdicts-list");
  const filterThisTab = document.getElementById("filter-this-tab").checked;
  const rows = filterThisTab
    ? allVerdicts.filter((v) => v.tabId === currentTabId)
    : allVerdicts;

  listEl.textContent = "";
  if (rows.length === 0) {
    const empty = document.createElement("div");
    empty.className = "empty";
    empty.textContent = filterThisTab
      ? "No activity for this tab."
      : "No blocked activity recorded yet.";
    listEl.appendChild(empty);
    return;
  }

  for (const row of rows) {
    const card = document.createElement("div");
    card.className = "verdict-item";

    const top = document.createElement("div");
    top.className = "verdict-top";
    const reason = document.createElement("span");
    reason.textContent = row.reason || row.action || "Rule match";
    const time = document.createElement("span");
    time.textContent = formatTime(row.timestamp);
    top.appendChild(reason);
    top.appendChild(time);

    const url = document.createElement("div");
    url.className = "verdict-url";
    url.textContent = `${row.action || "blocked"} · ${row.url || ""}`;

    card.appendChild(top);
    card.appendChild(url);
    listEl.appendChild(card);
  }
}

function refresh() {
  chrome.runtime.sendMessage({ type: "cg_get_popup_state" }, (res) => {
    if (chrome.runtime.lastError || !res) return;
    const meta = res.meta;
    allVerdicts = Array.isArray(res.verdicts) ? res.verdicts : [];

    const dot = document.getElementById("status-dot");
    const badge = document.getElementById("managed-badge");
    const banner = document.getElementById("incognito-banner");

    if (meta && meta.managed) {
      dot.classList.add("ok");
      badge.classList.add("managed");
      badge.textContent = "Managed";
    } else {
      dot.classList.remove("ok");
      badge.classList.remove("managed");
      badge.textContent = "Preview";
    }

    if (meta && meta.requireIncognitoNotice && !meta.incognitoAllowed) {
      banner.classList.remove("hidden");
    } else {
      banner.classList.add("hidden");
    }

    document.getElementById("stat-style").textContent = meta
      ? meta.blockPageStyle
      : "standard";
    document.getElementById("stat-presets").textContent = meta
      ? String(meta.distractionPresetCount || 0)
      : "0";
    document.getElementById("stat-media").textContent = meta
      ? String(meta.activeMediaRuleCount || 0)
      : "0";
    document.getElementById("stat-dnr").textContent = meta
      ? String(meta.dnrRuleCount || 0)
      : "0";

    renderVerdicts();
  });
}

function selectTab(tab) {
  const isStatus = tab === "status";
  document.getElementById("tab-status").classList.toggle("active", isStatus);
  document.getElementById("tab-verdicts").classList.toggle("active", !isStatus);
  document.getElementById("panel-status").classList.toggle("hidden", !isStatus);
  document
    .getElementById("panel-verdicts")
    .classList.toggle("hidden", isStatus);
}

document.getElementById("tab-status").addEventListener("click", () => {
  selectTab("status");
});
document.getElementById("tab-verdicts").addEventListener("click", () => {
  selectTab("verdicts");
});
document
  .getElementById("filter-this-tab")
  .addEventListener("change", renderVerdicts);
document.getElementById("btn-clear").addEventListener("click", () => {
  chrome.runtime.sendMessage({ type: "cg_clear_verdicts" }, () => {
    allVerdicts = [];
    renderVerdicts();
  });
});
document.getElementById("btn-resync").addEventListener("click", () => {
  chrome.runtime.sendMessage({ type: "cg_resync" }, () => {
    refresh();
  });
});

chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
  if (tabs && tabs[0]) {
    currentTabId = tabs[0].id;
  }
  refresh();
});
