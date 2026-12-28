// SPDX-License-Identifier: Apache-2.0
"use strict";

let currentTabId = null;
let currentTabURL = "";
let currentHost = "";
let allVerdicts = [];
let latestState = null;

function extractHost(rawURL) {
  try {
    const parsed = new URL(rawURL);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return "";
    let h = parsed.hostname.toLowerCase();
    if (h.startsWith("www.") && h.slice(4).includes(".")) {
      h = h.slice(4);
    }
    return h;
  } catch (_err) {
    return "";
  }
}

function hostMatches(pattern, host) {
  const clean = String(pattern || "")
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, "")
    .replace(/^www\./, "")
    .split("/")[0]
    .split(":")[0];
  if (!clean || !host) return false;
  if (clean === "*") return true;
  return host === clean || host.endsWith(`.${clean}`);
}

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

function actionDisplayName(action) {
  switch (action) {
    case "blockImagesOnly":
      return "Block Images";
    case "blockVideoAndAudio":
      return "Block Video/Audio";
    case "blockMedia":
      return "Block All Media";
    case "allowMedia":
      return "Allow Media";
    case "blotSelectors":
      return "Hide Element";
    default:
      return action;
  }
}

function buildDeepLinkURL(kind, host, extra) {
  const params = new URLSearchParams();
  params.set("kind", kind);
  params.set("host", host);
  if (kind === "cosmetic" && extra && extra.selector) {
    params.set("selector", extra.selector);
  } else if (kind === "media" && extra && extra.action) {
    params.set("action", extra.action);
  }
  return `coreveto://add-rule?${params.toString()}`;
}

function openDeepLink(url) {
  if (chrome.tabs && chrome.tabs.create) {
    chrome.tabs.create({ url });
  } else {
    window.open(url, "_blank");
  }
}

function copyText(text, btn) {
  const flash = () => {
    const orig = btn.textContent;
    btn.textContent = "✓";
    setTimeout(() => {
      btn.textContent = orig;
    }, 1000);
  };
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(text).then(flash).catch(() => {});
  }
}

function renderSiteTab() {
  const hostEl = document.getElementById("site-host");
  const pillEl = document.getElementById("site-pill");
  const unavailEl = document.getElementById("site-unavailable");
  const controlsEl = document.getElementById("site-controls");

  if (!currentHost) {
    hostEl.textContent = "No active website";
    pillEl.textContent = "Inactive";
    pillEl.className = "site-pill";
    unavailEl.classList.remove("hidden");
    controlsEl.classList.add("hidden");
    return;
  }

  hostEl.textContent = currentHost;
  unavailEl.classList.add("hidden");
  controlsEl.classList.remove("hidden");

  const managed = (latestState && latestState.managedPolicy) || { mediaRules: [] };
  const local = (latestState && latestState.localRules) || { blockedHosts: [], mediaRules: [] };

  const managedMatching = (managed.mediaRules || []).filter((r) =>
    hostMatches(r.hostPattern, currentHost)
  );
  const localMediaMatching = (local.mediaRules || []).filter((r) =>
    hostMatches(r.hostPattern, currentHost)
  );
  const localBlocked = (local.blockedHosts || []).includes(currentHost);

  const hasManaged = managedMatching.length > 0;
  const hasLocal = localBlocked || localMediaMatching.length > 0;
  if (hasManaged) {
    pillEl.textContent = "Managed";
    pillEl.className = "site-pill managed";
  } else if (hasLocal) {
    pillEl.textContent = "Local Rules";
    pillEl.className = "site-pill local";
  } else {
    pillEl.textContent = "Clean";
    pillEl.className = "site-pill";
  }

  // Update 2x2 quick action buttons
  const mediaButtons = [
    { id: "btn-block-images", action: "blockImagesOnly" },
    { id: "btn-block-video", action: "blockVideoAndAudio" },
    { id: "btn-block-media", action: "blockMedia" },
  ];
  for (const item of mediaButtons) {
    const btn = document.getElementById(item.id);
    const isManagedActive = managedMatching.some((r) => r.action === item.action);
    const isLocalActive = localMediaMatching.some((r) => r.action === item.action);
    btn.classList.toggle("active", isLocalActive && !isManagedActive);
    btn.classList.toggle("active-managed", isManagedActive);
    btn.disabled = isManagedActive;
    btn.title = isManagedActive ? "Locked by CoreVeto App" : "";
  }

  const blockSiteBtn = document.getElementById("btn-block-site");
  blockSiteBtn.classList.toggle("active", localBlocked);
  blockSiteBtn.textContent = localBlocked ? "Site Blocked (Local)" : "Block This Site";

  // Render active rules list
  const listEl = document.getElementById("site-rules-list");
  listEl.textContent = "";

  const entries = [];
  if (localBlocked) {
    entries.push({
      source: "local",
      kind: "block-site",
      label: "Site Blocked",
      sub: currentHost,
      copyText: currentHost,
      deepLink: buildDeepLinkURL("block-site", currentHost),
      removePayload: { kind: "block-site", host: currentHost },
    });
  }

  for (const rule of managedMatching) {
    if (rule.action === "blotSelectors") {
      for (const sel of rule.cssSelectors || []) {
        entries.push({
          source: "managed",
          label: "Hidden Element",
          sub: `${rule.hostPattern}##${sel}`,
          copyText: `${rule.hostPattern}##${sel}`,
        });
      }
    } else {
      entries.push({
        source: "managed",
        label: actionDisplayName(rule.action),
        sub: rule.hostPattern,
        copyText: rule.hostPattern,
      });
    }
  }

  for (const rule of localMediaMatching) {
    if (rule.action === "blotSelectors") {
      for (const sel of rule.cssSelectors || []) {
        entries.push({
          source: "local",
          kind: "cosmetic",
          label: "Hidden Element",
          sub: `${rule.hostPattern}##${sel}`,
          copyText: `${rule.hostPattern}##${sel}`,
          deepLink: buildDeepLinkURL("cosmetic", rule.hostPattern, { selector: sel }),
          removePayload: { kind: "cosmetic", host: rule.hostPattern, selector: sel },
        });
      }
    } else {
      entries.push({
        source: "local",
        kind: "media",
        label: actionDisplayName(rule.action),
        sub: rule.hostPattern,
        copyText: `${rule.hostPattern} [${rule.action}]`,
        deepLink: buildDeepLinkURL("media", rule.hostPattern, { action: rule.action }),
        removePayload: { kind: "media", host: rule.hostPattern, action: rule.action },
      });
    }
  }

  if (entries.length === 0) {
    const empty = document.createElement("div");
    empty.className = "empty small";
    empty.textContent = "No site-specific rules yet.";
    listEl.appendChild(empty);
    return;
  }

  for (const entry of entries) {
    const row = document.createElement("div");
    row.className = "rule-row";

    const main = document.createElement("div");
    main.className = "rule-main";
    const lbl = document.createElement("div");
    lbl.className = "rule-label";
    lbl.textContent = entry.label;
    const sub = document.createElement("div");
    sub.className = "rule-sub";
    sub.textContent = entry.sub;
    sub.title = entry.sub;
    main.appendChild(lbl);
    main.appendChild(sub);
    row.appendChild(main);

    const actions = document.createElement("div");
    actions.className = "rule-actions";

    const copyBtn = document.createElement("button");
    copyBtn.className = "mini-btn";
    copyBtn.textContent = "Copy";
    copyBtn.title = "Copy rule";
    copyBtn.addEventListener("click", () => copyText(entry.copyText, copyBtn));
    actions.appendChild(copyBtn);

    if (entry.source === "managed") {
      const lockTag = document.createElement("span");
      lockTag.className = "lock-tag";
      lockTag.textContent = "Locked";
      lockTag.title = "Enforced by CoreVeto App";
      actions.appendChild(lockTag);
    } else {
      const lockBtn = document.createElement("button");
      lockBtn.className = "mini-btn lock";
      lockBtn.textContent = "Lock";
      lockBtn.title = "Lock permanently in CoreVeto App";
      lockBtn.addEventListener("click", () => openDeepLink(entry.deepLink));
      actions.appendChild(lockBtn);

      const delBtn = document.createElement("button");
      delBtn.className = "mini-btn del";
      delBtn.textContent = "×";
      delBtn.title = "Remove local rule";
      delBtn.addEventListener("click", () => {
        chrome.runtime.sendMessage(
          { type: "cg_remove_local_rule", rule: entry.removePayload },
          (res) => {
            if (res && res.state) {
              applyPopupState(res.state);
            } else {
              refresh();
            }
          }
        );
      });
      actions.appendChild(delBtn);
    }

    row.appendChild(actions);
    listEl.appendChild(row);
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

function applyPopupState(res) {
  latestState = res;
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

  renderSiteTab();
  renderVerdicts();
}

function refresh() {
  chrome.runtime.sendMessage({ type: "cg_get_popup_state" }, (res) => {
    if (chrome.runtime.lastError || !res) return;
    applyPopupState(res);
  });
}

function selectTab(tab) {
  const map = {
    site: ["tab-site", "panel-site"],
    status: ["tab-status", "panel-status"],
    verdicts: ["tab-verdicts", "panel-verdicts"],
  };
  for (const [key, [tabId, panelId]] of Object.entries(map)) {
    const active = key === tab;
    const tEl = document.getElementById(tabId);
    tEl.classList.toggle("active", active);
    tEl.setAttribute("aria-selected", active ? "true" : "false");
    document.getElementById(panelId).classList.toggle("hidden", !active);
  }
}

function toggleLocalMediaAction(action) {
  if (!currentHost || !latestState) return;
  const local = latestState.localRules || { mediaRules: [] };
  const exists = (local.mediaRules || []).some(
    (r) => r.hostPattern === currentHost && r.action === action
  );
  const type = exists ? "cg_remove_local_rule" : "cg_add_local_rule";
  chrome.runtime.sendMessage(
    { type, rule: { kind: "media", host: currentHost, action } },
    (res) => {
      if (res && res.state) applyPopupState(res.state);
      else refresh();
    }
  );
}

document.getElementById("tab-site").addEventListener("click", () => selectTab("site"));
document.getElementById("tab-status").addEventListener("click", () => selectTab("status"));
document.getElementById("tab-verdicts").addEventListener("click", () => selectTab("verdicts"));

document.getElementById("btn-pick-element").addEventListener("click", () => {
  if (!currentTabId) return;
  chrome.tabs.sendMessage(currentTabId, { type: "cg_start_picker" }, () => {
    void chrome.runtime.lastError;
    window.close();
  });
});

document.getElementById("btn-block-images").addEventListener("click", () => toggleLocalMediaAction("blockImagesOnly"));
document.getElementById("btn-block-video").addEventListener("click", () => toggleLocalMediaAction("blockVideoAndAudio"));
document.getElementById("btn-block-media").addEventListener("click", () => toggleLocalMediaAction("blockMedia"));

document.getElementById("btn-block-site").addEventListener("click", () => {
  if (!currentHost || !latestState) return;
  const local = latestState.localRules || { blockedHosts: [] };
  const exists = (local.blockedHosts || []).includes(currentHost);
  const type = exists ? "cg_remove_local_rule" : "cg_add_local_rule";
  chrome.runtime.sendMessage(
    { type, rule: { kind: "block-site", host: currentHost } },
    (res) => {
      if (res && res.state) applyPopupState(res.state);
      else refresh();
    }
  );
});

document.getElementById("filter-this-tab").addEventListener("change", renderVerdicts);
document.getElementById("btn-clear").addEventListener("click", () => {
  chrome.runtime.sendMessage({ type: "cg_clear_verdicts" }, () => {
    allVerdicts = [];
    renderVerdicts();
  });
});
document.getElementById("btn-resync").addEventListener("click", () => {
  chrome.runtime.sendMessage({ type: "cg_resync" }, () => refresh());
});

chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
  if (tabs && tabs[0]) {
    currentTabId = tabs[0].id;
    currentTabURL = tabs[0].url || "";
    currentHost = extractHost(currentTabURL);
  }
  refresh();
});
