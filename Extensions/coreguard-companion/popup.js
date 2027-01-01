// SPDX-License-Identifier: Apache-2.0
"use strict";

let currentTabId = null;
let currentHost = "";
let currentUrl = "";
let currentSubpathPattern = "";
let blockConfirmOpen = false;
let abMode = "block"; // "block" | "allow"
let allVerdicts = [];
let latestState = null;

function extractSubpathPattern(rawURL) {
  try {
    const parsed = new URL(rawURL);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return "";
    const host = extractHost(rawURL);
    if (!host) return "";
    const segs = (parsed.pathname || "/").split("/").filter(Boolean);
    if (segs.length === 0) return "";
    // For /r/sub/... use 2 segments; otherwise 1 segment keeps section blocks clean
    const depth = (segs[0].toLowerCase() === "r" || segs[0].toLowerCase() === "channel" || segs[0].toLowerCase() === "c") && segs.length >= 2 ? 2 : 1;
    const prefix = segs.slice(0, depth).join("/");
    return `${host}/${prefix}/*`;
  } catch {
    return "";
  }
}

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

function buildRequestAllowURL(kind, host) {
  const params = new URLSearchParams();
  params.set("kind", kind);
  params.set("host", host);
  return `coreveto://request-allow?${params.toString()}`;
}

function maskKeyword(kw) {
  const chars = Array.from(String(kw || ""));
  if (chars.length <= 2) return "•".repeat(chars.length);
  return chars[0] + "•".repeat(chars.length - 2) + chars[chars.length - 1];
}

function isManagedDesktop() {
  return Boolean(latestState?.meta?.managed && !latestState?.platform?.isMobile);
}

function isManagedBlockedHost() {
  const managed = latestState?.managedPolicy || {};
  return (managed.blockedDomains || []).some((d) => hostMatches(d, currentHost));
}

function setAbStatus(text) {
  const el = document.getElementById("ab-status");
  if (!el) return;
  el.textContent = text || "";
  el.classList.toggle("hidden", !text);
}

/** Re-labels the shared scope rows + action buttons for Block vs Allow mode. */
function applyAbModeUI() {
  const allow = abMode === "allow";
  const managedDesktop = isManagedDesktop();
  const byId = (id) => document.getElementById(id);
  byId("ab-mode-block")?.classList.toggle("active", !allow);
  byId("ab-mode-allow")?.classList.toggle("active", allow);
  byId("ab-title").textContent = allow
    ? (managedDesktop ? "What should be allowed? (opens CoreVeto App)" : "Allow a false-positive keyword")
    : "Choose what to block";
  byId("scope-name-subpath").textContent = allow ? "Allow this section" : "This section only";
  byId("scope-name-site").textContent = allow ? "Allow this whole site" : "Whole domain";
  byId("scope-name-media").textContent = allow ? "Allow images & video here" : "Media only on this site";
  byId("scope-name-keyword").textContent = allow ? "Allow (ignore) keyword" : "Block keyword";
  byId("scope-media-action")?.classList.toggle("hidden", allow);
  byId("scope-cascade-wrap")?.classList.toggle("hidden", allow);

  // Standalone/mobile has no site exceptions — only keyword allow (and removing rules below).
  const siteAllowAvailable = !allow || managedDesktop;
  byId("scope-row-site")?.classList.toggle("hidden", !siteAllowAvailable);
  byId("scope-row-media")?.classList.toggle("hidden", !siteAllowAvailable);
  const subRow = byId("scope-row-subpath");
  if (subRow) subRow.classList.toggle("hidden", !currentSubpathPattern || !siteAllowAvailable);

  byId("btn-confirm-test")?.classList.toggle("hidden", allow);
  byId("btn-confirm-lock")?.classList.toggle("hidden", allow);
  const allowBtn = byId("btn-confirm-allow");
  if (allowBtn) {
    allowBtn.classList.toggle("hidden", !allow);
    allowBtn.textContent = managedDesktop ? "Request Allow" : "Allow Keyword";
  }

  // Keep a visible, valid radio selected after a mode/availability change.
  const checked = document.querySelector('input[name="block-scope"]:checked');
  const checkedRow = checked ? checked.closest("label") : null;
  if (!checked || (checkedRow && checkedRow.classList.contains("hidden"))) {
    const fallback = document.querySelector(
      allow && !siteAllowAvailable
        ? 'input[name="block-scope"][value="keyword"]'
        : 'input[name="block-scope"][value="block-site"]'
    );
    if (fallback) fallback.checked = true;
  }
  setAbStatus("");
}

function formatExpiryBadge(expiresAtEpochMs) {
  if (typeof expiresAtEpochMs !== "number" || !Number.isFinite(expiresAtEpochMs)) return "";
  const mins = Math.max(1, Math.ceil((expiresAtEpochMs - Date.now()) / 60_000));
  if (mins >= 60) {
    const h = Math.floor(mins / 60);
    const m = mins % 60;
    return m > 0 ? `${h}h ${m}m left` : `${h}h left`;
  }
  return `${mins}m left`;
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

  const managed = (latestState && latestState.managedPolicy) || { mediaRules: [], blockedDomains: [] };
  const local = (latestState && latestState.localRules) || { blockedHosts: [], mediaRules: [], testRules: [] };

  const managedMatching = (managed.mediaRules || []).filter((r) =>
    hostMatches(r.hostPattern, currentHost)
  );
  const managedBlockedSite = (managed.blockedDomains || []).some((d) =>
    hostMatches(d, currentHost)
  );
  const localMediaMatching = (local.mediaRules || []).filter((r) =>
    hostMatches(r.hostPattern, currentHost)
  );
  const localBlocked = (local.blockedHosts || []).includes(currentHost);
  const testRulesMatching = (local.testRules || []).filter(
    (t) => t && t.expiresAtEpochMs > Date.now() && hostMatches(t.host, currentHost)
  );

  const hasManaged = managedBlockedSite || managedMatching.length > 0;
  const hasLocal = localBlocked || localMediaMatching.length > 0 || testRulesMatching.length > 0;
  if (managedBlockedSite) {
    pillEl.textContent = "Managed (Blocked)";
    pillEl.className = "site-pill managed";
  } else if (hasManaged) {
    pillEl.textContent = "Managed";
    pillEl.className = "site-pill managed";
  } else if (hasLocal) {
    pillEl.textContent = testRulesMatching.length > 0 && !localBlocked && localMediaMatching.length === 0 ? "Testing" : "Local Rules";
    pillEl.className = "site-pill local";
  } else {
    pillEl.textContent = "Clean";
    pillEl.className = "site-pill";
  }

  const blockSiteBtn = document.getElementById("btn-block-site");
  blockSiteBtn.classList.toggle("active", blockConfirmOpen || (localBlocked && !managedBlockedSite));
  blockSiteBtn.classList.toggle("active-managed", managedBlockedSite);
  blockSiteBtn.disabled = false;
  blockSiteBtn.textContent = blockConfirmOpen ? "Close" : "Allow / Block…";
  blockSiteBtn.title = managedBlockedSite
    ? "Blocked by CoreVeto App — request an exception or add more rules"
    : "Block or allow this site, section, media or keyword";

  const confirmPanel = document.getElementById("block-confirm-panel");
  if (confirmPanel) {
    confirmPanel.classList.toggle("hidden", !blockConfirmOpen);
    const domainPrev = document.getElementById("scope-domain-preview");
    if (domainPrev) domainPrev.textContent = currentHost;
    const subRow = document.getElementById("scope-row-subpath");
    const subPrev = document.getElementById("scope-subpath-preview");
    if (subRow && subPrev) {
      subRow.classList.toggle("hidden", !currentSubpathPattern);
      subPrev.textContent = currentSubpathPattern;
    }
    const noteEl = document.getElementById("block-cooldown-note");
    const delaySec = Number(latestState?.effectiveDelaySec || 0);
    if (noteEl) {
      if (!latestState?.meta?.managed && delaySec > 0) {
        noteEl.textContent = `"Block Now" locks behind your ${formatCountdownSec(delaySec)} cooldown. Use "Test 10 min" to preview with instant Undo.`;
        noteEl.classList.remove("hidden");
      } else {
        noteEl.classList.add("hidden");
      }
    }
    applyAbModeUI();
  }

  renderTelegramSafeCard();

  // Render active rules list
  const listEl = document.getElementById("site-rules-list");
  listEl.textContent = "";

  const entries = [];
  for (const t of testRulesMatching) {
    const label = t.kind === "media"
      ? `Testing ${actionDisplayName(t.mediaAction)}`
      : (t.kind === "subpath"
        ? "Testing Section Block"
        : (t.kind === "keyword" ? "Testing Keyword Block" : "Testing Site Block"));
    entries.push({
      source: "test",
      testId: t.id,
      label: `${label} · ${formatExpiryBadge(t.expiresAtEpochMs)}`,
      sub: t.kind === "keyword" ? maskKeyword(t.keyword) : (t.pattern || t.host),
      copyText: t.kind === "keyword" ? maskKeyword(t.keyword) : (t.pattern || t.host),
    });
  }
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
      const expiryBadge = formatExpiryBadge(rule.expiresAtEpochMs);
      entries.push({
        source: "local",
        kind: "media",
        label: expiryBadge
          ? `${actionDisplayName(rule.action)} · ${expiryBadge}`
          : actionDisplayName(rule.action),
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
    row.className = entry.source === "test" ? "rule-row test-rule" : "rule-row";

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

    if (entry.source === "test") {
      const undoBtn = document.createElement("button");
      undoBtn.className = "mini-btn del";
      undoBtn.textContent = "Undo";
      undoBtn.title = "Cancel test immediately (no cooldown)";
      undoBtn.addEventListener("click", () => {
        chrome.runtime.sendMessage({ type: "cg_cancel_test_rule", id: entry.testId }, (res) => {
          if (res && res.state) applyPopupState(res.state);
          else refresh();
        });
      });
      actions.appendChild(undoBtn);

      const lockBtn = document.createElement("button");
      lockBtn.className = "mini-btn lock";
      lockBtn.textContent = "Keep & Lock";
      lockBtn.title = "Commit permanently";
      lockBtn.addEventListener("click", () => {
        chrome.runtime.sendMessage({ type: "cg_promote_test_rule", id: entry.testId }, (res) => {
          if (res && res.state) applyPopupState(res.state);
          else refresh();
        });
      });
      actions.appendChild(lockBtn);

      row.appendChild(actions);
      listEl.appendChild(row);
      continue;
    }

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
      if (!latestState?.platform?.isMobile) {
        const lockBtn = document.createElement("button");
        lockBtn.className = "mini-btn lock";
        lockBtn.textContent = "Sync to App";
        lockBtn.title = "Lock permanently in CoreVeto App";
        lockBtn.addEventListener("click", () => openDeepLink(entry.deepLink));
        actions.appendChild(lockBtn);
      }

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
    const metaParts = [row.action || "blocked"];
    if (row.layer) metaParts.push(row.layer);
    if (typeof row.mlProbability === "number" && Number.isFinite(row.mlProbability)) {
      metaParts.push(`CVML ${row.mlProbability.toFixed(2)}`);
    }
    metaParts.push(row.url || "");
    url.textContent = metaParts.join(" · ");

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
  const homeText = document.getElementById("home-bar-text");
  const homeApp = document.getElementById("btn-home-app");
  const homeResync = document.getElementById("btn-home-resync");
  const isMobile = Boolean(res.platform?.isMobile);

  if (meta && meta.managed) {
    dot.classList.add("ok");
    badge.classList.add("managed");
    badge.textContent = isMobile ? "Synced (CoreDPC)" : "Synced";
    if (homeText) {
      homeText.textContent = isMobile
        ? "Protected · CoreDPC"
        : "Protected · CoreVeto App";
    }
    if (homeApp) {
      homeApp.classList.toggle("hidden", isMobile);
    }
    if (homeResync) {
      homeResync.classList.remove("hidden");
    }
  } else {
    dot.classList.add("ok");
    badge.classList.remove("managed");
    badge.textContent = isMobile ? "Android" : "Standalone";
    if (homeText) {
      const delaySec = Number(res.effectiveDelaySec || 0);
      homeText.textContent = delaySec > 0
        ? `Standalone · ${formatCountdownSec(delaySec)} cooldown`
        : "Standalone · Local rules";
    }
    if (homeApp) {
      homeApp.classList.add("hidden");
    }
    if (homeResync) {
      homeResync.classList.toggle("hidden", isMobile);
    }
  }

  if (meta && meta.requireIncognitoNotice && !meta.incognitoAllowed) {
    banner.classList.remove("hidden");
  } else {
    banner.classList.add("hidden");
  }

  renderSiteTab();
  renderPendingCooldown(res.pendingChanges || []);
  renderGuardControls(res);
  renderVerdicts();
}

const STANDALONE_PRESET_LABELS = [
  ["youtubeHomeFeed", "YouTube Home Feed"],
  ["youtubeShorts", "YouTube Shorts"],
  ["youtubeSidebarAndEndScreens", "YouTube Sidebar"],
  ["youtubeComments", "YouTube Comments"],
  ["xTwitterHomeFeed", "X Feed (Keep Search & DMs)"],
  ["redditHomeFeed", "Reddit Feed (Keep Search & DMs)"],
  ["instagramReelsAndExplore", "Instagram Reels (Keep DMs)"],
  ["facebookFeedAndReels", "Facebook Feed (Keep Search/DMs)"],
  ["linkedInFeed", "LinkedIn Feed (Keep Search/DMs)"]
];

function formatCountdownSec(sec) {
  const s = Math.max(0, Math.ceil(sec));
  if (s >= 3600) {
    const h = Math.floor(s / 3600);
    const m = Math.floor((s % 3600) / 60);
    return m > 0 ? `${h}h ${m}m` : `${h}h`;
  }
  if (s >= 60) {
    const m = Math.floor(s / 60);
    const r = s % 60;
    return r > 0 ? `${m}m ${r}s` : `${m}m`;
  }
  return `${s}s`;
}

function describePendingChange(c) {
  if (c.operation === "remove_local_block" && c.payload?.localRule) {
    const lr = c.payload.localRule;
    return `Remove ${lr.kind}: ${lr.host || ""}`;
  }
  if (c.operation === "set_safe_search") return `SafeSearch → ${c.payload?.enabled ? "On" : "Off"}`;
  if (c.operation === "set_youtube_restricted") return `YouTube Restricted → ${c.payload?.mode || "off"}`;
  if (c.operation === "set_default_delay") return `Cooldown delay → ${formatCountdownSec(c.payload?.delaySec || 0)}`;
  if (c.operation === "set_preset") return `${c.payload?.enabled ? "Enable" : "Disable"} ${c.payload?.presetId}`;
  if (c.operation === "set_visual_shield") {
    if (c.payload?.enabled === false) return "Image & Video Blur → Off";
    if (c.payload?.mode) return `Image & Video Blur mode → ${c.payload.mode}`;
    return "Update Image & Video Blur";
  }
  if (c.operation === "set_mixed_site_nsfw") return "Loosen Social Site NSFW Filter";
  if (c.operation === "add_brain_strict_topics") return `Add ${(c.payload?.topics || []).length} blocked topic(s)`;
  if (c.operation === "remove_brain_strict_topics") return `Remove ${(c.payload?.topics || []).length} blocked topic(s)`;
  if (c.operation === "add_brain_context_notes") return `Add ${(c.payload?.notes || []).length} safe context exception(s)`;
  if (c.operation === "remove_brain_context_notes") return `Remove ${(c.payload?.notes || []).length} safe context exception(s)`;
  if (c.operation === "set_telegram_guard") return "Loosen Telegram Web Protection";
  if (c.operation === "set_telegram_allowlist") return c.payload?.enabled ? "Update Telegram Safe Chats" : "Unlock Telegram Safe Chats";
  if (c.operation === "add_telegram_allowed_chats") return `Allow ${(c.payload?.chats || []).length} new Telegram chat(s)`;
  if (c.operation === "remove_telegram_allowed_chats") return `Remove ${(c.payload?.peerIds || []).length} Telegram chat(s)`;
  return c.operation;
}

let cooldownTickTimer = null;

function formatPendingMetaText(c, now) {
  if (c.status === "cooling_down") {
    return `Cooling down: ${formatCountdownSec((c.readyAt - now) / 1000)} left`;
  }
  return "Ready to confirm — confirm or abort whenever ready";
}

function updatePendingCooldownTimersOnly(pending) {
  const listEl = document.getElementById("pending-cooldown-list");
  if (!listEl) return;
  const now = Date.now();
  let needsFullRebuild = false;
  for (const c of pending) {
    const meta = listEl.querySelector(`[data-change-id="${c.changeId}"] .cooldown-meta`);
    if (!meta) {
      needsFullRebuild = true;
      break;
    }
    meta.textContent = formatPendingMetaText(c, now);
    const parent = meta.closest(".cooldown-item");
    if (parent && parent.classList.contains("ready") !== (c.status === "ready_to_confirm")) {
      needsFullRebuild = true;
      break;
    }
  }
  if (needsFullRebuild) renderPendingCooldown(pending);
}

function renderPendingCooldown(pending) {
  const box = document.getElementById("pending-cooldown-box");
  const countEl = document.getElementById("pending-cooldown-count");
  const listEl = document.getElementById("pending-cooldown-list");
  if (!box || !countEl || !listEl) return;

  if (!pending || pending.length === 0) {
    box.classList.add("hidden");
    listEl.textContent = "";
    if (cooldownTickTimer) {
      clearInterval(cooldownTickTimer);
      cooldownTickTimer = null;
    }
    return;
  }

  box.classList.remove("hidden");
  countEl.textContent = String(pending.length);
  listEl.textContent = "";
  const now = Date.now();

  for (const c of pending) {
    const item = document.createElement("div");
    item.className = `cooldown-item${c.status === "ready_to_confirm" ? " ready" : ""}`;
    item.dataset.changeId = c.changeId;

    const lbl = document.createElement("div");
    lbl.style.fontWeight = "600";
    lbl.textContent = describePendingChange(c);
    item.appendChild(lbl);

    const meta = document.createElement("div");
    meta.className = "cooldown-meta";
    meta.textContent = formatPendingMetaText(c, now);
    item.appendChild(meta);

    const actions = document.createElement("div");
    actions.className = "cooldown-actions";
    if (c.status === "ready_to_confirm") {
      const okBtn = document.createElement("button");
      okBtn.className = "mini-btn lock";
      okBtn.textContent = "Confirm Now";
      okBtn.addEventListener("click", () => {
        chrome.runtime.sendMessage({ type: "cg_confirm_guard_change", changeId: c.changeId }, (res) => {
          if (res && res.state) applyPopupState(res.state);
          else refresh();
        });
      });
      actions.appendChild(okBtn);
    }
    const abortBtn = document.createElement("button");
    abortBtn.className = "mini-btn del";
    abortBtn.textContent = "Abort";
    abortBtn.addEventListener("click", () => {
      chrome.runtime.sendMessage({ type: "cg_abort_guard_change", changeId: c.changeId }, (res) => {
        if (res && res.state) applyPopupState(res.state);
        else refresh();
      });
    });
    actions.appendChild(abortBtn);
    item.appendChild(actions);
    listEl.appendChild(item);
  }

  if (!cooldownTickTimer) {
    cooldownTickTimer = setInterval(() => updatePendingCooldownTimersOnly(latestState?.pendingChanges || []), 1000);
  }
}

function setGuardStatus(text) {
  const el = document.getElementById("guard-status");
  if (el) el.textContent = text;
}

function proposeGuardChange(mutation) {
  chrome.runtime.sendMessage({ type: "cg_propose_guard_change", mutation }, (res) => {
    if (chrome.runtime.lastError || !res) return;
    if (!res.ok) {
      setGuardStatus(res.error || "Change rejected.");
      return;
    }
    if (res.outcome?.status === "cooling_down") {
      setGuardStatus(`Queued: waits ${formatCountdownSec(res.outcome.delayAppliedSec)}.`);
    } else {
      setGuardStatus("Applied.");
    }
    if (res.state) applyPopupState(res.state);
  });
}

function openOptionsSection(hash) {
  try {
    if (chrome.tabs?.create && chrome.runtime?.getURL) {
      chrome.tabs.create({ url: chrome.runtime.getURL(`options.html${hash || ""}`) });
      return;
    }
  } catch {}
  if (chrome.runtime?.openOptionsPage) {
    chrome.runtime.openOptionsPage();
  }
}

function renderProtectionsSummary(res) {
  const policy = res?.policy || {};
  const nsfw = policy.mixedSiteNsfw || {};
  const tg = policy.telegramGuard || {};
  const vs = policy.visualShield || {};
  const setPill = (id, on, onText = "On", offText = "Off") => {
    const el = document.getElementById(id);
    if (!el) return;
    el.textContent = on ? onText : offText;
    el.className = `site-pill${on ? " managed" : ""}`;
  };
  const socialOn = nsfw.enabled !== false;
  const tgOn = tg.enabled !== false;
  const ctxOn = nsfw.contextBrainEnabled !== false;
  const visOn = Boolean(vs.enabled);
  const visLabel = !visOn ? "Off" : (vs.sensitivity === "strict" ? "Strict" : "Standard");

  setPill("sum-pill-social", socialOn);
  setPill("sum-pill-telegram", tgOn, tg.allowlistEnabled ? `Locked (${(tg.allowedChats || []).length})` : "On");
  setPill("sum-pill-context", ctxOn);
  setPill("sum-pill-visual", visOn, visLabel, "Off");

  const summaryLine = document.getElementById("protections-summary-line");
  if (summaryLine) {
    const activeNames = [];
    if (socialOn) activeNames.push("Reddit", "X");
    if (tgOn) activeNames.push("Telegram");
    const extraCount = socialOn ? 4 : 0; // Bluesky, Pixiv, Tumblr, Twitch
    const middle = activeNames.length > 0
      ? `${activeNames.join(", ")}${extraCount > 0 ? ` +${extraCount}` : ""}`
      : (ctxOn ? "Context Text" : "Custom");
    summaryLine.textContent = `Active Protections · ${middle} · Image Blur: ${visLabel}`;
  }
}

function renderGuardControls(res) {
  renderProtectionsSummary(res);
  renderPlatformShieldCard();
}

const MIXED_PLATFORM_CARDS = [
  { hosts: ["reddit.com"], key: "reddit", title: "Reddit NSFW Shield", desc: "Blocks NSFW subreddits, /over18 gates & forces SafeSearch." },
  { hosts: ["x.com", "twitter.com"], key: "x", title: "X / Twitter Shield", desc: "Hides sensitive media & adult promo funnels." },
  { hosts: ["bsky.app"], key: "bluesky", title: "Bluesky Shield", desc: "Hides adult-labeled posts & outbound funnels." },
  { hosts: ["pixiv.net"], key: "pixiv", title: "Pixiv R-18 Shield", desc: "Blocks R-18 tags & adult URL paths." },
  { hosts: ["deviantart.com"], key: "deviantart", title: "DeviantArt Shield", desc: "Hides mature-rated cards & overlays." },
  { hosts: ["tumblr.com"], key: "tumblr", title: "Tumblr Shield", desc: "Hides sensitive content overlays." },
  { hosts: ["twitch.tv"], key: "twitch", title: "Twitch Mature Guard", desc: "Guards mature-rated stream gates." }
];

function hostMatchesAny(host, list) {
  return Boolean(host && list.some((d) => host === d || host.endsWith("." + d)));
}

function renderPlatformShieldCard() {
  const card = document.getElementById("platform-shield-card");
  if (!card || !latestState) return;
  const nsfw = latestState.policy?.mixedSiteNsfw || {};
  const vs = latestState.policy?.visualShield || {};
  const titleEl = document.getElementById("platform-shield-title");
  const pillEl = document.getElementById("platform-shield-pill");
  const descEl = document.getElementById("platform-shield-desc");
  const actionsEl = document.getElementById("platform-shield-actions");
  const actionBtn = document.getElementById("btn-platform-shield-action");

  const match = MIXED_PLATFORM_CARDS.find((p) => hostMatchesAny(currentHost, p.hosts));
  if (match) {
    const active = nsfw.enabled !== false && nsfw[match.key] !== false;
    titleEl.textContent = match.title;
    pillEl.textContent = active ? "Active" : "Off";
    pillEl.className = `site-pill${active ? " managed" : ""}`;
    descEl.textContent = active
      ? match.desc
      : "Disabled in Settings — open Full Settings to re-enable.";
    if (active) {
      actionsEl.classList.add("hidden");
    } else {
      actionBtn.textContent = "Open Settings";
      actionBtn.onclick = () => {
        if (chrome.runtime?.openOptionsPage) chrome.runtime.openOptionsPage();
      };
      actionsEl.classList.remove("hidden");
    }
    card.classList.remove("hidden");
    return;
  }

  if (hostMatchesAny(currentHost, ["instagram.com", "tiktok.com"])) {
    const visOn = Boolean(vs.enabled);
    titleEl.textContent = "Visual Shield (Images & Reels)";
    pillEl.textContent = visOn ? (vs.sensitivity === "strict" ? "Strict" : "Active") : "Off";
    pillEl.className = `site-pill${visOn ? " managed" : ""}`;
    descEl.textContent = visOn
      ? (vs.sensitivity === "strict"
          ? "Scanning images & reels in Strict mode (explicit + suggestive)."
          : "Scanning images & reels for explicit content. Switch to Strict for suggestive/swimwear.")
      : "Turn on Visual Shield to scan images & reels on this site.";
    actionBtn.textContent = visOn
      ? (vs.sensitivity === "strict" ? "Open Settings" : "Switch to Strict")
      : "Enable Visual Shield";
    actionBtn.onclick = () => {
      if (!visOn) {
        proposeGuardChange({ operation: "set_visual_shield", enabled: true });
      } else if (vs.sensitivity !== "strict") {
        proposeGuardChange({ operation: "set_visual_shield", sensitivity: "strict", mode: "strict" });
      } else if (chrome.runtime?.openOptionsPage) {
        chrome.runtime.openOptionsPage();
      }
    };
    actionsEl.classList.remove("hidden");
    card.classList.remove("hidden");
    return;
  }

  card.classList.add("hidden");
}

const OFFICIAL_TG_HOSTS = [
  "web.telegram.org",
  "webk.telegram.org",
  "webz.telegram.org",
  "weba.telegram.org"
];
let scannedTgChats = [];

function renderTelegramSafeCard() {
  const card = document.getElementById("telegram-safe-card");
  if (!card) return;
  const isTg = OFFICIAL_TG_HOSTS.includes(currentHost);
  card.classList.toggle("hidden", !isTg);
  if (!isTg || !latestState) return;

  const tg = latestState.policy?.telegramGuard || {};
  const lockPill = document.getElementById("tg-lock-pill");
  const lockBtn = document.getElementById("btn-tg-lock");
  const unlockBtn = document.getElementById("btn-tg-unlock");
  const locked = Boolean(tg.allowlistEnabled);
  if (lockPill) {
    lockPill.textContent = locked ? `Locked (${(tg.allowedChats || []).length})` : "Active";
    lockPill.className = "site-pill managed";
  }
  if (lockBtn) {
    lockBtn.textContent = locked ? "Update Safe Chats" : "Lock Current Chats";
  }
  if (unlockBtn) {
    unlockBtn.classList.toggle("hidden", !locked);
  }
  const hg = document.getElementById("tg-hide-global");
  const bf = document.getElementById("tg-block-forwards");
  const bv = document.getElementById("tg-block-video");
  if (hg) hg.checked = Boolean(tg.hideGlobalSearch);
  if (bf) bf.checked = Boolean(tg.blockForwardedMedia);
  if (bv) bv.checked = Boolean(tg.blockVideoPlayback);
}

function renderScannedTgChats(chats) {
  scannedTgChats = Array.isArray(chats) ? chats : [];
  const wrap = document.getElementById("tg-chats-groups");
  const status = document.getElementById("tg-status");
  if (!wrap) return;
  if (scannedTgChats.length === 0) {
    wrap.classList.add("hidden");
    if (status) status.textContent = "No chats visible yet — scroll your Telegram sidebar and retry.";
    return;
  }
  const allowedIds = new Set((latestState?.policy?.telegramGuard?.allowedChats || []).map((c) => c.id));
  const groups = {
    dm: { label: "DMs & Saved", items: [] },
    group: { label: "Groups", items: [] },
    channel: { label: "Channels", items: [] },
    bot: { label: "Bots", items: [] }
  };
  for (const c of scannedTgChats) {
    const key = groups[c.category] ? c.category : "dm";
    groups[key].items.push(c);
  }
  wrap.textContent = "";
  for (const [key, g] of Object.entries(groups)) {
    if (g.items.length === 0) continue;
    const h = document.createElement("div");
    h.className = "tg-group-title";
    h.textContent = `${g.label} (${g.items.length})`;
    wrap.appendChild(h);
    for (const c of g.items) {
      const row = document.createElement("label");
      row.className = "tg-chat-row";
      const cb = document.createElement("input");
      cb.type = "checkbox";
      cb.dataset.peerId = c.id;
      cb.dataset.peerTitle = c.title;
      cb.dataset.peerCat = key;
      cb.checked = allowedIds.size > 0 ? allowedIds.has(c.id) : (key === "dm");
      const span = document.createElement("span");
      span.textContent = c.title;
      row.appendChild(cb);
      row.appendChild(span);
      wrap.appendChild(row);
    }
  }
  wrap.classList.remove("hidden");
  if (status) status.textContent = `Found ${scannedTgChats.length} chat(s). Uncheck any you want blocked.`;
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
    verdicts: ["tab-verdicts", "panel-verdicts"],
  };
  for (const [key, [tabId, panelId]] of Object.entries(map)) {
    const active = key === tab;
    const tEl = document.getElementById(tabId);
    if (!tEl) continue;
    tEl.classList.toggle("active", active);
    tEl.setAttribute("aria-selected", active ? "true" : "false");
    document.getElementById(panelId)?.classList.toggle("hidden", !active);
  }
}

function getSelectedBlockScope() {
  const selected = document.querySelector('input[name="block-scope"]:checked');
  const value = selected ? selected.value : "block-site";
  if (value === "keyword") {
    const keyword = String(document.getElementById("scope-keyword-input")?.value || "").trim().toLowerCase();
    return { kind: "keyword", host: currentHost, pattern: keyword, keyword };
  }
  if (value === "subpath" && currentSubpathPattern) {
    return { kind: "subpath", host: currentHost, pattern: currentSubpathPattern };
  }
  if (value === "media") {
    const mediaAction = document.getElementById("scope-media-action")?.value || "blockMedia";
    return { kind: "media", host: currentHost, pattern: currentHost, mediaAction };
  }
  const cascade = Boolean(document.getElementById("scope-cascade-toggle")?.checked !== false);
  return { kind: "block-site", host: currentHost, pattern: currentHost, cascade };
}

document.getElementById("tab-site").addEventListener("click", () => selectTab("site"));
document.getElementById("tab-verdicts").addEventListener("click", () => selectTab("verdicts"));

document.getElementById("btn-home-resync")?.addEventListener("click", () => {
  chrome.runtime.sendMessage({ type: "cg_resync" }, () => refresh());
});

document.getElementById("btn-home-settings")?.addEventListener("click", () => {
  if (chrome.runtime && chrome.runtime.openOptionsPage) {
    chrome.runtime.openOptionsPage();
  } else {
    openOptionsSection("");
  }
});

document.getElementById("btn-home-app")?.addEventListener("click", () => {
  openDeepLink("coreveto://open-settings?tab=webFilter");
});

document.getElementById("btn-cfg-social")?.addEventListener("click", () => openOptionsSection("#sec-social"));
document.getElementById("btn-cfg-telegram")?.addEventListener("click", () => openOptionsSection("#sec-telegram"));
document.getElementById("btn-cfg-context")?.addEventListener("click", () => {
  if (isManagedDesktop()) openDeepLink("coreveto://open-settings?tab=keywords");
  else openOptionsSection("#sec-context");
});
document.getElementById("btn-cfg-visual")?.addEventListener("click", () => {
  if (isManagedDesktop()) {
    openDeepLink("coreveto://open-settings?tab=keywords");
  } else {
    openOptionsSection("#sec-visual");
  }
});

document.getElementById("btn-pick-element").addEventListener("click", () => {
  if (!currentTabId) return;
  chrome.tabs.sendMessage(currentTabId, { type: "cg_start_picker" }, () => {
    void chrome.runtime.lastError;
    window.close();
  });
});

document.getElementById("tg-hide-global")?.addEventListener("change", (e) => {
  proposeGuardChange({ operation: "set_telegram_guard", patch: { hideGlobalSearch: e.target.checked } });
});
document.getElementById("tg-block-forwards")?.addEventListener("change", (e) => {
  proposeGuardChange({ operation: "set_telegram_guard", patch: { blockForwardedMedia: e.target.checked } });
});
document.getElementById("tg-block-video")?.addEventListener("change", (e) => {
  proposeGuardChange({ operation: "set_telegram_guard", patch: { blockVideoPlayback: e.target.checked } });
});
document.getElementById("btn-tg-scan")?.addEventListener("click", () => {
  if (!currentTabId) return;
  const s = document.getElementById("tg-status");
  if (s) s.textContent = "Scanning all chats…";
  chrome.tabs.sendMessage(currentTabId, { type: "cg_scan_telegram_chats" }, (res) => {
    if (chrome.runtime.lastError || !res?.ok) {
      if (s) s.textContent = "Reload the Telegram tab once to enable chat scanning.";
      return;
    }
    renderScannedTgChats(res.chats || []);
  });
});
document.getElementById("btn-tg-lock")?.addEventListener("click", () => {
  const s = document.getElementById("tg-status");
  if (scannedTgChats.length === 0) {
    if (!currentTabId) return;
    chrome.tabs.sendMessage(currentTabId, { type: "cg_scan_telegram_chats" }, (res) => {
      if (chrome.runtime.lastError || !res?.ok) {
        if (s) s.textContent = "Reload the Telegram tab once to scan chats.";
        return;
      }
      renderScannedTgChats(res.chats || []);
      if (s && (res.chats || []).length > 0) {
        s.textContent = "Review selected chats above, then click Lock Current Chats again.";
      }
    });
    return;
  }
  const wrap = document.getElementById("tg-chats-groups");
  const checked = wrap ? Array.from(wrap.querySelectorAll('input[type="checkbox"]:checked')) : [];
  const allowedChats = checked.map((cb) => ({
    id: cb.dataset.peerId,
    title: cb.dataset.peerTitle,
    category: cb.dataset.peerCat
  }));
  if (allowedChats.length === 0) {
    if (s) s.textContent = "Select at least 1 chat before locking.";
    return;
  }
  chrome.runtime.sendMessage(
    {
      type: "cg_propose_guard_change",
      mutation: { operation: "set_telegram_allowlist", enabled: true, allowedChats }
    },
    (res) => {
      if (chrome.runtime.lastError || !res?.ok) {
        if (s) s.textContent = res?.error || "Could not update Telegram Safe Chats.";
        return;
      }
      if (res.state) applyPopupState(res.state);
      if (s) {
        s.textContent = res.outcome?.status === "cooling_down"
          ? `Added chats queued in cooldown (${formatCountdownSec(res.outcome.delayAppliedSec || 0)}).`
          : `Saved ${allowedChats.length} allowed chat(s). Adding new chats respects cooldown.`;
      }
    }
  );
});
document.getElementById("btn-tg-unlock")?.addEventListener("click", () => {
  const s = document.getElementById("tg-status");
  chrome.runtime.sendMessage(
    {
      type: "cg_propose_guard_change",
      mutation: { operation: "set_telegram_allowlist", enabled: false }
    },
    (res) => {
      if (chrome.runtime.lastError || !res?.ok) {
        if (s) s.textContent = res?.error || "Could not unlock Safe Chats.";
        return;
      }
      if (res.state) applyPopupState(res.state);
      if (s) {
        s.textContent = res.outcome?.status === "cooling_down"
          ? `Unlock queued in cooldown (${formatCountdownSec(res.outcome.delayAppliedSec || 0)}).`
          : "Safe Chats allowlist unlocked.";
      }
    }
  );
});

document.getElementById("btn-block-site").addEventListener("click", () => {
  if (!currentHost || !latestState) return;
  blockConfirmOpen = !blockConfirmOpen;
  if (blockConfirmOpen) {
    // A site already blocked by the app opens straight into "Allow" (false-positive fix).
    abMode = isManagedBlockedHost() && isManagedDesktop() ? "allow" : "block";
    const preferred = currentSubpathPattern ? "subpath" : "block-site";
    const radio = document.querySelector(`input[name="block-scope"][value="${preferred}"]`);
    if (radio) radio.checked = true;
  }
  renderSiteTab();
});

document.getElementById("ab-mode-block")?.addEventListener("click", () => {
  abMode = "block";
  applyAbModeUI();
});
document.getElementById("ab-mode-allow")?.addEventListener("click", () => {
  abMode = "allow";
  applyAbModeUI();
});
document.getElementById("scope-keyword-input")?.addEventListener("input", () => {
  const radio = document.querySelector('input[name="block-scope"][value="keyword"]');
  if (radio) radio.checked = true;
});

document.getElementById("btn-confirm-allow")?.addEventListener("click", () => {
  if (!currentHost || !latestState) return;
  const spec = getSelectedBlockScope();
  const managedDesktop = isManagedDesktop();
  if (spec.kind === "keyword") {
    if (spec.keyword.length < 2) {
      setAbStatus("Type the word or phrase to allow (2+ characters).");
      return;
    }
    if (managedDesktop) {
      openDeepLink(`coreveto://request-allow?kind=keyword&keyword=${encodeURIComponent(spec.keyword)}`);
      setAbStatus("Opened CoreVeto App — confirm there (subject to your cooldown).");
    } else {
      chrome.runtime.sendMessage(
        { type: "cg_add_local_rule", rule: { kind: "ignored-keyword", keyword: spec.keyword } },
        (res) => {
          if (res && res.ok === false) {
            setAbStatus(res.error || "Could not allow that keyword.");
            return;
          }
          blockConfirmOpen = false;
          if (res && res.state) applyPopupState(res.state);
          else refresh();
        }
      );
    }
    return;
  }
  if (!managedDesktop) return; // site/section/media allows live in the CoreVeto App
  if (spec.kind === "subpath") {
    openDeepLink(`coreveto://request-allow?kind=subpath&pattern=${encodeURIComponent(spec.pattern)}`);
  } else if (spec.kind === "media") {
    openDeepLink(buildRequestAllowURL("media", currentHost));
  } else {
    openDeepLink(buildRequestAllowURL("site", currentHost));
  }
  setAbStatus("Opened CoreVeto App — confirm there (subject to your cooldown).");
});

document.getElementById("btn-confirm-test")?.addEventListener("click", () => {
  if (!currentHost || !latestState) return;
  const spec = getSelectedBlockScope();
  if (spec.kind === "keyword" && spec.keyword.length < 2) {
    setAbStatus("Type the word or phrase to block (2+ characters).");
    return;
  }
  chrome.runtime.sendMessage(
    {
      type: "cg_add_test_rule",
      rule: { ...spec, durationMinutes: 10 }
    },
    (res) => {
      blockConfirmOpen = false;
      if (res && res.state) applyPopupState(res.state);
      else refresh();
    }
  );
});

document.getElementById("btn-confirm-lock")?.addEventListener("click", () => {
  if (!currentHost || !latestState) return;
  const spec = getSelectedBlockScope();
  if (spec.kind === "keyword" && spec.keyword.length < 2) {
    setAbStatus("Type the word or phrase to block (2+ characters).");
    return;
  }
  blockConfirmOpen = false;
  if (spec.kind === "keyword") {
    chrome.runtime.sendMessage(
      { type: "cg_add_local_rule", rule: { kind: "keyword", keyword: spec.keyword } },
      (res) => {
        if (res && res.state) applyPopupState(res.state);
        else refresh();
      }
    );
    return;
  }
  if (spec.kind === "media") {
    chrome.runtime.sendMessage(
      { type: "cg_add_local_rule", rule: { kind: "media", host: spec.host, action: spec.mediaAction, durationMinutes: 0 } },
      (res) => {
        if (res && res.state) applyPopupState(res.state);
        else refresh();
      }
    );
    return;
  }
  if (spec.kind === "subpath") {
    proposeGuardChange({
      operation: "add_scoped_rule",
      rule: { kind: "subpath", target: spec.pattern, schedule: { type: "always" } }
    });
    return;
  }
  chrome.runtime.sendMessage(
    { type: "cg_add_local_rule", rule: { kind: "block-site", host: spec.host, cascade: spec.cascade !== false } },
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

chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
  if (tabs && tabs[0]) {
    currentTabId = tabs[0].id;
    currentUrl = tabs[0].url || "";
    currentHost = extractHost(currentUrl);
    currentSubpathPattern = extractSubpathPattern(currentUrl);
  }
  refresh();
});
