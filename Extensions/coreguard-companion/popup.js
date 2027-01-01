// SPDX-License-Identifier: Apache-2.0
"use strict";

let currentTabId = null;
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

function buildRequestAllowURL(kind, host) {
  const params = new URLSearchParams();
  params.set("kind", kind);
  params.set("host", host);
  return `coreveto://request-allow?${params.toString()}`;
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
  const local = (latestState && latestState.localRules) || { blockedHosts: [], mediaRules: [] };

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

  const hasManaged = managedBlockedSite || managedMatching.length > 0;
  const hasLocal = localBlocked || localMediaMatching.length > 0;
  if (managedBlockedSite) {
    pillEl.textContent = "Managed (Blocked)";
    pillEl.className = "site-pill managed";
  } else if (hasManaged) {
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
  blockSiteBtn.classList.toggle("active", localBlocked && !managedBlockedSite);
  blockSiteBtn.classList.toggle("active-managed", managedBlockedSite);
  blockSiteBtn.disabled = managedBlockedSite;
  blockSiteBtn.textContent = managedBlockedSite
    ? "Blocked (Managed)"
    : (localBlocked ? "Site Blocked (Local)" : "Block This Site");
  blockSiteBtn.title = managedBlockedSite ? "Locked by CoreVeto App" : "";

  renderTelegramSafeCard();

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
    badge.textContent = res.platform?.isMobile ? "Synced (CoreDPC)" : "Synced";
  } else {
    dot.classList.add("ok");
    badge.classList.remove("managed");
    badge.textContent = res.platform?.isMobile ? "Android" : "Standalone";
  }
  const resyncBtn = document.getElementById("btn-resync");
  const isStandaloneDesktop = !meta?.managed && !res.platform?.isMobile;
  if (resyncBtn) {
    resyncBtn.classList.toggle("hidden", !meta?.managed && !isStandaloneDesktop);
    resyncBtn.textContent = isStandaloneDesktop && !res.nativeStatus?.connected
      ? "Connect Desktop"
      : "Resync Policy";
  }

  // Show "False positive? Allow Site / Allow Media" only when Managed on desktop.
  const isMobile = Boolean(res.platform?.isMobile);
  const excBar = document.getElementById("exception-bar");
  if (excBar) excBar.classList.toggle("hidden", !meta?.managed || isMobile);

  if (meta && meta.requireIncognitoNotice && !meta.incognitoAllowed) {
    banner.classList.remove("hidden");
  } else {
    banner.classList.add("hidden");
  }

  const blockedSites = meta
    ? Number(meta.blockedSiteCount ?? ((meta.managedBlockedDomainCount || 0) + (meta.localBlockedHostCount || 0)))
    : 0;
  const blockedKeywords = meta
    ? Number(meta.blockedKeywordCount ?? (meta.fleeKeywordCount || 0))
    : 0;
  const siteRules = meta
    ? Number((meta.activeMediaRuleCount || 0) + (meta.distractionPresetCount || 0))
    : 0;
  document.getElementById("stat-blocked-sites").textContent = blockedSites.toLocaleString();
  document.getElementById("stat-blocked-keywords").textContent = blockedKeywords.toLocaleString();
  document.getElementById("stat-site-rules").textContent = String(siteRules);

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
    if (c.payload?.enabled === false) return "Visual Shield → Off";
    if (c.payload?.mode) return `Visual Shield mode → ${c.payload.mode}`;
    return "Update Visual Shield";
  }
  if (c.operation === "set_mixed_site_nsfw") return "Loosen Mixed-Site NSFW Shield";
  if (c.operation === "add_brain_strict_topics") return `Add ${(c.payload?.topics || []).length} blocked topic(s)`;
  if (c.operation === "remove_brain_strict_topics") return `Remove ${(c.payload?.topics || []).length} blocked topic(s)`;
  if (c.operation === "add_brain_context_notes") return `Add ${(c.payload?.notes || []).length} safe context exception(s)`;
  if (c.operation === "remove_brain_context_notes") return `Remove ${(c.payload?.notes || []).length} safe context exception(s)`;
  if (c.operation === "set_telegram_guard") return "Loosen Telegram Guard";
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

function renderGuardControls(res) {
  const policy = res.policy || {};
  const nsfw = policy.mixedSiteNsfw || {};
  const tg = policy.telegramGuard || {};
  const vs = policy.visualShield || { enabled: false, mode: "blur", sensitivity: "standard" };
  const vStat = res.visualStatus || {};

  const setPill = (id, on, onText = "On", offText = "Off") => {
    const el = document.getElementById(id);
    if (!el) return;
    el.textContent = on ? onText : offText;
    el.className = `site-pill${on ? " managed" : ""}`;
  };
  setPill("pill-smart-shield", nsfw.contextBrainEnabled !== false);
  setPill("pill-mixed-shield", nsfw.enabled !== false);
  setPill("pill-tg-shield", tg.enabled !== false);
  setPill("pill-vis-shield", Boolean(vs.enabled), vs.sensitivity === "strict" ? "Strict" : "On");

  const visToggle = document.getElementById("toggle-visual-shield");
  const visSensRow = document.getElementById("visual-sens-row");
  const visSens = document.getElementById("select-visual-sens");
  const visText = document.getElementById("visual-status-text");
  if (visToggle) visToggle.checked = Boolean(vs.enabled);
  if (visSens) visSens.value = vs.sensitivity === "strict" ? "strict" : "standard";
  if (visSensRow) visSensRow.classList.toggle("hidden", !vs.enabled);
  if (visText) {
    if (!vs.enabled) {
      visText.textContent = vStat.ready
        ? "Off — ready on this device (toggle on for image/video checks)."
        : "Off — local model not bundled.";
    } else if (vStat.ready) {
      visText.textContent = vs.sensitivity === "strict"
        ? "Active — Strict (explicit + suggestive/swimwear, pre-blur + hide tainted video)."
        : "Active — Standard (explicit nudity, wakes on mixed/social/sketchy pages).";
    } else {
      visText.textContent = "Enabled — local model not bundled.";
    }
  }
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
    { type, rule: { kind: "media", host: currentHost, action, durationMinutes: 0 } },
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

document.getElementById("btn-request-allow-site").addEventListener("click", () => {
  if (!currentHost) return;
  openDeepLink(buildRequestAllowURL("site", currentHost));
});

document.getElementById("btn-request-allow-media").addEventListener("click", () => {
  if (!currentHost) return;
  openDeepLink(buildRequestAllowURL("media", currentHost));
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
  chrome.tabs.sendMessage(currentTabId, { type: "cg_scan_telegram_chats" }, (res) => {
    if (chrome.runtime.lastError || !res?.ok) {
      const s = document.getElementById("tg-status");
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
  const isStandaloneDesktop = !latestState?.meta?.managed && !latestState?.platform?.isMobile;
  if (isStandaloneDesktop && chrome.permissions?.request && !latestState?.nativeStatus?.connected) {
    chrome.permissions.request({ permissions: ["nativeMessaging"] }, (granted) => {
      if (granted) {
        chrome.runtime.sendMessage({ type: "cg_connect_native" }, () => {
          chrome.runtime.sendMessage({ type: "cg_resync" }, () => refresh());
        });
      } else {
        chrome.runtime.sendMessage({ type: "cg_resync" }, () => refresh());
      }
    });
    return;
  }
  chrome.runtime.sendMessage({ type: "cg_resync" }, () => refresh());
});
document.getElementById("btn-open-options").addEventListener("click", () => {
  if (chrome.runtime && chrome.runtime.openOptionsPage) {
    chrome.runtime.openOptionsPage();
  }
});

document.getElementById("toggle-visual-shield")?.addEventListener("change", (e) => {
  proposeGuardChange({ operation: "set_visual_shield", enabled: e.target.checked });
});
document.getElementById("select-visual-sens")?.addEventListener("change", (e) => {
  const sens = e.target.value === "strict" ? "strict" : "standard";
  proposeGuardChange({
    operation: "set_visual_shield",
    sensitivity: sens,
    mode: sens === "strict" ? "strict" : "blur"
  });
});
chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
  if (tabs && tabs[0]) {
    currentTabId = tabs[0].id;
    currentHost = extractHost(tabs[0].url || "");
  }
  refresh();
});
