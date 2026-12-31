// SPDX-License-Identifier: Apache-2.0
// Options & Live Rule/Keyword Tester controller for CoreVeto.

import { formatScheduleLabel, parseWhenString } from "./src/schedule-engine.js";

const toastEl = document.getElementById("toast");
let latestState = null;

function toast(msg) {
  toastEl.textContent = msg;
  toastEl.classList.remove("hidden");
  setTimeout(() => toastEl.classList.add("hidden"), 3500);
}

function sendMsg(msg) {
  return new Promise((resolve) => {
    chrome.runtime.sendMessage(msg, (resp) => {
      if (chrome.runtime.lastError) resolve({ ok: false, error: chrome.runtime.lastError.message });
      else resolve(resp || { ok: false, error: "No response." });
    });
  });
}

function openDeepLink(url) {
  if (chrome.tabs && chrome.tabs.create) chrome.tabs.create({ url });
  else window.open(url, "_blank");
}

function renderPending(pending) {
  const panel = document.getElementById("pending-panel");
  const list = document.getElementById("pending-list");
  if (!pending || pending.length === 0) {
    panel.classList.add("hidden");
    return;
  }
  panel.classList.remove("hidden");
  list.textContent = "";
  const now = Date.now();
  for (const c of pending) {
    const row = document.createElement("div");
    row.className = "rule-row";
    const meta = document.createElement("div");
    meta.className = "rule-meta";
    const t = document.createElement("div");
    t.className = "rule-title";
    const opLabels = {
      add_brain_strict_topics: `Add strict brain topic(s): ${(c.payload?.topics || []).join(", ")}`,
      remove_brain_strict_topics: `Remove strict brain topic(s): ${(c.payload?.topics || []).join(", ")}`,
      add_brain_context_notes: `Add brain context note(s): ${(c.payload?.notes || []).join(", ")}`,
      remove_brain_context_notes: `Remove brain context note(s): ${(c.payload?.notes || []).join(", ")}`,
      set_mixed_site_nsfw: "Update Mixed-Site NSFW Shield / AI Brain",
      set_telegram_guard: "Update Telegram Web Guard",
      set_visual_shield: "Update Visual Shield",
      set_safesearch: `SafeSearch → ${c.payload?.enabled ? "On" : "Off"}`,
      set_youtube_restricted: `YouTube Restricted Mode → ${c.payload?.mode || "off"}`,
      set_preset: `Preset ${c.payload?.presetId || ""} → ${c.payload?.enabled ? "On" : "Off"}`,
      set_default_delay: `Cooldown delay → ${Math.round((c.payload?.delaySec || 0) / 60)}m`,
      add_scoped_rule: `Add scoped rule: ${c.payload?.rule?.target || ""}`,
      remove_scoped_rule: `Remove scoped rule: ${c.targetRuleId || ""}`,
      remove_blocked_host: `Unblock site: ${c.payload?.host || ""}`,
      remove_media_rule: `Remove media rule: ${c.payload?.hostPattern || ""}`,
      remove_blocked_keyword: `Remove blocked keyword: ${c.payload?.keyword || ""}`,
      add_ignored_keyword: `Ignore keyword: ${c.payload?.keyword || ""}`
    };
    t.textContent = opLabels[c.operation] || `${c.operation}${c.targetRuleId ? ` (${c.targetRuleId})` : ""}`;
    const s = document.createElement("div");
    s.className = "rule-sub";
    s.textContent = c.status === "ready_to_confirm"
      ? "Ready to confirm"
      : `Cooling down (${Math.max(0, Math.ceil((c.readyAt - now) / 60000))}m left)`;
    meta.appendChild(t);
    meta.appendChild(s);

    const actions = document.createElement("div");
    actions.className = "rule-actions";
    if (c.status === "ready_to_confirm") {
      const ok = document.createElement("button");
      ok.className = "primary mini";
      ok.textContent = "Confirm Now";
      ok.addEventListener("click", async () => {
        const res = await sendMsg({ type: "cg_confirm_guard_change", changeId: c.changeId });
        toast(res.ok ? "Confirmed & applied." : res.error || "Failed.");
        await refresh();
      });
      actions.appendChild(ok);
    }
    const abort = document.createElement("button");
    abort.className = "danger mini";
    abort.textContent = "Abort";
    abort.addEventListener("click", async () => {
      await sendMsg({ type: "cg_abort_guard_change", changeId: c.changeId });
      toast("Aborted pending change.");
      await refresh();
    });
    actions.appendChild(abort);
    row.appendChild(meta);
    row.appendChild(actions);
    list.appendChild(row);
  }
}

function renderLocalRules(state) {
  const local = state.localRules || { blockedHosts: [], mediaRules: [] };
  const scoped = state.guardState?.scopedRules || [];
  const list = document.getElementById("local-rules-list");
  list.textContent = "";

  const entries = [];
  for (const host of local.blockedHosts || []) {
    entries.push({
      title: `Block Website: ${host}`,
      sub: "local · site",
      deepLink: `coreveto://add-rule?kind=block-site&host=${encodeURIComponent(host)}`,
      onRemove: () => sendMsg({ type: "cg_remove_local_rule", rule: { kind: "block-site", host } })
    });
  }
  for (const r of local.mediaRules || []) {
    if (r.action === "blotSelectors") {
      const sels = Array.isArray(r.cssSelectors) && r.cssSelectors.length > 0 ? r.cssSelectors : [""];
      for (const sel of sels) {
        entries.push({
          title: `Hide Element: ${r.hostPattern}`,
          sub: sel || "local · cosmetic",
          deepLink: sel ? `coreveto://add-rule?kind=cosmetic&host=${encodeURIComponent(r.hostPattern)}&selector=${encodeURIComponent(sel)}` : null,
          onRemove: () => sendMsg({ type: "cg_remove_local_rule", rule: { kind: "cosmetic", host: r.hostPattern, selector: sel } })
        });
      }
    } else {
      entries.push({
        title: `${r.action}: ${r.hostPattern}`,
        sub: "local · per-site media",
        deepLink: `coreveto://add-rule?kind=media&host=${encodeURIComponent(r.hostPattern)}&action=${encodeURIComponent(r.action)}`,
        onRemove: () => sendMsg({ type: "cg_remove_local_rule", rule: { kind: "media", host: r.hostPattern, action: r.action } })
      });
    }
  }
  for (const r of scoped) {
    entries.push({
      title: `${r.action} ${r.scope?.type || "site"}: ${r.scope?.value || ""}`,
      sub: `scoped · p${r.priorityOffset || 0} · ${formatScheduleLabel(r.schedule)}`,
      deepLink: null,
      onRemove: () => sendMsg({ type: "cg_propose_guard_change", mutation: { operation: "remove_scoped_rule", targetRuleId: r.id } })
    });
  }

  document.getElementById("local-rules-count").textContent = String(entries.length);
  if (entries.length === 0) {
    list.innerHTML = '<div class="muted small">No local rules added yet.</div>';
    return;
  }

  for (const e of entries) {
    const row = document.createElement("div");
    row.className = "rule-row";
    const meta = document.createElement("div");
    meta.className = "rule-meta";
    const title = document.createElement("div");
    title.className = "rule-title";
    title.textContent = e.title;
    const sub = document.createElement("div");
    sub.className = "rule-sub";
    sub.textContent = e.sub;
    meta.appendChild(title);
    meta.appendChild(sub);

    const actions = document.createElement("div");
    actions.className = "rule-actions";
    if (e.deepLink && !latestState?.platform?.isMobile) {
      const lockBtn = document.createElement("button");
      lockBtn.className = "mini";
      lockBtn.textContent = "Lock in App";
      lockBtn.addEventListener("click", () => openDeepLink(e.deepLink));
      actions.appendChild(lockBtn);
    }
    const delBtn = document.createElement("button");
    delBtn.className = "mini danger";
    delBtn.textContent = "Remove";
    delBtn.addEventListener("click", async () => {
      const res = await e.onRemove();
      toast(res?.outcome?.status === "cooling_down" ? "Queued in cooldown delay." : "Removed.");
      await refresh();
    });
    actions.appendChild(delBtn);
    row.appendChild(meta);
    row.appendChild(actions);
    list.appendChild(row);
  }
}

function renderChips(containerId, items, onDelete) {
  const el = document.getElementById(containerId);
  el.textContent = "";
  if (!items || items.length === 0) {
    const span = document.createElement("span");
    span.className = "muted small";
    span.textContent = "None.";
    el.appendChild(span);
    return;
  }
  for (const item of items.slice(0, 300)) {
    const chip = document.createElement("span");
    chip.className = "chip";
    chip.textContent = item;
    if (onDelete) {
      const x = document.createElement("button");
      x.textContent = "×";
      x.title = "Remove";
      x.addEventListener("click", async () => {
        const res = await onDelete(item);
        toast(res?.outcome?.status === "cooling_down" ? "Removal queued in cooldown." : "Removed.");
        await refresh();
      });
      chip.appendChild(x);
    }
    el.appendChild(chip);
  }
  if (items.length > 300) {
    const more = document.createElement("span");
    more.className = "muted small";
    more.textContent = `+${items.length - 300} more (use filter)`;
    el.appendChild(more);
  }
}

function renderManagedLists() {
  if (!latestState) return;
  const siteFilter = document.getElementById("search-managed-sites").value.trim().toLowerCase();
  const managedSites = (latestState.managedPolicy?.blockedDomains || []).filter((d) => !siteFilter || d.includes(siteFilter));
  document.getElementById("managed-sites-count").textContent = String((latestState.managedPolicy?.blockedDomains || []).length);
  renderChips("managed-sites-list", managedSites, null);

  const kwFilter = document.getElementById("search-managed-kw").value.trim().toLowerCase();
  const managedKw = (latestState.managedPolicy?.fleeKeywords || []).filter((k) => !kwFilter || k.toLowerCase().includes(kwFilter));
  document.getElementById("managed-kw-count").textContent = String((latestState.managedPolicy?.fleeKeywords || []).length);
  renderChips("managed-kw-list", managedKw, null);
}

async function refresh() {
  const res = await sendMsg({ type: "cg_get_popup_state" });
  if (!res) return;
  latestState = res;

  const isManaged = Boolean(res.meta?.managed);
  const pillMode = document.getElementById("pill-mode");
  pillMode.textContent = isManaged ? "Managed (CoreVeto Synced)" : "Standalone / Preview";
  pillMode.className = `pill${isManaged ? " managed" : ""}`;
  const managedNote = document.getElementById("managed-options-note");
  if (managedNote) managedNote.classList.toggle("hidden", !isManaged);

  const siteCount = (res.managedPolicy?.blockedDomains || []).length + (res.localRules?.blockedHosts || []).length;
  const kwCount = (res.policy?.fleeKeywords || []).length;
  document.getElementById("pill-synced").textContent = `${siteCount} sites · ${kwCount} keywords`;

  // Sync Mixed-Site NSFW, Telegram Guard & Local AI Brain toggles
  const nsfw = res.policy?.mixedSiteNsfw || {};
  const tg = res.policy?.telegramGuard || {};
  const setChk = (id, val) => { const el = document.getElementById(id); if (el) el.checked = Boolean(val); };
  setChk("nsfw-enabled", nsfw.enabled);
  setChk("nsfw-reddit", nsfw.reddit);
  setChk("nsfw-x", nsfw.x);
  setChk("nsfw-bluesky", nsfw.bluesky);
  setChk("nsfw-pixiv", nsfw.pixiv);
  setChk("nsfw-deviantart", nsfw.deviantart);
  setChk("nsfw-tumblr", nsfw.tumblr);
  setChk("nsfw-twitch", nsfw.twitch);
  setChk("brain-enabled", nsfw.contextBrainEnabled);
  renderChips("strict-topics-list", nsfw.strictTopics || [], (topic) =>
    sendMsg({ type: "cg_propose_guard_change", mutation: { operation: "remove_brain_strict_topics", topics: [topic] } })
  );
  renderChips("context-notes-list", nsfw.allowedContextNotes || [], (note) =>
    sendMsg({ type: "cg_propose_guard_change", mutation: { operation: "remove_brain_context_notes", notes: [note] } })
  );
  setChk("tg-enabled", tg.enabled);
  setChk("tg-lock-filter", tg.lockContentFilter);
  setChk("tg-hide-global", tg.hideGlobalSearch);
  setChk("tg-block-unofficial", tg.blockUnofficialViewers);
  setChk("tg-block-forwards", tg.blockForwardedMedia);
  setChk("tg-block-video", tg.blockVideoPlayback);
  setChk("tg-block-miniapps", tg.blockUnapprovedMiniApps);

  const aiStat = res.browserAiStatus || { availability: "unavailable" };
  const aiText = document.getElementById("browser-ai-status");
  const aiBtn = document.getElementById("btn-enable-browser-ai");
  if (aiText && aiBtn) {
    if (aiStat.availability === "available") {
      aiText.textContent = nsfw.browserAiEnabled
        ? "On-device Browser AI active (borderline pages only)."
        : "On-device Browser AI ready — toggle to enable.";
      aiBtn.classList.toggle("hidden", Boolean(nsfw.browserAiEnabled));
      aiBtn.textContent = "Activate Browser AI";
    } else if (aiStat.availability === "downloadable") {
      aiText.textContent = "Built-in Browser AI available for one-click download (on-device, zero telemetry).";
      aiBtn.classList.remove("hidden");
      aiBtn.textContent = "Enable Browser AI";
    } else if (aiStat.availability === "downloading") {
      aiText.textContent = "Downloading built-in Browser AI model…";
      aiBtn.classList.add("hidden");
    } else {
      aiText.textContent = "Built-in Browser AI unavailable in this browser (Local <2ms Context Brain stays active).";
      aiBtn.classList.add("hidden");
    }
  }

  renderPending(res.pendingChanges || []);
  renderLocalRules(res);

  const localKw = res.localRules?.blockedKeywords || [];
  const localIg = res.localRules?.ignoredKeywords || [];
  document.getElementById("local-kw-count").textContent = String(localKw.length);
  document.getElementById("local-ig-count").textContent = String(localIg.length);
  renderChips("local-kw-list", localKw, (kw) => sendMsg({ type: "cg_remove_local_rule", rule: { kind: "keyword", keyword: kw } }));
  renderChips("local-ig-list", localIg, (kw) => sendMsg({ type: "cg_remove_local_rule", rule: { kind: "ignored-keyword", keyword: kw } }));
  renderManagedLists();
}

// ── Live Testers ─────────────────────────────────────────────────────────────

document.getElementById("btn-test-url").addEventListener("click", async () => {
  const url = document.getElementById("test-url").value.trim();
  const initiatorUrl = document.getElementById("test-initiator").value.trim();
  const resourceType = document.getElementById("test-type").value;
  if (!url) return;
  const res = await sendMsg({ type: "cg_explain_verdict", url, initiatorUrl, resourceType });
  const box = document.getElementById("test-url-result");
  box.classList.remove("hidden", "blocked", "allowed");
  if (!res.ok || !res.verdict) {
    box.textContent = res.error || "Test failed.";
    return;
  }
  const v = res.verdict;
  const blocked = v.decision === "block";
  box.classList.add(blocked ? "blocked" : "allowed");
  box.textContent = `${blocked ? "BLOCKED" : "ALLOWED"} — ${v.reason} [layer: ${v.enforcementLayer}]`;
});

document.getElementById("btn-test-kw").addEventListener("click", async () => {
  const url = document.getElementById("test-kw-url").value.trim();
  const title = document.getElementById("test-kw-title").value.trim();
  const bodySample = document.getElementById("test-kw-body").value.trim();
  const typedInput = (document.getElementById("test-kw-typed")?.value || "").trim();
  const res = await sendMsg({
    type: "cg_test_keyword",
    url,
    title,
    bodySample,
    typedInput
  });
  const box = document.getElementById("test-kw-result");
  box.classList.remove("hidden", "blocked", "allowed");
  if (!res.ok || !res.result) {
    box.textContent = res.error || "Test failed.";
    return;
  }
  const r = res.result;
  box.classList.add(r.blocked ? "blocked" : "allowed");
  box.textContent = `${r.blocked ? "BLOCKED" : "ALLOWED"} — ${r.reason}`;
});

// ── Add Rules ────────────────────────────────────────────────────────────────

document.getElementById("btn-add-site-rule").addEventListener("click", async () => {
  const kind = document.getElementById("add-kind").value;
  const target = document.getElementById("add-target").value.trim();
  const whenRaw = document.getElementById("add-when").value.trim();
  const priorityOffset = Number(document.getElementById("add-priority").value) || 0;
  if (!target) {
    toast("Enter a domain or URL.");
    return;
  }

  let schedule = { type: "always" };
  if (whenRaw) {
    const parsed = parseWhenString(whenRaw);
    if (!parsed) {
      toast("Invalid schedule (try M-F 9-17 or 22:00-06:00).");
      return;
    }
    schedule = parsed;
  }

  let res;
  if (kind === "block-site" && !whenRaw && priorityOffset === 0) {
    res = await sendMsg({ type: "cg_add_local_rule", rule: { kind: "block-site", host: target } });
  } else if ((kind === "media-images" || kind === "media-video" || kind === "media-all") && !whenRaw && priorityOffset === 0) {
    const action = kind === "media-images" ? "blockImagesOnly" : kind === "media-video" ? "blockVideoAndAudio" : "blockMedia";
    res = await sendMsg({ type: "cg_add_local_rule", rule: { kind: "media", host: target, action } });
  } else {
    const isMedia = kind.startsWith("media-");
    const mediaTypes =
      kind === "media-images" ? ["image"] : kind === "media-video" ? ["video", "audio"] : kind === "media-all" ? ["image", "video", "audio"] : ["all"];
    const scopeType = kind === "subpath" ? "subpath" : kind === "exact_url" ? "exact_url" : "site";
    res = await sendMsg({
      type: "cg_propose_guard_change",
      mutation: {
        operation: "add_scoped_rule",
        rule: {
          kind: isMedia ? "media" : "network",
          action: "block",
          priorityOffset,
          scope: { type: scopeType, value: target, domainMatchMode: isMedia ? "initiator" : "request" },
          mediaFilter: { types: mediaTypes },
          schedule,
          source: "user"
        }
      }
    });
  }

  if (!res?.ok) {
    toast(res?.error || "Could not add rule.");
    return;
  }
  document.getElementById("add-target").value = "";
  toast("Rule added & synced immediately.");
  await refresh();
});

document.getElementById("btn-add-kw").addEventListener("click", async () => {
  const input = document.getElementById("add-kw-input");
  const kw = input.value.trim();
  if (!kw) return;
  const res = await sendMsg({ type: "cg_add_local_rule", rule: { kind: "keyword", keyword: kw } });
  if (!res?.ok) {
    toast(res?.error || "Failed.");
    return;
  }
  input.value = "";
  toast(`Blocking keyword "${kw}".`);
  await refresh();
});

document.getElementById("btn-add-ig").addEventListener("click", async () => {
  const input = document.getElementById("add-ig-input");
  const kw = input.value.trim();
  if (!kw) return;
  const res = await sendMsg({ type: "cg_add_local_rule", rule: { kind: "ignored-keyword", keyword: kw } });
  if (!res?.ok) {
    toast(res?.error || "Failed.");
    return;
  }
  input.value = "";
  toast(`Ignoring keyword "${kw}".`);
  await refresh();
});

document.getElementById("search-managed-sites").addEventListener("input", renderManagedLists);
document.getElementById("search-managed-kw").addEventListener("input", renderManagedLists);

const NSFW_BINDINGS = [
  ["nsfw-enabled", "enabled"],
  ["nsfw-reddit", "reddit"],
  ["nsfw-x", "x"],
  ["nsfw-bluesky", "bluesky"],
  ["nsfw-pixiv", "pixiv"],
  ["nsfw-deviantart", "deviantart"],
  ["nsfw-tumblr", "tumblr"],
  ["nsfw-twitch", "twitch"],
  ["brain-enabled", "contextBrainEnabled"]
];
for (const [id, key] of NSFW_BINDINGS) {
  document.getElementById(id)?.addEventListener("change", async (e) => {
    const res = await sendMsg({
      type: "cg_propose_guard_change",
      mutation: { operation: "set_mixed_site_nsfw", patch: { [key]: e.target.checked } }
    });
    toast(res?.outcome?.status === "cooling_down" ? "Change queued in cooldown." : "Updated.");
    await refresh();
  });
}

const TG_BINDINGS = [
  ["tg-enabled", "enabled"],
  ["tg-lock-filter", "lockContentFilter"],
  ["tg-hide-global", "hideGlobalSearch"],
  ["tg-block-unofficial", "blockUnofficialViewers"],
  ["tg-block-forwards", "blockForwardedMedia"],
  ["tg-block-video", "blockVideoPlayback"],
  ["tg-block-miniapps", "blockUnapprovedMiniApps"]
];
for (const [id, key] of TG_BINDINGS) {
  document.getElementById(id)?.addEventListener("change", async (e) => {
    const res = await sendMsg({
      type: "cg_propose_guard_change",
      mutation: { operation: "set_telegram_guard", patch: { [key]: e.target.checked } }
    });
    toast(res?.outcome?.status === "cooling_down" ? "Change queued in cooldown." : "Updated.");
    await refresh();
  });
}

document.getElementById("btn-enable-browser-ai")?.addEventListener("click", async () => {
  toast("Requesting built-in on-device Browser AI…");
  const res = await sendMsg({ type: "cg_enable_browser_ai" });
  toast(res?.ok ? "On-device Browser AI enabled!" : (res?.error || "Browser AI unavailable."));
  await refresh();
});

document.getElementById("btn-add-strict-topic")?.addEventListener("click", async () => {
  const input = document.getElementById("add-strict-topic-input");
  const topic = (input?.value || "").trim();
  if (!topic) return;
  const res = await sendMsg({
    type: "cg_propose_guard_change",
    mutation: { operation: "add_brain_strict_topics", topics: [topic] }
  });
  if (!res?.ok) {
    toast(res?.error || "Failed to add strict topic.");
    return;
  }
  input.value = "";
  toast(`Added strict topic "${topic}".`);
  await refresh();
});

document.getElementById("btn-add-context-note")?.addEventListener("click", async () => {
  const input = document.getElementById("add-context-note-input");
  const note = (input?.value || "").trim();
  if (!note) return;
  const res = await sendMsg({
    type: "cg_propose_guard_change",
    mutation: { operation: "add_brain_context_notes", notes: [note] }
  });
  if (!res?.ok) {
    toast(res?.error || "Failed to add context note.");
    return;
  }
  input.value = "";
  toast(res?.outcome?.status === "cooling_down" ? "Context note queued in cooldown." : `Added context note "${note}".`);
  await refresh();
});

document.getElementById("btn-export-json")?.addEventListener("click", async () => {
  const res = await sendMsg({ type: "cg_export_settings" });
  const area = document.getElementById("portable-json-area");
  const status = document.getElementById("portable-json-status");
  if (res?.ok && res.payload) {
    area.value = JSON.stringify(res.payload, null, 2);
    if (navigator.clipboard?.writeText) navigator.clipboard.writeText(area.value).catch(() => {});
    status.textContent = "Exported JSON (copied to clipboard if permitted).";
  } else {
    status.textContent = "Export failed.";
  }
});

document.getElementById("btn-import-json")?.addEventListener("click", async () => {
  const area = document.getElementById("portable-json-area");
  const status = document.getElementById("portable-json-status");
  try {
    const payload = JSON.parse(area.value.trim());
    const res = await sendMsg({ type: "cg_import_settings", payload });
    if (!res?.ok) {
      status.textContent = res?.error || "Import failed.";
      return;
    }
    status.textContent = res.summary || "Imported.";
    toast(res.summary || "Settings imported.");
    await refresh();
  } catch {
    status.textContent = "Invalid JSON — paste an exported CoreVeto backup.";
  }
});

document.getElementById("btn-copy-filters")?.addEventListener("click", () => {
  const local = latestState?.localRules || { mediaRules: [] };
  const managed = latestState?.managedPolicy || { mediaRules: [] };
  const lines = [];
  for (const r of [...(managed.mediaRules || []), ...(local.mediaRules || [])]) {
    if (r.action === "blotSelectors") {
      for (const sel of r.cssSelectors || []) lines.push(`${r.hostPattern}##${sel}`);
    }
  }
  const unique = Array.from(new Set(lines));
  const status = document.getElementById("filters-status");
  if (unique.length === 0) {
    status.textContent = "No cosmetic rules yet.";
    return;
  }
  document.getElementById("filters-textarea").value = unique.join("\n");
  if (navigator.clipboard?.writeText) navigator.clipboard.writeText(unique.join("\n")).catch(() => {});
  status.textContent = `Copied ${unique.length} rule(s).`;
});

document.getElementById("btn-import-filters")?.addEventListener("click", async () => {
  const ta = document.getElementById("filters-textarea");
  const status = document.getElementById("filters-status");
  const text = (ta.value || "").trim();
  if (!text) return;
  const res = await sendMsg({ type: "cg_import_cosmetic_rules", text });
  if (res?.ok) {
    ta.value = "";
    status.textContent = `Imported ${res.importedCount} rule(s).`;
    await refresh();
  } else {
    status.textContent = "Import failed — use domain##selector syntax.";
  }
});

refresh();
