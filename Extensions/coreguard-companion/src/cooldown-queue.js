// SPDX-License-Identifier: Apache-2.0
// Asymmetric Cooldown Queue state machine for CoreVeto standalone mode
// (e.g., Edge Android with CoreDPC or unmanaged desktop browsers).
//
// Core invariants:
//   - Tightening applies IMMEDIATELY.
//   - Loosening waits out `effectiveDelaySec` -> transitions to `ready_to_confirm`
//     (NEVER auto-applies!) -> requires explicit `confirmChange()` within the
//     30-minute confirmation window (`confirmWindowSec = 1800`), otherwise expires.
//   - Backward clock jumps freeze loosening maturation (fail-closed).
//   - NO global all-sites image/video blocking mutations are accepted.

import { computePolicyDigest } from "./url-utils.js";
import { computeScheduleNextBoundary, getEffectiveDelaySec } from "./schedule-engine.js";
import {
  DEFAULT_MIXED_SITE_NSFW,
  DEFAULT_TELEGRAM_GUARD,
  normalizeAllowedChatsList,
  normalizeBrainList,
  normalizeTelegramPeerId
} from "./mixed-site-guard.js";

export const DEFAULT_CONFIRM_WINDOW_SEC = 0; // Ready changes never auto-expire
export const CLOCK_ROLLBACK_TOLERANCE_MS = 60000;

let idCounter = 0;
function makeId(prefix, nowMs) {
  idCounter = (idCounter + 1) % 1000000;
  return `${prefix}-${nowMs.toString(36)}-${idCounter.toString(36)}`;
}

function clone(obj) {
  return JSON.parse(JSON.stringify(obj));
}

function finalizeState(state, nowMs) {
  const next = clone(state);
  next.updatedAt = nowMs;
  next.digestSha256 = computePolicyDigest(next);
  return next;
}

function isGlobalMediaRuleInput(rule) {
  if (!rule || typeof rule !== "object") return false;
  const scopeType = rule.scope?.type;
  if (scopeType === "global" && rule.kind !== "delay" && rule.action !== "hide" && rule.action !== "unhide") {
    const types = rule.mediaFilter?.types || ["all"];
    if (types.some((t) => t === "image" || t === "video" || t === "audio" || t === "svg" || t === "gif")) {
      return true;
    }
  }
  if (String(rule.scope?.value || "").trim() === "*" && rule.kind !== "delay") {
    return true;
  }
  return false;
}

/**
 * Default standalone GuardState (delay starts at 0 so existing CoreVeto Preview UX
 * has zero unexpected friction until the user enables Standalone Cooldown).
 */
export function createDefaultGuardState(nowMs = Date.now()) {
  const base = {
    schemaVersion: 1,
    revision: 1,
    updatedAt: nowMs,
    defaultDelaySec: 0,
    confirmWindowSec: DEFAULT_CONFIRM_WINDOW_SEC,
    safeSearch: false,
    youtubeRestrictedMode: "off", // "off" | "moderate" | "strict"
    visualShield: {
      enabled: false, // Opt-in OFF by default
      mode: "blur", // "blur" (fast default) | "strict" (strip src + session DNR lock)
      sensitivity: "standard", // "standard" (0.65 explicit) | "strict" (0.38 suggestive/swimwear)
      trustedDomains: []
    },
    mixedSiteNsfw: {
      ...DEFAULT_MIXED_SITE_NSFW,
      strictTopics: [],
      allowedContextNotes: []
    },
    telegramGuard: { ...DEFAULT_TELEGRAM_GUARD, allowedChats: [] },
    standalonePresets: [],
    scopedRules: [],
    pendingChanges: [],
    clockGuard: {
      lastSeenWallMs: nowMs,
      clockAnomaly: false,
      frozenUntilWallCatchupMs: null
    },
    digestSha256: ""
  };
  base.digestSha256 = computePolicyDigest(base);
  return base;
}

const YT_RESTRICT_RANK = { off: 0, moderate: 1, strict: 2 };

function scheduleWeight(schedule) {
  if (!schedule || schedule.type === "always") return 7 * 1440;
  if (schedule.type === "ephemeral") {
    return Math.max(0, (schedule.endAt - schedule.startAt) / 60000);
  }
  if (schedule.type === "weekly") {
    const days = Array.isArray(schedule.days) ? schedule.days.length : 7;
    let minsPerDay = 0;
    for (const w of schedule.windows || []) {
      minsPerDay += w.endMin > w.startMin ? w.endMin - w.startMin : 1440 - w.startMin + w.endMin;
    }
    return days * minsPerDay;
  }
  if (schedule.type === "composite") {
    const items = schedule.items || [];
    if (items.length === 0) return 7 * 1440;
    return schedule.op === "intersection"
      ? Math.min(...items.map(scheduleWeight))
      : Math.min(7 * 1440, items.reduce((acc, s) => acc + scheduleWeight(s), 0));
  }
  return 7 * 1440;
}

/**
 * Classify a mutation as "tightening" (immediate) or "loosening" (cooldown-delayed).
 */
export function classifyMutation(state, mutation) {
  if (!mutation || !mutation.operation) return "loosening";

  switch (mutation.operation) {
    case "add_scoped_rule": {
      const r = mutation.rule || {};
      if (r.kind === "delay") {
        return (Number(r.delaySec) || 0) >= (Number(state?.defaultDelaySec) || 0)
          ? "tightening"
          : "loosening";
      }
      return r.action === "block" || r.action === "hide" ? "tightening" : "loosening";
    }

    case "remove_scoped_rule": {
      const target = (state?.scopedRules || []).find((r) => r.id === mutation.targetRuleId);
      if (!target) return "tightening";
      if (target.kind === "delay") return "loosening";
      return target.action === "allow" || target.action === "unhide" ? "tightening" : "loosening";
    }

    case "update_scoped_rule": {
      const existing = (state?.scopedRules || []).find((r) => r.id === mutation.targetRuleId);
      const updated = mutation.rule || {};
      if (!existing) return classifyMutation(state, { operation: "add_scoped_rule", rule: updated });
      if (existing.kind === "delay" || updated.kind === "delay") {
        return (Number(updated.delaySec) || 0) >= (Number(existing.delaySec) || 0)
          ? "tightening"
          : "loosening";
      }
      const prevStrict = existing.action === "block" || existing.action === "hide";
      const nextStrict = updated.action === "block" || updated.action === "hide";
      if (!prevStrict && nextStrict) return "tightening";
      if (prevStrict && !nextStrict) return "loosening";
      const prevW = scheduleWeight(existing.schedule);
      const nextW = scheduleWeight(updated.schedule);
      if (prevW !== nextW) {
        return nextStrict ? (nextW > prevW ? "tightening" : "loosening") : (nextW < prevW ? "tightening" : "loosening");
      }
      return "tightening";
    }

    case "add_local_block":
      return "tightening";

    case "remove_local_block":
      return "loosening";

    case "set_default_delay": {
      const cur = Math.max(0, Number(state?.defaultDelaySec) || 0);
      const next = Math.max(0, Number(mutation.delaySec) || 0);
      return next >= cur ? "tightening" : "loosening";
    }

    case "set_confirm_window": {
      const cur = Math.max(60, Number(state?.confirmWindowSec) || DEFAULT_CONFIRM_WINDOW_SEC);
      const next = Math.max(60, Number(mutation.confirmWindowSec) || DEFAULT_CONFIRM_WINDOW_SEC);
      return next <= cur ? "tightening" : "loosening";
    }

    case "set_safe_search": {
      const cur = Boolean(state?.safeSearch);
      const next = Boolean(mutation.enabled);
      return !cur || next ? "tightening" : "loosening";
    }

    case "set_youtube_restricted": {
      const curRank = YT_RESTRICT_RANK[state?.youtubeRestrictedMode || "off"] ?? 0;
      const nextRank = YT_RESTRICT_RANK[mutation.mode || "off"] ?? 0;
      return nextRank >= curRank ? "tightening" : "loosening";
    }

    case "set_preset":
      return mutation.enabled ? "tightening" : "loosening";

    case "set_visual_shield": {
      const cur = state?.visualShield || { enabled: false, mode: "blur", sensitivity: "standard", trustedDomains: [] };
      const curEnabled = Boolean(cur.enabled);
      const nextEnabled = mutation.enabled !== undefined ? Boolean(mutation.enabled) : curEnabled;
      const curMode = cur.mode === "strict" ? "strict" : "blur";
      const nextMode = mutation.mode === "blur" || mutation.mode === "strict" ? mutation.mode : curMode;
      const curSens = cur.sensitivity === "strict" ? "strict" : "standard";
      const nextSens = mutation.sensitivity === "standard" || mutation.sensitivity === "strict" ? mutation.sensitivity : curSens;
      // Turning OFF is always loosening; turning ON is always tightening
      if (curEnabled && !nextEnabled) return "loosening";
      if (!curEnabled && nextEnabled) return "tightening";
      // Lowering mode from strict -> blur is loosening; blur -> strict is tightening
      if (curMode === "strict" && nextMode === "blur") return "loosening";
      if (curMode === "blur" && nextMode === "strict") return "tightening";
      // Lowering sensitivity strict -> standard is loosening; standard -> strict is tightening
      if (curSens === "strict" && nextSens === "standard") return "loosening";
      if (curSens === "standard" && nextSens === "strict") return "tightening";
      // Adding trusted skip domains is loosening; removing them is tightening
      if (Array.isArray(mutation.trustedDomains)) {
        const curSet = new Set(cur.trustedDomains || []);
        for (const d of mutation.trustedDomains) {
          if (!curSet.has(d)) return "loosening";
        }
      }
      return "tightening";
    }

    case "set_mixed_site_nsfw": {
      const cur = { ...DEFAULT_MIXED_SITE_NSFW, ...(state?.mixedSiteNsfw || {}) };
      const patch = mutation.patch || {};
      for (const key of Object.keys(DEFAULT_MIXED_SITE_NSFW)) {
        if (typeof patch[key] === "boolean" && Boolean(cur[key]) && !patch[key]) {
          return "loosening";
        }
      }
      return "tightening";
    }

    case "add_brain_strict_topics":
    case "remove_brain_context_notes":
      return "tightening";

    case "remove_brain_strict_topics":
    case "add_brain_context_notes":
      return "loosening";

    case "set_telegram_guard": {
      const cur = { ...DEFAULT_TELEGRAM_GUARD, ...(state?.telegramGuard || {}) };
      const patch = mutation.patch || {};
      const boolKeys = [
        "enabled", "lockContentFilter", "hideGlobalSearch",
        "blockUnofficialViewers", "blockForwardedMedia", "blockVideoPlayback",
        "blockUnapprovedMiniApps"
      ];
      for (const key of boolKeys) {
        if (typeof patch[key] === "boolean" && Boolean(cur[key]) && !patch[key]) {
          return "loosening";
        }
      }
      return "tightening";
    }

    case "set_telegram_allowlist": {
      const cur = { ...DEFAULT_TELEGRAM_GUARD, ...(state?.telegramGuard || {}) };
      const curEnabled = Boolean(cur.allowlistEnabled);
      const nextEnabled = typeof mutation.enabled === "boolean" ? mutation.enabled : curEnabled;
      // Initial lock-in with snapshot is tightening; unlocking is loosening.
      if (!curEnabled && nextEnabled) return "tightening";
      if (curEnabled && !nextEnabled) return "loosening";
      if (curEnabled && nextEnabled && Array.isArray(mutation.allowedChats)) {
        const curIds = new Set(normalizeAllowedChatsList(cur.allowedChats).map((c) => c.id));
        const nextList = normalizeAllowedChatsList(mutation.allowedChats);
        for (const c of nextList) {
          if (!curIds.has(c.id)) return "loosening";
        }
      }
      return "tightening";
    }

    case "add_telegram_allowed_chats": {
      const cur = { ...DEFAULT_TELEGRAM_GUARD, ...(state?.telegramGuard || {}) };
      if (!cur.allowlistEnabled) return "tightening";
      const curIds = new Set(normalizeAllowedChatsList(cur.allowedChats).map((c) => c.id));
      const adding = normalizeAllowedChatsList(mutation.chats || []);
      return adding.some((c) => !curIds.has(c.id)) ? "loosening" : "tightening";
    }

    case "remove_telegram_allowed_chats":
      return "tightening";

    default:
      return "loosening";
  }
}

function applyDirect(state, mutation, nowMs) {
  const next = clone(state);
  if (!Array.isArray(next.scopedRules)) next.scopedRules = [];
  if (!Array.isArray(next.standalonePresets)) next.standalonePresets = [];

  switch (mutation.operation) {
    case "add_scoped_rule": {
      const r = clone(mutation.rule || {});
      if (isGlobalMediaRuleInput(r)) {
        throw new Error("ERR_GLOBAL_MEDIA_DISABLED: Global all-sites media blocking is disabled.");
      }
      if (!r.id) r.id = makeId("sr", nowMs);
      if (!r.createdAt) r.createdAt = nowMs;
      if (mutation.sessionDurationSec && mutation.sessionDurationSec > 0) {
        r.expiresAt = nowMs + mutation.sessionDurationSec * 1000;
      }
      const idx = next.scopedRules.findIndex((x) => x.id === r.id);
      if (idx !== -1) next.scopedRules[idx] = r;
      else next.scopedRules.push(r);
      break;
    }

    case "remove_scoped_rule": {
      next.scopedRules = next.scopedRules.filter((r) => r.id !== mutation.targetRuleId);
      break;
    }

    case "update_scoped_rule": {
      const idx = next.scopedRules.findIndex((r) => r.id === mutation.targetRuleId);
      if (idx !== -1) {
        next.scopedRules[idx] = { ...next.scopedRules[idx], ...clone(mutation.rule || {}), id: mutation.targetRuleId };
      } else if (mutation.rule) {
        next.scopedRules.push({ ...clone(mutation.rule), id: mutation.targetRuleId || makeId("sr", nowMs), createdAt: nowMs });
      }
      break;
    }

    case "set_default_delay": {
      next.defaultDelaySec = Math.max(0, Math.round(Number(mutation.delaySec) || 0));
      break;
    }

    case "set_confirm_window": {
      next.confirmWindowSec = Math.max(60, Math.round(Number(mutation.confirmWindowSec) || DEFAULT_CONFIRM_WINDOW_SEC));
      break;
    }

    case "set_safe_search": {
      next.safeSearch = Boolean(mutation.enabled);
      break;
    }

    case "set_youtube_restricted": {
      next.youtubeRestrictedMode =
        mutation.mode === "strict" || mutation.mode === "moderate" ? mutation.mode : "off";
      break;
    }

    case "set_preset": {
      const LEGACY_PRESET_ALIASES = {
        "yt-home": "youtubeHomeFeed",
        "yt-shorts": "youtubeShorts",
        "yt-sidebar": "youtubeSidebarAndEndScreens",
        "yt-comments": "youtubeComments",
        "x-feed": "xTwitterHomeFeed",
        "reddit-feed": "redditHomeFeed",
        "ig-reels": "instagramReelsAndExplore",
        "fb-feed": "facebookFeedAndReels",
        "li-feed": "linkedInFeed"
      };
      const canonicalId = LEGACY_PRESET_ALIASES[mutation.presetId] || mutation.presetId;
      const set = new Set(next.standalonePresets.map((id) => LEGACY_PRESET_ALIASES[id] || id));
      if (mutation.enabled) set.add(canonicalId);
      else set.delete(canonicalId);
      next.standalonePresets = Array.from(set).sort();
      break;
    }

    case "set_visual_shield": {
      if (!next.visualShield) {
        next.visualShield = { enabled: false, mode: "blur", sensitivity: "standard", trustedDomains: [] };
      }
      if (mutation.enabled !== undefined) next.visualShield.enabled = Boolean(mutation.enabled);
      if (mutation.mode === "blur" || mutation.mode === "strict") {
        next.visualShield.mode = mutation.mode;
      }
      if (mutation.sensitivity === "standard" || mutation.sensitivity === "strict") {
        next.visualShield.sensitivity = mutation.sensitivity;
      }
      if (Array.isArray(mutation.trustedDomains)) {
        next.visualShield.trustedDomains = Array.from(
          new Set(mutation.trustedDomains.map((d) => String(d || "").trim().toLowerCase()).filter(Boolean))
        ).sort();
      }
      break;
    }

    case "set_mixed_site_nsfw": {
      next.mixedSiteNsfw = {
        ...DEFAULT_MIXED_SITE_NSFW,
        ...(next.mixedSiteNsfw || {}),
        strictTopics: normalizeBrainList(next.mixedSiteNsfw?.strictTopics, { maxItems: 30, maxLen: 80 }),
        allowedContextNotes: normalizeBrainList(next.mixedSiteNsfw?.allowedContextNotes, { maxItems: 20, maxLen: 100 })
      };
      const patch = mutation.patch || {};
      for (const key of Object.keys(DEFAULT_MIXED_SITE_NSFW)) {
        if (typeof patch[key] === "boolean") {
          next.mixedSiteNsfw[key] = patch[key];
        }
      }
      break;
    }

    case "add_brain_strict_topics": {
      const existing = normalizeBrainList(next.mixedSiteNsfw?.strictTopics, { maxItems: 30, maxLen: 80 });
      const incoming = normalizeBrainList(mutation.topics || [], { maxItems: 30, maxLen: 80 });
      next.mixedSiteNsfw = {
        ...DEFAULT_MIXED_SITE_NSFW,
        ...(next.mixedSiteNsfw || {}),
        strictTopics: normalizeBrainList([...existing, ...incoming], { maxItems: 30, maxLen: 80 }),
        allowedContextNotes: normalizeBrainList(next.mixedSiteNsfw?.allowedContextNotes, { maxItems: 20, maxLen: 100 })
      };
      break;
    }

    case "remove_brain_strict_topics": {
      const removeSet = new Set(normalizeBrainList(mutation.topics || [], { maxItems: 30, maxLen: 80 }));
      const existing = normalizeBrainList(next.mixedSiteNsfw?.strictTopics, { maxItems: 30, maxLen: 80 });
      next.mixedSiteNsfw = {
        ...DEFAULT_MIXED_SITE_NSFW,
        ...(next.mixedSiteNsfw || {}),
        strictTopics: existing.filter((t) => !removeSet.has(t)),
        allowedContextNotes: normalizeBrainList(next.mixedSiteNsfw?.allowedContextNotes, { maxItems: 20, maxLen: 100 })
      };
      break;
    }

    case "add_brain_context_notes": {
      const existing = normalizeBrainList(next.mixedSiteNsfw?.allowedContextNotes, { maxItems: 20, maxLen: 100 });
      const incoming = normalizeBrainList(mutation.notes || [], { maxItems: 20, maxLen: 100 });
      next.mixedSiteNsfw = {
        ...DEFAULT_MIXED_SITE_NSFW,
        ...(next.mixedSiteNsfw || {}),
        strictTopics: normalizeBrainList(next.mixedSiteNsfw?.strictTopics, { maxItems: 30, maxLen: 80 }),
        allowedContextNotes: normalizeBrainList([...existing, ...incoming], { maxItems: 20, maxLen: 100 })
      };
      break;
    }

    case "remove_brain_context_notes": {
      const removeSet = new Set(normalizeBrainList(mutation.notes || [], { maxItems: 20, maxLen: 100 }));
      const existing = normalizeBrainList(next.mixedSiteNsfw?.allowedContextNotes, { maxItems: 20, maxLen: 100 });
      next.mixedSiteNsfw = {
        ...DEFAULT_MIXED_SITE_NSFW,
        ...(next.mixedSiteNsfw || {}),
        strictTopics: normalizeBrainList(next.mixedSiteNsfw?.strictTopics, { maxItems: 30, maxLen: 80 }),
        allowedContextNotes: existing.filter((n) => !removeSet.has(n))
      };
      break;
    }

    case "set_telegram_guard": {
      next.telegramGuard = {
        ...DEFAULT_TELEGRAM_GUARD,
        ...(next.telegramGuard || {}),
        allowedChats: normalizeAllowedChatsList(next.telegramGuard?.allowedChats)
      };
      const patch = mutation.patch || {};
      const boolKeys = [
        "enabled", "lockContentFilter", "hideGlobalSearch",
        "blockUnofficialViewers", "blockForwardedMedia", "blockVideoPlayback",
        "blockUnapprovedMiniApps"
      ];
      for (const key of boolKeys) {
        if (typeof patch[key] === "boolean") {
          next.telegramGuard[key] = patch[key];
        }
      }
      break;
    }

    case "set_telegram_allowlist": {
      next.telegramGuard = {
        ...DEFAULT_TELEGRAM_GUARD,
        ...(next.telegramGuard || {}),
        allowedChats: normalizeAllowedChatsList(
          Array.isArray(mutation.allowedChats) ? mutation.allowedChats : next.telegramGuard?.allowedChats
        )
      };
      if (typeof mutation.enabled === "boolean") {
        next.telegramGuard.allowlistEnabled = mutation.enabled;
      }
      break;
    }

    case "add_telegram_allowed_chats": {
      const existing = normalizeAllowedChatsList(next.telegramGuard?.allowedChats);
      const merged = normalizeAllowedChatsList([...existing, ...(mutation.chats || [])]);
      next.telegramGuard = {
        ...DEFAULT_TELEGRAM_GUARD,
        ...(next.telegramGuard || {}),
        allowedChats: merged
      };
      break;
    }

    case "remove_telegram_allowed_chats": {
      const removeSet = new Set((mutation.peerIds || []).map(normalizeTelegramPeerId).filter(Boolean));
      const existing = normalizeAllowedChatsList(next.telegramGuard?.allowedChats);
      next.telegramGuard = {
        ...DEFAULT_TELEGRAM_GUARD,
        ...(next.telegramGuard || {}),
        allowedChats: existing.filter((c) => !removeSet.has(c.id))
      };
      break;
    }

    case "remove_local_block":
    case "add_local_block":
      // Actual mutation of cg_local_rules is executed by background.js on confirmation/immediate apply.
      break;

    default:
      throw new Error(`Unsupported mutation operation: ${mutation.operation}`);
  }

  next.revision = (Number(next.revision) || 0) + 1;
  return finalizeState(next, nowMs);
}

function dedupeKeyFor(mutation) {
  return JSON.stringify({
    operation: mutation.operation,
    targetRuleId: mutation.targetRuleId || null,
    presetId: mutation.presetId || null,
    localRule: mutation.localRule || null,
    patch: mutation.patch || null,
    enabled: typeof mutation.enabled === "boolean" ? mutation.enabled : null,
    chats: Array.isArray(mutation.chats)
      ? mutation.chats.map((c) => (typeof c === "string" ? c : c?.id)).sort()
      : null,
    topics: Array.isArray(mutation.topics)
      ? normalizeBrainList(mutation.topics, { maxItems: 30, maxLen: 80 })
      : null,
    notes: Array.isArray(mutation.notes)
      ? normalizeBrainList(mutation.notes, { maxItems: 20, maxLen: 100 })
      : null,
    rule: mutation.rule
      ? {
          kind: mutation.rule.kind,
          action: mutation.rule.action,
          scope: mutation.rule.scope,
          mediaFilter: mutation.rule.mediaFilter || null
        }
      : null
  });
}

/**
 * Propose a change against GuardState at `nowMs`.
 * Returns { state, outcome }.
 */
export function proposeChange(state, mutation, nowMs = Date.now()) {
  if (!mutation || !mutation.operation) {
    throw new Error("ERR_INVALID_PAYLOAD: Missing mutation operation.");
  }

  // Strictly block global all-sites media blocking mutations
  if (
    mutation.operation === "set_posture" ||
    mutation.operation === "set_global_media" ||
    (mutation.operation === "add_scoped_rule" && isGlobalMediaRuleInput(mutation.rule))
  ) {
    throw new Error("ERR_GLOBAL_MEDIA_DISABLED: Global all-sites media blocking is not supported in CoreVeto.");
  }

  const classification = classifyMutation(state, mutation);
  const effectiveDelaySec = getEffectiveDelaySec(
    { defaultDelaySec: state?.defaultDelaySec || 0, rules: state?.scopedRules || [] },
    nowMs
  );
  const confirmWindowSec = Math.max(0, Number(state?.confirmWindowSec) || 0);

  if (classification === "tightening" || effectiveDelaySec === 0) {
    const nextState = applyDirect(state, mutation, nowMs);
    return {
      state: nextState,
      outcome: {
        status: "applied",
        classification,
        delayAppliedSec: 0
      }
    };
  }

  const next = clone(state);
  if (!Array.isArray(next.pendingChanges)) next.pendingChanges = [];
  const dedupeKey = dedupeKeyFor(mutation);
  const existing = next.pendingChanges.find(
    (c) =>
      (c.status === "cooling_down" || c.status === "ready_to_confirm") &&
      c.dedupeKey === dedupeKey
  );
  if (existing) {
    return {
      state: next,
      outcome: {
        status: existing.status,
        classification: "loosening",
        changeId: existing.changeId,
        readyAt: existing.readyAt,
        confirmExpiresAt: existing.confirmExpiresAt,
        delayAppliedSec: existing.delayAppliedSec,
        deduplicated: true
      }
    };
  }

  const readyAt = nowMs + effectiveDelaySec * 1000;
  const confirmExpiresAt = confirmWindowSec > 0 ? readyAt + confirmWindowSec * 1000 : null;
  const changeId = makeId("chg", nowMs);

  next.pendingChanges.push({
    changeId,
    operation: mutation.operation,
    targetRuleId: mutation.targetRuleId || null,
    payload: clone(mutation),
    dedupeKey,
    classification: "loosening",
    requestedAt: nowMs,
    delayAppliedSec: effectiveDelaySec,
    readyAt,
    confirmExpiresAt,
    sessionDurationSec: mutation.sessionDurationSec || null,
    status: "cooling_down"
  });

  return {
    state: finalizeState(next, nowMs),
    outcome: {
      status: "cooling_down",
      classification: "loosening",
      changeId,
      readyAt,
      confirmExpiresAt,
      delayAppliedSec: effectiveDelaySec,
      sessionDurationSec: mutation.sessionDurationSec || null
    }
  };
}

/**
 * Reconcile cooldown queue transitions, backward clock-jump guard, and expired ephemeral rules.
 * NEVER auto-applies AND NEVER expires loosening changes: `cooling_down` -> `ready_to_confirm`.
 */
export function reconcileCooldownQueue(state, nowMs = Date.now()) {
  const next = clone(state);
  if (!next.clockGuard) {
    next.clockGuard = { lastSeenWallMs: nowMs, clockAnomaly: false, frozenUntilWallCatchupMs: null };
  }
  if (!Array.isArray(next.pendingChanges)) next.pendingChanges = [];
  if (!Array.isArray(next.scopedRules)) next.scopedRules = [];

  let changed = false;
  const transitionedIds = [];
  const expiredRuleIds = [];

  const lastSeen = Number(next.clockGuard.lastSeenWallMs) || nowMs;
  if (nowMs < lastSeen - CLOCK_ROLLBACK_TOLERANCE_MS) {
    if (!next.clockGuard.clockAnomaly) {
      next.clockGuard.clockAnomaly = true;
      next.clockGuard.frozenUntilWallCatchupMs = lastSeen;
      changed = true;
    }
  } else {
    if (next.clockGuard.clockAnomaly && nowMs >= (next.clockGuard.frozenUntilWallCatchupMs || lastSeen)) {
      next.clockGuard.clockAnomaly = false;
      next.clockGuard.frozenUntilWallCatchupMs = null;
      changed = true;
    }
    if (nowMs > lastSeen) {
      next.clockGuard.lastSeenWallMs = nowMs;
    }
  }

  if (!next.clockGuard.clockAnomaly) {
    const kept = [];
    for (const r of next.scopedRules) {
      if (r.expiresAt != null && r.expiresAt <= nowMs) {
        expiredRuleIds.push(r.id);
        changed = true;
      } else {
        kept.push(r);
      }
    }
    next.scopedRules = kept;

    for (const c of next.pendingChanges) {
      if (c.status === "cooling_down" && nowMs >= c.readyAt) {
        c.status = "ready_to_confirm";
        transitionedIds.push(c.changeId);
        changed = true;
      }
    }
  }

  const finalState = changed ? finalizeState(next, nowMs) : next;
  return {
    state: finalState,
    changed,
    transitionedIds,
    expiredRuleIds,
    clockAnomaly: Boolean(finalState.clockGuard.clockAnomaly)
  };
}

/**
 * Explicitly confirm a loosening change once its cooldown has elapsed.
 * Ready changes never expire — they wait indefinitely until confirmed or aborted.
 */
export function confirmChange(state, changeId, nowMs = Date.now()) {
  const reconciled = reconcileCooldownQueue(state, nowMs);
  let next = reconciled.state;

  if (next.clockGuard?.clockAnomaly) {
    return {
      ok: false,
      errorCode: "ERR_CLOCK_ANOMALY",
      error: "Clock rollback detected. Confirmations are frozen until system time catches up.",
      state: next
    };
  }

  const entry = (next.pendingChanges || []).find((c) => c.changeId === changeId);
  if (!entry) {
    return { ok: false, errorCode: "ERR_NOT_FOUND", error: "Pending change not found.", state: next };
  }
  if (entry.status === "cooling_down") {
    return {
      ok: false,
      errorCode: "ERR_STILL_COOLING_DOWN",
      error: "Cooldown delay has not elapsed yet.",
      readyAt: entry.readyAt,
      state: next
    };
  }
  if (entry.status !== "ready_to_confirm") {
    return {
      ok: false,
      errorCode: "ERR_INVALID_STATE",
      error: `Cannot confirm change from state "${entry.status}".`,
      state: next
    };
  }

  const appliedPayload = clone(entry.payload);
  next = applyDirect(next, appliedPayload, nowMs);
  const updated = next.pendingChanges.find((c) => c.changeId === changeId);
  if (updated) {
    updated.status = "applied";
    updated.confirmedAt = nowMs;
  }
  return { ok: true, state: finalizeState(next, nowMs), changeId, appliedPayload };
}

/**
 * Immediately abort a `cooling_down` or `ready_to_confirm` change (even during clock anomaly).
 */
export function abortChange(state, changeId, nowMs = Date.now()) {
  const next = clone(state);
  const entry = (next.pendingChanges || []).find((c) => c.changeId === changeId);
  if (!entry) {
    return { ok: false, errorCode: "ERR_NOT_FOUND", error: "Pending change not found.", state: next };
  }
  if (entry.status !== "cooling_down" && entry.status !== "ready_to_confirm") {
    return {
      ok: false,
      errorCode: "ERR_INVALID_STATE",
      error: `Cannot abort change in state "${entry.status}".`,
      state: next
    };
  }
  entry.status = "aborted";
  entry.abortedAt = nowMs;
  return { ok: true, state: finalizeState(next, nowMs), changeId };
}

/**
 * Compute earliest upcoming alarm transition epoch ms across cooldown queue, expiries, and schedules.
 */
export function computeNextTransition(state, extraMediaRules = [], nowMs = Date.now()) {
  let earliest = null;
  const consider = (ts) => {
    if (typeof ts === "number" && Number.isFinite(ts) && ts > nowMs) {
      if (earliest === null || ts < earliest) earliest = ts;
    }
  };

  for (const c of state?.pendingChanges || []) {
    if (c.status === "cooling_down") {
      consider(c.readyAt);
    }
  }

  for (const r of state?.scopedRules || []) {
    if (r.expiresAt != null) consider(r.expiresAt);
    if (r.schedule && r.schedule.type !== "always") {
      consider(computeScheduleNextBoundary(r.schedule, nowMs));
    }
  }

  for (const r of extraMediaRules || []) {
    if (typeof r.expiresAtEpochMs === "number") consider(r.expiresAtEpochMs);
  }

  return earliest;
}
