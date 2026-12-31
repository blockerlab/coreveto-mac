// SPDX-License-Identifier: Apache-2.0
// Time-window (`when`) schedule parser, DST-safe evaluator, and delay resolver.

export const DAY_LETTERS = ["U", "M", "T", "W", "R", "F", "A"]; // Sun=0 .. Sat=6
const DAY_INDEX = { U: 0, M: 1, T: 2, W: 3, R: 4, F: 5, A: 6 };

function parseTimeToken(token, isEnd) {
  const clean = String(token || "").trim();
  const match = clean.match(/^(\d{1,2})(?::(\d{2}))?$/);
  if (!match) return null;
  const h = Number(match[1]);
  const m = match[2] !== undefined ? Number(match[2]) : 0;
  if (h === 24 && m === 0 && isEnd) return 1440;
  if (h < 0 || h > 23 || m < 0 || m > 59) return null;
  return h * 60 + m;
}

/**
 * Parse a compact `when` schedule expression (e.g., "MWF 9-17", "22:30-06:00", "U A 0-24, M-F 18-22").
 * Returns a `WhenSchedule` object or null if invalid.
 */
export function parseWhenString(expr) {
  if (!expr || typeof expr !== "string") return null;
  const trimmed = expr.trim();
  if (!trimmed || trimmed.toLowerCase() === "always") return { type: "always" };

  const clauses = trimmed.split(",").map((c) => c.trim()).filter(Boolean);
  if (clauses.length === 0) return null;

  const items = [];
  for (const clause of clauses) {
    // Separate optional day prefix from time range
    const m = clause.match(/^([UMTWRFA-]+)?\s*(\d{1,2}(?::\d{2})?)\s*-\s*(\d{1,2}(?::\d{2})?)$/i);
    if (!m) return null;

    let days = [...DAY_LETTERS];
    if (m[1]) {
      const daySpec = m[1].toUpperCase();
      days = [];
      for (let i = 0; i < daySpec.length; i++) {
        if (i + 2 < daySpec.length && daySpec[i + 1] === "-") {
          const startIdx = DAY_INDEX[daySpec[i]];
          const endIdx = DAY_INDEX[daySpec[i + 2]];
          if (startIdx === undefined || endIdx === undefined) return null;
          let cur = startIdx;
          for (let step = 0; step < 7; step++) {
            const letter = DAY_LETTERS[cur];
            if (!days.includes(letter)) days.push(letter);
            if (cur === endIdx) break;
            cur = (cur + 1) % 7;
          }
          i += 2;
        } else {
          const ch = daySpec[i];
          if (DAY_INDEX[ch] === undefined) return null;
          if (!days.includes(ch)) days.push(ch);
        }
      }
    }

    const startMin = parseTimeToken(m[2], false);
    const endMin = parseTimeToken(m[3], true);
    if (startMin === null || endMin === null || startMin === endMin) return null;

    items.push({
      type: "weekly",
      days,
      windows: [{ startMin, endMin }]
    });
  }

  return items.length === 1 ? items[0] : { type: "composite", op: "union", items };
}

/**
 * Evaluate whether a `WhenSchedule` is active at `nowMs` using local wall-clock time (DST-safe).
 */
export function isScheduleActive(schedule, nowMs) {
  if (!schedule || schedule.type === "always") return true;

  if (schedule.type === "ephemeral") {
    return nowMs >= schedule.startAt && nowMs < schedule.endAt;
  }

  if (schedule.type === "composite") {
    const items = Array.isArray(schedule.items) ? schedule.items : [];
    if (items.length === 0) return true;
    return schedule.op === "intersection"
      ? items.every((s) => isScheduleActive(s, nowMs))
      : items.some((s) => isScheduleActive(s, nowMs));
  }

  if (schedule.type === "weekly") {
    const d = new Date(nowMs);
    const dayIdx = d.getDay(); // 0=Sun..6=Sat
    const prevDayIdx = (dayIdx + 6) % 7;
    const minOfDay = d.getHours() * 60 + d.getMinutes();

    const daySet = new Set(Array.isArray(schedule.days) ? schedule.days : DAY_LETTERS);
    const windows = Array.isArray(schedule.windows) ? schedule.windows : [];

    for (const w of windows) {
      if (w.endMin > w.startMin) {
        // Normal same-day window [startMin, endMin)
        if (daySet.has(DAY_LETTERS[dayIdx]) && minOfDay >= w.startMin && minOfDay < w.endMin) {
          return true;
        }
      } else if (w.endMin < w.startMin) {
        // Midnight-wrapping window: [startMin, 1440) on day d, [0, endMin) on day (d + 1) % 7
        if (daySet.has(DAY_LETTERS[dayIdx]) && minOfDay >= w.startMin) {
          return true;
        }
        if (daySet.has(DAY_LETTERS[prevDayIdx]) && minOfDay < w.endMin) {
          return true;
        }
      }
    }
    return false;
  }

  return true;
}

/**
 * Compute the next epoch-ms timestamp where `schedule` flips active <-> inactive.
 * Returns null if no boundary exists within the next 8 days.
 */
export function computeScheduleNextBoundary(schedule, nowMs) {
  if (!schedule || schedule.type === "always") return null;

  if (schedule.type === "ephemeral") {
    if (nowMs < schedule.startAt) return schedule.startAt;
    if (nowMs < schedule.endAt) return schedule.endAt;
    return null;
  }

  if (schedule.type === "composite") {
    let earliest = null;
    for (const item of schedule.items || []) {
      const b = computeScheduleNextBoundary(item, nowMs);
      if (b !== null && (earliest === null || b < earliest)) earliest = b;
    }
    return earliest;
  }

  if (schedule.type === "weekly") {
    const initial = isScheduleActive(schedule, nowMs);
    // Align to next whole minute and scan up to 8 days (covers full week + DST folds).
    const firstMin = Math.floor(nowMs / 60000) * 60000 + 60000;
    const maxSteps = 8 * 24 * 60;
    // Fast-path: collect candidate wall-clock boundaries for the next 8 days
    const candidates = [];
    const base = new Date(nowMs);
    for (let dayOffset = 0; dayOffset <= 8; dayOffset++) {
      for (const w of schedule.windows || []) {
        for (const minVal of [w.startMin, w.endMin]) {
          const h = minVal === 1440 ? 24 : Math.floor(minVal / 60);
          const m = minVal === 1440 ? 0 : minVal % 60;
          const dt = new Date(
            base.getFullYear(),
            base.getMonth(),
            base.getDate() + dayOffset,
            h,
            m,
            0,
            0
          );
          const ts = dt.getTime();
          if (ts > nowMs) candidates.push(ts);
        }
      }
    }
    candidates.sort((a, b) => a - b);
    for (const ts of candidates) {
      if (isScheduleActive(schedule, ts) !== initial) {
        return ts;
      }
    }
    // Fallback DST fold scan if local constructor skipped/repeated a boundary
    for (let step = 0; step < Math.min(maxSteps, 48 * 60); step++) {
      const ts = firstMin + step * 60000;
      if (isScheduleActive(schedule, ts) !== initial) return ts;
    }
    return null;
  }

  return null;
}

/**
 * Compute active effective delay in seconds at `nowMs`.
 * Policy: max(defaultDelaySec, ...activeDelayRules), unless a priorityOffset > 0 delay rule overrides.
 */
export function getEffectiveDelaySec(policy, nowMs) {
  const baseDelay = Math.max(0, Number(policy?.defaultDelaySec) || 0);
  const rules = Array.isArray(policy?.rules) ? policy.rules : [];

  const activeDelayRules = rules.filter(
    (r) =>
      r.kind === "delay" &&
      typeof r.delaySec === "number" &&
      r.delaySec >= 0 &&
      (r.expiresAt == null || r.expiresAt > nowMs) &&
      isScheduleActive(r.schedule, nowMs)
  );

  if (activeDelayRules.length === 0) return baseDelay;

  let maxPriority = 0;
  for (const r of activeDelayRules) {
    if ((r.priorityOffset || 0) > maxPriority) maxPriority = r.priorityOffset || 0;
  }

  if (maxPriority > 0) {
    const boosted = activeDelayRules.filter((r) => (r.priorityOffset || 0) === maxPriority);
    return Math.max(...boosted.map((r) => r.delaySec));
  }

  return Math.max(baseDelay, ...activeDelayRules.map((r) => r.delaySec));
}

/**
 * Format a schedule as a compact human-readable label.
 */
export function formatScheduleLabel(schedule) {
  if (!schedule || schedule.type === "always") return "Always";
  if (schedule.type === "ephemeral") {
    return `Until ${new Date(schedule.endAt).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}`;
  }
  if (schedule.type === "weekly") {
    const d = (schedule.days || []).join("");
    const w = (schedule.windows || [])
      .map((win) => {
        const fmt = (m) => {
          if (m === 1440) return "24:00";
          const hh = String(Math.floor(m / 60)).padStart(2, "0");
          const mm = String(m % 60).padStart(2, "0");
          return `${hh}:${mm}`;
        };
        return `${fmt(win.startMin)}-${fmt(win.endMin)}`;
      })
      .join(",");
    return `${d || "Daily"} ${w}`;
  }
  if (schedule.type === "composite") {
    return (schedule.items || []).map(formatScheduleLabel).join(", ");
  }
  return "Custom";
}
