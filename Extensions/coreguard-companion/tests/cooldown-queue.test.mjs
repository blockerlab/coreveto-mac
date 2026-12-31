// SPDX-License-Identifier: Apache-2.0
// Unit tests for CoreVeto src/cooldown-queue.js and src/native-bridge.js.

import {
  abortChange,
  classifyMutation,
  computeNextTransition,
  confirmChange,
  createDefaultGuardState,
  DEFAULT_CONFIRM_WINDOW_SEC,
  proposeChange,
  reconcileCooldownQueue
} from "../src/cooldown-queue.js";
import { getEffectiveDelaySec, parseWhenString } from "../src/schedule-engine.js";
import { NativeMessagingBridge, NATIVE_HOST_NAME } from "../src/native-bridge.js";

export function runCooldownQueueTests({ test, assert, assertEqual, assertThrows }) {
  const T0 = 1798650000000;
  const SEC = 1000;
  const MIN = 60 * SEC;

  test("cooldown-queue: defaults to delay 0 (zero friction until standalone cooldown enabled)", () => {
    const s = createDefaultGuardState(T0);
    assertEqual(s.defaultDelaySec, 0);
    assertEqual(s.confirmWindowSec, DEFAULT_CONFIRM_WINDOW_SEC);
    assertEqual(s.safeSearch, false);
    assertEqual(s.youtubeRestrictedMode, "off");
  });

  test("cooldown-queue: rejects global all-sites media blocking mutations", () => {
    const s = createDefaultGuardState(T0);
    assertThrows(
      () => proposeChange(s, { operation: "set_global_media", blockImages: true }, T0),
      "ERR_GLOBAL_MEDIA_DISABLED"
    );
    assertThrows(
      () => proposeChange(s, { operation: "set_posture", posture: "classic_media_block" }, T0),
      "ERR_GLOBAL_MEDIA_DISABLED"
    );
    assertThrows(
      () => proposeChange(s, {
        operation: "add_scoped_rule",
        rule: { kind: "media", action: "block", scope: { type: "global", value: "" }, mediaFilter: { types: ["image"] } }
      }, T0),
      "ERR_GLOBAL_MEDIA_DISABLED"
    );
  });

  test("cooldown-queue: classifies tightening vs loosening accurately", () => {
    const s = createDefaultGuardState(T0);
    s.safeSearch = true;
    s.youtubeRestrictedMode = "moderate";
    s.defaultDelaySec = 300;

    assertEqual(classifyMutation(s, { operation: "add_local_block", localRule: { kind: "block-site", host: "x.com" } }), "tightening");
    assertEqual(classifyMutation(s, { operation: "set_default_delay", delaySec: 900 }), "tightening");
    assertEqual(classifyMutation(s, { operation: "set_youtube_restricted", mode: "strict" }), "tightening");
    assertEqual(classifyMutation(s, { operation: "set_preset", presetId: "youtubeShorts", enabled: true }), "tightening");

    assertEqual(classifyMutation(s, { operation: "remove_local_block", localRule: { kind: "block-site", host: "x.com" } }), "loosening");
    assertEqual(classifyMutation(s, { operation: "set_default_delay", delaySec: 60 }), "loosening");
    assertEqual(classifyMutation(s, { operation: "set_safe_search", enabled: false }), "loosening");
    assertEqual(classifyMutation(s, { operation: "set_youtube_restricted", mode: "off" }), "loosening");
    assertEqual(classifyMutation(s, { operation: "set_preset", presetId: "youtubeShorts", enabled: false }), "loosening");
  });

  test("cooldown-queue: tightening applies immediately; loosening waits delay + 30m confirm window (never auto-applies)", () => {
    let s = createDefaultGuardState(T0);
    s = proposeChange(s, { operation: "set_default_delay", delaySec: 600 }, T0).state;
    const tight = proposeChange(s, { operation: "set_safe_search", enabled: true }, T0);
    s = tight.state;
    assertEqual(tight.outcome.status, "applied");
    assertEqual(s.safeSearch, true);

    const loose = proposeChange(s, { operation: "set_safe_search", enabled: false }, T0);
    s = loose.state;
    assertEqual(loose.outcome.status, "cooling_down");
    assertEqual(s.safeSearch, true);

    const cid = loose.outcome.changeId;
    assertEqual(confirmChange(s, cid, T0 + 5 * MIN).errorCode, "ERR_STILL_COOLING_DOWN");

    // At delay expiry (+10m): transitions to ready_to_confirm, does NOT auto-apply
    const rec = reconcileCooldownQueue(s, T0 + 10 * MIN);
    s = rec.state;
    assertEqual(s.pendingChanges[0].status, "ready_to_confirm");
    assertEqual(s.safeSearch, true, "Must NEVER auto-apply loosening without explicit confirmation");

    // Explicit confirm inside 30-min window succeeds
    const confirmed = confirmChange(s, cid, T0 + 25 * MIN);
    assertEqual(confirmed.ok, true);
    assertEqual(confirmed.state.safeSearch, false);
    assertEqual(confirmed.state.pendingChanges[0].status, "applied");
  });

  test("cooldown-queue: stays ready_to_confirm indefinitely (never auto-expires or auto-applies)", () => {
    let s = createDefaultGuardState(T0);
    s.defaultDelaySec = 300;
    s.safeSearch = true;
    const loose = proposeChange(s, { operation: "set_safe_search", enabled: false }, T0);
    // 72 hours later: still ready_to_confirm, never auto-applied, never expired
    const rec = reconcileCooldownQueue(loose.state, T0 + 72 * 60 * MIN);
    assertEqual(rec.state.safeSearch, true, "Must NEVER auto-apply loosening");
    assertEqual(rec.state.pendingChanges[0].status, "ready_to_confirm");
    const lateConfirm = confirmChange(rec.state, loose.outcome.changeId, T0 + 72 * 60 * MIN);
    assertEqual(lateConfirm.ok, true);
    assertEqual(lateConfirm.state.safeSearch, false);
    assertEqual(lateConfirm.state.pendingChanges[0].status, "applied");
  });

  test("cooldown-queue: abortChange cancels immediately", () => {
    let s = createDefaultGuardState(T0);
    s.defaultDelaySec = 300;
    const q = proposeChange(s, { operation: "set_default_delay", delaySec: 0 }, T0);
    const aborted = abortChange(q.state, q.outcome.changeId, T0 + MIN);
    assertEqual(aborted.ok, true);
    assertEqual(aborted.state.pendingChanges[0].status, "aborted");
    assertEqual(aborted.state.defaultDelaySec, 300);
  });

  test("cooldown-queue: duplicate loosening request deduplicates without resetting readyAt", () => {
    let s = createDefaultGuardState(T0);
    s.defaultDelaySec = 600;
    const first = proposeChange(s, { operation: "set_default_delay", delaySec: 60 }, T0);
    const second = proposeChange(first.state, { operation: "set_default_delay", delaySec: 60 }, T0 + 2 * MIN);
    assertEqual(second.outcome.deduplicated, true);
    assertEqual(second.outcome.readyAt, first.outcome.readyAt);
    assertEqual(second.state.pendingChanges.length, 1);
  });

  test("cooldown-queue: clock rollback freezes loosening confirmations until caught up", () => {
    let s = createDefaultGuardState(T0);
    s.defaultDelaySec = 300;
    const q = proposeChange(s, { operation: "set_default_delay", delaySec: 0 }, T0);
    s = reconcileCooldownQueue(q.state, T0 + 10 * MIN).state;
    assertEqual(s.pendingChanges[0].status, "ready_to_confirm");

    const frozen = confirmChange(s, q.outcome.changeId, T0 + 8 * MIN);
    assertEqual(frozen.ok, false);
    assertEqual(frozen.errorCode, "ERR_CLOCK_ANOMALY");

    const caughtUp = reconcileCooldownQueue(frozen.state, T0 + 11 * MIN);
    assertEqual(caughtUp.clockAnomaly, false);
    assertEqual(confirmChange(caughtUp.state, q.outcome.changeId, T0 + 11 * MIN).ok, true);
  });

  test("cooldown-queue: scheduled max delay & computeNextTransition", () => {
    const s = createDefaultGuardState(T0);
    s.defaultDelaySec = 300;
    s.scopedRules.push({
      id: "night-delay",
      kind: "delay",
      action: "block",
      priorityOffset: 0,
      scope: { type: "global", value: "", domainMatchMode: "request" },
      delaySec: 14400,
      schedule: parseWhenString("22:00-06:00"),
      createdAt: T0
    });
    assertEqual(getEffectiveDelaySec({ defaultDelaySec: s.defaultDelaySec, rules: s.scopedRules }, new Date(2026, 11, 30, 12, 0, 0).getTime()), 300);
    assertEqual(getEffectiveDelaySec({ defaultDelaySec: s.defaultDelaySec, rules: s.scopedRules }, new Date(2026, 11, 30, 23, 0, 0).getTime()), 14400);

    const next = computeNextTransition(s, [{ expiresAtEpochMs: T0 + 90 * SEC }], T0);
    assertEqual(next, T0 + 90 * SEC);
  });

  test("native-bridge: uses com.blockerlab.coreguard and degrades cleanly to standalone", () => {
    const bridge = new NativeMessagingBridge({
      runtime: null,
      permissions: null,
      getTelemetry: () => ({ revision: 1, policyDigest: "abc", dnrRuleCount: 2 })
    });
    assertEqual(bridge.hostName, NATIVE_HOST_NAME);
    assertEqual(bridge.hostName, "com.blockerlab.coreguard");
    assertEqual(bridge.isSupported(), false);
    assertEqual(bridge.getStatus().mode, "standalone");
    assertEqual(bridge.getStatus().connected, false);
  });
}
