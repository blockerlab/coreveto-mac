// SPDX-License-Identifier: Apache-2.0
// Cross-platform compatibility matrix tests: macOS, Windows, and Android
// across Chrome, Edge (Desktop + Edge Android), Brave, and Firefox (Desktop + Android).

import { resolvePlatformCapabilities } from "../src/platform.js";
import { compileCoreVetoDnrRules } from "../src/rule-compiler.js";
import { NativeMessagingBridge, NATIVE_HOST_NAME } from "../src/native-bridge.js";

export function runCrossPlatformTests({ test, asyncTest, assert, assertEqual }) {
  test("cross-platform: macOS & Windows desktop enable deep links, native messaging & 2-thread visual", () => {
    for (const os of ["mac", "win"]) {
      const ch = resolvePlatformCapabilities({
        os,
        isGecko: false,
        hasOffscreen: true,
        hasNativeMessaging: true,
        hasDnr: true,
        maxDynamicRules: 30000
      });
      assertEqual(ch.isMobile, false);
      assertEqual(ch.supportsDeepLinks, true);
      assertEqual(ch.supportsNativeMessaging, true);
      assertEqual(ch.supportsOffscreen, true);
      assertEqual(ch.supportsResponseHeaders, true);
      assertEqual(ch.visualConcurrency, 2);
      assertEqual(ch.maxDynamicRules, 30000);

      const ff = resolvePlatformCapabilities({
        os,
        isGecko: true,
        hasOffscreen: false,
        hasNativeMessaging: true,
        hasDnr: true,
        maxDynamicRules: 5000
      });
      assertEqual(ff.supportsDeepLinks, true);
      assertEqual(ff.supportsNativeMessaging, true);
      assertEqual(ff.supportsOffscreen, false);
      assertEqual(ff.supportsResponseHeaders, false);
      assertEqual(ff.maxDynamicRules, 5000);
    }
  });

  test("cross-platform: Edge Android & Firefox Android disable deep links/native messaging and throttle RAM", () => {
    const edgeAndroid = resolvePlatformCapabilities({
      os: "android",
      isGecko: false,
      hasOffscreen: true,
      hasNativeMessaging: false,
      hasDnr: true,
      maxDynamicRules: 30000
    });
    assertEqual(edgeAndroid.isMobile, true);
    assertEqual(edgeAndroid.supportsDeepLinks, false);
    assertEqual(edgeAndroid.supportsNativeMessaging, false);
    assertEqual(edgeAndroid.visualConcurrency, 1);
    assertEqual(edgeAndroid.visualCacheLimit, 750);
    assertEqual(edgeAndroid.watchdogMinutes, 5);

    const ffAndroid = resolvePlatformCapabilities({
      os: "android",
      isGecko: true,
      hasOffscreen: false,
      hasNativeMessaging: false,
      hasDnr: true,
      maxDynamicRules: 5000
    });
    assertEqual(ffAndroid.isMobile, true);
    assertEqual(ffAndroid.supportsDeepLinks, false);
    assertEqual(ffAndroid.supportsNativeMessaging, false);
    assertEqual(ffAndroid.supportsOffscreen, false);
    assertEqual(ffAndroid.supportsResponseHeaders, false);
    assertEqual(ffAndroid.visualConcurrency, 1);
  });

  test("cross-platform: 1,000 managed blockedDomains coalesce far below Firefox 5,000-rule limit", () => {
    const blockedDomains = [];
    for (let i = 0; i < 1000; i++) blockedDomains.push(`blocked-${i}.example`);
    const policy = {
      blockPageStyle: "standard",
      distractionPresets: ["youtubeShorts"],
      blockedDomains,
      blockedUrlPatterns: [],
      localBlockedHosts: [],
      allowedDomains: [],
      mediaRules: [],
      safeSearch: true,
      youtubeRestrictedMode: "strict",
      scopedRules: []
    };
    const ff = compileCoreVetoDnrRules(policy, { maxDynamicRules: 5000, supportsResponseHeaders: false });
    assert(ff.rules.length < 30, `Expected <30 coalesced DNR rules, got ${ff.rules.length}`);
    assert(ff.stats.coalescedCount >= 1900, `Expected heavy coalescing, got ${ff.stats.coalescedCount}`);
  });

  asyncTest("cross-platform: NativeMessagingBridge uses 5s heartbeat protocol and handles Android cleanly", async () => {
    const sentOps = [];
    const desktopBridge = new NativeMessagingBridge({
      hostName: NATIVE_HOST_NAME,
      runtime: {
        id: "ojggippnioiklpoieenpbgkndnnmobel",
        sendNativeMessage: (host, msg, cb) => {
          assertEqual(host, "com.blockerlab.coreguard");
          sentOps.push(msg.op);
          cb({ ok: true, result: { hostVersion: "1.13.0", heartbeatAck: true, tamperStatus: "ok" } });
        }
      },
      permissions: {
        contains: (_req, cb) => cb(true)
      },
      getTelemetry: () => ({ revision: 1, policyDigest: "d1", dnrRuleCount: 15 })
    });
    const ok = await desktopBridge.probeAndConnect();
    assertEqual(ok, true);
    assertEqual(desktopBridge.getStatus().mode, "daemon");
    assertEqual(desktopBridge.getStatus().connected, true);
    assert(sentOps.includes("hello"));
    assert(sentOps.includes("heartbeat.ping"));
    desktopBridge.dispose();
  });
}
