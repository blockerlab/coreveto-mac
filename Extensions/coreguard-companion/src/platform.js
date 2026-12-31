// SPDX-License-Identifier: Apache-2.0
// Pure cross-platform capability resolver for macOS, Windows, Linux, and Android
// across Chrome, Microsoft Edge (Desktop + Edge Android), Brave, and Firefox.

export function resolvePlatformCapabilities({
  os = "unknown",
  isGecko = false,
  hasOffscreen = false,
  hasNativeMessaging = false,
  hasDnr = true,
  maxDynamicRules = 5000
} = {}) {
  const normOs = String(os || "unknown").toLowerCase();
  const isMobile = normOs === "android";
  const isDesktop = normOs === "mac" || normOs === "win" || normOs === "linux" || normOs === "cros";

  return {
    os: normOs,
    isMobile,
    isDesktop,
    isGecko: Boolean(isGecko),
    supportsDeepLinks: !isMobile, // `coreveto://` works on macOS/Windows desktop, NOT Android
    supportsNativeMessaging: !isMobile && Boolean(hasNativeMessaging),
    supportsOffscreen: Boolean(hasOffscreen),
    supportsResponseHeaders: !isGecko && Boolean(hasDnr),
    maxDynamicRules: Number(maxDynamicRules) > 0 ? Number(maxDynamicRules) : (isGecko ? 5000 : 30000),
    visualConcurrency: isMobile ? 1 : 2,
    visualCacheLimit: isMobile ? 750 : 2000,
    watchdogMinutes: isMobile ? 5 : 1
  };
}

/**
 * Detect live WebExtension runtime capabilities without brittle user-agent sniffing.
 */
export async function detectRuntimeCapabilities(chromeApi = typeof chrome !== "undefined" ? chrome : null) {
  let os = "unknown";
  try {
    if (chromeApi?.runtime?.getPlatformInfo) {
      const info = await chromeApi.runtime.getPlatformInfo();
      if (info?.os) os = info.os;
    }
  } catch {
    // Ignore
  }

  let isGecko = false;
  try {
    isGecko = typeof browser !== "undefined" && typeof browser.runtime?.getBrowserInfo === "function";
  } catch {
    isGecko = false;
  }

  const hasOffscreen = Boolean(
    chromeApi?.offscreen && typeof chromeApi.offscreen.createDocument === "function"
  );
  const hasNativeMessaging = Boolean(
    chromeApi?.runtime &&
      (typeof chromeApi.runtime.sendNativeMessage === "function" ||
        typeof chromeApi.runtime.connectNative === "function")
  );
  const hasDnr = Boolean(chromeApi?.declarativeNetRequest?.updateDynamicRules);
  const maxDynamicRules =
    typeof chromeApi?.declarativeNetRequest?.MAX_NUMBER_OF_DYNAMIC_RULES === "number"
      ? chromeApi.declarativeNetRequest.MAX_NUMBER_OF_DYNAMIC_RULES
      : isGecko
        ? 5000
        : 30000;

  return resolvePlatformCapabilities({
    os,
    isGecko,
    hasOffscreen,
    hasNativeMessaging,
    hasDnr,
    maxDynamicRules
  });
}
