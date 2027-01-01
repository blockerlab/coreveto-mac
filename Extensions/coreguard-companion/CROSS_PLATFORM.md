# CoreVeto Cross-Platform Contract (macOS · Windows · Android)

A single **CoreVeto MV3 extension** (`Extensions/coreguard-companion/`) runs across **macOS**, **Windows**, and **Android** (Edge Android + Firefox Android) using shared policy schemas and graceful platform adaptation (`src/platform.js`).

## 1. Platform Matrix

| Capability | macOS (Chrome/Edge/Brave) | macOS (Firefox) | Windows (Chrome/Edge/Brave) | Windows (Firefox) | Edge Android | Firefox Android |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Managed Policy Push (`storage.managed`)** | `/Library/Managed Preferences/*.plist` | `policies.json` (`3rdparty`) | `HKLM\Software\Policies\...\3rdparty` | `distribution\policies.json` | Enterprise AppConfig (CoreDPC) | Managed config / Standalone |
| **Blocked Sites & Keywords Sync** | Yes | Yes | Yes | Yes | Yes (Managed or Standalone) | Yes (Standalone) |
| **In-Browser Keyword Guard (no OS AX)** | Yes | Yes | Yes | Yes | Yes | Yes |
| **Local Visual Shield (`nsfw_vit_tiny_384_int8.onnx`)** | `offscreen.html` (2 threads) | Event Page (2 threads) | `offscreen.html` (2 threads) | Event Page (2 threads) | `offscreen.html` (1 thread, 750 LRU) | Event Page (1 thread, 750 LRU) |
| **Native Messaging (`com.blockerlab.coreguard`, 5s heartbeat)** | `coreguard-native-host` | `coreguard-native-host` | `CoreGuardNativeHost.exe` | `CoreGuardNativeHost.exe` | Disabled (OS sandbox) | Disabled (OS sandbox) |
| **Desktop Deep Links (`coreveto://`)** | Yes | Yes | Yes | Yes | Hidden | Hidden |
| **Standalone Asymmetric Cooldown (delay + 30m confirm)** | Optional | Optional | Optional | Optional | Primary (for CoreDPC) | Primary |

## 2. Shared Managed Policy Schema (`storage.managed`)

All platforms push the same JSON object matching `managed_schema.json`:
- `schemaVersion` (`1`), `blockPageStyle` (`"standard" | "simple" | "blank"`), `commitmentNote`
- `distractionPresets` (`string[]`)
- `blockedDomains` (`string[]`, concrete hosts, spared by `allowedDomains`)
- `blockedUrlPatterns` (`string[]`, subpath patterns)
- `fleeKeywords` (`string[]`, up to 1,500), `ignoredKeywords` (`string[]`, up to 500)
- `allowedDomains` (`string[]`, up to 500), `allowedUrlPatterns` (`string[]`, up to 500)
- `keywordScannedDomains` (`string[]`, up to 500, optional) & `keywordScannedUrlPatterns` (`string[]`, up to 500, optional) — unblocked sites/subpaths that bypass DNR/hosts blocking while keeping keyword scanning, Context Brain, and Visual Shield active.
- `mediaRules` (per-site only — wildcard `"*"` rejected everywhere)
- `safeSearch` (`boolean`), `youtubeRestrictedMode` (`"off" | "moderate" | "strict"`)
- `visualShield` (`{ enabled: boolean, mode: "strict" | "blur", trustedDomains: string[] }`, **OFF by default**)
- `mixedSiteNsfw` (`{ enabled, reddit, x, bluesky, pixiv, deviantart, tumblr, twitch, contextBrainEnabled, browserAiEnabled, strictTopics: string[], allowedContextNotes: string[] }`)
- `telegramGuard` (`{ enabled, lockContentFilter, hideGlobalSearch, blockUnofficialViewers, blockForwardedMedia, blockVideoPlayback, blockUnapprovedMiniApps, allowlistEnabled, allowedChats: [{ id, title, category }] }`)
- `scopedRules` (optional `site` / `host` / `subpath` / `exact_url` rules with `priorityOffset` and `when` schedules)

## 2b. Native Context Brain Parity (All Apps & In-App Browsers)

| Platform | Text Inspection API | Tier 1 (`<2ms`, Zero Download) | Tier 2 (Optional On-Device LLM) |
| :--- | :--- | :--- | :--- |
| **macOS** (`CoreGuardApp`) | Accessibility (`AXUIElement`) | `CorePolicy.ContextBrain` (shared pure Swift) | Apple `FoundationModels` (macOS 26+, Apple Silicon) |
| **Windows** (`CoreGuardService`) | UI Automation (`IUIAutomation`, incl. WebView2) | Tier 1 Context Brain port | Copilot+ `Phi Silica` (`Microsoft.Windows.AI.Generative`) |
| **Android** (`CoreDPC`) | `AccessibilityService` (native apps & WebViews) | Tier 1 Context Brain port | `AICore` Gemini Nano (supported devices) |

## 3. Native Messaging Host Contract (`com.blockerlab.coreguard`)

Standard WebExtensions stdio framing: **4-byte little-endian `uint32` length prefix + UTF-8 JSON** (max frame 256 KB).

- **Operations:** `hello`, `heartbeat.ping` (every `5000ms`), `selectors.add`, `rules.sync`, `rules.pull`.
- **macOS Registration (auto-written by `coreguardd`):**
  - `/Library/Google/Chrome/NativeMessagingHosts/com.blockerlab.coreguard.json`
  - `/Library/Microsoft/Edge/NativeMessagingHosts/com.blockerlab.coreguard.json`
  - `/Library/Application Support/BraveSoftware/Brave-Browser/NativeMessagingHosts/com.blockerlab.coreguard.json`
  - `/Library/Application Support/Mozilla/NativeMessagingHosts/com.blockerlab.coreguard.json`
- **Windows Registration (`CoreGuardService`):**
  - `HKLM\Software\Google\Chrome\NativeMessagingHosts\com.blockerlab.coreguard` -> path to `com.blockerlab.coreguard.windows.chromium.json`
  - `HKLM\Software\Microsoft\Edge\NativeMessagingHosts\com.blockerlab.coreguard` -> path to `com.blockerlab.coreguard.windows.chromium.json`
  - `HKLM\Software\BraveSoftware\Brave-Browser\NativeMessagingHosts\com.blockerlab.coreguard` -> path to `com.blockerlab.coreguard.windows.chromium.json`
  - `HKLM\Software\Mozilla\NativeMessagingHosts\com.blockerlab.coreguard` -> path to `com.blockerlab.coreguard.windows.firefox.json`
