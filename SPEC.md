# Blocker Lab Guard Extension — Clean-Room Technical Specification

> **SPDX-License-Identifier:** `Apache-2.0`
> **Status:** Draft Specification v1.1 (Merged into published CoreVeto Extension)
> **Document Owner:** Blocker Lab
> **Last Updated:** 2026-12-30
>
> **Product Alignment Note:** These capabilities are implemented **in-place** inside the existing, published **CoreVeto** extension (`Extensions/coreguard-companion/`, Gecko ID `coreveto@blockerlab.com`) rather than as a separate extension. By product policy, **global all-sites image/video blocking is intentionally excluded** — media blocking is strictly scoped to concrete sites, hosts, subpaths, or exact URLs.

---

## Table of Contents

1. [Document Metadata, Scope & Clean-Room Provenance](#1-document-metadata-scope--clean-room-provenance)
2. [Publicly Documented User-Facing Capability Analysis (Plucky & Plucky Lite)](#2-publicly-documented-user-facing-capability-analysis-plucky--plucky-lite)
3. [System Architecture & Cross-Browser Manifest V3 Matrix](#3-system-architecture--cross-browser-manifest-v3-matrix)
4. [Canonical Data Model & Rule Schema](#4-canonical-data-model--rule-schema)
5. [Rule Precedence & Conflict Resolution Specification](#5-rule-precedence--conflict-resolution-specification)
6. [Network & Media Blocking Engine (`declarativeNetRequest`)](#6-network--media-blocking-engine-declarativenetrequest)
7. [DOM Media Suppression & Element Hiding Engine (`MutationObserver`)](#7-dom-media-suppression--element-hiding-engine-mutationobserver)
8. [Delayed Rule Engine & Time-Window (`when`) Scheduler (`chrome.alarms`)](#8-delayed-rule-engine--time-window-when-scheduler-chromealarms)
9. [Native Messaging Protocol & Daemon Integration](#9-native-messaging-protocol--daemon-integration)
10. [User Experience & Information Architecture](#10-user-experience--information-architecture)
11. [Security, Privacy & Honest Threat Model](#11-security-privacy--honest-threat-model)
12. [Verification & Test Strategy (Future Implementation Blueprint)](#12-verification--test-strategy-future-implementation-blueprint)

---

## 1. Document Metadata, Scope & Clean-Room Provenance

### 1.1 Project Identity & License

- **Product Name:** **Blocker Lab Guard Extension** (aligned with the Blocker Lab CoreGuard / CoreVeto ecosystem).
- **License:** Apache License 2.0 (`SPDX-License-Identifier: Apache-2.0`).
- **Extension Standard:** WebExtensions **Manifest V3 (MV3)** only. No Manifest V2 APIs (`blocking webRequest`, persistent background pages) are required.
- **Target Browsers & Platforms:**
  - Google Chrome (Desktop, **121+**, with optional `responseHeaders` enhancement on **128+**)
  - Microsoft Edge (Desktop, **121+** / **128+**)
  - **Microsoft Edge for Android** (MV3 mobile add-ons)
  - Brave Browser (Desktop, **121+** / **128+**)
  - Mozilla Firefox (Desktop, **128+** / **140+**)
  - Mozilla Firefox for Android (**142+**)

### 1.2 Clean-Room Provenance Statement

This specification is an original, clean-room engineering design. All behavioral references to **Plucky** and **Plucky Lite** were gathered strictly from publicly documented, user-facing descriptions published on `docs.pluckeye.net`, `u.pluckeye.net`, and public browser vendor documentation (MDN Web Docs, Chrome for Developers, Microsoft Edge Extensions docs).

- **No proprietary source code, binaries, rule databases, or reverse-engineered internals** from Plucky / Pluckeye or any third-party product were inspected, copied, or derived from.
- All algorithms, schemas, wire protocols, DNR priority mappings, DOM suppression strategies, and UX workflows defined below are original designs built exclusively on public WebExtension standards: `declarativeNetRequest`, `MutationObserver`, CSS injection, `chrome.alarms`, `chrome.storage`, and Native Messaging.

### 1.3 Operating Modes

| Mode | Description | Primary Analogy | Host Requirement |
| :--- | :--- | :--- | :--- |
| **Standalone Mode** | Pure MV3 browser extension using local storage, `declarativeNetRequest`, content scripts, and `chrome.alarms`. | Similar in scope to browser-only self-control tools (e.g., Plucky Lite). | None (works on Desktop + **Edge Android** + Firefox Android). |
| **Daemon-Backed Mode** | Desktop MV3 extension paired over **Native Messaging** with a local system daemon (`com.blockerlab.guard` / CoreGuard host `com.blockerlab.coreguard`). | System-reinforced filtering where OS policy, monotonic clocks, and tamper controls back the browser. | Desktop OS with installed native host binary & manifest. |

---

## 2. Publicly Documented User-Facing Capability Analysis (Plucky & Plucky Lite)

Public documentation positions **Plucky** as a self-control internet filter whose defining feature is separating impulsive decisions from intentional ones via configurable **delays**. **Plucky Lite** refers specifically to the browser-extension-only deployment model:

- **Scope:** In Plucky Lite, a protected "device" is merely an individual browser profile rather than an entire operating system.
- **Bypassability:** Without a system-level component, extension-only tools can be bypassed by switching to another browser, disabling/uninstalling the extension, or opening unmanaged private windows.
- **Platform Reality:** Modern Chromium browsers deprecated Manifest V2, severely restricting legacy MV2 extension architectures on Chrome and Brave. Edge and Firefox remained the primary desktop targets in Plucky's documentation, while Android required alternative workarounds (e.g., dedicated browsers or third-party launchers). Building **Blocker Lab Guard Extension** natively on **Manifest V3** eliminates the MV2 deprecation wall across Chrome, Edge (Desktop & Android), Brave, and Firefox.

The five publicly documented user-facing capability areas analyzed for clean-room parity are summarized below.

### 2.1 Media Blocking (Images & Videos)

- **Allowlist-First ("Classic") vs. Blocklist-First Posture:**
  - The classic posture blocks images and videos globally by default (`block image/`, `block video/`) while leaving HTML text, stylesheets, and navigation usable, letting users deliberately allow media only on specific sites or pages.
  - A standard (blocklist-first) posture keeps media visible by default and lets users selectively block media per site or globally.
- **Granular Media / MIME Targeting:**
  - Users expect control over major media categories (`image`, `video`, `audio`) as well as narrower subtypes such as animated GIFs (`image/gif`) and vector icons (`image/svg+xml`). Allowing SVG icons globally is a widely documented usability pattern because small UI glyphs preserve layout legibility without exposing photographic media.
- **Page Context vs. Third-Party CDN Subtlety:**
  - When images are blocked globally and a user allows images on `example.com`, the actual `<img>` requests frequently originate from `cdn.example.com` or an unrelated CDN host. Users think in terms of *"allow images while I am on `example.com`"* (initiator/page context), not hunting down every CDN domain.
- **Optional Keyword-Based Stripping ("blot"-style) & Strict Link Blocking ("flee"-style):**
  - Public docs describe stripping media on pages matching sensitive words/URLs (keeping text readable) and blocking entire pages containing disallowed references. In a clean-room MV3 extension, these are optional, opt-in future extensions layered on top of the core media engine rather than mandatory network proxies.
- **Visual Presentation:**
  - Blocked images and videos must not leave broken UX or endlessly auto-playing audio. Users expect either clean layout collapse or a neutral, non-distracting placeholder box with zero external network fetches.

### 2.2 Rule Precedence (Site vs. Subpath vs. Exact URL)

- **Core Mental Model:** More specific rules override broader rules:
  - Global fallback (`otherwise`) < global media type < registrable domain/site (`example.com`) < subdomain/host (`www.example.com`) < URL subpath (`https://example.com/docs/`) < deeper URL subpath (`https://example.com/docs/guides/`) < exact URL.
- **Explicit Priority Overrides:**
  - Public docs describe explicit priority boosters/reducers (up to three levels, e.g., `+`..`+++` and `-`..`---`) plus global blackout switches (`block everything`) that intentionally override normal specificity—for example, enforcing a strict study/sleep blackout that supersedes ordinary site allows.
- **Known User Pain Point:**
  - Plucky's documentation explicitly warns users *not to mix host rules and URL rules* on the same site because overlapping subdomain, path, and media-host contexts can surprise users.
- **Clean-Room Improvement:**
  - **Blocker Lab Guard Extension** replaces implicit guesswork with a **single deterministic, mathematically defined specificity ladder** (Section 5) and a built-in **Verdict Inspector** that explains *exactly* which rule won, which rules were shadowed, and why.

### 2.3 Delayed Rule Changes (Anti-Impulse Friction)

- **Core Invariant:**
  - **Tightening is immediate; loosening is delayed.** Adding a block, hiding a DOM element, or increasing the delay takes effect immediately. Adding an allow, removing a block, unhiding an element, or decreasing the delay waits until the active delay elapses. When delay is `0`, all changes are immediate.
- **Pending Queue ("Future" & "Abort"):**
  - Users can inspect queued changes waiting to mature (showing the exact countdown and effective wall-clock timestamp) and cancel ("abort") any pending change instantly.
- **Temporary Access Windows (`now+<duration>`):**
  - Public docs highlight a frequent UX footgun: if the active delay is 50 minutes and a user schedules a temporary allow for `now+40m`, the window expires *before* the delay finishes, resulting in a silent no-op unless the user manually adds delay + window (`now+90m`).
  - **Clean-Room Improvement:** When requesting a temporary session of duration `W` under active delay `D`, Blocker Lab Guard computes `effectiveAt = now + D` and `expiresAt = effectiveAt + W`, displaying *"Activates in 50m, then stays open for 40m (expires at HH:MM)"* with zero mental arithmetic.

### 2.4 Time-Window (`when`) Schedules

- **Recurring Weekly Windows:**
  - Compact day-of-week letters (`U`=Sun, `M`=Mon, `T`=Tue, `W`=Wed, `R`=Thu, `F`=Fri, `A`=Sat; also accepting ISO weekday names in UI) paired with 24-hour time ranges (e.g., `09:00-17:00`), multiple comma-separated intervals, and midnight-wrapping ranges (e.g., `22:00-06:00`).
- **Scheduled Rules & Overrides:**
  - Blocking or unblocking sites/subpaths only during configured windows (e.g., allow a social site only `M 12:00-13:00`).
  - Hiding distracting DOM elements only during work/study hours (e.g., hide feeds `M-F 09:00-17:00`).
- **Scheduled Delay Changes:**
  - Varying the active delay based on time/day (e.g., `20m` during daytime, `4h` after `17:00` and all day Fridays/weekends).
- **Ephemeral / One-Shot Windows:**
  - Temporary allow rules that automatically expire and purge themselves once their end timestamp passes.

### 2.5 DOM Element Hiding

- **Scoped CSS Selector Rules:**
  - Removing distracting page regions (homepage feeds, recommendation sidebars, comments sections, miniplayers, shorts shelves) using standard CSS selectors scoped to a domain, host, subpath, or exact URL.
- **Subpath Exceptions (Unhide):**
  - Hiding a selector broadly on a domain while allowing it on a specific subpath (e.g., hide `#sidebar` on `example.com`, unhide `#sidebar` on `example.com/reference`).
- **Schedule-Gated Hiding:**
  - Applying selector hiding only while an attached `when` schedule is active.

---

## 3. System Architecture & Cross-Browser Manifest V3 Matrix

### 3.1 High-Level Component Architecture

```mermaid
flowchart TD
    UI["Popup / Options / Blocked Interstitial UI"] --> BG["Background Coordinator (Service Worker / Event Page)"]
    BG --> PE["Policy & Precedence Engine"]
    BG --> DQ["Delay Queue & when Schedule Engine (chrome.alarms)"]
    PE --> DNR["DNR Rule Compiler (declarativeNetRequest)"]
    PE --> ST["Local Storage & Digest (chrome.storage.local)"]
    DQ --> ST
    BG --> CS["Content Script Engine (document_start CSS + MutationObserver)"]
    CS --> PK["On-Demand Element Picker (picker.js)"]
    BG -.-> NM["Native Messaging Bridge (com.blockerlab.guard, Desktop Only)"]
    NM -.-> DM["Local System Daemon (CoreGuard Host)"]
```

- **Background Coordinator:** Stateless, event-driven orchestrator (`background.js`). Never assumes persistent in-memory state survives browser idle termination; hydrates from `chrome.storage.local` (or Native Host when connected) on every wakeup.
- **Policy & Precedence Engine:** Validates rules, resolves conflicts via the deterministic specificity ladder, powers the Verdict Inspector, and emits normalized active rulesets.
- **Delay Queue & Schedule Engine:** Classifies mutations as tightening/loosening, manages pending changes with clock-rollback guards, parses `when` schedules, and registers `chrome.alarms` transitions.
- **DNR Rule Compiler:** Translates active network/media rules into coalesced `declarativeNetRequest` dynamic rules within the host browser's rule budget.
- **Content Script Engine:** Runs at `document_start` in `all_frames: true` to inject zero-FOUC CSS, enforce non-network media blocking (`data:`, `blob:`, `<video>`, `<audio>`, `background-image`, SVG thresholds, `<canvas>`, Shadow DOM), gate subpath media exceptions, and track SPA route changes.
- **On-Demand Element Picker:** Programmatically injected only when the user clicks "Hide Element" — zero runtime cost during normal browsing.
- **Optional Native Messaging Bridge:** Desktop-only transport linking the extension to a local system daemon for monotonic-clock enforcement, managed policy sync, and system-level tamper resistance.

### 3.2 Cross-Browser Manifest V3 Compatibility Matrix

| Capability / API | Chrome (Desktop) | Edge (Desktop) | **Edge (Android)** | Brave (Desktop) | Firefox (Desktop) | Firefox (Android) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Manifest Version** | MV3 (121+) | MV3 (121+) | MV3 (curated add-ons) | MV3 (121+) | MV3 (128+ / 140+) | MV3 (142+) |
| **`background` Manifest Key** | `service_worker` | `service_worker` | `service_worker` | `service_worker` | `scripts` (Event Page) | `scripts` (Event Page) |
| **`MAX_NUMBER_OF_DYNAMIC_RULES`** | **30,000** | **30,000** | **30,000** (RAM-sensitive) | **30,000** | **5,000** | **5,000** |
| **DNR `responseHeaders` Matching** | **Yes** (128+) | **Yes** (128+) | Feature-detect at runtime | **Yes** (128+) | **No** (fallback active) | **No** (fallback active) |
| **`declarativeNetRequest` Actions** | `block`, `allow`, `redirect`, `modifyHeaders` | Same | Same | Same | Same | Same |
| **`chrome.alarms` Min Period** | 30 sec (120+) | 30 sec (120+) | **Throttled by Android Doze** | 30 sec | 1 min | Throttled by Android Doze |
| **`chrome.storage.local`** | Full | Full | Full (avoid heavy JSON churn) | Full | Full | Full |
| **`nativeMessaging`** | **Yes** | **Yes** | **No** (OS sandbox) | **Yes** | **Yes** | **No** (OS sandbox) |
| **Managed Policy Storage** | `storage.managed` | `storage.managed` | Limited / None | `storage.managed` | `storage.managed` | Limited / None |
| **Data Collection Declaration** | Store privacy form | Store privacy form | Store privacy form | Chrome Web Store | `data_collection_permissions: {"required":["none"]}` | Same |

### 3.3 Unified Cross-Browser `manifest.json` Strategy

To ship a single codebase across Chromium and Gecko:

```json
{
  "manifest_version": 3,
  "background": {
    "service_worker": "background.js",
    "scripts": ["background.js"]
  },
  "permissions": [
    "declarativeNetRequest",
    "storage",
    "tabs",
    "alarms",
    "scripting"
  ],
  "optional_permissions": [
    "nativeMessaging"
  ],
  "host_permissions": [
    "<all_urls>"
  ],
  "browser_specific_settings": {
    "gecko": {
      "id": "guard@blockerlab.com",
      "strict_min_version": "140.0",
      "data_collection_permissions": {
        "required": ["none"]
      }
    },
    "gecko_android": {
      "strict_min_version": "142.0"
    }
  }
}
```

- **Runtime Capability Detection (No User-Agent Sniffing):**
  - Query `chrome.declarativeNetRequest.MAX_NUMBER_OF_DYNAMIC_RULES` to set the dynamic rule compiler budget (`5000` on Firefox, `30000` on Chromium).
  - Probe `responseHeaders` support safely before emitting header-conditioned rules (fallback to `resourceTypes` + URL patterns + content-script gating when unsupported).
  - Probe `nativeMessaging` availability and desktop host reachability; on **Edge Android** and **Firefox Android** (or desktops without a daemon), immediately activate Standalone Mode with no error dialogs.
- **Mobile Constraints (Edge Android & Firefox Android):**
  - **Responsive Popup UI:** Viewport-safe layout (`max-width: 100vw`, large touch targets `>= 44px`, zero hover-only controls).
  - **Batched Storage I/O:** Debounce non-critical writes (e.g., activity log ring buffer) to prevent mobile flash storage stalls; flush critical rule mutations immediately.
  - **Aggressive Lifecycle Recovery:** Android kills background service workers quickly and delays alarms during Doze/App Standby. Every navigation event, tab activation, and popup open invokes idempotent `reconcileState()` (Section 8.4).

---

## 4. Canonical Data Model & Rule Schema

All persisted state is strictly versioned JSON validated at load/import boundaries.

### 4.1 TypeScript Interface Definitions

```ts
export type PolicyPosture = "classic_media_block" | "standard";
export type RuleKind = "network" | "media" | "cosmetic" | "delay";
export type RuleAction = "allow" | "block" | "hide" | "unhide";
export type ScopeType = "global" | "site" | "host" | "subpath" | "exact_url";
export type DomainMatchMode = "initiator" | "request" | "both";
export type MediaType = "image" | "video" | "audio" | "svg" | "gif" | "all";
export type RuleSource = "user" | "preset" | "managed" | "daemon";
export type DayOfWeek = "U" | "M" | "T" | "W" | "R" | "F" | "A";

export interface PolicyDocument {
  schemaVersion: 1;
  revision: number;
  updatedAt: number;              // Epoch ms (UTC)
  posture: PolicyPosture;
  defaultDelaySec: number;        // >= 0; 0 means immediate changes
  mediaOptions: {
    allowSmallSvgPx: number;      // e.g., 32 (0 disables heuristic)
    placeholderMode: "collapse" | "neutral_box";
    subpathMediaMode: "hybrid" | "strict_network_only";
    blockCanvasInStrictMode: boolean;
  };
  rules: GuardRule[];
  pendingChanges: PendingChange[];
  clockGuard: {
    lastSeenWallMs: number;
    clockAnomaly: boolean;
    frozenUntilWallCatchupMs: number | null;
  };
  digestSha256: string;           // Integrity check over canonicalized body
}

export interface GuardRule {
  id: string;                     // Stable UUID or deterministic slug
  kind: RuleKind;
  action: RuleAction;
  priorityOffset: -3 | -2 | -1 | 0 | 1 | 2 | 3;
  scope: {
    type: ScopeType;
    value: string;                // "", "example.com", "sub.example.com", "https://example.com/path/"
    domainMatchMode: DomainMatchMode;
  };
  mediaFilter?: {
    types: MediaType[];
    allowSmallSvgPx?: number;
  };
  selectors?: string[];           // Required when kind === "cosmetic"
  schedule?: WhenSchedule;        // Omitted => always active
  delaySec?: number;              // Required when kind === "delay"
  expiresAt?: number | null;      // Epoch ms for one-shot temporary rules
  createdAt: number;
  source: RuleSource;
  note?: string;
}

export type WhenSchedule =
  | { type: "always" }
  | {
      type: "weekly";
      days: DayOfWeek[];          // ["M","T","W","R","F"]
      windows: Array<{
        startMin: number;         // 0..1439 (local wall-clock minutes from 00:00)
        endMin: number;           // 1..1440; if endMin < startMin => wraps midnight
      }>;
    }
  | {
      type: "ephemeral";
      startAt: number;            // Epoch ms
      endAt: number;              // Epoch ms (> startAt)
    }
  | {
      type: "composite";
      op: "union" | "intersection";
      items: WhenSchedule[];
    };

export interface PendingChange {
  changeId: string;
  operation:
    | "add_rule"
    | "remove_rule"
    | "update_rule"
    | "set_default_delay"
    | "set_posture"
    | "import_patch";
  targetRuleId?: string;
  payload: unknown;
  classification: "tightening" | "loosening";
  requestedAt: number;            // Epoch ms when user submitted request
  delayAppliedSec: number;        // Effective delay captured at requestedAt
  effectiveAt: number;            // Epoch ms when change matures
  sessionDurationSec?: number;    // For temporary allow: expiresAt = effectiveAt + sessionDurationSec
  status: "pending" | "applied" | "aborted";
}
```

### 4.2 Canonical Normalization Rules

- **Hosts & Sites:** Lowercased, trimmed, punycode-normalized (IDNA ASCII), stripped of leading `*.` and trailing `.`.
  - `site`: registrable domain (eTLD+1, computed via bundled compact Public Suffix List subset), matching the apex domain and all subdomains.
  - `host`: exact hostname (e.g., `docs.example.com` does not match `api.example.com`).
- **Subpaths:** Lowercased scheme+host, normalized percent-encoding, fragment (`#...`) stripped, trailing segment delimiter enforced unless explicit prefix match is specified. `/news` matches `/news` and `/news/...`, **never** `/newsletter`.
- **Exact URLs:** Scheme + host + path + sorted query string (fragment stripped).
- **Selectors:** Trimmed and validated prior to storage (see Section 7.2).

---

## 5. Rule Precedence & Conflict Resolution Specification

### 5.1 Deterministic Specificity Ladder

When evaluating any active rule set (only rules whose `schedule` is active and whose `expiresAt` is null or in the future participate), competing rules matching the same request or DOM context are ranked lexicographically by the following 5-tuple (highest wins):

| Rank Key | Field | Range / Ordering | Semantics |
| :---: | :--- | :--- | :--- |
| **1 (Primary)** | `priorityOffset` | `+3 > +2 > +1 > 0 > -1 > -2 > -3` | Explicit user override (e.g., `+3` scheduled blackout overrides normal `0` allow rules). |
| **2** | `scopeRank` | `exact_url (5) > subpath (4) > host (3) > site (2) > global_media (1) > global_fallback (0)` | More specific context always wins at equal `priorityOffset`. |
| **3** | `contextDepth` | Subpath: normalized segment depth, then path length; Host: DNS label count | `/a/b/c` beats `/a/b`; `a.b.example.com` beats `b.example.com`. |
| **4** | `mediaSpecificity` | Subtype (`svg`, `gif`) `2` > major type (`image`, `video`, `audio`) `1` > `all` `0` | `allow image/svg+xml` beats `block image/` at equal scope & priority. |
| **5 (Tie-Breaker)** | `actionTieBreaker` | **Fail-closed:** `block` / `hide` (`1`) beats `allow` / `unhide` (`0`) | Guarantees identical-rank conflicts never fail open. |

- **Special Case — `delay` Rules:** Delay rules do not use fail-closed block/allow tie-breaking. At any timestamp `t`, the **effective delay** is the maximum of `defaultDelaySec` and every currently active `delay` rule:
  $$\text{effectiveDelay}(t) = \max\left(\text{defaultDelaySec},\; \{r.\text{delaySec} \mid r \in \text{activeDelayRules}(t)\}\right)$$
  (A `priorityOffset` > 0 `delay` rule may explicitly override lower-priority delay rules when a user deliberately configures a shorter window override with delay-guarded edits.)

### 5.2 Initiator Context vs. Request Host Context

Every subresource rule explicitly stores `domainMatchMode`:

- **`initiator` (Default for user-facing "Allow images on this site"):** Matches the top-level page/frame where media is *displayed*. Example: `allow site example.com image` (`domainMatchMode: "initiator"`) allows images displayed on `https://example.com/article` even when fetched from `https://cdn.example.net/photo.jpg`.
- **`request`:** Matches the destination URL being fetched. Example: `block site tracker.example` (`domainMatchMode: "request"`) blocks images/scripts served by `tracker.example` even on an image-allowed page.
- **`both`:** Matches if either initiator or request matches (used for strict isolation rules).

**Interaction Example:**
1. Global default: `block image/` (`scopeRank=1`, `priorityOffset=0`).
2. User clicks *"Allow images on example.com"*: `allow site example.com image` (`domainMatchMode: "initiator"`, `scopeRank=2`, `priorityOffset=0`).
3. User blocks an ad domain: `block site ads.example.net` (`domainMatchMode: "request"`, `media=all`, `scopeRank=2`, `priorityOffset=0`).
- Result on `example.com` for `cdn.example.com/hero.png`: Rule 2 beats Rule 1 -> **ALLOWED**.
- Result on `example.com` for `ads.example.net/banner.png`: Rule 2 and Rule 3 tie on `scopeRank=2`, Rule 3 has `block` -> **Fail-closed tie-breaker: BLOCKED**.

### 5.3 Verdict Inspector Algorithm (`explainVerdict`)

```ts
interface VerdictExplanation {
  decision: "allow" | "block" | "hide" | "unhide";
  winningRule: GuardRule | null;
  shadowedRules: GuardRule[];
  reason: string;                 // Human-readable explanation
  activeScheduleEndAt: number | null;
  evaluatedAt: number;
  enforcementLayer: "dnr" | "content_script" | "hybrid";
}
```

1. Filter `policy.rules` to rules matching `kind` (`network`/`media` or `cosmetic`), active under `schedule` at `now`, and not expired (`expiresAt == null || expiresAt > now`).
2. Match each candidate against `(url, resourceType, initiatorUrl, mimeHint)`.
3. Sort matches descending by the 5-tuple `(priorityOffset, scopeRank, contextDepth, mediaSpecificity, actionTieBreaker)`.
4. Top rule wins; remaining matches populate `shadowedRules` for debugging transparency.
5. If no rule matches, fall back to `policy.posture` (`classic_media_block` blocks `image`/`video`; `standard` allows).

---

## 6. Network & Media Blocking Engine (`declarativeNetRequest`)

### 6.1 DNR Priority Integer Algebra

MV3 `declarativeNetRequest` evaluates higher positive 32-bit `priority` integers first, and leaves equal-priority conflicts browser-defined when actions differ. To eliminate nondeterminism, Blocker Lab Guard compiles every rule's 5-tuple into a **strictly ordered positive integer** (guaranteed `>= 1` and well below `2^31 - 1`):

$$\text{dnrPriority} = \underbrace{(\text{priorityOffset} + 3)}_{0..6} \times 10^{7} + \underbrace{\text{scopeRank}}_{0..5} \times 10^{6} + \underbrace{\min(\text{contextDepth}, 999)}_{0..999} \times 10^{3} + \underbrace{\text{mediaSpecificity}}_{0..2} \times 10^{2} + \underbrace{\text{actionTieBreaker}}_{0..1} + 1$$

- Range: `1` (global fallback allow, `priorityOffset = -3`) up to `65,999,202` (`block` exact URL with `priorityOffset = +3`, depth 999, subtype specificity).
- Every distinct rank tier maps strictly monotonically, ensuring **zero reliance on vendor-specific equal-priority resolution**.

### 6.2 Rule-to-DNR Compilation Mapping

| GuardRule Pattern | DNR `condition` | DNR `action` | Notes |
| :--- | :--- | :--- | :--- |
| Navigation block (`main_frame`) on site / host / subpath / exact URL | `requestDomains` or `urlFilter` + `resourceTypes: ["main_frame"]` | `{ type: "redirect", redirect: { extensionPath: "/blocked.html?u=..." } }` | Presents clear verdict interstitial with countdown & delayed-allow request. |
| Subresource block (`script`, `sub_frame`, `xhr`, etc.) | `requestDomains` or `urlFilter` + target `resourceTypes` | `{ type: "block" }` | Prevents silent background fetches. |
| Global image block | `resourceTypes: ["image"]` | `{ type: "block" }` | Active under `classic_media_block` posture. |
| Global video / audio block | `resourceTypes: ["media"]` (+ optional `xmlhttprequest`, `other` rules for `.m3u8`, `.mpd`, `.ts`, `.m4s` manifests/segments) | `{ type: "block" }` | Catches progressive MP4/WebM and common streaming segments. |
| Site/host initiator media allow | `initiatorDomains: ["example.com"]` + `resourceTypes: ["image"]` (or `["media"]`) | `{ type: "allow" }` | Allows page media including third-party CDNs without allowing tracking scripts or unrelated resource types. |
| Chromium `Content-Type` MIME filter (Chrome/Edge/Brave 128+) | `responseHeaders: [{ header: "content-type", values: ["image/*"] }]`, optional `excludedResponseHeaders: [{ header: "content-type", values: ["image/svg+xml"] }]` | `{ type: "block" }` | Feature-detected. Catches images/videos served from extensionless APIs or mismatched `resourceTypes`. Ignored cleanly on Firefox. |

- **Avoiding the `allowAllRequests` Trap:** DNR's `allowAllRequests` action disables *all* subresource blocking inside a frame (including scripts, trackers, and video when the user only wanted images). It **must never** be used for image-only or video-only exceptions; use `action.type: "allow"` scoped strictly to the relevant `resourceTypes`.

### 6.3 The Subpath Initiator Constraint & Clean Hybrid Solution

**MV3 Architectural Fact:** `declarativeNetRequest` `initiatorDomains` matches **domains only**, not initiator URL subpaths. Therefore, a rule like *"block images globally, allow images while browsing `https://example.com/docs/*` where `<img>` elements load from `https://cdn.other.com`"* cannot be expressed solely via DNR.

Blocker Lab Guard supports two explicit, user-visible modes (`mediaOptions.subpathMediaMode`):

1. **Hybrid Mode (Default):**
   - When a domain contains at least one subpath-scoped or exact-URL media `allow` rule, DNR compiles a scoped `allow` for that `initiatorDomain` restricted **strictly** to the relevant media `resourceTypes` (`image` / `media`).
   - Simultaneously, the `document_start` Content Script (Section 7) runs in **fail-closed subpath mode** on that domain: it immediately injects hiding CSS before first paint, blocks `<img src>`, `<video>`, `<source>`, `background-image`, `data:`, and `blob:` on non-matching subpaths, and updates cleanly on SPA `pushState` navigation.
2. **Strict Network-Only Mode (Opt-In):**
   - DNR never exempts the domain's `initiatorDomain` for subpath-only media allows. Subpath media allows apply strictly to requests whose own URL falls under that subpath (same-path media) or whose CDN host is explicitly allowed.
   - The UI displays a clear inline notice warning that third-party CDN assets on that subpath remain blocked until the CDN host or parent site is allowed.

### 6.4 Rule Coalescing, ID Partitioning & Atomic Updates

- **Dynamic Rule ID Partitions:**
  - `1 .. 99`: Global posture defaults & fallback rules (e.g., global `image/`, `video/`, SVG exceptions).
  - `100 .. 4,999`: **Firefox-safe dynamic pool** (guaranteed available across Firefox Desktop, Firefox Android, Chrome, Edge Desktop, **Edge Android**, and Brave).
  - `5,000 .. 29,999`: Chromium extended pool (used only when `MAX_NUMBER_OF_DYNAMIC_RULES >= 30000`).
- **Coalescing:** Rules sharing identical `(action.type, priority, resourceTypes, domainMatchMode)` are merged into single DNR entries using `requestDomains: [...]` and `initiatorDomains: [...]` arrays, dramatically reducing rule count well below Firefox's 5,000-rule ceiling.
- **Transactional Diffing:** On policy changes, compute minimal `{ removeRuleIds, addRules }` delta and apply via a single atomic `chrome.declarativeNetRequest.updateDynamicRules()` call. If rule count approaches 90% of `MAX_NUMBER_OF_DYNAMIC_RULES`, emit a non-blocking warning in the Options Console and prioritize higher-specificity rules.

---

## 7. DOM Media Suppression & Element Hiding Engine (`MutationObserver`)

The content script (`content.js`) runs with `run_at: "document_start"` and `all_frames: true` across `<all_urls>` to eliminate flash-of-unblocked-content (FOUC) and cover non-network media vectors that `declarativeNetRequest` cannot see.

### 7.1 Zero-FOUC Early Injection

1. Immediately upon `document_start`, inject a tagged `<style data-blg="early">` node into `document.documentElement` (even before `<head>` exists) applying cached site/posture rules from `chrome.storage.local` (or fallback fail-closed media suppression when cache is missing under `classic_media_block`).
2. Simultaneously request the authoritative evaluated bundle `{ blockImages, blockVideos, blockAudio, hideSelectors[], unhideSelectors[], placeholderMode, allowSmallSvgPx, subpathGated }` from the background coordinator via `chrome.runtime.sendMessage`.
3. Once resolved, atomically update `<style data-blg="active">` and remove `data-blg="early"`.

### 7.2 Non-Network Media Vector Coverage

| Media Vector | Enforcement Strategy |
| :--- | :--- |
| `<img>`, `<picture>`, `<source>` (`src`, `srcset`, `data:image/*`, `blob:`) | CSS suppression + attribute neutralization (stashing original URL in non-fetching `data-blg-orig-*` only if needed for instant re-render after allow). |
| `<video>`, `<audio>` (`src`, `poster`, `blob:` / MSE streams) | Call `.pause()`, set `muted = true`, clear `src` and `srcObject`, remove `<source>` children, invoke `.load()`, and hide/replace container so **no silent background playback** occurs. |
| CSS `background-image`, `mask-image`, `content: url(...)` | Scan inline `style` attributes directly; for blocked-media pages, inspect computed styles on visible elements in batched `requestAnimationFrame` passes and neutralize `url(...)` values containing image/video/data URIs. |
| Inline `<svg>` | Respect `allowSmallSvgPx` heuristic (default `32px`): preserve icons whose bounding box is `<= 32x32` CSS pixels; hide larger raster-like/illustrative SVGs when SVG is disallowed. |
| `<canvas>` | Optional strict masking (`blockCanvasInStrictMode`, off by default to avoid breaking maps/charts/docs) that covers oversized canvas elements with a neutral placeholder. |
| Open Shadow DOM & iframes | Traverse `el.shadowRoot` (mode `"open"`) when attaching observers and mirror injected `<style>` rules inside shadow roots; `all_frames: true` covers nested same- and cross-origin iframes. |
| Placeholder Modes | **`collapse`** (`display: none !important;`) or **`neutral_box`** (subtle solid neutral rectangle retaining aspect ratio + `alt`/type label, zero external network requests). |

### 7.3 Scoped Cosmetic Selector Hiding & Unhiding

- Evaluate active `cosmetic` rules (`hide` and `unhide`) against `window.location.href` using the exact same precedence ladder from Section 5 (so `unhide` on `https://example.com/ok` overrides `hide` on `example.com`).
- **Selector Safety Guardrails (Pre-Save & Pre-Inject):**
  - Validate every selector with `document.createDocumentFragment().querySelector(sel)` (or `CSS.supports('selector(...)')`).
  - Reject destructive global selectors: `html`, `body`, `*`, `:root`, `head`, `script`, `style`.
  - Reject CSS breakout / injection tokens: `{`, `}`, `</style`, `@import`, `;`, `url(`.
  - Cap maximum selectors per rule (e.g., 50) and total length (e.g., 4 KB) to keep stylesheet parsing instantaneous.

### 7.4 `MutationObserver` Performance Engineering

- Observe `document.documentElement` with `{ childList: true, subtree: true, attributes: true, attributeFilter: ['src', 'srcset', 'poster', 'style', 'class', 'data-src'] }`.
- Queue mutated nodes into a deduplicated batch flushed via `requestAnimationFrame` (or microtask when tab is hidden) with a soft time budget (e.g., `4 ms` per frame) so infinite-scroll feeds never jank.
- Track already-processed nodes in a `WeakSet<Element>` to guarantee zero memory leaks and prevent re-processing unchanged subtrees.

### 7.5 SPA Navigation Support

Single-page applications mutate URLs without full document reloads:
- Inject a tiny lightweight history hook (or listen via background `tabs.onUpdated` + `webNavigation.onCommitted` fallback) for `history.pushState`, `history.replaceState`, `popstate`, and `hashchange`.
- Whenever the normalized URL changes, immediately recompute subpath/exact-URL media and cosmetic rules and swap `<style data-blg="active">` without waiting for a full refresh.

### 7.6 Interactive Element Picker (`picker.js`)

- Injected **on demand** via `chrome.scripting.executeScript` only when initiated from the popup.
- Features:
  - Live hover highlight overlay (`pointer-events: none` high-`z-index` box with element dimensions & tag preview).
  - Keyboard controls: `Escape` cancels, `Up`/`Down` walks parent/child DOM nodes, `Enter`/click locks selection.
  - **Stable Selector Synthesis Priority:** (1) unique `#id` (ignoring auto-generated random hashes), (2) `data-testid` / `aria-label` / semantic custom-element tag (e.g., `ytd-rich-grid-renderer`), (3) stable semantic class combination, (4) minimal structural `:nth-of-type` path capped at depth 4.
  - Live preview toggle ("Hide preview"), optional scope selector (`host` vs `subpath`), optional `when` schedule picker.
  - Saving a new `hide` rule is classified as **tightening** and applies immediately.

---

## 8. Delayed Rule Engine & Time-Window (`when`) Scheduler (`chrome.alarms`)

### 8.1 Tightening vs. Loosening Classifier Matrix

| Mutation Operation | Classification | Effective Timing |
| :--- | :---: | :--- |
| Add `block` rule (network/media) | **Tightening** | Immediate |
| Remove `allow` rule | **Tightening** | Immediate |
| Add `hide` cosmetic rule | **Tightening** | Immediate |
| Remove `unhide` cosmetic rule | **Tightening** | Immediate |
| Increase `defaultDelaySec` or add longer `delay` rule | **Tightening** | Immediate |
| Narrow an `allow` / `unhide` rule's `when` schedule | **Tightening** | Immediate |
| Widen a `block` / `hide` rule's `when` schedule | **Tightening** | Immediate |
| Switch posture `standard` -> `classic_media_block` | **Tightening** | Immediate |
| Abort any `pending` change | **Tightening** | Immediate |
| Add `allow` rule (permanent or temporary) | **Loosening** | Delayed by `effectiveDelay(now)` |
| Remove `block` rule | **Loosening** | Delayed by `effectiveDelay(now)` |
| Add `unhide` rule or remove `hide` rule | **Loosening** | Delayed by `effectiveDelay(now)` |
| Decrease `defaultDelaySec` or remove/shorten `delay` rule | **Loosening** | Delayed by `effectiveDelay(now)` |
| Widen an `allow` / `unhide` schedule or narrow a `block` / `hide` schedule | **Loosening** | Delayed by `effectiveDelay(now)` |
| Switch posture `classic_media_block` -> `standard` | **Loosening** | Delayed by `effectiveDelay(now)` |
| JSON Config Import | **Mixed (Per-Entry Diff)** | Tightening entries apply immediately; loosening entries queue behind `effectiveDelay(now)`. |

### 8.2 Pending Change Lifecycle & Temporary Sessions

- **State Machine:** `pending` -> `applied` (when `now >= effectiveAt` and `!clockAnomaly`) or `aborted` (immediately when cancelled by user).
- **Duplicate Normalization:** Submitting an identical loosening request while one is already `pending` preserves the earlier `effectiveAt` instead of bypassing or double-queuing. Submitting a tightening rule that conflicts with a pending loosening rule offers instant cancellation of the conflicting pending entry.
- **Temporary Session UX (`sessionDurationSec`):**
  - When a user requests *"Allow `example.com` for 40m"* while `effectiveDelay = 50m`:
    - `requestedAt = T`
    - `delayAppliedSec = 3000` (50m)
    - `effectiveAt = T + 50m`
    - On maturation, the rule is materialized as an ephemeral rule with `expiresAt = effectiveAt + 40m` (auto-removed once elapsed).
  - The UI explicitly shows both phases (*"Waits 50m -> Open for 40m -> Re-blocks at HH:MM"*), avoiding the silent no-op trap of manual duration math.

### 8.3 `when` Schedule Parser & DST-Safe Evaluator

- **Accepted Human-Readable Grammar:**
  - Days: `U` (Sun), `M` (Mon), `T` (Tue), `W` (Wed), `R` (Thu), `F` (Fri), `A` (Sat). Omitting days means all 7 days.
  - Times: 24-hour `HH:MM-HH:MM` or `H-H` (e.g., `9-17`, `22:30-06:00`, `0-24`).
  - Unions: comma-separated clauses (e.g., `M-F 09:00-12:00, M-F 13:00-17:00`).
  - Midnight-wrapping: when `endMin < startMin`, the window spans `[startMin, 1440)` on day `d` and `[0, endMin)` on day `(d + 1) % 7`.
- **DST-Safe Evaluation:**
  - Always evaluate recurring weekly windows using local wall-clock accessors (`getDay()`, `getHours()`, `getMinutes()`).
  - When computing the next schedule boundary (`nextScheduleBoundary`), step forward minute-by-minute within a bounded horizon (or evaluate local midnight anchors + candidate offsets) and verify `isActive(candidateTs) !== isActive(candidateTs - 1000)` so spring-forward skipped hours and fall-back repeated hours never produce stuck or early transitions.

### 8.4 `chrome.alarms` Orchestration & Wake-Up Reconciliation

Two named alarms maintain accurate transitions without busy loops:

1. **`blg_next_transition` (One-Shot):** Scheduled at:
   $$\text{nextTransitionAt} = \min(\text{nextPendingEffectiveAt},\; \text{nextRuleExpiresAt},\; \text{nextScheduleBoundary})$$
2. **`blg_watchdog` (Periodic Fallback):** Every `1 min` on Desktop (or `5 min` on Android to respect battery constraints).

**Idempotent `reconcileState(reason)` Invariant:**
Triggered on `runtime.onStartup`, `runtime.onInstalled`, `alarms.onAlarm`, `tabs.onUpdated`, `webNavigation.onCommitted`, and Popup/Options open. Each invocation:
1. Checks clock integrity (Section 8.5).
2. Applies all `pending` changes whose `effectiveAt <= now` (unless frozen by clock anomaly).
3. Purges expired ephemeral rules (`expiresAt <= now`).
4. Re-evaluates all `when` schedules at `now`.
5. Diffs and atomically updates `declarativeNetRequest` dynamic rules if active state changed.
6. Broadcasts updated snapshot to active tabs & open UI views.
7. Reschedules `blg_next_transition`.

This guarantees that even after laptop sleep, browser restarts, or **Edge Android Doze/App Standby delays**, the policy converges to the exact right state the instant the browser resumes.

### 8.5 Clock-Tampering Defenses

- **Standalone Mode (MV3 Only):**
  - Persist a monotonic watermark `clockGuard.lastSeenWallMs` whenever state reconciles.
  - If `now < lastSeenWallMs - 60_000` (wall clock rolled backward by > 1 minute, beyond normal NTP jitter), set `clockAnomaly = true` and freeze maturation of all `pending` loosening changes until wall clock exceeds `lastSeenWallMs` again (or user waits out recovery). Tightening rules and expiration of *allow* rules remain unaffected (fail-closed).
- **Daemon-Backed Mode:**
  - The Native Host owns authoritative timestamps via OS monotonic clock (`CLOCK_MONOTONIC` / `CLOCK_BOOTTIME`) plus persisted state, completely removing browser-side clock trust.

---

## 9. Native Messaging Protocol & Daemon Integration

### 9.1 Host Identity & Transport

- **Primary Host Name:** `com.blockerlab.guard` (with compatibility mapping support for Blocker Lab CoreGuard / CoreVeto host `com.blockerlab.coreguard`).
- **Framing:** Standard WebExtensions Native Messaging — 4-byte native-endian `uint32` length prefix followed by UTF-8 JSON payload. Maximum single frame size capped at **256 KB** (comfortably below Chromium's 1 MB host-to-extension message limit; larger policies/logs paginate via cursor).
- **MV3 Service Worker Lifecycle Safety:**
  - Use stateless request/response **`chrome.runtime.sendNativeMessage`** for all mutations, policy sync, and health probes so idle service worker shutdowns never drop long-lived pipes.
  - Open a persistent `chrome.runtime.connectNative` port **only** while Popup or Options UI is actively open (for live countdown streaming), disconnecting on UI unload.

### 9.2 RPC Envelope & Operations

**Request Envelope:**
```json
{
  "v": 1,
  "id": "req-9f21a4",
  "op": "policy.proposeChange",
  "ts": 1798649912000,
  "payload": {
    "operation": "add_rule",
    "rule": {
      "kind": "media",
      "action": "allow",
      "priorityOffset": 0,
      "scope": { "type": "site", "value": "example.com", "domainMatchMode": "initiator" },
      "mediaFilter": { "types": ["image"] }
    },
    "sessionDurationSec": 2400
  }
}
```

**Response Envelope:**
```json
{
  "v": 1,
  "id": "req-9f21a4",
  "ok": true,
  "ts": 1798649912015,
  "result": {
    "classification": "loosening",
    "changeId": "chg-0194",
    "delayAppliedSec": 3000,
    "effectiveAt": 1798652912015,
    "sessionDurationSec": 2400
  }
}
```

| Operation (`op`) | Direction | Purpose |
| :--- | :--- | :--- |
| `hello` | Ext -> Host | Protocol version negotiation, daemon capabilities, authoritative clock offset. |
| `policy.get` | Ext -> Host | Fetch authoritative `PolicyDocument` + revision + digest. |
| `policy.proposeChange` | Ext -> Host | Submit a mutation; host classifies tightening/loosening and persists immediately or queues behind monotonic delay. |
| `policy.abortChange` | Ext -> Host | Immediately cancel a pending change by `changeId`. |
| `policy.reconcile` | Ext -> Host | Trigger daemon-side maturation/expiry evaluation and return updated snapshot if revision advanced. |
| `audit.append` | Ext -> Host | Append privacy-minimal local event records (domain/rule ID/verdict only, zero full URLs unless user opts in). |
| `health.ping` | Ext -> Host | Lightweight liveness check with monotonic uptime. |

**Standard Error Codes:** `ERR_UNSUPPORTED_VERSION`, `ERR_INVALID_PAYLOAD`, `ERR_POLICY_LOCKED`, `ERR_CLOCK_ANOMALY`, `ERR_NOT_FOUND`, `ERR_INTERNAL`.

### 9.3 Host Registration Paths & Pinning

Native messaging host manifests must explicitly pin `allowed_origins` (Chromium `chrome-extension://<id>/`) or `allowed_extensions` (Firefox `guard@blockerlab.com`) and install in standard OS locations:

- **macOS:**
  - Chrome: `~/Library/Application Support/Google/Chrome/NativeMessagingHosts/`
  - Edge: `~/Library/Application Support/Microsoft Edge/NativeMessagingHosts/`
  - Brave: `~/Library/Application Support/BraveSoftware/Brave-Browser/NativeMessagingHosts/`
  - Firefox: `~/Library/Application Support/Mozilla/NativeMessagingHosts/`
- **Linux:** `~/.config/google-chrome/NativeMessagingHosts/`, `~/.config/microsoft-edge/NativeMessagingHosts/`, `~/.config/BraveSoftware/Brave-Browser/NativeMessagingHosts/`, `~/.mozilla/native-messaging-hosts/`
- **Windows:** `HKCU\Software\{Google\Chrome|Microsoft\Edge|BraveSoftware\Brave-Browser|Mozilla}\NativeMessagingHosts\com.blockerlab.guard`

### 9.4 Graceful Degradation

On startup, the extension checks if `nativeMessaging` is available and probes `health.ping` once (with a short 1.5s timeout). On **Edge Android**, **Firefox Android**, or any desktop without the daemon installed, it transparently falls back to **Standalone Mode** and displays a calm, neutral status pill (`Standalone` vs. `Daemon Active`).

---

## 10. User Experience & Information Architecture

Design adheres to **Single Home**, **Subtraction Before Addition**, and **Progressive Disclosure** principles:

### 10.1 Toolbar Popup (1–2 Clicks for the 90% Case)

1. **Compact 1-Line Status Header:** Posture indicator (`Classic Media Block` / `Standard`), active delay (e.g., `Delay: 50m`), and mode badge (`Standalone` / `Daemon`).
2. **Conditional Pending Changes Banner:** Hidden completely when empty. When pending changes exist, displays count, shortest countdown, and 1-click **Abort** / **View Queue**.
3. **Current Site / Page Quick Actions:**
   - **Images:** `Block` / `Allow (site)` / `Allow temporarily…` (explicitly showing wait + active duration).
   - **Videos:** `Block` / `Allow (site)` / `Allow temporarily…`.
   - **Site / Subpath:** `Block site` or `Block this subpath` (immediate tightening).
   - **Hide Element:** Launches interactive `picker.js` on the active tab.
4. **Footer Link:** Opens the full Options / Policy Console (never duplicated as popup hero cards).

### 10.2 Options / Policy Console

- **Rules Table:** Searchable/filterable list with scope badge, `domainMatchMode`, `priorityOffset`, active/inactive `when` status dot, and source tag (`user`, `preset`, `managed`, `daemon`).
- **Visual `when` Schedule Builder:** Day pills (`U M T W R F A`), time-range pickers with midnight-wrap preview, plus raw compact string input inside a collapsed `Advanced` disclosure.
- **Verdict Debugger:** Input any `(page URL, resource URL, resource type)` to invoke `explainVerdict()` and inspect the winning rule, shadowed rules, and enforcement layer (`dnr`, `content_script`, or `hybrid`).
- **Import / Export:** Versioned JSON export and delay-guarded import preview (clearly separating *immediate tightening* entries from *delayed loosening* entries before confirmation).
- **Local Activity Log:** Ring-buffered, 100% local log of recent blocks/allows/transitions (truncated to 500 entries by default, zero network transmission).

### 10.3 Blocked Interstitial (`blocked.html`)

- Displays the blocked target host/subpath, winning rule summary, and—if blocked by a schedule—the exact next window when it re-opens.
- Provides a single clear action: **Request Allow** (queues immediately behind `effectiveDelay`, or shows active countdown + **Abort** if a request is already pending).

---

## 11. Security, Privacy & Honest Threat Model

### 11.1 Privacy Guarantee

- **100% Local-Only:** Zero telemetry, zero analytics, zero remote filter downloads, zero external fonts or CDNs.
- **Manifest Declaration:** `data_collection_permissions: { required: ["none"] }`.
- **Minimal Exposure:** Activity logs never transmit off-device; full URL query strings are stripped by default from audit records unless explicitly enabled by the user.

### 11.2 Honest Threat Model Comparison

| Threat / Bypass Vector | Standalone Mode (MV3 Only) | Daemon-Backed + Managed Policy Mode |
| :--- | :--- | :--- |
| **Impulsive browsing / moments of weakness** | **Protected** — loosening changes wait out full delay; tightening is instant. | **Protected** — stronger enforcement via OS monotonic clock. |
| **Disabling or uninstalling extension** | **NOT protected** — browser allows user to remove extensions anytime. | **Mitigated** — enterprise/managed browser policy can force-install and lock extension removal on desktop. |
| **Incognito / Private browsing** | **Partial** — requires user to enable *"Allow in Incognito"* manually. | **Mitigated** — managed policies can enforce extension across private windows or disable private browsing. |
| **DevTools / `chrome.storage.local` tampering** | **NOT protected** — determined user can clear extension storage or inspect content scripts. | **Mitigated** — authoritative state lives inside the OS daemon; tampered local cache is overwritten on reconcile. |
| **System clock rollback** | **Mitigated** — `clockGuard.lastSeenWallMs` freezes loosening maturation on backward jumps. | **Protected** — uses OS monotonic clock (`CLOCK_MONOTONIC` / `CLOCK_BOOTTIME`). |
| **Switching to another browser** | **NOT protected** — browser-scoped only. | **Mitigated** — daemon pairs with OS-level filtering / policy enforcement across browsers. |
| **Android Doze / App Standby alarm drift** | **Mitigated** — `reconcileState()` runs on every tab activation/navigation/popup open. | **N/A** (Native Messaging unavailable on Android OS sandboxes). |

Users in **Standalone Mode** must be shown an honest, plain-language summary of these boundaries during onboarding rather than exaggerated security claims.

---

## 12. Verification & Test Strategy (Future Implementation Blueprint)

### 12.1 Unit Tests (Deterministic Pure Logic)

- **Precedence & Specificity Suite:** Exhaustive matrix testing all combinations of `priorityOffset` (`-3..+3`), `scopeRank` (`exact_url` > `subpath` > `host` > `site` > `global_media` > `global_fallback`), segment-boundary subpath matching (`/news` vs `/newsletter`), subtype specificity (`svg` vs `image`), fail-closed tie-breaking, and `initiator` vs `request` host interplay.
- **DNR Priority Algebra & Budget Compaction:** Verify strict monotonicity across 10,000 generated rule pairs, coalesce correctness, zero `allowAllRequests` misuse on media rules, and strict adherence to Firefox's `5,000` rule ceiling.
- **`when` Schedule Parser & DST Edges:** Midnight wrap (`22:00-06:00`), multi-window unions, spring-forward non-existent hour, fall-back ambiguous hour, and ephemeral expiration cleanup.
- **Delay Queue & Clock-Rollback:** Tightening/loosening classification for every mutation type, temporary session `effectiveAt + sessionDurationSec` calculation, mixed JSON import diffing, abort idempotency, and backward clock jump freezing.

### 12.2 Integration & End-to-End Tests

- **Zero-FOUC Test:** Automated Chromium/Firefox test asserting blocked images and targeted CSS selectors are suppressed before `DOMContentLoaded` and first paint.
- **Non-Network Media Vectors:** Fixture pages testing `data:image/png`, `blob:` video/MSE, `<video poster>`, `<audio>` autoplay suppression, inline CSS `background-image`, SVG threshold (`<=32px` vs `>32px`), optional `<canvas>` masking, open Shadow DOM, and nested iframes.
- **SPA Navigation Test:** Verify `history.pushState` / `replaceState` / `popstate` transitions between allowed and blocked subpaths update styles and media immediately.
- **Alarm & Wakeup Reconciliation:** Simulate suspended service worker, expired alarms, and forward/backward clock jumps; assert `reconcileState()` converges accurately.
- **Native Messaging Mock Host:** Automated stdio framing tests verifying 4-byte length prefixing, chunked responses under 256 KB, `hello` negotiation, `policy.proposeChange` delay handling, and graceful fallback when the host binary is absent.

### 12.3 Cross-Browser Release Matrix

Every release candidate must pass automated checks plus targeted manual smoke verification on:
1. Google Chrome (Desktop latest)
2. Microsoft Edge (Desktop latest)
3. **Microsoft Edge for Android** (latest — verify touch popup, Doze wakeup reconciliation, and clean Standalone Mode without Native Messaging errors)
4. Brave Browser (Desktop latest)
5. Mozilla Firefox (Desktop latest — verify `5,000` rule cap & no-`responseHeaders` fallback)
6. Mozilla Firefox for Android (142+ — verify `scripts` event page & touch popup)

---

## 13. Opt-In In-Browser Local Visual Classifier Architecture

CoreVeto includes an **opt-in (OFF by default)** local visual classification pipeline inside `Extensions/coreguard-companion/src/visual/` designed to avoid OS Screen Recording / `MediaProjection` prompts, avoid recording indicator dots, and preserve `data_collection_permissions: { required: ["none"] }`.

### Production Mitigations for the 6 Core MV3 Traps

1. **Cross-Browser Inference Host Split (`inference-host.js`):**
   - **Chromium (Chrome / Edge / Brave):** Runs `onnxruntime-web` inside a dedicated `offscreen.html` document created via `chrome.offscreen.createDocument()` behind a single-flight mutex + `runtime.getContexts()` check.
   - **Firefox MV3:** Strips `"offscreen"` permission and `offscreen.*` files at packaging time; routes inference straight to the background Event Page (`background.scripts`).
2. **Cross-Origin `<video>` Canvas Taint Handling (`content.js`):**
   - Always classifies `<video poster="...">` immediately via background fetch.
   - Periodically samples `drawImage(video, 0, 0, 224, 224)` only on same-origin/CORS-enabled videos; on `SecurityError` (tainted HLS/DASH stream), stops retrying immediately to save battery and fails closed in Strict Mode unless the domain is trusted.
3. **`blob:` / `data:` URLs & Logged-In Feeds (`content.js` + `onnx-runtime-adapter.js`):**
   - `blob:` / `data:image/*` assets are downscaled to `224×224` inside `content.js` and transferred as compact pixel buffers.
   - Regular `https://` URLs are fetched from the inference host using `{ credentials: "include" }`, verified to have `content-type: image/*` (catching `SameSite=Strict` HTML login redirects), decoded with `createImageBitmap`, and immediately freed via `bitmap.close()`.
4. **MV3 CSP, Local WASM & Single-Threaded SIMD (`manifest.json` + `onnx-runtime-adapter.js`):**
   - Declares `"content_security_policy": { "extension_pages": "script-src 'self' 'wasm-unsafe-eval'; object-src 'self';" }`.
   - Loads pinned local `ort/` and quantized INT8 `models/*.onnx` with `ort.env.wasm.numThreads = 1` and `simd = true` (zero `SharedArrayBuffer` / COOP / COEP requirement).
5. **Closing "Open Image in New Tab" & DevTools Bypasses in Strict Mode:**
   - Strips `src`, `srcset`, `data-src`, and `<picture><source>` attributes, replaces `src` with an inline neutral SVG placeholder (`pointer-events: none`), and registers flagged HTTPS/HTTP URLs in a bounded 500-entry `declarativeNetRequest.updateSessionRules()` ring buffer (`50001..50500`).
6. **False-Positive, Battery & Memory Controls:**
   - **2-Stage Cascade (`cascade-engine.js`):** Fast Stage 1 classifier (`< 0.35` safe, `>= 0.75` flagged); borderline `[0.35, 0.75)` invokes compact Stage 2 object detector filtering out benign regions (`face`, `hand`, `portrait`, `medical_chart`) and micro-noise boxes (`areaRatio < 0.005`).
   - **LRU Cache (`lru-cache.js`):** O(1) TTL-bounded URL + sampled 224×224 pixel-buffer hash cache (2,000 entries desktop / 750 Android).
   - **Viewport Priority Queue (`inference-queue.js`):** `IntersectionObserver`-driven queue capped at 2 concurrent inferences on desktop (1 on Android) with deduplication and scroll-away / tab-close cancellation.
   - **Trusted Domain Skip List (`trusted-domains.js`):** Skips scanning completely on coding, docs, education, banking, `.gov`/`.edu`/`.mil`, loopback, and user-allowed domains.
