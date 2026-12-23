# CoreGuard Companion (MV3)

Clean-room Apache-2.0 browser companion for **CoreGuard**. 100% offline/local: zero analytics, zero telemetry, zero external network requests.

## Features
- **Distraction-Removal Presets**: Applies CSS rules at `document_start` to hide YouTube feeds/Shorts/sidebar/comments and social feeds while preserving Search and DMs.
- **Per-Site Media & Blot Rules**: Compiles `declarativeNetRequest` rules for `blockMedia`, `blockImagesOnly`, `blockVideoAndAudio`, and `allowMedia` exceptions, plus inline CSS element blotting (`blotSelectors`).
- **Temporary Rule Expiry**: Automatically resyncs via `chrome.alarms` when a rule's `expiresAtEpochMs` elapses.
- **Flee Keyword Redirect**: Redirects tabs whose URL or title matches an active CoreGuard keyword (including SPA navigations).
- **Block Page Styles**: Supports `standard`, `simple`, and `blank`.
- **Live Verdicts**: Keeps a local 100-entry ring buffer in `storage.session` with a "This Tab" filter.

## Loading Unpacked (Dev / Testing)

### Chrome / Edge / Brave
1. Open `chrome://extensions`, `edge://extensions`, or `brave://extensions`.
2. Enable **Developer mode**.
3. Click **Load unpacked** and select `Extensions/coreguard-companion/`.
4. Copy the generated 32-character Extension ID.
5. Paste the ID into **CoreGuard → Browsers → CoreGuard Companion Extension ID**.
6. Optionally enable **Allow in Incognito / InPrivate** on the extension details page.

### Firefox
1. Open `about:debugging#/runtime/this-firefox`.
2. Click **Load Temporary Add-on...** and select `Extensions/coreguard-companion/manifest.json`.
3. Its Gecko ID is `coreguard-companion@blockerlab.org`.
4. Paste `coreguard-companion@blockerlab.org` into **CoreGuard → Browsers → CoreGuard Companion Extension ID**.

When unmanaged (no `3rdparty` enterprise policy present), the popup runs in **Preview** mode.
