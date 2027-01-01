# Privacy Policy — CoreVeto

**Effective date:** December 23, 2026  
**Publisher:** Blocker Lab (`https://blockerlab.com`)  
**Products:** Companion for CoreVeto / CoreGuard (macOS & Windows) and CoreDPC (Android)  
**License:** Apache License 2.0

## Summary

**CoreVeto collects, transmits, sells, or shares zero user data.** Everything runs 100% locally inside your browser.

## Data Processing

- **Managed Policy Storage (`storage.managed`):** Reads distraction-removal presets, per-site media rules, CSS element-hiding selectors, block page style, and blocked keyword rules pushed locally by your device's CoreVeto / CoreGuard / CoreDPC app or administrator via browser enterprise policy (`3rdparty`).
- **Local Activity Log (`storage.session`):** Stores up to the 100 most recent local rule-match events in browser session memory so you can inspect them in the popup's **Activity** tab and clear them at any time. Session entries are never uploaded and are wiped when the browser closes.
- **No Network Calls:** CoreVeto makes **zero** outbound HTTP/HTTPS/WebSocket requests, uses no analytics or crash-reporting SDKs, and loads no remote code.
- **No Tracking or Advertising:** We do not collect browsing history, personally identifiable information, cookies, location, keystrokes, or telemetry of any kind.

## Permissions Used

- `declarativeNetRequest`: Compiles local redirect and media-rule policies for configured sites.
- `storage`: Reads local enterprise managed policy (`managed`) and stores ephemeral activity entries (`session`).
- `tabs`: Filters the Activity tab to the active tab and redirects tabs matching local Keyword Guard rules.
- `alarms`: Schedules local re-synchronization when a temporary media or element rule expires.
- `offscreen` (Chromium only): Runs the opt-in, 100% local on-device ONNX visual content classifier inside an MV3 offscreen document; zero images leave the browser.
- `nativeMessaging` (Optional): Syncs rules, Element Picker selectors, and anti-tamper heartbeats with the local CoreVeto desktop app when explicitly enabled; degrades cleanly to Standalone mode if absent.
- `<all_urls>`: Applies configured per-site media rules, CSS element hiding, distraction-removal presets, and Keyword Guard checks across user-selected sites.

## Contact & Source Code

CoreVeto is open source under Apache 2.0:  
https://blockerlab.com  
https://gitlab.com/blockerlab/coreguard-mac
