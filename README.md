# CoreVeto for macOS *(formerly CoreGuard)*

**Local-first, zero-telemetry self-control, packet-filter (`pf`) firewall, browser hardening, and tamper-resistant commitment locker for macOS 14+.**

CoreVeto for macOS is built in pure **Swift 6** as a hardened root LaunchDaemon (`coreguardd`) paired with a native SwiftUI dashboard and interactive Accessibility Guard—giving you bypass-resistant content filtering and cooldown-gated locks with **zero cloud accounts, zero subscriptions, and zero telemetry**.

Part of the open-source **Blocker Lab** ecosystem alongside [CoreDPC for Android](https://gitlab.com/blockerlab/coredpc) and [CoreVeto / CoreGuard for Windows](https://gitlab.com/blockerlab/coreguard-windows), licensed under the **Apache License 2.0**.

---

## Key Features (Product Overview)

### 1. Unified Filtering DNS, Packet-Filter (`pf`) Firewall & Automatic Captive Portal
- **System + Browser Encrypted DNS Enforcement:** Enforces CleanBrowsing Family, CleanBrowsing Adult, AdGuard Family, Cloudflare Family, Mullvad Family, Control D Family, Quad9, NextDNS, or custom DoH resolvers across both macOS and managed browsers.
- **Root Packet-Filter (`pf`) Leak Protection:** Blocks plaintext/encrypted DNS bypasses on port `53`/`853`, blocks HTTP/3 QUIC (`UDP/443`) and known public DoH bypass IPs, scopes encrypted upstream DoH traffic cleanly, and blocks shared-host DoH endpoints in browser `URLBlocklist` / `WebsiteFilter.Block` so custom or looser profile-ID paths (`doh.cleanbrowsing.org/doh/<id>/`) cannot be opened in tabs.
- **Strict Modes & Verified Captive-Portal Assist:** Supports **Standard**, **Strict Anti-Bypass**, **Allowlist-Only Mode**, and scheduled **Internet Blackout**, plus a hardware/OS-verified captive portal grace window for hotel, campus, and airport Wi-Fi sign-in.

### 2. Managed Browser Hardening & Forced Extensions
- **Native Enterprise Policies Across All Major Browsers:** Enforces system-level Managed Preferences (and locked `.mobileconfig` profiles) for **Google Chrome**, **Microsoft Edge**, **Brave Browser**, and **Mozilla Firefox**, alongside real-time Accessibility URL protection for **Safari**.
- **Anti-Escape & Single-Browser Controls:** Disable Incognito / Private Browsing, block history deletion, block Guest mode & new profiles, disable Developer Tools, block internal escape URLs (`chrome://extensions`, `chrome://flags`, `about:config`), block installer downloads (`.dmg`, `.pkg`), block iCloud Private Relay, enforce **3-Way YouTube Restricted Mode** (Unrestricted, Moderate, Strict), lock SafeSearch URL parameters, enable Text-Only No-Images browsing, and terminate unmanaged/disguised browsers (`Single-Browser Mode` & heuristic engine detection).
- **1-Click Forced Extensions & Policy Immutability:** Silently force-install and lock extensions including our Apache 2.0 **[CoreVeto](https://microsoftedge.microsoft.com/addons/detail/coreveto/ojggippnioiklpoieenpbgkndnnmobel)** companion extension ([Microsoft Edge Add-ons](https://microsoftedge.microsoft.com/addons/detail/coreveto/ojggippnioiklpoieenpbgkndnnmobel) · [Firefox AMO](https://addons.mozilla.org/en-US/firefox/addon/coreveto/)), **uBlock Origin**, **uBlock Origin Lite**, **AdGuard AdBlocker**, **BlockSite**, **Blocksi AI Web Filter**, or any Chrome Web Store / Edge Add-ons / Firefox AMO URL—with optional Append-Only disk protection on extension policy/settings files without breaking updates.

### 3. Web, `/etc/hosts` & Live Keyword Filter
- **14 Auto-Syncing GitLab Community Blocklists + `/etc/hosts` Guard:** Syncs plain-text adult, proxy, AI NSFW, anonymous viewer, search engine, and unmanaged-browser feeds with HTML/captive-portal corruption protection and curates noisy/short (`< 3`-char) feed false positives.
- **Custom Rules, Category Packs, Mixed Switches & Search Control:** Block custom domains, enable curated Category Packs (Social Media, Video Streaming, Gaming, VPNs & Proxies, Unmoderated AI), toggle per-platform **Mixed Web + App** switches (Telegram, Reddit, Discord, X, Instagram, TikTok, Snapchat, Tumblr) with path-level allowlist exceptions (`reddit.com/r/swift`), and lock approved search engines.
- **Flexible Live Content Scanning:** Word-boundary matching across browser URLs, tab titles, and app windows with trusted-app auto-exemptions, Ignored Keywords, a configurable **Non-Browser Match Action** ladder (*Warn Only*, *Hide App*, *5s Grace Then Close*, *Close Immediately*), and an optional **Scan Live Text Fields While Typing** toggle so you can pause mid-typing interruptions while keeping page titles and URLs filtered.

### 4. Surgical Screen Time, System Settings & Element Picker Locks
- **Granular Date & Time Control:** Keep **System Settings → Date & Time** browsable while locking *Set Time and Date Automatically* **ON** and preventing manual clock/timezone tampering.
- **0ms Pre-Click Screen Time & Privacy Locks:** Lock macOS Screen Time controls (*Content & Privacy*, *Limit Adult Websites*, *App Limits*, *Downtime*) and privacy/FDA panes directly via Accessibility—with no separate macOS parent account required.
- **Live Element Picker + `.mobileconfig` Profiles:** Point and lock any Settings toggle or UI button using **Lock ON**, **Lock OFF**, **Lock Exact Value**, **Block Control**, or **Trap Mode (Close App on Click)**, plus generate password-protected `.mobileconfig` profiles sealed inside an offline cooldown-gated Recovery Card.

### 5. App Blocker, Focus & Schedules, and App & Folder Protector
- **Tamper-Resistant App Blocker & Smart Quarantine:** Block distracting apps 24/7 by name, bundle ID, or binary metadata, quarantine newly downloaded unknown apps (**New-App Guard**), start one-click timed Focus Commitment Locks, set recurring weekday schedules, or grant bounded **Daily Allowances**.
- **Non-Destructive APFS App & Folder Protector:** Protect companion tools, folders, or app bundles using real APFS ACLs and system immutable (`schg`) flags with **15-minute cooldown-gated Update Windows** that re-verify code signatures (Team ID) before re-locking upgrades.

### 6. Asymmetric Two-Tier Cooldown, CLI Shield & Admin Demotion
- **Two-Tier Delays (0m–48h) & 30-Minute Confirmation Window:** Tightening rules takes effect immediately; loosening filters, unlocking protected apps/folders, or uninstalling requires waiting out separate **Standard** and **Critical** cooldown delays—or unlocking with an optional salted SHA-256 **Emergency Override Passcode**.
- **Monotonic Clock-Tamper Defense:** Tracks monotonic uptime across sleeps and reboots so system clock rollbacks or forward jumps cannot bypass active timers or cooldowns.
- **Balanced & Strict CLI Shield + Smart Admin Demotion:** Balanced mode keeps everyday developer tools (`brew`, `git`, `npm`, Xcode) working normally while blocking elevated tampering against `coreguardd`, `pf`, `/etc/hosts`, or clocks; optional **Temporary Standard-User Lock** demotes your account while locked and offers cooldown-gated 15m/30m **Temporary Admin Windows**.
- **iCloud Auto-Sync & Portable Backups:** Automatically mirrors policy configurations for fast recovery across macOS reinstalls or machines.

---

## Privacy & Zero-Telemetry Guarantee

CoreVeto makes **zero** analytics, crash-reporting, or telemetry connections. See [SECURITY_AND_AUDIT.md](SECURITY_AND_AUDIT.md) and run `bash ./scripts/audit-source.sh` anytime to audit every outbound URL, privileged helper file, and binary signature in seconds.

---

## Supported Operating Systems

- **macOS 14.0+ (Sonoma, Sequoia, and Tahoe)** — Universal native Swift 6 binary supporting **Apple Silicon (`arm64`)** and **Intel (`x86_64`)**.
- **OS X 10.9 Mavericks – macOS 13 Ventura** — **`CoreVeto Classic`** under `Classic/`: zero-Swift universal native C11 + AppKit build (`x86_64=10.9`, `arm64=11.0`) with bundled Apache-2.0 **mbedTLS 3.6.8** (`TLS 1.2/1.3`), **128 offline System Root CAs**, native `pf`, `LaunchDaemon`, `/etc/hosts`, `chflags schg`, **CoreVeto extension `3rdparty` managed policy** (9 distraction presets, per-site media/CSS rules, block page styles), **Extension Tamper Watchdog**, **Safari/AX Keyword Guard**, **Independent Block Sets & Rolling Hourly Budgets**, **Frozen Screen Lock**, **4 Starter Profiles**, **Local 24h Habit Insights**, **Ed25519 + SHA-256 verified update downloader**, and persistent two-tier cooldowns. Build & verify anytime with `bash ./Classic/scripts/build-macos-classic.sh` (zero CMake / zero Homebrew).

---

## Installation

### Option 1: Install or Upgrade Without Gatekeeper Warnings (Recommended)
```bash
curl -fsSL https://gitlab.com/blockerlab/coreguard-mac/-/raw/main/scripts/install-from-gitlab.sh -o install-coreveto.sh
bash install-coreveto.sh
```
*(Downloads the installer script so you can inspect it first, then fetches the latest universal Apple Silicon + Intel `arm64`/`x86_64` archive, verifies `SHA256SUMS.txt` and `ReleaseSignature.json`, performs an in-place verified upgrade if `coreguardd` is already active, or installs cleanly to `/Applications/CoreGuardApp.app` without browser Gatekeeper quarantine. Official GitHub mirror: [github.com/blockerlab/coreveto-mac](https://github.com/blockerlab/coreveto-mac).)*

### Option 2: Homebrew Cask
```bash
brew install --cask --no-quarantine https://gitlab.com/blockerlab/coreguard-mac/-/raw/main/Casks/coreguard.rb
```

### Option 3: Manual DMG Download & Verification
1. Download `CoreGuard-macOS.dmg` from the [GitLab Releases](https://gitlab.com/blockerlab/coreguard-mac/-/releases) page and drag **CoreGuardApp.app** into **Applications**.
2. Because this \$0 open-source release is ad-hoc signed rather than Apple Notarized (\$99/yr Developer ID), macOS attaches `com.apple.quarantine` to browser downloads. Clear it once before launching:
   ```bash
   xattr -dr com.apple.quarantine /Applications/CoreGuardApp.app
   ```
3. After enabling **OS Protection**, CoreVeto provisions a local per-machine Keychain signing identity and verifies all future **Check for Updates** upgrades offline via **Ed25519**, so updates work while locked without resetting **Accessibility**, **Full Disk Access**, or **App Management** permissions.

### Option 4: Audit & Build From Source (Xcode Command Line Tools / Swift 6+)
```bash
git clone https://gitlab.com/blockerlab/coreguard-mac.git
cd coreguard-mac
bash ./scripts/audit-source.sh
bash ./scripts/test.sh
swift package --disable-sandbox plugin --allow-writing-to-package-directory package-app -- --release
cp -R dist/CoreGuardApp.app /Applications/CoreGuardApp.app
open /Applications/CoreGuardApp.app
```

---

## License

Open-source software licensed under the **Apache License 2.0**.
