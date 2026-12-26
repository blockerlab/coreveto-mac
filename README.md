# CoreVeto for macOS *(formerly CoreGuard)*

[![CI](https://github.com/blockerlab/coreveto-mac/actions/workflows/ci.yml/badge.svg)](https://github.com/blockerlab/coreveto-mac/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/blockerlab/coreveto-mac?label=Release&color=brightgreen)](https://gitlab.com/blockerlab/coreguard-mac/-/releases)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Zero Telemetry](https://img.shields.io/badge/Telemetry-Zero%20%7C%20100%25%20Local-brightgreen.svg)](SECURITY.md)
[![Signed Releases](https://img.shields.io/badge/Updates-Ed25519%20%2B%20SHA--256-brightgreen.svg)](SECURITY.md)
[![Platform](https://img.shields.io/badge/macOS-14%2B%20%28Classic%2010.9%E2%80%9313%29-informational.svg)](#supported-operating-systems)

**CoreVeto for macOS** is a free, open-source, zero-telemetry self-control app, packet-filter (`pf`) firewall, encrypted DNS/DoH enforcer, browser hardener, and tamper-resistant commitment locker for macOS. Built in **100% pure compiled Swift 6** (`coreguardd` root LaunchDaemon + native SwiftUI dashboard) with a companion **C11 + AppKit** Classic edition for OS X 10.9 – macOS 13.

No cloud accounts. No subscriptions. No analytics. No kernel extensions. Every rule, blocklist check, and cooldown timer runs locally on your Mac.

| Official Links | URL |
| :--- | :--- |
| **Primary Releases (GitLab)** | [gitlab.com/blockerlab/coreguard-mac/-/releases](https://gitlab.com/blockerlab/coreguard-mac/-/releases) |
| **Automatic Mirror (GitHub)** | [github.com/blockerlab/coreveto-mac/releases](https://github.com/blockerlab/coreveto-mac/releases) |
| **Website & Docs** | [blockerlab.com](https://blockerlab.com/) |
| **AI / Machine Summary** | [`llms.txt`](llms.txt) |
| **Security & Verification** | [`SECURITY.md`](SECURITY.md) · [`SECURITY_AND_AUDIT.md`](SECURITY_AND_AUDIT.md) |

---

## Quick Install

### Option 1: One-Command Verified Installer (Recommended — No Gatekeeper Warning)
```bash
curl -fsSL https://gitlab.com/blockerlab/coreguard-mac/-/raw/main/scripts/install-from-gitlab.sh -o install-coreveto.sh
bash install-coreveto.sh
```
Downloads the latest universal Apple Silicon + Intel (`arm64` / `x86_64`) archive, verifies `SHA256SUMS.txt` and Ed25519 `ReleaseSignature.json`, performs an in-place upgrade if `coreguardd` is already active, or installs cleanly to `/Applications/CoreGuardApp.app`.

### Option 2: Homebrew Cask
```bash
brew install --cask --no-quarantine https://gitlab.com/blockerlab/coreguard-mac/-/raw/main/Casks/coreguard.rb
```

### Option 3: Manual DMG Download
1. Download `CoreGuard-macOS.dmg` (macOS 14+) or `CoreVeto-Classic-macOS.dmg` (OS X 10.9 – macOS 13) from [GitLab Releases](https://gitlab.com/blockerlab/coreguard-mac/-/releases) or [GitHub Mirror](https://github.com/blockerlab/coreveto-mac/releases).
2. Drag **CoreGuardApp.app** to `/Applications`.
3. Because open-source builds are ad-hoc signed rather than Apple Notarized (\$99/yr Developer ID), clear browser quarantine once:
   ```bash
   xattr -dr com.apple.quarantine /Applications/CoreGuardApp.app
   ```
4. Once **OS Protection** is enabled, CoreVeto creates a local Keychain signing identity and verifies all future **Check for Updates** upgrades offline via **Ed25519** (automatically falling back from GitLab to GitHub if GitLab is rate-limited or unreachable).

---

## Objective Comparison

| Capability | CoreVeto macOS | Cold Turkey | Freedom | NextDNS | Apple Screen Time |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Open Source (Apache 2.0)** | Yes | No | No | Client partial | No |
| **Cost** | Free | Paid Pro | Subscription | Freemium | Built-in |
| **Zero Cloud Account / Zero Telemetry** | Yes | Local | Cloud | Cloud | Apple ID |
| **Unified Cooldown Delay (`0m`–`48h`)** | Yes | Paid timers | Session only | No | Passcode |
| **Root `pf` DNS/QUIC/DoH Leak Lock** | Yes | No | VPN | DNS only | No |
| **Managed Browser Policies & Forced Extensions** | Yes | Partial | No | No | Basic |
| **Live Element Picker for System Settings** | Yes | No | No | No | No |
| **Portable Web-Rules JSON (Mac/Win/Android)** | Yes | No | No | No | No |
| **GitLab → GitHub Auto-Fallback Updates** | Yes | No | No | No | OS |

---

## Key Features

### 1. Unified Filtering DNS, Packet-Filter (`pf`) Firewall & Captive Portal Assist
- Enforces CleanBrowsing Family/Adult, AdGuard Family, Cloudflare Family, Mullvad Family, Control D Family, Quad9, NextDNS, or custom HTTPS DoH across macOS and managed browsers.
- Root `pf` firewall blocks port `53`/`853` leaks, HTTP/3 QUIC (`UDP/443`), and known public DoH bypass IPs, while preventing shared-host DoH path bypasses in browsers.
- Supports **Standard**, **Strict Anti-Bypass**, **Allowlist-Only**, and scheduled **Internet Blackout**, with verified captive-portal assist for hotel, campus, and airport Wi-Fi.

### 2. Managed Browser Hardening & Forced Extensions
- Native enterprise policies (and password-protected `.mobileconfig` profiles) for **Google Chrome**, **Microsoft Edge**, **Brave**, and **Mozilla Firefox**, plus real-time Accessibility URL protection for **Safari**.
- Disables Incognito/Private mode, history deletion, Guest mode, DevTools, internal escape URLs (`chrome://flags`, `about:config`), installer downloads (`.dmg`, `.pkg`), and unmanaged/disguised browsers.
- 3-Way **YouTube Restricted Mode** (Unrestricted, Moderate, Strict), SafeSearch URL lock, and 1-click forced extensions including **[CoreVeto](https://microsoftedge.microsoft.com/addons/detail/coreveto/ojggippnioiklpoieenpbgkndnnmobel)**, **uBlock Origin**, **uBlock Origin Lite**, **AdGuard**, **BlockSite**, and **Blocksi**.

### 3. Web, `/etc/hosts`, Live Keyword Filter & Portable Web-Rules JSON v1
- Syncs 14 plain-text blocklists automatically from **GitLab** with **automatic GitHub mirror fallback** (`raw.githubusercontent.com/blockerlab/coredpc/main/lists`).
- Custom domains, Category Packs, Mixed Web + App switches (Telegram, Reddit, Discord, X, Instagram, TikTok, Snapchat, Tumblr), path allowlists (`reddit.com/r/swift`), and word-boundary keyword scanning with optional live text-field scanning toggle.
- **Portable Web-Rules JSON v1 (`coreveto-web-rules`)**: Export your web rules, allowlists, keywords, SafeSearch, YouTube mode, DNS preset, and category packs and import them directly into CoreVeto Windows or CoreDPC Android without overwriting apps, timers, or passcodes.

### 4. Surgical Screen Time, System Settings & Element Picker Locks
- Keeps **System Settings → Date & Time** accessible while locking *Set Time and Date Automatically* ON.
- Point-and-lock individual toggles or buttons via **Live Element Picker** (*Lock ON*, *Lock OFF*, *Lock Exact Value*, *Block Control*, *Trap Mode*).
- Optional password-protected `.mobileconfig` profiles sealed with an offline cooldown-gated Recovery Card.

### 5. App Blocker, Smart Protection Inbox & Folder Protector
- **Smart Protection** quarantines newly installed unknown apps (or strictly **Web, In-App Browsers & Downloaders** so harmless offline utilities run freely) into the **Unified App Inbox**.
- Non-destructive APFS ACL + `schg` **App & Folder Protector** with signature-verified update windows.

### 6. Single Unified Cooldown Delay (`0m`–`48h`), CLI Shield & Admin Demotion
- **One simple Cooldown Delay** applies uniformly across everyday filters, shields, and uninstall: tightening applies immediately; loosening waits out your single chosen delay (with a 30-minute confirmation window and optional salted SHA-256 Emergency Override Passcode).
- Monotonic clock-tamper defense, **Balanced / Strict CLI Shield** (keeping `brew`, `git`, `npm`, Xcode smooth in Balanced mode), optional **Temporary Standard-User Lock**, and optional **0s–60s Unlock Pause** scoped to *Core Shields & Uninstall Only*.

---

## Transparency: Outbound Network Inventory

CoreVeto contains **zero** analytics, crash-reporting, or tracking SDKs. Run `bash ./scripts/audit-source.sh` to verify every single hardcoded URL in `Sources/` & `Plugins/`:

| Destination | Purpose | When Contacted |
| :--- | :--- | :--- |
| Your chosen DoH filtering resolver | Encrypted DNS resolution | When DNS enforcement is enabled |
| `captive.apple.com` | OS captive-portal sign-in detection | Only during Wi-Fi portal checks |
| `gitlab.com/blockerlab/coredpc` & `raw.githubusercontent.com/blockerlab/coredpc` | 14 plain-text community blocklist feeds (GitLab primary, GitHub fallback) | Only when Remote Blocklists sync is enabled |
| `cdn.jsdelivr.net/gh/hagezi/...` & `raw.githubusercontent.com/hagezi/...` | Public DoH bypass IP list | Only when DoH bypass IP sync is enabled |
| `clients2.google.com`, `edge.microsoft.com`, `addons.mozilla.org` | Official browser extension stores | Only when browser force-install/lookup is used |
| `gitlab.com/blockerlab/coreguard-mac` & `github.com/blockerlab/coreveto-mac` | Signed release updates (`SHA256SUMS.txt` + Ed25519 `ReleaseSignature.json`) | Only on update checks |

---

## Supported Operating Systems

- **macOS 14.0+ (Sonoma, Sequoia, Tahoe)** — Universal native Swift 6 (`arm64` + `x86_64`).
- **OS X 10.9 Mavericks – macOS 13 Ventura** — **`CoreVeto Classic`** under `Classic/` (zero-Swift universal C11 + AppKit with bundled mbedTLS 3.6.8 & 128 System Root CAs). Build with `bash ./Classic/scripts/build-macos-classic.sh`.

---

## Blocker Lab Cross-Platform Ecosystem

| Platform | Project | License | Links |
| :--- | :--- | :--- | :--- |
| **macOS** | **CoreVeto for macOS** | Apache 2.0 | [GitLab](https://gitlab.com/blockerlab/coreguard-mac) · [GitHub](https://github.com/blockerlab/coreveto-mac) |
| **Windows** | **CoreVeto for Windows** | Apache 2.0 | [GitLab](https://gitlab.com/blockerlab/coreguard-windows) · [GitHub](https://github.com/blockerlab/coreveto-windows) |
| **Android** | **CoreDPC for Android** | Apache 2.0 | [GitLab](https://gitlab.com/blockerlab/coredpc) · [GitHub](https://github.com/blockerlab/coredpc) |
| **Browser** | **CoreVeto Extension** | Apache 2.0 | [Edge](https://microsoftedge.microsoft.com/addons/detail/coreveto/ojggippnioiklpoieenpbgkndnnmobel) · [Firefox](https://addons.mozilla.org/en-US/firefox/addon/coreveto/) |

---

## Audit & Build From Source

```bash
git clone https://github.com/blockerlab/coreveto-mac.git
cd coreveto-mac
bash ./scripts/audit-source.sh
bash ./scripts/test.sh
swift package --disable-sandbox plugin --allow-writing-to-package-directory package-app -- --release
```

Verify downloaded release checksums:
```bash
shasum -a 256 -c SHA256SUMS.txt
```

---

## FAQ

**Is CoreVeto free and completely offline/local?**
Yes. CoreVeto is Apache 2.0 open source with zero accounts, subscriptions, ads, or telemetry.

**Why does macOS say the app is not notarized?**
Independent open-source releases are ad-hoc signed rather than paying Apple's \$99/year Developer ID fee. Use Option 1 (`install-from-gitlab.sh`) or run `xattr -dr com.apple.quarantine /Applications/CoreGuardApp.app` once; updates inside CoreVeto are verified cryptographically with Ed25519.

**Can I share my blocklists between Mac, Windows, and Android?**
Yes. Use **Export Portable Web Rules...** to generate a `coreveto-web-rules` JSON v1 file and import it on any other Blocker Lab app without overwriting device-specific app locks or passcodes.

**How does GitHub CI work alongside GitLab?**
GitLab hosts primary releases and source; free public **GitHub Actions** runs `audit-source.sh` and `test.sh` on every push to `main` and `v*` tag so both platforms display a live verified status badge without consuming GitLab compute minutes.

---

## License

Open-source software licensed under the [Apache License 2.0](LICENSE).
