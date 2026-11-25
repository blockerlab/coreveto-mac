# CoreGuard for macOS

**CoreGuard** is a native, open-source macOS self-control, content-filtering, and accountability guardian built in Swift 6 for macOS 14+ (Sonoma, Sequoia, and Tahoe).

Like its Android counterpart ([CoreDPC](https://gitlab.com/blockerguy/coredpc)), CoreGuard uses an **asymmetric two-tier cooldown engine**: tightening rules applies **immediately**, while loosening filters, unlocking protected settings, or uninstalling must wait out your configured **Cooldown Delay** (0m–48h) and be confirmed within a 30-minute window.

---

## Key Capabilities

- **Asymmetric Two-Tier Cooldown & Anti-Tampering**
  - Separate **Standard Delay** (everyday websites, keywords, Focus apps) and **Critical Shield Floor** (DNS, firewall, unmanaged browsers, Screen Time/Settings locks, profile passwords, Uninstall).
  - **Balanced CLI Shield** keeps everyday developer workflows (`brew`, `git`, `npm`, Xcode) working normally while blocking elevated tampering with CoreGuard services, network rules, and system clock commands.
  - Optional **Temporary Standard-User Lock** with cooldown-gated 15m/30m Temporary Admin Windows.

- **Unified Filtering DNS, Firewall & Automatic Captive Portal**
  - Enforces CleanBrowsing, Cloudflare Family, AdGuard Family, Mullvad, Control D, or custom NextDNS resolvers across macOS and managed browsers.
  - Packet-filter (`pf`) port 53/853 lock, HTTP/3 QUIC & public DoH bypass blocking, **Allowlist-Only Mode**, and **Internet Blackout**.
  - Hardware/OS-verified captive portal grace window for hotel and airport Wi-Fi sign-in.

- **Browser Hardening & Forced Extensions**
  - Automatic enterprise policy enforcement across **Google Chrome**, **Microsoft Edge**, **Brave Browser**, and **Mozilla Firefox**, plus **Single-Browser Mode** and heuristic unmanaged-browser blocking.
  - 1-click forced installation for **uBlock Origin**, **uBlock Origin Lite**, and **Plucky Lite (Edge)**, with optional Append-Only disk lock on extension settings folders.
  - **3-Way YouTube Restricted Mode** (Unrestricted, Moderate, Strict) and SafeSearch URL parameter locks.

- **Surgical Screen Time, Date & Time & Element Picker Locks**
  - Keeps **System Settings → Date & Time** browsable while locking *Set Time and Date Automatically* ON.
  - Locks macOS Screen Time controls (*Content & Privacy*, *Limit Adult Websites*, *App Limits*, *Downtime*) at 0ms pre-click without requiring a separate macOS parent account.
  - **Element Picker** with Lock ON, Lock OFF, Lock Value, Block Control, and **Trap Mode (Close App on Click)**.

- **App Blocker, Focus & Schedules, and App & Folder Protector**
  - Dedicated **App Blocker** (24/7 app/binary blocking, Mixed Web+App switches for Telegram/Reddit/Discord/X, and Smart New-App Quarantine) and **Focus & Schedules** (Timed Commitment Locks, recurring curfews, and daily break budgets).
  - Non-destructive APFS ACL + immutable bundle protection for companion apps and folders with signature-verified 15m update windows.

---

## Installation

### Option 1: Install or Upgrade Without Gatekeeper Warnings (Recommended)
```bash
curl -fsSL https://gitlab.com/blockerguy/coreguard-mac/-/raw/main/scripts/install-from-gitlab.sh | bash
```
*(Downloads the latest universal Apple Silicon + Intel `arm64`/`x86_64` archive, verifies `SHA256SUMS.txt` and `ReleaseSignature.json`, performs an in-place verified upgrade if `coreguardd` is already active, or installs cleanly to `/Applications/CoreGuardApp.app` without browser Gatekeeper quarantine.)*

### Option 2: Homebrew Cask
```bash
brew install --cask --no-quarantine https://gitlab.com/blockerguy/coreguard-mac/-/raw/main/Casks/coreguard.rb
```

### Option 3: Manual DMG Download & Verification
1. Download `CoreGuard-macOS.dmg` from the [GitLab Releases](https://gitlab.com/blockerguy/coreguard-mac/-/releases) page and drag **CoreGuardApp.app** into **Applications**.
2. Because this \$0 open-source release is ad-hoc signed rather than Apple Notarized (\$99/yr Developer ID), macOS attaches `com.apple.quarantine` to browser downloads. Clear it once before launching:
   ```bash
   xattr -dr com.apple.quarantine /Applications/CoreGuardApp.app
   ```
3. After enabling **OS Protection**, CoreGuard provisions a local per-machine Keychain signing identity and verifies all future **Check for Updates** upgrades offline via **Ed25519**, so updates work while locked without resetting **Accessibility**, **Full Disk Access**, or **App Management** permissions.

### Option 4: Audit & Build From Source (Xcode Command Line Tools / Swift 6+)
```bash
git clone https://gitlab.com/blockerguy/coreguard-mac.git
cd coreguard-mac
bash ./scripts/audit-source.sh
bash ./scripts/test.sh
swift package --disable-sandbox plugin --allow-writing-to-package-directory package-app -- --release
cp -R dist/CoreGuardApp.app /Applications/CoreGuardApp.app
open /Applications/CoreGuardApp.app
```

---

## Security & Zero-Malware Verification

CoreGuard makes **zero** analytics or telemetry connections. See [SECURITY_AND_AUDIT.md](SECURITY_AND_AUDIT.md) and run `bash ./scripts/audit-source.sh` anytime to audit every outbound URL, privileged file, and binary signature in seconds.
