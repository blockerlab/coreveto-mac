# Security, Privacy & Zero-Malware Verification Guide

CoreGuard requires privileged macOS capabilities (**Privileged Helper Service**, **Full Disk Access**, and **Accessibility**) in order to enforce tamper-resistant DNS filtering, browser enterprise policies, app/folder anti-delete locks, and System Settings guards.

Because high-privilege software demands verifiable trust, CoreGuard is **100% open source**, contains **zero telemetry or analytics**, and includes a 3-second automated audit script anyone can run before installing.

---

## 1. Run the 3-Second Automated Source Audit

Clone the repository and run:

```bash
bash ./scripts/audit-source.sh
```

`audit-source.sh` verifies:
1. **Zero Hidden Shell Scripts in Targets:** Confirms `Sources/` is 100% compiled Swift.
2. **Zero Spyware / Recording / Analytics APIs:** Verifies zero screen-recording (`CGWindowListCreateImage`, `SCScreenshotManager`), camera/microphone (`AVCaptureSession`), location (`CoreLocation`), or third-party telemetry SDKs.
3. **Complete Outbound Network Inventory:** Extracts every `http://` and `https://` string across `Sources/` and fails if any URL appears outside:
   - User-chosen Filtering DNS-over-HTTPS resolvers (CleanBrowsing, Cloudflare Family, AdGuard Family, Mullvad Family, Control D, NextDNS)
   - Apple's captive portal probe (`https://captive.apple.com/hotspot-detect.html`)
   - Official Chrome Web Store, Microsoft Edge Add-ons, and Mozilla AMO extension update endpoints
   - Optional HaGeZi DoH server IP feed & user-configured GitLab plain-text blocklist feed
4. **Code-Signature & SHA-256 Verification:** Prints the exact `CDHash`, signing certificate authority, Hardened Runtime flag, and SHA-256 binary digests.

---

## 2. Accessibility & Privacy Boundary

- **No Keystroke Logging:** `SettingsInputInterceptor` (`CGEventTap`) never records, stores, or transmits typed characters. It only evaluates discrete navigation/activation keys (`Return`, `Space`, `Delete`, `Arrow` keys) on protected System Settings controls at 0ms in memory.
- **Local-Only Policy State:** All rules, cooldowns, and salted SHA-256 override passcode hashes live locally in `/Library/Application Support/CoreGuard/state.json` (`0600` root-only). Optional iCloud Drive backups write directly to your own `~/Library/Mobile Documents/com~apple~CloudDocs/CoreGuard/` folder and exclude passcodes.

---

## 3. Open-Source Anti-Bypass Architecture

Even with public source code on GitLab, CoreGuard prevents impulsive self-compile bypasses during an active locked session:
1. **Certificate-Pinned In-Place Upgrades (`DaemonLifecycleManager`):** While `daemonProtectionEnabled` and active restrictions are locked, `--install` verifies the X.509 leaf certificate SHA-256 fingerprint (and Apple Team ID when present) of the incoming binary against `/Library/PrivilegedHelperTools/coreguardd`. A locally modified self-compiled fork cannot overwrite an official signed release until Uninstall is unlocked via Cooldown.
2. **Hardened Runtime (`--options runtime`) & Socket Authentication (`UnixSocketServer`):** Blocks `DYLD_INSERT_LIBRARIES` process injection and verifies connecting `CoreGuardApp` code signatures and `CDHash` over `LOCAL_PEERPID`.
3. **Immutable Filesystem & Administrative Shields:** Protects active plists, binaries, and `/etc/sudoers.d/coreguard` with `SF_IMMUTABLE` (`chflags schg`), with optional **Temporary Standard-User Lock** to block macOS Administrator GUI overrides during active shields.
