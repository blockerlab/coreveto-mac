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
   - Optional HaGeZi DoH server IP feed, user-configured GitLab plain-text blocklist feed, and official GitLab release metadata/archives (`https://gitlab.com/blockerlab/coreguard-mac/-/releases/permalink/latest/downloads/*`, verified with Ed25519 + SHA-256)
4. **Code-Signature & SHA-256 Verification:** Prints the exact `CDHash`, signing certificate authority, Hardened Runtime flag, and SHA-256 binary digests.

---

## 2. Accessibility & Privacy Boundary

- **No Keystroke Logging:** `SettingsInputInterceptor` (`CGEventTap`) never records, stores, or transmits typed characters. It only evaluates discrete navigation/activation keys (`Return`, `Space`, `Delete`, `Arrow` keys) on protected System Settings controls at 0ms in memory.
- **Local-Only Policy State:** All rules, cooldowns, and salted SHA-256 override passcode hashes live locally in `/Library/Application Support/CoreGuard/state.json` (`0600` root-only). Optional iCloud Drive backups write directly to your own `~/Library/Mobile Documents/com~apple~CloudDocs/CoreGuard/` folder and exclude passcodes.

---

## 3. Open-Source Anti-Bypass & Zero-Cost Signing Architecture

Even with public source code on GitLab and no \$99/yr Apple Developer ID, CoreGuard prevents impulsive self-compile bypasses during an active locked session while eliminating TCC permission resets:
1. **Ed25519 Release Manifest Pinning (`ReleaseSignatureVerifier`):** Every official release ships `ReleaseSignature.json` signed offline with pinned public key `WsTJQlC4j1Hb8j+stvGFooK0AB3jOqNTgkAfV7LXxx0=` (key ID `blockerguy-release-2026-v1`, preserved for seamless in-app upgrades from `v1.0.1`, with `blockerlab-release-2026-v1` also trusted). Locked-state upgrades (`--upgrade-from-bundle` or in-app **Install Verified Update**) verify the signature, both universal Mach-O SHA-256 digests, and `incomingVersion >= currentVersion` anti-downgrade ordering, rejecting unverified local forks.
2. **Per-Machine Root-Protected TCC Continuity (`LocalMachineSigner`):** When installing an ad-hoc open-source build on your Mac, `coreguardd` provisions a unique local `"CoreGuard Local Machine Signer"` certificate trusted in `/Library/Keychains/System.keychain` with its private key locked in `/Library/Application Support/CoreGuard/local-signer.keychain-db` (`0600 root:wheel`, `chflags schg`). Future Ed25519-verified updates are re-signed with that same per-machine certificate so macOS preserves **Accessibility**, **Full Disk Access**, and **App Management** without resetting permissions (paid Apple Developer ID builds skip this automatically).
3. **Hardened Runtime (`--options runtime`) & Socket Authentication (`UnixSocketServer`):** Blocks `DYLD_INSERT_LIBRARIES` process injection and verifies connecting `CoreGuardApp` code signatures and `CDHash` over `LOCAL_PEERPID`.
4. **Immutable Filesystem & Administrative Shields:** Protects active plists, binaries, `/etc/sudoers.d/coreguard`, and the local-signer keychain with `SF_IMMUTABLE` (`chflags schg`), with optional **Temporary Standard-User Lock** to block macOS Administrator GUI overrides during active shields.
