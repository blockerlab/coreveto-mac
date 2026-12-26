# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :---: |
| Latest `CoreVeto` release (`macOS 14+`) | Yes |
| Latest `CoreVeto Classic` release (`OS X 10.9 – macOS 13`) | Yes |
| Older releases | Upgrade to latest |

## Zero-Telemetry & Source Transparency

CoreVeto for macOS is open source under the **Apache License 2.0** and makes **zero** analytics, advertising, crash-reporting, or tracking connections.

Every outbound URL in `Sources/` and `Plugins/` is strictly allowlisted and verified automatically on every CI run and locally via:

```bash
bash ./scripts/audit-source.sh
```

See [SECURITY_AND_AUDIT.md](SECURITY_AND_AUDIT.md) for the complete privileged-helper inventory and architecture notes.

## Official Distribution Channels & Verification

Only download CoreVeto from official Blocker Lab repositories:
- **Primary (GitLab):** https://gitlab.com/blockerlab/coreguard-mac/-/releases
- **Mirror (GitHub):** https://github.com/blockerlab/coreveto-mac/releases

All release archives ship with:
- `SHA256SUMS.txt` — SHA-256 digests (`shasum -a 256 -c SHA256SUMS.txt`)
- `ReleaseSignature.json` — Offline **Ed25519** signature verified automatically before in-place updates (including GitLab → GitHub fallback)

## Threat Model & Non-Goals

- **In scope:** Preventing impulsive browser/DNS/app/Settings bypasses, clock-tamper rollback, unauthorized uninstallation while cooldown is active, supply-chain tampering during updates, and secret exposure in backups.
- **Out of scope:** Defending against an attacker with unrestricted physical access who erases the Mac or boots into Recovery/DFU mode without Apple Silicon MDM Recovery Lock configured.

## Reporting a Vulnerability

If you discover a security vulnerability, bypass, or supply-chain issue, please report it privately before public disclosure:
- Email: `support@blockerlab.com`
- Or open a **confidential issue** on [GitLab](https://gitlab.com/blockerlab/coreguard-mac/-/issues)
