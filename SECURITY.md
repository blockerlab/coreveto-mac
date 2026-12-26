# Security Policy

## Project Scope & Transparency

**CoreVeto for macOS** (formerly CoreGuard for macOS) is an **Apache License 2.0**, 100% local, voluntary self-control and parental-control utility published by **Blocker Lab** (https://blockerlab.com).

- **Zero telemetry, zero analytics, zero cloud accounts:** All enforcement runs locally on the user's Mac (`coreguardd` + `CoreGuardApp`).
- **No spyware or covert APIs:** Zero screen-recording, camera, microphone, location, photos, contacts, or remote-code-execution APIs.
- **Reproducible source transparency:** Run `bash ./scripts/audit-source.sh` at any time to verify every hardcoded outbound URL, license header, privileged helper file, and local binary signature. See also [SECURITY_AND_AUDIT.md](SECURITY_AND_AUDIT.md).
- **Verified updates:** Official release archives include `SHA256SUMS.txt` and an offline Ed25519 signature manifest (`ReleaseSignature.json`) verified before any upgrade is applied.

## Official Distribution Mirrors

- **Primary Source & Releases (GitLab):** https://gitlab.com/blockerlab/coreguard-mac
- **Official Mirror (GitHub):** https://github.com/blockerlab/coreveto-mac

Releases are built, signed, and checksummed locally and mirrored identically to both repositories.

## Reporting a Vulnerability

Please report security vulnerabilities or tamper-bypass bugs privately to **support@blockerlab.com** (or open a confidential issue on GitLab: https://gitlab.com/blockerlab/coreguard-mac/-/issues).

Include your macOS version, CoreVeto version, and reproduction steps. Do not post active privilege-escalation exploits or private bypass keys in public issue threads before a fix is released.
