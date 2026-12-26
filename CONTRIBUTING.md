# Contributing to CoreVeto for macOS

Thank you for helping improve CoreVeto! All contributions are welcome under the **Apache License 2.0**.

## Local Verification (Required Before Opening a PR)

```bash
bash ./scripts/audit-source.sh
bash ./scripts/test.sh
```

If you touch `Classic/`, also run:

```bash
bash ./Classic/scripts/build-macos-classic.sh
```

## Engineering Principles

1. **Zero Telemetry & Strict URL Allowlist:** Never add analytics, crash reporters, cloud SDKs, or unapproved outbound URLs inside `Sources/` or `Plugins/`. `scripts/audit-source.sh` enforces this strictly.
2. **Pure `CorePolicy` Core:** Keep `Sources/CorePolicy/` free of `AppKit` and `SwiftUI` imports so policy logic stays cleanly unit-testable.
3. **Anti-Bloat UX Law:** Every control gets one primary home; Dashboard stays a live triage view; advanced options stay collapsed until opened; copy stays calm and neutral.
4. **Local-Only Release Security:** Free GitHub Actions CI validates every PR and push (`audit-source.sh` + `test.sh`). Release artifacts are built, checksummed, and Ed25519-signed locally.
5. **Cross-Platform Parity:** When changing portable web-rule fields (`coreveto-web-rules` JSON v1), keep macOS, Windows, and Android schemas aligned.

## Submitting Changes

- Open a pull request against `main` on [GitHub](https://github.com/blockerlab/coreveto-mac) or merge request on [GitLab](https://gitlab.com/blockerlab/coreguard-mac).
- Include unit tests for any policy, parser, updater, or enforcement fix.
