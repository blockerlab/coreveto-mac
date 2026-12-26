# CoreVeto macOS — Agent Rules

## 1. Local-Only CI & Zero GitLab Compute
- Run all audits, tests, builds, and release packaging locally:
  - Security audit: `bash ./scripts/audit-source.sh`
  - Unit tests: `bash ./scripts/test.sh`
  - Classic build: `bash ./Classic/scripts/build-macos-classic.sh`
  - Release packaging: `bash ./scripts/package-release.sh`
- Keep `.gitlab-ci.yml` guarded by `workflow: rules:` so branch pushes, tag pushes, and merge requests never trigger GitLab pipelines automatically. Only allow explicit manual Web UI runs with `COREGUARD_ALLOW_GITLAB_CI="true"`.
- Never add untagged jobs or `saas-*` runner tags.
- Do **not** pass `-o ci.skip` when pushing to GitLab (it creates grey "skipped" pipeline entries). GitLab CI/CD Pipelines are disabled at the project level (`builds_access_level: disabled`) and `.gitlab-ci.yml` already blocks automatic runs cleanly; continuous integration runs for free on GitHub Actions (`.github/workflows/ci.yml`).
- Publish releases locally by building, signing, checksumming, and uploading assets via API/CLI directly.

## 2. CoreVeto UX & Information Architecture Anti-Bloat Law
1. **Single Home Rule:** Every screen, action, or counter has one primary entry point. Never duplicate sidebar destinations as Dashboard cards, hero shortcut chips, or duplicate banners.
2. **Dashboard = Live Triage, Not a Launcher:** Dashboard contains only (a) a compact 1-line status/active-timer header, (b) `Needs Attention` (hidden when empty), and (c) `Recent Activity` with drill-down to `Full Audit & Insights`.
3. **Subtraction Before Addition:** When adding UI, explicitly state what existing UI it replaces or merges into, or place power controls inside a collapsed `DisclosureGroup` / `Advanced` section.
4. **Progressive Disclosure:** Keep default screens effortless (1–2 clicks for the 90% case) while keeping advanced, raw, and override controls collapsed until opened.
