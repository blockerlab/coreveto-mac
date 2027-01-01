// SPDX-License-Identifier: Apache-2.0
// Trusted Domain Skip List for CoreVeto's Local Visual Classifier.
// Skips visual scanning entirely on work, study, docs, coding, and banking domains
// so everyday browsing remains instantaneous and zero-battery overhead.

import { normalizeHost, siteMatchesHost } from "../url-utils.js";

export const DEFAULT_TRUSTED_VISUAL_DOMAINS = [
  // Developer & Documentation
  "github.com", "githubusercontent.com", "gitlab.com", "bitbucket.org",
  "stackoverflow.com", "stackexchange.com", "developer.mozilla.org", "npmjs.com",
  "pypi.org", "docs.rs", "crates.io", "pkg.go.dev",
  // Productivity, Work & Communication
  "docs.google.com", "sheets.google.com", "slides.google.com", "drive.google.com",
  "mail.google.com", "calendar.google.com", "meet.google.com", "keep.google.com",
  "notion.so", "linear.app", "figma.com", "slack.com", "zoom.us",
  "teams.microsoft.com", "office.com", "outlook.live.com", "outlook.office.com",
  "onedrive.live.com", "icloud.com", "atlassian.net", "jira.com", "trello.com",
  // Education, Medical & Reference
  "wikipedia.org", "wikimedia.org", "wiktionary.org", "khanacademy.org",
  "coursera.org", "edx.org", "arxiv.org", "scholar.google.com",
  "britannica.com", "mayoclinic.org", "clevelandclinic.org", "webmd.com",
  "nhs.uk", "who.int", "medlineplus.gov", "hopkinsmedicine.org",
  "healthline.com", "nih.gov", "cdc.gov",
  // Banking, Finance & Payments
  "paypal.com", "stripe.com", "wise.com", "chase.com", "bankofamerica.com",
  "wellsfargo.com", "citibank.com", "capitalone.com", "revolut.com", "hsbc.com",
  // Local / Loopback
  "localhost", "127.0.0.1"
];

export const TRUSTED_TLD_SUFFIXES = [".gov", ".edu", ".mil"];

/**
 * Determine whether visual classification should be skipped completely for `rawHost`.
 */
export function isTrustedVisualDomain(rawHost, extraAllowedDomains = [], userSkipDomains = []) {
  const host = normalizeHost(rawHost);
  if (!host) return true;

  // Loopback / private IP literals
  if (host === "localhost" || host === "127.0.0.1" || host === "::1" || host === "[::1]") {
    return true;
  }
  if (/^10\./.test(host) || /^192\.168\./.test(host) || /^172\.(1[6-9]|2\d|3[01])\./.test(host)) {
    return true;
  }

  for (const suffix of TRUSTED_TLD_SUFFIXES) {
    if (host.endsWith(suffix)) return true;
  }

  for (const d of DEFAULT_TRUSTED_VISUAL_DOMAINS) {
    if (siteMatchesHost(d, host)) return true;
  }

  for (const d of extraAllowedDomains || []) {
    const clean = normalizeHost(d);
    if (clean && clean !== "*" && siteMatchesHost(clean, host)) return true;
  }

  for (const d of userSkipDomains || []) {
    const clean = normalizeHost(d);
    if (clean && clean !== "*" && siteMatchesHost(clean, host)) return true;
  }

  return false;
}
