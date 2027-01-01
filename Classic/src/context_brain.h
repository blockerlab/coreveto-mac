/* Copyright (c) 2026 Blocker Lab and CoreVeto Contributors.
 * SPDX-License-Identifier: Apache-2.0
 *
 * Pure C11 Tier 1 Context Brain for CoreVeto Classic (OS X 10.9+ / Windows XP SP3+).
 * Zero external dependencies, zero heap allocations.
 */
#ifndef COREVETO_CONTEXT_BRAIN_H
#define COREVETO_CONTEXT_BRAIN_H

#ifdef __cplusplus
extern "C" {
#endif

/* Returns 1 to suppress a false positive for an ambiguous keyword in a safe
 * dev/work app, reference domain, or medical/educational/coding title with no
 * unsafe co-signals. Returns 0 when the match must stay blocked. */
int cv_context_brain_should_allow(
    const char *app_or_owner,
    const char *window_title,
    const char *url_or_empty,
    const char *matched_keyword
);

/* Returns 1 to proactively block an unmatched window/URL when CVML v1
 * (64 KB INT8 char/word n-gram classifier) flags high-confidence NSFW content
 * outside dev/work apps and safe reference hosts. Returns 0 otherwise. */
int cv_context_brain_evaluate_proactive(
    const char *app_or_owner,
    const char *window_title,
    const char *url_or_empty
);

#ifdef __cplusplus
}
#endif

#endif /* COREVETO_CONTEXT_BRAIN_H */
