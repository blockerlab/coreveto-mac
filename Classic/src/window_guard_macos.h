/* Copyright (c) 2026 Blocker Lab and CoreVeto Contributors.
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef COREVETO_WINDOW_GUARD_MACOS_H
#define COREVETO_WINDOW_GUARD_MACOS_H

#include "keyword_match.h"
#include "policy.h"

/* Scans on-screen browser window titles (CGWindowListCopyWindowInfo) and, when Accessibility
 * permission is granted, focused Safari/browser AX title & document URL (AXUIElement).
 * Closes offending window/tab or sends SIGTERM if keyword matches. OS X 10.9 compatible. */
int cv_window_guard_macos_check(cv_policy_t *policy, const cv_keyword_matcher_t *kw);

/* Returns 1 if Accessibility permission (AXIsProcessTrusted) is currently granted. */
int cv_window_guard_macos_ax_trusted(void);

#endif /* COREVETO_WINDOW_GUARD_MACOS_H */
