/* Copyright (c) 2026 Blocker Lab and CoreVeto Contributors.
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef COREVETO_EXTENSION_WATCHDOG_MACOS_H
#define COREVETO_EXTENSION_WATCHDOG_MACOS_H

#include "policy.h"

/* Inspects active console user browser profiles (Chrome, Edge, Brave, Chromium, Firefox, Waterfox)
 * for disabled/tampered forced CoreVeto companion extension. After a 60s launch grace period,
 * sends SIGTERM to offending browser processes and logs tamper events. */
int cv_extension_watchdog_sweep(cv_policy_t *policy);

#endif /* COREVETO_EXTENSION_WATCHDOG_MACOS_H */
