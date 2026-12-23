/* Copyright (c) 2026 Blocker Lab and CoreVeto Contributors.
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef COREVETO_BROWSER_POLICY_MACOS_H
#define COREVETO_BROWSER_POLICY_MACOS_H

#include "policy.h"

int cv_browser_policies_apply(const cv_policy_t *policy);
int cv_browser_policies_remove(void);

#endif /* COREVETO_BROWSER_POLICY_MACOS_H */
