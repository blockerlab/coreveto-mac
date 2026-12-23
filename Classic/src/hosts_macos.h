/* Copyright (c) 2026 Blocker Lab and CoreVeto Contributors.
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef COREVETO_HOSTS_MACOS_H
#define COREVETO_HOSTS_MACOS_H

#include "blocklist.h"
#include "policy.h"

int cv_hosts_apply(const cv_policy_t *policy, const cv_blocklist_t *bl);
int cv_hosts_remove(void);

#endif /* COREVETO_HOSTS_MACOS_H */
