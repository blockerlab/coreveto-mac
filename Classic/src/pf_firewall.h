/* Copyright (c) 2026 Blocker Lab and CoreVeto Contributors.
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef COREVETO_PF_FIREWALL_H
#define COREVETO_PF_FIREWALL_H

#include "policy.h"

int cv_pf_apply(const cv_policy_t *policy);
int cv_pf_remove(void);

#endif /* COREVETO_PF_FIREWALL_H */
