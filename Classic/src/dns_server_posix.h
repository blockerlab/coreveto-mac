/* Copyright (c) 2026 Blocker Lab and CoreVeto Contributors.
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef COREVETO_DNS_SERVER_POSIX_H
#define COREVETO_DNS_SERVER_POSIX_H

#include "blocklist.h"
#include "policy.h"

int cv_dns_server_start(const cv_policy_t *policy, const cv_blocklist_t *bl);
void cv_dns_server_update_policy(const cv_policy_t *policy, const cv_blocklist_t *bl);
int cv_dns_server_flush_stats(cv_policy_t *dst);
void cv_dns_server_stop(void);
int cv_dns_server_is_running(void);
void cv_dns_bind_networksetup_loopback(void);
void cv_dns_restore_networksetup_empty(void);

#endif /* COREVETO_DNS_SERVER_POSIX_H */
