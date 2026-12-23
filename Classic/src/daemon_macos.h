/* Copyright (c) 2026 Blocker Lab and CoreVeto Contributors.
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef COREVETO_DAEMON_MACOS_H
#define COREVETO_DAEMON_MACOS_H

#include "blocklist.h"
#include "keyword_match.h"
#include "policy.h"

int cv_state_load(cv_policy_t *p);
int cv_state_save(const cv_policy_t *p);
void cv_load_all_rules(const cv_policy_t *p, cv_blocklist_t *bl, cv_keyword_matcher_t *kw);
int cv_sync_remote_lists(char *status_buf, size_t status_cap);
int cv_check_latest_release(char *status_buf, size_t status_cap);
int cv_download_verified_update(char *status_buf, size_t status_cap, char *staged_path_out, size_t path_cap);

int cv_daemon_is_running(void);
int cv_daemon_can_uninstall(void);
int cv_daemon_install(const char *app_bundle_path);
int cv_daemon_uninstall(void);
int cv_daemon_run_loop(void);

#endif /* COREVETO_DAEMON_MACOS_H */
