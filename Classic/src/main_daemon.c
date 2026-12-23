/* Copyright (c) 2026 Blocker Lab and CoreVeto Contributors.
 * SPDX-License-Identifier: Apache-2.0
 */
#include "classic_common.h"
#include "daemon_macos.h"
#include "legacy_prereqs_macos.h"
#include "macos_compat.h"
#include "tls_client_posix.h"
#include <stdio.h>
#include <string.h>

int main(int argc, char *argv[]) {
    cv_macos_init();
    if (argc < 2) {
        fprintf(stderr, "Usage: %s --daemon | --install-daemon <App.app> | --uninstall-daemon | --can-uninstall | --install-root-cas | --sync-lists | --check-update | --diagnostics\n", argv[0]);
        return 1;
    }
    if (strcmp(argv[1], "--daemon") == 0) {
        return cv_daemon_run_loop();
    }
    if (strcmp(argv[1], "--install-daemon") == 0 && argc >= 3) {
        return cv_daemon_install(argv[2]) ? 0 : 1;
    }
    if (strcmp(argv[1], "--uninstall-daemon") == 0) {
        return cv_daemon_uninstall() ? 0 : 1;
    }
    if (strcmp(argv[1], "--can-uninstall") == 0) {
        return cv_daemon_can_uninstall() ? 0 : 1;
    }
    if (strcmp(argv[1], "--install-root-cas") == 0) {
        char report[1024];
        int ok = cv_macos_install_root_cas(report, sizeof(report));
        printf("%s\n", report);
        return ok ? 0 : 1;
    }
    if (strcmp(argv[1], "--sync-lists") == 0) {
        cv_tls_global_init();
        char report[512];
        int ok = cv_sync_remote_lists(report, sizeof(report));
        printf("%s\n", report);
        return ok ? 0 : 1;
    }
    if (strcmp(argv[1], "--check-update") == 0) {
        cv_tls_global_init();
        char report[512];
        int ok = cv_check_latest_release(report, sizeof(report));
        printf("%s\n", report);
        return ok ? 0 : 1;
    }
    if (strcmp(argv[1], "--diagnostics") == 0) {
        char report[2048];
        cv_macos_run_diagnostics(report, sizeof(report));
        printf("%s\n", report);
        return 0;
    }
    fprintf(stderr, "Unknown flag: %s\n", argv[1]);
    return 1;
}
