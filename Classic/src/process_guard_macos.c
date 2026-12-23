/* Copyright (c) 2026 Blocker Lab and CoreVeto Contributors.
 * SPDX-License-Identifier: Apache-2.0
 */
#include "process_guard_macos.h"
#include "macos_compat.h"
#include <libproc.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysctl.h>
#include <time.h>
#include <unistd.h>

static const char *const PROTECTED_BASENAMES[] = {
    "kernel_task", "launchd", "corevetoclassic", "coreveto-classicd",
    "coreguardapp", "coreguardd", "finder", "windowserver", "loginwindow",
    "mdnsresponder", "securityd", "opendirectoryd", "cfprefsd", "dock"
};

static const char *const VPN_BASENAMES[] = {
    "nordvpn", "protonvpn", "expressvpn", "mullvad-daemon", "wireguard-go",
    "openvpn", "psiphon", "tor", "warp-cli", "cloudflarewarp", "tailscaled",
    "windscribe", "surfshark", "proxifier"
};

static const char *const UNMANAGED_BROWSERS[] = {
    "opera", "vivaldi", "tor browser", "librewolf", "palemoon", "duckduckgo",
    "zen", "zen browser", "yandex", "maxthon", "seamonkey"
};

static int match_ci(const char *lower, const char *const *list, size_t n) {
    for (size_t i = 0; i < n; i++) if (strcmp(lower, list[i]) == 0) return 1;
    return 0;
}

int cv_process_guard_sweep(cv_policy_t *policy) {
    if (!policy) return 0;
    int has_block_sets = 0;
    for (int b = 0; b < CV_MAX_BLOCK_SETS; b++) {
        if (policy->block_sets[b].active && policy->block_sets[b].enabled && policy->block_sets[b].apps[0]) {
            has_block_sets = 1;
            break;
        }
    }
    if (!policy->block_vpns_enabled && !policy->block_unmanaged_browsers && !has_block_sets) return 0;

    time_t now_t = time(NULL);
    struct tm ltm;
    localtime_r(&now_t, &ltm);
    int cur_min = ltm.tm_hour * 60 + ltm.tm_min;
    int cur_day_key = (ltm.tm_year + 1900) * 10000 + (ltm.tm_mon + 1) * 100 + ltm.tm_mday;
    uint64_t now_ms = cv_monotonic_ms();

    int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_ALL, 0 };
    size_t len = 0;
    if (sysctl(mib, 4, NULL, &len, NULL, 0) != 0 || len == 0) return 0;
    struct kinfo_proc *procs = (struct kinfo_proc *)malloc(len + 4096);
    if (!procs) return 0;
    len += 4096;
    if (sysctl(mib, 4, procs, &len, NULL, 0) != 0) { free(procs); return 0; }

    size_t count = len / sizeof(struct kinfo_proc);
    pid_t self = getpid();
    int killed = 0;

    for (size_t i = 0; i < count; i++) {
        pid_t pid = procs[i].kp_proc.p_pid;
        if (pid <= 1 || pid == self) continue;
        char path[PROC_PIDPATHINFO_MAXSIZE] = {0};
        const char *base = procs[i].kp_proc.p_comm;
        if (proc_pidpath(pid, path, sizeof(path)) > 0) {
            const char *sl = strrchr(path, '/');
            if (sl) base = sl + 1;
        }
        char lower[256];
        size_t j = 0;
        for (; base[j] && j + 1 < sizeof(lower); j++) {
            char c = base[j];
            lower[j] = (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
        }
        lower[j] = '\0';

        if (match_ci(lower, PROTECTED_BASENAMES, sizeof(PROTECTED_BASENAMES) / sizeof(PROTECTED_BASENAMES[0])))
            continue;

        const char *reason = NULL;
        if (policy->block_vpns_enabled && match_ci(lower, VPN_BASENAMES, sizeof(VPN_BASENAMES) / sizeof(VPN_BASENAMES[0]))) {
            reason = "Blocked VPN or DNS-bypass app";
        } else if (policy->block_unmanaged_browsers && match_ci(lower, UNMANAGED_BROWSERS, sizeof(UNMANAGED_BROWSERS) / sizeof(UNMANAGED_BROWSERS[0]))) {
            reason = "Blocked unmanaged browser";
        } else if (has_block_sets && cv_policy_app_in_active_block_sets(policy, lower, cur_min, cur_day_key, now_ms, 3)) {
            reason = "Blocked by active Block Set / budget";
        }
        if (reason && kill(pid, SIGTERM) == 0) {
            char ts[24];
            cv_now_timestamp(ts, sizeof(ts));
            cv_policy_log_event(policy, ts, "AppBlocked", lower, reason);
            killed++;
        }
    }
    free(procs);
    return killed;
}
