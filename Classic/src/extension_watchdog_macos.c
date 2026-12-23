/* Copyright (c) 2026 Blocker Lab and CoreVeto Contributors.
 * SPDX-License-Identifier: Apache-2.0
 */
#include "extension_watchdog_macos.h"
#include "classic_common.h"
#include "macos_compat.h"
#include <dirent.h>
#include <libproc.h>
#include <pwd.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <unistd.h>

#define CV_WATCHDOG_GRACE_MS 60000ULL
#define CV_MAX_TRACKED_BROWSERS 8

typedef struct tracked_browser {
    char key[32];
    uint64_t first_seen_ms;
    int seen_this_sweep;
} tracked_browser_t;

static tracked_browser_t g_tracked[CV_MAX_TRACKED_BROWSERS];

static int get_console_user_home(char *out, size_t cap) {
    struct stat st;
    if (stat("/dev/console", &st) != 0) return 0;
    struct passwd *pw = getpwuid(st.st_uid);
    if (!pw || !pw->pw_dir || !pw->pw_dir[0] || strcmp(pw->pw_dir, "/var/root") == 0) {
        const char *env_home = getenv("HOME");
        if (env_home && env_home[0] && strncmp(env_home, "/Users/", 7) == 0) {
            snprintf(out, cap, "%s", env_home);
            return 1;
        }
        return 0;
    }
    snprintf(out, cap, "%s", pw->pw_dir);
    return 1;
}

static uint64_t get_or_record_first_seen(const char *key, uint64_t now_ms) {
    int free_idx = -1;
    for (int i = 0; i < CV_MAX_TRACKED_BROWSERS; i++) {
        if (g_tracked[i].key[0] && strcmp(g_tracked[i].key, key) == 0) {
            g_tracked[i].seen_this_sweep = 1;
            return g_tracked[i].first_seen_ms;
        }
        if (free_idx < 0 && !g_tracked[i].key[0]) free_idx = i;
    }
    if (free_idx >= 0) {
        snprintf(g_tracked[free_idx].key, sizeof(g_tracked[free_idx].key), "%s", key);
        g_tracked[free_idx].first_seen_ms = now_ms;
        g_tracked[free_idx].seen_this_sweep = 1;
    }
    return now_ms;
}

static int check_chromium_dir_tampered(const char *data_dir, const char *ext_id) {
    static const char *const PROFILES[] = {
        "Default", "Profile 1", "Profile 2", "Profile 3", "Profile 4", "Profile 5"
    };
    static const char *const FILES[] = { "Secure Preferences", "Preferences" };
    for (size_t i = 0; i < sizeof(PROFILES) / sizeof(PROFILES[0]); i++) {
        for (size_t j = 0; j < sizeof(FILES) / sizeof(FILES[0]); j++) {
            char path[768];
            snprintf(path, sizeof(path), "%s/%s/%s", data_dir, PROFILES[i], FILES[j]);
            struct stat st;
            if (stat(path, &st) != 0 || st.st_size <= 0 || st.st_size > 16 * 1024 * 1024) continue;
            size_t len = 0;
            char *json = cv_read_file_all(path, &len);
            if (!json) continue;
            int tampered = cv_inspect_chromium_prefs_tampered(json, len, ext_id);
            free(json);
            if (tampered == 1) return 1;
        }
    }
    return 0;
}

static int check_firefox_dir_tampered(const char *profiles_dir, const char *gecko_id) {
    DIR *d = opendir(profiles_dir);
    if (!d) return 0;
    struct dirent *ent;
    int tampered = 0;
    while ((ent = readdir(d)) != NULL) {
        if (ent->d_name[0] == '.') continue;
        char path[768];
        snprintf(path, sizeof(path), "%s/%s/extensions.json", profiles_dir, ent->d_name);
        struct stat st;
        if (stat(path, &st) != 0 || st.st_size <= 0 || st.st_size > 16 * 1024 * 1024) continue;
        size_t len = 0;
        char *json = cv_read_file_all(path, &len);
        if (!json) continue;
        int t = cv_inspect_firefox_extensions_tampered(json, len, gecko_id);
        free(json);
        if (t == 1) { tampered = 1; break; }
    }
    closedir(d);
    return tampered;
}

static int terminate_matching_browser(const char *basename_lower) {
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
        char low[256];
        size_t j = 0;
        for (; base[j] && j + 1 < sizeof(low); j++) {
            char c = base[j];
            low[j] = (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
        }
        low[j] = '\0';
        if (strcmp(low, basename_lower) == 0 && kill(pid, SIGTERM) == 0) {
            killed++;
        }
    }
    free(procs);
    return killed;
}

static int is_browser_running(const char *basename_lower) {
    int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_ALL, 0 };
    size_t len = 0;
    if (sysctl(mib, 4, NULL, &len, NULL, 0) != 0 || len == 0) return 0;
    struct kinfo_proc *procs = (struct kinfo_proc *)malloc(len + 4096);
    if (!procs) return 0;
    len += 4096;
    if (sysctl(mib, 4, procs, &len, NULL, 0) != 0) { free(procs); return 0; }
    size_t count = len / sizeof(struct kinfo_proc);
    int found = 0;
    for (size_t i = 0; i < count; i++) {
        pid_t pid = procs[i].kp_proc.p_pid;
        if (pid <= 1) continue;
        char path[PROC_PIDPATHINFO_MAXSIZE] = {0};
        const char *base = procs[i].kp_proc.p_comm;
        if (proc_pidpath(pid, path, sizeof(path)) > 0) {
            const char *sl = strrchr(path, '/');
            if (sl) base = sl + 1;
        }
        char low[256];
        size_t j = 0;
        for (; base[j] && j + 1 < sizeof(low); j++) {
            char c = base[j];
            low[j] = (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
        }
        low[j] = '\0';
        if (strcmp(low, basename_lower) == 0) { found = 1; break; }
    }
    free(procs);
    return found;
}

int cv_extension_watchdog_sweep(cv_policy_t *policy) {
    if (!policy || !policy->force_coreveto_extension || !policy->extension_tamper_watchdog_enabled)
        return 0;

    char home[512];
    if (!get_console_user_home(home, sizeof(home))) return 0;

    struct {
        const char *proc;
        const char *rel_dir;
        const char *ext_id;
        int is_gecko;
    } targets[] = {
        { "google chrome",   "Library/Application Support/Google/Chrome",              COREVETO_EXT_CHROME_ID, 0 },
        { "microsoft edge",  "Library/Application Support/Microsoft Edge",             COREVETO_EXT_EDGE_ID,   0 },
        { "brave browser",   "Library/Application Support/BraveSoftware/Brave-Browser", COREVETO_EXT_CHROME_ID, 0 },
        { "chromium",        "Library/Application Support/Chromium",                   COREVETO_EXT_CHROME_ID, 0 },
        { "firefox",         "Library/Application Support/Firefox/Profiles",           COREVETO_EXT_GECKO_ID,  1 },
        { "waterfox",        "Library/Application Support/Waterfox/Profiles",          COREVETO_EXT_GECKO_ID,  1 },
    };

    for (int i = 0; i < CV_MAX_TRACKED_BROWSERS; i++) g_tracked[i].seen_this_sweep = 0;
    uint64_t now_ms = cv_monotonic_ms();
    int actions = 0;

    for (size_t i = 0; i < sizeof(targets) / sizeof(targets[0]); i++) {
        if (!is_browser_running(targets[i].proc)) continue;
        uint64_t first_seen = get_or_record_first_seen(targets[i].proc, now_ms);
        if (now_ms < first_seen + CV_WATCHDOG_GRACE_MS) continue;

        char full_dir[640];
        snprintf(full_dir, sizeof(full_dir), "%s/%s", home, targets[i].rel_dir);
        int tampered = targets[i].is_gecko
            ? check_firefox_dir_tampered(full_dir, targets[i].ext_id)
            : check_chromium_dir_tampered(full_dir, targets[i].ext_id);

        if (tampered) {
            int killed = terminate_matching_browser(targets[i].proc);
            if (killed > 0) {
                char ts[24];
                cv_now_timestamp(ts, sizeof(ts));
                cv_policy_log_event(policy, ts, "ExtensionTamper", targets[i].proc,
                                    "Forced CoreVeto extension was disabled");
                actions += killed;
            }
        }
    }

    for (int i = 0; i < CV_MAX_TRACKED_BROWSERS; i++) {
        if (!g_tracked[i].seen_this_sweep) g_tracked[i].key[0] = '\0';
    }
    return actions;
}
