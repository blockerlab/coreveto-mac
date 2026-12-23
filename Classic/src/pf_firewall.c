/* Copyright (c) 2026 Blocker Lab and CoreVeto Contributors.
 * SPDX-License-Identifier: Apache-2.0
 *
 * Native macOS pf firewall anchor (works identically from OS X 10.9 Mavericks through macOS 13+).
 */
#include "pf_firewall.h"
#include "classic_common.h"
#include "macos_compat.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PF_CONF_PATH "/etc/pf.conf"

static int ensure_pf_conf_anchor(int add) {
    char *orig = cv_read_file_all(PF_CONF_PATH, NULL);
    if (!orig) return 0;
    const char *needle = "anchor \"" COREVETO_PF_ANCHOR_NAME "\"";
    int has = (strstr(orig, needle) != NULL);
    if ((add && has) || (!add && !has)) { free(orig); return 1; }

    size_t cap = strlen(orig) + 512;
    char *out = (char *)malloc(cap);
    if (!out) { free(orig); return 0; }
    out[0] = '\0';

    if (add) {
        snprintf(out, cap,
            "%s\n# CoreVeto Classic DNS Lock\n"
            "anchor \"%s\"\n"
            "load anchor \"%s\" from \"%s\"\n",
            orig, COREVETO_PF_ANCHOR_NAME, COREVETO_PF_ANCHOR_NAME, COREVETO_PF_ANCHOR_FILE);
    } else {
        const char *line = orig;
        size_t pos = 0;
        while (*line) {
            const char *nl = strchr(line, '\n');
            size_t l = nl ? (size_t)(nl - line + 1) : strlen(line);
            char tmp[512];
            if (l < sizeof(tmp)) {
                memcpy(tmp, line, l); tmp[l] = '\0';
                if (!strstr(tmp, COREVETO_PF_ANCHOR_NAME) && !strstr(tmp, "CoreVeto Classic DNS Lock")) {
                    memcpy(out + pos, tmp, l); pos += l; out[pos] = '\0';
                }
            }
            line = nl ? nl + 1 : line + l;
        }
    }
    free(orig);
    int ok = cv_write_file_atomic(PF_CONF_PATH, out, strlen(out), 0644);
    free(out);
    return ok;
}

int cv_pf_apply(const cv_policy_t *policy) {
    if (!policy || !policy->firewall_lock_enabled) return cv_pf_remove();

    char rules[4096];
    size_t pos = 0;
    pos += (size_t)snprintf(rules + pos, sizeof(rules) - pos,
        "# CoreVeto Classic pf anchor (OS X 10.9 - macOS 13)\n"
        "pass out quick on lo0 all\n"
        "pass out quick proto { tcp, udp } to 127.0.0.1 port 53\n"
        "pass out quick proto tcp to any port 443 user root\n"
        "block drop out quick proto { tcp, udp } to any port 53\n"
        "block drop out quick proto tcp to any port 853\n"
        "block drop out quick proto udp to any port 443\n");
    for (size_t i = 0; i < COREVETO_CORE_DOH_BYPASS_IP_COUNT && pos + 96 < sizeof(rules); i++) {
        pos += (size_t)snprintf(rules + pos, sizeof(rules) - pos,
            "block drop out quick proto tcp to %s port 443\n", COREVETO_CORE_DOH_BYPASS_IPS[i]);
    }
    if (!cv_write_file_atomic(COREVETO_PF_ANCHOR_FILE, rules, pos, 0644)) return 0;
    ensure_pf_conf_anchor(1);
    cv_run_shell("/sbin/pfctl -e -f /etc/pf.conf >/dev/null 2>&1 || /sbin/pfctl -f /etc/pf.conf >/dev/null 2>&1", 8000);
    return 1;
}

int cv_pf_remove(void) {
    cv_run_shell("/sbin/pfctl -a " COREVETO_PF_ANCHOR_NAME " -F all >/dev/null 2>&1 || true", 5000);
    ensure_pf_conf_anchor(0);
    remove(COREVETO_PF_ANCHOR_FILE);
    cv_run_shell("/sbin/pfctl -f /etc/pf.conf >/dev/null 2>&1 || true", 5000);
    return 1;
}
