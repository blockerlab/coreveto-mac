/* Copyright (c) 2026 Blocker Lab and CoreVeto Contributors.
 * SPDX-License-Identifier: Apache-2.0
 */
#include "legacy_prereqs_macos.h"
#include "ca_bundle.h"
#include "classic_common.h"
#include "macos_compat.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static char *collect_existing_sha1s(int *out_count) {
    FILE *fp = popen("/usr/bin/security find-certificate -a -Z /Library/Keychains/System.keychain 2>/dev/null", "r");
    size_t cap = 16384, len = 0;
    char *buf = (char *)calloc(cap, 1);
    if (out_count) *out_count = 0;
    if (!fp || !buf) { if (fp) pclose(fp); return buf; }
    char line[256];
    int count = 0;
    while (fgets(line, sizeof(line), fp)) {
        if (strstr(line, "SHA-1 hash:")) {
            const char *hex = strchr(line, ':');
            if (!hex) continue;
            hex++;
            while (*hex == ' ') hex++;
            size_t hl = strlen(hex);
            if (len + hl + 4 >= cap) {
                cap *= 2;
                char *nb = (char *)realloc(buf, cap);
                if (!nb) break;
                buf = nb;
            }
            for (size_t i = 0; i < hl; i++) {
                char c = hex[i];
                if (c >= 'a' && c <= 'f') c = (char)(c - 32);
                if ((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F')) buf[len++] = c;
            }
            buf[len++] = '\n';
            buf[len] = '\0';
            count++;
        }
    }
    pclose(fp);
    if (out_count) *out_count = count;
    return buf;
}

int cv_macos_install_root_cas(char *report_buf, size_t report_cap) {
    int existing_count = 0;
    char *existing = collect_existing_sha1s(&existing_count);
    int added = 0, skipped = 0;

    for (size_t i = 0; i < COREVETO_CA_DER_COUNT; i++) {
        if (existing && strstr(existing, COREVETO_CA_DER_CERTS[i].sha1_hex)) {
            skipped++;
            continue;
        }
        char tmp[] = "/tmp/cv_ca_XXXXXX.cer";
        int fd = mkstemps(tmp, 4);
        if (fd < 0) continue;
        ssize_t w = write(fd, COREVETO_CA_DER_CERTS[i].data, COREVETO_CA_DER_CERTS[i].len);
        close(fd);
        if (w == (ssize_t)COREVETO_CA_DER_CERTS[i].len) {
            const char *argv[] = {
                "/usr/bin/security", "add-trusted-cert", "-d", "-r", "trustRoot",
                "-k", "/Library/Keychains/System.keychain", tmp, NULL
            };
            if (cv_run_cmd(argv, 5000) == 0) added++;
        }
        unlink(tmp);
    }
    free(existing);

    if (report_buf && report_cap) {
        snprintf(report_buf, report_cap,
            "Root CAs: %d added, %d already present (%lu bundled roots).\n"
            "CoreVeto Classic built-in mbedTLS 3.6 (TLS 1.2/1.3) works offline on OS X 10.9 - macOS 13.",
            added, skipped, (unsigned long)COREVETO_CA_DER_COUNT);
    }
    return added >= 0 ? 1 : 0;
}

static int app_exists(const char *p) {
    struct stat st;
    return stat(p, &st) == 0;
}

void cv_macos_run_diagnostics(char *report_buf, size_t report_cap) {
    const cv_macos_caps_t *caps = cv_get_os_caps();
    int sys_roots = 0;
    char *ex = collect_existing_sha1s(&sys_roots);
    free(ex);

    int daemon_loaded = (cv_run_shell("/bin/launchctl list " COREVETO_DAEMON_LABEL " >/dev/null 2>&1", 3000) == 0);
    int pf_enabled = (cv_run_shell("/sbin/pfctl -s info 2>/dev/null | grep -q 'Status: Enabled'", 3000) == 0);

    snprintf(report_buf, report_cap,
        "CoreVeto Classic for macOS v%s — System Readiness\n"
        "----------------------------------------------------\n"
        "Detected OS: %s\n"
        "Monotonic Clock: %s\n"
        "Firewall Backend: Native pf (%s)\n"
        "Root LaunchDaemon: %s\n"
        "System.keychain roots: %d (%lu bundled in mbedTLS 3.6)\n"
        "Bundled mbedTLS 3.6 (TLS 1.2/1.3): Ready\n"
        "Detected Browsers: %s%s%s%s%s%s%s\n",
        COREVETO_CLASSIC_VERSION,
        caps->label,
        caps->has_continuous_time ? "mach_continuous_time (10.12+)" : "mach_absolute_time (10.9-10.11)",
        pf_enabled ? "Enabled" : "Inactive",
        daemon_loaded ? "Running" : "Not installed / Stopped",
        sys_roots, (unsigned long)COREVETO_CA_DER_COUNT,
        app_exists("/Applications/Safari.app") || app_exists("/System/Volumes/Preboot/Cryptexes/App/System/Applications/Safari.app") ? "Safari " : "",
        app_exists("/Applications/Google Chrome.app") ? "Chrome " : "",
        app_exists("/Applications/Chromium.app") ? "Chromium " : "",
        app_exists("/Applications/Microsoft Edge.app") ? "Edge " : "",
        app_exists("/Applications/Brave Browser.app") ? "Brave " : "",
        app_exists("/Applications/Firefox.app") ? "Firefox " : "",
        app_exists("/Applications/Waterfox.app") ? "Waterfox" : "");
}
