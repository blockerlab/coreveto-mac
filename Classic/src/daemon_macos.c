/* Copyright (c) 2026 Blocker Lab and CoreVeto Contributors.
 * SPDX-License-Identifier: Apache-2.0
 */
#include "daemon_macos.h"
#include "browser_policy_macos.h"
#include "classic_common.h"
#include "dns_server_posix.h"
#include "ed25519_verify.h"
#include "extension_watchdog_macos.h"
#include "hosts_macos.h"
#include "macos_compat.h"
#include "pf_firewall.h"
#include "process_guard_macos.h"
#include "tls_client_posix.h"
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static volatile sig_atomic_t g_stop = 0;

static void handle_term(int sig) {
    (void)sig;
    g_stop = 1;
}

int cv_state_load(cv_policy_t *p) {
    cv_policy_set_defaults(p);
    size_t len = 0;
    char *raw = cv_read_file_all(cv_get_state_path(), &len);
    if (!raw) return 0;
    int ok = cv_policy_deserialize(p, raw, len);
    free(raw);
    return ok;
}

int cv_state_save(const cv_policy_t *p) {
    char buf[16384];
    int n = cv_policy_serialize(p, buf, sizeof(buf));
    if (n <= 0) return 0;
    cv_set_schg(cv_get_state_path(), 0);
    int ok = cv_write_file_atomic(cv_get_state_path(), buf, (size_t)n, 0644);
    if (ok && p->service_dacl_locked && !p->uninstall_authorized && geteuid() == 0) {
        cv_set_schg(cv_get_state_path(), 1);
    }
    return ok;
}

static void load_csv_domains(cv_blocklist_t *bl, const char *csv, int is_allow) {
    if (!csv || !csv[0]) return;
    char tmp[2048];
    snprintf(tmp, sizeof(tmp), "%s", csv);
    char *tok = strtok(tmp, ",;\r\n ");
    while (tok) { cv_blocklist_add_domain(bl, tok, is_allow); tok = strtok(NULL, ",;\r\n "); }
}

static void load_csv_keywords(cv_keyword_matcher_t *kw, const char *csv) {
    if (!csv || !csv[0]) return;
    char tmp[1024];
    snprintf(tmp, sizeof(tmp), "%s", csv);
    char *tok = strtok(tmp, ",;\r\n");
    while (tok) { while (*tok == ' ') tok++; cv_kw_add_keyword(kw, tok); tok = strtok(NULL, ",;\r\n"); }
}

void cv_load_all_rules(const cv_policy_t *p, cv_blocklist_t *bl, cv_keyword_matcher_t *kw) {
    cv_blocklist_clear_rules(bl);
    cv_kw_clear(kw);
    bl->block_doh_bypass_domains = p->dns_enabled;
    const char *ldir = cv_get_lists_dir();
    if (p->remote_lists_enabled) {
        for (size_t i = 0; i < COREVETO_REMOTE_DOMAIN_LIST_COUNT; i++) {
            char fp[640]; snprintf(fp, sizeof(fp), "%s/%s", ldir, COREVETO_REMOTE_DOMAIN_LISTS[i]);
            size_t len = 0; char *t = cv_read_file_all(fp, &len);
            if (t) { cv_blocklist_load_text(bl, t, len, 0); free(t); }
        }
        for (size_t i = 0; i < COREVETO_REMOTE_KEYWORD_LIST_COUNT; i++) {
            char fp[640]; snprintf(fp, sizeof(fp), "%s/%s", ldir, COREVETO_REMOTE_KEYWORD_LISTS[i]);
            size_t len = 0; char *t = cv_read_file_all(fp, &len);
            if (t) { cv_kw_load_lines(kw, t, len, 0); free(t); }
        }
        for (size_t i = 0; i < COREVETO_REMOTE_SUBSTRING_LIST_COUNT; i++) {
            char fp[640]; snprintf(fp, sizeof(fp), "%s/%s", ldir, COREVETO_REMOTE_SUBSTRING_LISTS[i]);
            size_t len = 0; char *t = cv_read_file_all(fp, &len);
            if (t) { cv_kw_load_lines(kw, t, len, 1); free(t); }
        }
    }
    load_csv_domains(bl, p->custom_blocked_domains, 0);
    load_csv_domains(bl, p->custom_allowed_domains, 1);
    load_csv_keywords(kw, p->custom_blocked_keywords);
}

static int fetch_and_save(const char *host, const char *path, const char *dest) {
    uint8_t *body = NULL; size_t blen = 0;
    int code = cv_https_request("GET", host, host, "443", path, NULL, NULL, 0, &body, &blen, 4 * 1024 * 1024, 15000);
    int ok = (code == 200 && body && blen > 0 && cv_write_file_atomic(dest, body, blen, 0644));
    free(body);
    return ok;
}

int cv_sync_remote_lists(char *status_buf, size_t status_cap) {
    const char *ldir = cv_get_lists_dir();
    int ok_count = 0, total = 0;
    for (size_t i = 0; i < COREVETO_REMOTE_DOMAIN_LIST_COUNT; i++) {
        char url[256], dest[640];
        snprintf(url, sizeof(url), "%s%s", COREVETO_REMOTE_LISTS_BASE_PATH, COREVETO_REMOTE_DOMAIN_LISTS[i]);
        snprintf(dest, sizeof(dest), "%s/%s", ldir, COREVETO_REMOTE_DOMAIN_LISTS[i]);
        total++; if (fetch_and_save(COREVETO_REMOTE_LISTS_HOST, url, dest)) ok_count++;
    }
    for (size_t i = 0; i < COREVETO_REMOTE_KEYWORD_LIST_COUNT; i++) {
        char url[256], dest[640];
        snprintf(url, sizeof(url), "%s%s", COREVETO_REMOTE_LISTS_BASE_PATH, COREVETO_REMOTE_KEYWORD_LISTS[i]);
        snprintf(dest, sizeof(dest), "%s/%s", ldir, COREVETO_REMOTE_KEYWORD_LISTS[i]);
        total++; if (fetch_and_save(COREVETO_REMOTE_LISTS_HOST, url, dest)) ok_count++;
    }
    for (size_t i = 0; i < COREVETO_REMOTE_SUBSTRING_LIST_COUNT; i++) {
        char url[256], dest[640];
        snprintf(url, sizeof(url), "%s%s", COREVETO_REMOTE_LISTS_BASE_PATH, COREVETO_REMOTE_SUBSTRING_LISTS[i]);
        snprintf(dest, sizeof(dest), "%s/%s", ldir, COREVETO_REMOTE_SUBSTRING_LISTS[i]);
        total++; if (fetch_and_save(COREVETO_REMOTE_LISTS_HOST, url, dest)) ok_count++;
    }
    if (status_buf) snprintf(status_buf, status_cap, "Synced %d/%d Blocker Lab filter lists via mbedTLS 3.6.", ok_count, total);
    return ok_count > 0;
}

int cv_check_latest_release(char *status_buf, size_t status_cap) {
    uint8_t *body = NULL; size_t blen = 0;
    int code = cv_https_request("GET", COREVETO_GITLAB_API_HOST, COREVETO_GITLAB_API_HOST, "443",
                                COREVETO_GITLAB_LATEST_PATH, NULL, NULL, 0, &body, &blen, 512 * 1024, 10000);
    if (code != 200 || !body) {
        free(body);
        if (status_buf) snprintf(status_buf, status_cap, "Update check failed (HTTP %d).", code);
        return 0;
    }
    const char *tag = strstr((const char *)body, "\"tag_name\"");
    char tag_val[32] = "unknown";
    if (tag) {
        const char *q = strchr(tag + 10, '"');
        if (q) {
            q++; size_t i = 0;
            while (q[i] && q[i] != '"' && i + 1 < sizeof(tag_val)) { tag_val[i] = q[i]; i++; }
            tag_val[i] = '\0';
        }
    }
    free(body);
    if (strcmp(tag_val, "unknown") == 0) {
        if (status_buf) snprintf(status_buf, status_cap, "Could not parse latest release tag.");
        return 0;
    }
    char sig_path[256];
    snprintf(sig_path, sizeof(sig_path), "/blockerlab/coreguard-mac/-/releases/%s/downloads/ReleaseSignature.json", tag_val);
    uint8_t *sig = NULL; size_t sig_len = 0;
    int sc = cv_https_request("GET", COREVETO_GITLAB_API_HOST, COREVETO_GITLAB_API_HOST, "443",
                              sig_path, NULL, NULL, 0, &sig, &sig_len, 128 * 1024, 10000);
    if (sc != 200 || !sig || sig_len == 0) {
        free(sig);
        if (status_buf) snprintf(status_buf, status_cap,
            "Latest release: %s (installed v%s). ReleaseSignature.json fetch failed (HTTP %d).",
            tag_val, COREVETO_CLASSIC_VERSION, sc);
        return 0;
    }
    cv_release_info_t info;
    char err[192] = {0};
    int valid = cv_verify_release_signature_json(
        (const char *)sig, sig_len, COREVETO_RELEASE_PUBKEY_B64, COREVETO_RELEASE_KEY_ID,
        COREVETO_CLASSIC_VERSION, 0, &info, err, sizeof(err));
    free(sig);
    if (!valid) {
        if (status_buf) snprintf(status_buf, status_cap, "Release %s REJECTED by Ed25519 verifier: %s", tag_val, err);
        return 0;
    }
    cv_semver_t cur, inc;
    int newer = (cv_semver_parse(COREVETO_CLASSIC_VERSION, &cur) && cv_semver_parse(info.version, &inc) &&
                 cv_semver_compare(inc, cur) > 0);
    if (status_buf) {
        if (newer) {
            snprintf(status_buf, status_cap,
                "Update available: CoreVeto v%s (build #%d, Ed25519 VERIFIED). Run installer or download from GitLab.",
                info.version, info.build_number);
        } else {
            snprintf(status_buf, status_cap,
                "Up to date: CoreVeto Classic v%s matches latest verified release v%s (build #%d, Ed25519 VERIFIED).",
                COREVETO_CLASSIC_VERSION, info.version, info.build_number);
        }
    }
    return 1;
}

int cv_download_verified_update(char *status_buf, size_t status_cap, char *staged_path_out, size_t path_cap) {
    if (staged_path_out && path_cap) staged_path_out[0] = '\0';
    uint8_t *body = NULL; size_t blen = 0;
    int code = cv_https_request("GET", COREVETO_GITLAB_API_HOST, COREVETO_GITLAB_API_HOST, "443",
                                COREVETO_GITLAB_LATEST_PATH, NULL, NULL, 0, &body, &blen, 512 * 1024, 10000);
    if (code != 200 || !body) {
        free(body);
        if (status_buf) snprintf(status_buf, status_cap, "Update check failed (HTTP %d).", code);
        return 0;
    }
    const char *tag = strstr((const char *)body, "\"tag_name\"");
    char tag_val[32] = {0};
    if (tag) {
        const char *q = strchr(tag + 10, '"');
        if (q) {
            q++; size_t i = 0;
            while (q[i] && q[i] != '"' && i + 1 < sizeof(tag_val)) { tag_val[i] = q[i]; i++; }
            tag_val[i] = '\0';
        }
    }
    free(body);
    if (!tag_val[0]) {
        if (status_buf) snprintf(status_buf, status_cap, "Could not parse latest release tag.");
        return 0;
    }

    /* 1. Fetch and Ed25519-verify ReleaseSignature.json */
    char sig_path[256];
    snprintf(sig_path, sizeof(sig_path), "/blockerlab/coreguard-mac/-/releases/%s/downloads/ReleaseSignature.json", tag_val);
    uint8_t *sig = NULL; size_t sig_len = 0;
    int sc = cv_https_request("GET", COREVETO_GITLAB_API_HOST, COREVETO_GITLAB_API_HOST, "443",
                              sig_path, NULL, NULL, 0, &sig, &sig_len, 128 * 1024, 10000);
    if (sc != 200 || !sig || sig_len == 0) {
        free(sig);
        if (status_buf) snprintf(status_buf, status_cap, "Failed to fetch ReleaseSignature.json (HTTP %d).", sc);
        return 0;
    }
    cv_release_info_t info;
    char err[192] = {0};
    int valid = cv_verify_release_signature_json(
        (const char *)sig, sig_len, COREVETO_RELEASE_PUBKEY_B64, COREVETO_RELEASE_KEY_ID,
        COREVETO_CLASSIC_VERSION, 0, &info, err, sizeof(err));
    free(sig);
    if (!valid) {
        if (status_buf) snprintf(status_buf, status_cap, "Release %s REJECTED by Ed25519 verifier: %s", tag_val, err);
        return 0;
    }

    /* 2. Fetch SHA256SUMS.txt or ReleaseManifest.json and verify downloaded ZIP hash */
    char man_path[256], zip_path[256];
    snprintf(man_path, sizeof(man_path), "/blockerlab/coreguard-mac/-/releases/%s/downloads/ReleaseManifest.json", tag_val);
    snprintf(zip_path, sizeof(zip_path), "/blockerlab/coreguard-mac/-/releases/%s/downloads/CoreVeto-Classic-macOS.zip", tag_val);

    uint8_t *manifest = NULL; size_t mlen = 0;
    int mc = cv_https_request("GET", COREVETO_GITLAB_API_HOST, COREVETO_GITLAB_API_HOST, "443",
                              man_path, NULL, NULL, 0, &manifest, &mlen, 256 * 1024, 10000);
    if (mc != 200 || !manifest || mlen == 0) {
        free(manifest);
        if (status_buf) snprintf(status_buf, status_cap,
            "Release %s verified, but ReleaseManifest.json unavailable (HTTP %d). Download manually from GitLab.",
            tag_val, mc);
        return 0;
    }

    uint8_t *zip_bytes = NULL; size_t zlen = 0;
    int zc = cv_https_request("GET", COREVETO_GITLAB_API_HOST, COREVETO_GITLAB_API_HOST, "443",
                              zip_path, NULL, NULL, 0, &zip_bytes, &zlen, 32 * 1024 * 1024, 45000);
    if (zc != 200 || !zip_bytes || zlen < 1024) {
        free(manifest); free(zip_bytes);
        if (status_buf) snprintf(status_buf, status_cap,
            "Failed to download CoreVeto-Classic-macOS.zip for %s (HTTP %d).", tag_val, zc);
        return 0;
    }

    int hash_ok = cv_verify_manifest_artifact_sha256((const char *)manifest, "CoreVeto-Classic-macOS.zip", zip_bytes, zlen);
    free(manifest);
    if (!hash_ok) {
        free(zip_bytes);
        if (status_buf) snprintf(status_buf, status_cap,
            "SECURITY REJECT: CoreVeto-Classic-macOS.zip SHA-256 did not match signed ReleaseManifest.json!");
        return 0;
    }

    char stage_dir[256], zip_file[320];
    snprintf(stage_dir, sizeof(stage_dir), "/tmp/CoreVetoClassic-Update-%s", tag_val);
    snprintf(zip_file, sizeof(zip_file), "%s/CoreVeto-Classic-macOS.zip", stage_dir);
    cv_ensure_dir(stage_dir, 0755);
    int saved = cv_write_file_atomic(zip_file, zip_bytes, zlen, 0644);
    free(zip_bytes);
    if (!saved) {
        if (status_buf) snprintf(status_buf, status_cap, "Could not save verified update archive to %s.", zip_file);
        return 0;
    }
    char cmd[512];
    snprintf(cmd, sizeof(cmd), "/usr/bin/ditto -x -k \"%s\" \"%s\"", zip_file, stage_dir);
    cv_run_shell(cmd, 20000);

    if (staged_path_out && path_cap) snprintf(staged_path_out, path_cap, "%s", stage_dir);
    if (status_buf) snprintf(status_buf, status_cap,
        "Verified update %s (Ed25519 + SHA-256 OK) extracted to %s.", tag_val, stage_dir);
    return 1;
}

int cv_daemon_is_running(void) {
    return cv_run_shell("/bin/launchctl list " COREVETO_DAEMON_LABEL " >/dev/null 2>&1", 3000) == 0;
}

int cv_daemon_can_uninstall(void) {
    cv_policy_t p;
    cv_state_load(&p);
    return (!p.service_dacl_locked || p.uninstall_authorized) ? 1 : 0;
}

int cv_daemon_install(const char *app_bundle_path) {
    char helper_src[640], plist_src[640];
    snprintf(helper_src, sizeof(helper_src), "%s/Contents/Helpers/coreveto-classicd", app_bundle_path);
    snprintf(plist_src, sizeof(plist_src), "%s/Contents/Resources/com.blockerlab.coreveto.classic.plist", app_bundle_path);

    cv_ensure_dir("/Library/PrivilegedHelperTools", 0755);
    cv_ensure_dir("/Library/Logs/CoreVetoClassic", 0755);
    cv_ensure_dir(COREVETO_DATA_DIR, 0755);
    cv_ensure_dir(COREVETO_LISTS_DIR, 0755);

    cv_set_schg(COREVETO_DAEMON_PATH, 0);
    cv_set_schg(COREVETO_DAEMON_PLIST, 0);

    size_t hlen = 0, plen = 0;
    char *hdata = cv_read_file_all(helper_src, &hlen);
    char *pdata = cv_read_file_all(plist_src, &plen);
    if (!hdata || !pdata) { free(hdata); free(pdata); return 0; }

    int ok = cv_write_file_atomic(COREVETO_DAEMON_PATH, hdata, hlen, 0755) &&
             cv_write_file_atomic(COREVETO_DAEMON_PLIST, pdata, plen, 0644);
    free(hdata); free(pdata);
    if (!ok) return 0;

    chown(COREVETO_DAEMON_PATH, 0, 0);
    chown(COREVETO_DAEMON_PLIST, 0, 0);
    cv_run_shell("/bin/launchctl unload " COREVETO_DAEMON_PLIST " >/dev/null 2>&1 || true", 5000);
    cv_run_shell("/bin/launchctl load -w " COREVETO_DAEMON_PLIST " >/dev/null 2>&1", 5000);
    return 1;
}

int cv_daemon_uninstall(void) {
    if (!cv_daemon_can_uninstall()) return 0;
    cv_set_schg(COREVETO_DAEMON_PATH, 0);
    cv_set_schg(COREVETO_DAEMON_PLIST, 0);
    cv_set_schg(COREVETO_STATE_PATH, 0);
    cv_pf_remove();
    cv_hosts_remove();
    cv_browser_policies_remove();
    cv_dns_restore_networksetup_empty();
    cv_run_shell("/bin/launchctl unload -w " COREVETO_DAEMON_PLIST " >/dev/null 2>&1 || true", 5000);
    unlink(COREVETO_DAEMON_PLIST);
    unlink(COREVETO_DAEMON_PATH);
    return 1;
}

int cv_daemon_run_loop(void) {
    signal(SIGTERM, handle_term);
    signal(SIGINT, handle_term);
    cv_macos_init();
    cv_tls_global_init();

    cv_policy_t p;
    cv_blocklist_t bl;
    cv_keyword_matcher_t kw;
    cv_blocklist_init(&bl);
    cv_kw_init(&kw);
    cv_state_load(&p);
    cv_load_all_rules(&p, &bl, &kw);

    if (p.dns_enabled) {
        cv_dns_server_start(&p, &bl);
        cv_dns_bind_networksetup_loopback();
    }
    cv_pf_apply(&p);
    cv_hosts_apply(&p, &bl);
    cv_browser_policies_apply(&p);
    if (p.service_dacl_locked && !p.uninstall_authorized) {
        cv_set_schg(COREVETO_DAEMON_PATH, 1);
        cv_set_schg(COREVETO_DAEMON_PLIST, 1);
    }

    uint64_t last_reapply = cv_monotonic_ms();
    while (!g_stop) {
        int changed = cv_process_guard_sweep(&p);
        changed += cv_extension_watchdog_sweep(&p);
        if (changed > 0) cv_state_save(&p);
        uint64_t now = cv_monotonic_ms();
        if (now - last_reapply >= 60000ULL) {
            cv_policy_t disk;
            cv_state_load(&disk);
            if (cv_dns_server_flush_stats(&disk)) cv_state_save(&disk);
            /* Preserve any newly recorded in-memory hourly events from process guard/watchdog */
            for (int h = 0; h < 24; h++) {
                if (p.hourly_blocks[h] > disk.hourly_blocks[h]) disk.hourly_blocks[h] = p.hourly_blocks[h];
            }
            p = disk;
            cv_load_all_rules(&p, &bl, &kw);
            cv_dns_server_update_policy(&p, &bl);
            if (p.dns_enabled) {
                if (!cv_dns_server_is_running()) cv_dns_server_start(&p, &bl);
                cv_dns_bind_networksetup_loopback();
            }
            cv_pf_apply(&p);
            cv_browser_policies_apply(&p);
            last_reapply = now;
        }
        sleep(3);
    }
    cv_dns_server_stop();
    cv_blocklist_free(&bl);
    cv_kw_free(&kw);
    return 0;
}
