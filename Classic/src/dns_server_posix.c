/* Copyright (c) 2026 Blocker Lab and CoreVeto Contributors.
 * SPDX-License-Identifier: Apache-2.0
 */
#include "dns_server_posix.h"
#include "classic_common.h"
#include "dns_wire.h"
#include "macos_compat.h"
#include "tls_client_posix.h"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

typedef struct dns_cache_entry {
    int used;
    char qname[256];
    uint16_t qtype;
    uint64_t expires_ms;
    uint64_t stale_until_ms;
    uint8_t data[1500];
    size_t len;
} dns_cache_entry_t;

#define DNS_CACHE_CAP 128
#define DNS_TTL_FRESH_MS (120ULL * 1000ULL)
#define DNS_TTL_STALE_MS (600ULL * 1000ULL)

static pthread_mutex_t g_dns_mu = PTHREAD_MUTEX_INITIALIZER;
static volatile int g_running = 0;
static int g_udp_fd = -1;
static int g_tcp_fd = -1;
static pthread_t g_udp_thr;
static pthread_t g_tcp_thr;
static int g_udp_started = 0, g_tcp_started = 0;
static cv_policy_t g_policy;
static const cv_blocklist_t *g_bl = NULL;
static dns_cache_entry_t g_cache[DNS_CACHE_CAP];

static const cv_doh_provider_t *find_provider(const char *id) {
    for (size_t i = 0; i < COREVETO_DOH_PROVIDER_COUNT; i++) {
        if (strcmp(COREVETO_DOH_PROVIDERS[i].id, id) == 0) return &COREVETO_DOH_PROVIDERS[i];
    }
    return &COREVETO_DOH_PROVIDERS[0];
}

static int is_captive_portal_host(const char *qname) {
    return strcmp(qname, "captive.apple.com") == 0 ||
           strcmp(qname, "www.apple.com") == 0;
}

static void cache_put(const char *qname, uint16_t qtype, const uint8_t *resp, size_t rlen) {
    if (rlen > sizeof(g_cache[0].data)) return;
    pthread_mutex_lock(&g_dns_mu);
    size_t slot = 0;
    uint64_t now = cv_monotonic_ms(), oldest = UINT64_MAX;
    for (size_t i = 0; i < DNS_CACHE_CAP; i++) {
        if (!g_cache[i].used || (strcmp(g_cache[i].qname, qname) == 0 && g_cache[i].qtype == qtype)) {
            slot = i; break;
        }
        if (g_cache[i].expires_ms < oldest) { oldest = g_cache[i].expires_ms; slot = i; }
    }
    g_cache[slot].used = 1;
    snprintf(g_cache[slot].qname, sizeof(g_cache[slot].qname), "%s", qname);
    g_cache[slot].qtype = qtype;
    g_cache[slot].expires_ms = now + DNS_TTL_FRESH_MS;
    g_cache[slot].stale_until_ms = now + DNS_TTL_FRESH_MS + DNS_TTL_STALE_MS;
    memcpy(g_cache[slot].data, resp, rlen);
    g_cache[slot].len = rlen;
    pthread_mutex_unlock(&g_dns_mu);
}

static size_t cache_get(const char *qname, uint16_t qtype, uint16_t qid, int allow_stale, uint8_t *out, size_t out_cap) {
    size_t rlen = 0;
    uint64_t now = cv_monotonic_ms();
    pthread_mutex_lock(&g_dns_mu);
    for (size_t i = 0; i < DNS_CACHE_CAP; i++) {
        if (g_cache[i].used && g_cache[i].qtype == qtype && strcmp(g_cache[i].qname, qname) == 0) {
            uint64_t deadline = allow_stale ? g_cache[i].stale_until_ms : g_cache[i].expires_ms;
            if (deadline >= now && g_cache[i].len <= out_cap) {
                memcpy(out, g_cache[i].data, g_cache[i].len);
                out[0] = (uint8_t)(qid >> 8);
                out[1] = (uint8_t)(qid & 0xff);
                rlen = g_cache[i].len;
            }
            break;
        }
    }
    pthread_mutex_unlock(&g_dns_mu);
    return rlen;
}

static size_t forward_doh(const uint8_t *query, size_t qlen, uint8_t *out, size_t out_cap) {
    cv_policy_t snap;
    pthread_mutex_lock(&g_dns_mu);
    snap = g_policy;
    pthread_mutex_unlock(&g_dns_mu);

    const char *host, *path, *ip1, *ip2;
    if (strcmp(snap.doh_provider_id, "custom") == 0 && snap.custom_doh_host[0]) {
        host = snap.custom_doh_host;
        path = snap.custom_doh_path[0] ? snap.custom_doh_path : "/dns-query";
        ip1 = snap.custom_doh_ip[0] ? snap.custom_doh_ip : snap.custom_doh_host;
        ip2 = NULL;
    } else {
        const cv_doh_provider_t *prov = find_provider(snap.doh_provider_id);
        host = prov->host; path = prov->path;
        ip1 = prov->bootstrap_ip; ip2 = prov->bootstrap_ip2;
    }

    uint8_t *resp = NULL;
    size_t rlen = 0;
    int status = cv_https_request("POST", ip1, host, "443", path, "application/dns-message",
                                  query, qlen, &resp, &rlen, 4096, 4000);
    if (status != 200 && ip2 && ip2[0]) {
        free(resp); resp = NULL; rlen = 0;
        status = cv_https_request("POST", ip2, host, "443", path, "application/dns-message",
                                  query, qlen, &resp, &rlen, 4096, 4000);
    }
    size_t copied = 0;
    if (status == 200 && resp && rlen >= 12 && rlen <= out_cap) {
        memcpy(out, resp, rlen);
        copied = rlen;
    }
    free(resp);
    return copied;
}

static size_t handle_dns_query(const uint8_t *qbuf, size_t qlen, uint8_t *rbuf, size_t rcap) {
    cv_dns_query_t q;
    if (!cv_dns_parse_query(qbuf, qlen, &q)) return 0;

    int is_blocked = 0;
    const char *ss = NULL;
    if (!is_captive_portal_host(q.qname)) {
        time_t now_t = time(NULL);
        struct tm ltm;
        localtime_r(&now_t, &ltm);
        int cur_min = ltm.tm_hour * 60 + ltm.tm_min;
        int cur_day_key = (ltm.tm_year + 1900) * 10000 + (ltm.tm_mon + 1) * 100 + ltm.tm_mday;
        uint64_t now_ms = cv_monotonic_ms();

        pthread_mutex_lock(&g_dns_mu);
        if (g_bl && cv_blocklist_is_blocked(g_bl, q.qname)) {
            is_blocked = 1;
        } else if (cv_policy_domain_in_active_block_sets(&g_policy, q.qname, cur_min, cur_day_key, now_ms, 15)) {
            is_blocked = 1;
        } else {
            ss = cv_safesearch_cname(q.qname, g_policy.safe_search_enabled, g_policy.youtube_restricted_mode);
        }
        if (is_blocked) {
            char ts[24];
            cv_now_timestamp(ts, sizeof(ts));
            cv_policy_log_event(&g_policy, ts, "DnsBlocked", q.qname, "Blocked by rule or Block Set");
        }
        pthread_mutex_unlock(&g_dns_mu);
    }
    if (is_blocked) return cv_dns_build_blocked_reply(qbuf, qlen, &q, rbuf, rcap);
    if (ss) {
        if (q.qtype == CV_DNS_TYPE_A) {
            uint8_t ip4[4] = {0}, tq[300], tr[1500];
            size_t tqlen = cv_dns_build_query_packet(q.id, ss, CV_DNS_TYPE_A, tq, sizeof(tq));
            size_t trlen = 0;
            if (tqlen > 0) {
                trlen = cache_get(ss, CV_DNS_TYPE_A, q.id, 0, tr, sizeof(tr));
                if (trlen == 0) {
                    trlen = forward_doh(tq, tqlen, tr, sizeof(tr));
                    if (trlen > 0) cache_put(ss, CV_DNS_TYPE_A, tr, trlen);
                }
            }
            if ((trlen > 0 && cv_dns_extract_first_a_record(tr, trlen, ip4)) ||
                cv_safesearch_fallback_ip4(ss, ip4)) {
                return cv_dns_build_a_reply(qbuf, qlen, &q, ip4, 300, rbuf, rcap);
            }
        }
        return cv_dns_build_cname_reply(qbuf, qlen, &q, ss, 300, rbuf, rcap);
    }

    size_t rlen = cache_get(q.qname, q.qtype, q.id, 0, rbuf, rcap);
    if (rlen == 0) {
        rlen = forward_doh(qbuf, qlen, rbuf, rcap);
        if (rlen > 0) cache_put(q.qname, q.qtype, rbuf, rlen);
        else rlen = cache_get(q.qname, q.qtype, q.id, 1, rbuf, rcap);
    }
    return rlen;
}

static void *udp_worker(void *arg) {
    (void)arg;
    uint8_t qbuf[1500], rbuf[1500];
    while (g_running) {
        struct sockaddr_in client;
        socklen_t clen = sizeof(client);
        ssize_t n = recvfrom(g_udp_fd, qbuf, sizeof(qbuf), 0, (struct sockaddr *)&client, &clen);
        if (n <= 0) continue;
        size_t rlen = handle_dns_query(qbuf, (size_t)n, rbuf, sizeof(rbuf));
        if (rlen > 0) sendto(g_udp_fd, rbuf, rlen, 0, (struct sockaddr *)&client, clen);
    }
    return NULL;
}

static int recv_exact(int fd, uint8_t *buf, size_t n) {
    size_t got = 0;
    while (got < n) {
        ssize_t r = recv(fd, buf + got, n - got, 0);
        if (r <= 0) return 0;
        got += (size_t)r;
    }
    return 1;
}

static void *tcp_worker(void *arg) {
    (void)arg;
    uint8_t lenhdr[2], qbuf[2048], rbuf[2048];
    while (g_running) {
        int c = accept(g_tcp_fd, NULL, NULL);
        if (c < 0) { if (!g_running) break; usleep(50000); continue; }
        struct timeval tv = { 2, 0 };
        setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(c, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        if (recv_exact(c, lenhdr, 2)) {
            uint16_t qlen = (uint16_t)(((uint16_t)lenhdr[0] << 8) | lenhdr[1]);
            if (qlen >= 12 && qlen <= sizeof(qbuf) && recv_exact(c, qbuf, qlen)) {
                size_t rlen = handle_dns_query(qbuf, qlen, rbuf, sizeof(rbuf));
                if (rlen > 0) {
                    uint8_t outhdr[2] = { (uint8_t)(rlen >> 8), (uint8_t)(rlen & 0xff) };
                    send(c, outhdr, 2, 0);
                    send(c, rbuf, rlen, 0);
                }
            }
        }
        close(c);
    }
    return NULL;
}

int cv_dns_server_start(const cv_policy_t *policy, const cv_blocklist_t *bl) {
    cv_dns_server_update_policy(policy, bl);
    if (g_running) return 1;

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(53);
    addr.sin_addr.s_addr = inet_addr("127.0.0.1");

    g_udp_fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (g_udp_fd < 0) return 0;
    struct timeval tv = { 0, 500000 };
    setsockopt(g_udp_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    if (bind(g_udp_fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(g_udp_fd); g_udp_fd = -1; return 0;
    }

    g_running = 1;
    if (pthread_create(&g_udp_thr, NULL, udp_worker, NULL) != 0) {
        g_running = 0; close(g_udp_fd); g_udp_fd = -1; return 0;
    }
    g_udp_started = 1;

    g_tcp_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (g_tcp_fd >= 0) {
        int reuse = 1;
        setsockopt(g_tcp_fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
        if (bind(g_tcp_fd, (struct sockaddr *)&addr, sizeof(addr)) == 0 && listen(g_tcp_fd, 8) == 0) {
            if (pthread_create(&g_tcp_thr, NULL, tcp_worker, NULL) == 0) g_tcp_started = 1;
        } else {
            close(g_tcp_fd); g_tcp_fd = -1;
        }
    }
    return 1;
}

void cv_dns_server_update_policy(const cv_policy_t *policy, const cv_blocklist_t *bl) {
    pthread_mutex_lock(&g_dns_mu);
    if (policy) g_policy = *policy;
    g_bl = bl;
    pthread_mutex_unlock(&g_dns_mu);
}

int cv_dns_server_flush_stats(cv_policy_t *dst) {
    if (!dst) return 0;
    int changed = 0;
    pthread_mutex_lock(&g_dns_mu);
    for (int h = 0; h < 24; h++) {
        if (g_policy.hourly_blocks[h] > dst->hourly_blocks[h]) {
            dst->hourly_blocks[h] = g_policy.hourly_blocks[h];
            changed = 1;
        }
    }
    for (int i = 0; i < CV_MAX_BLOCK_SETS; i++) {
        if (!dst->block_sets[i].active || !g_policy.block_sets[i].active) continue;
        if (strcmp(dst->block_sets[i].name, g_policy.block_sets[i].name) != 0) continue;
        if (g_policy.block_sets[i].used_seconds_today > dst->block_sets[i].used_seconds_today ||
            g_policy.block_sets[i].last_day_key != dst->block_sets[i].last_day_key) {
            dst->block_sets[i].used_seconds_today = g_policy.block_sets[i].used_seconds_today;
            dst->block_sets[i].last_day_key = g_policy.block_sets[i].last_day_key;
            changed = 1;
        }
        if (g_policy.block_sets[i].rolling_used_seconds != dst->block_sets[i].rolling_used_seconds ||
            g_policy.block_sets[i].rolling_window_start_ms != dst->block_sets[i].rolling_window_start_ms) {
            dst->block_sets[i].rolling_used_seconds = g_policy.block_sets[i].rolling_used_seconds;
            dst->block_sets[i].rolling_window_start_ms = g_policy.block_sets[i].rolling_window_start_ms;
            changed = 1;
        }
    }
    pthread_mutex_unlock(&g_dns_mu);
    return changed;
}

void cv_dns_server_stop(void) {
    if (!g_running) return;
    g_running = 0;
    if (g_udp_fd >= 0) { close(g_udp_fd); g_udp_fd = -1; }
    if (g_tcp_fd >= 0) { close(g_tcp_fd); g_tcp_fd = -1; }
    if (g_udp_started) { pthread_join(g_udp_thr, NULL); g_udp_started = 0; }
    if (g_tcp_started) { pthread_join(g_tcp_thr, NULL); g_tcp_started = 0; }
}

int cv_dns_server_is_running(void) { return g_running; }

static void set_all_services_dns(const char *server_arg) {
    FILE *fp = popen("/usr/sbin/networksetup -listallnetworkservices", "r");
    if (!fp) return;
    char line[256];
    int first = 1;
    while (fgets(line, sizeof(line), fp)) {
        size_t l = strlen(line);
        while (l > 0 && (line[l - 1] == '\n' || line[l - 1] == '\r')) line[--l] = '\0';
        if (first) { first = 0; continue; } /* Skip header line */
        if (!line[0] || line[0] == '*') continue; /* Skip disabled services */
        const char *argv[] = { "/usr/sbin/networksetup", "-setdnsservers", line, server_arg, NULL };
        cv_run_cmd(argv, 4000);
    }
    pclose(fp);
    cv_run_shell("/usr/bin/dscacheutil -flushcache >/dev/null 2>&1; /usr/bin/killall -HUP mDNSResponder >/dev/null 2>&1 || true", 4000);
}

void cv_dns_bind_networksetup_loopback(void) { set_all_services_dns("127.0.0.1"); }
void cv_dns_restore_networksetup_empty(void) { set_all_services_dns("Empty"); }
