/* Copyright (c) 2026 Blocker Lab and CoreVeto Contributors.
 * SPDX-License-Identifier: Apache-2.0
 */
#include "macos_compat.h"
#include "classic_common.h"
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <mach/mach_time.h>
#include <pwd.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern char **environ;

typedef uint64_t (*pfn_mach_cont_t)(void);

static cv_macos_caps_t g_caps;
static int g_inited = 0;
static mach_timebase_info_data_t g_tb;
static pfn_mach_cont_t g_pfn_cont = NULL;
static char g_data_dir[512];
static char g_state_path[560];
static char g_lists_dir[560];

/* mbedTLS 3.6.8 hooks for OS X 10.9 (zero clock_gettime / zero getentropy) */
int mbedtls_hardware_poll(void *data, unsigned char *output, size_t len, size_t *olen) {
    (void)data;
    if (!output || !olen) return -1;
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) return -1;
    size_t got = 0;
    while (got < len) {
        ssize_t r = read(fd, output + got, len - got);
        if (r <= 0) { close(fd); return -1; }
        got += (size_t)r;
    }
    close(fd);
    *olen = got;
    return 0;
}

unsigned long long mbedtls_ms_time(void) {
    return (unsigned long long)cv_monotonic_ms();
}

static const char *darwin_to_name(int d) {
    switch (d) {
        case 13: return "OS X 10.9 Mavericks";
        case 14: return "OS X 10.10 Yosemite";
        case 15: return "OS X 10.11 El Capitan";
        case 16: return "macOS 10.12 Sierra";
        case 17: return "macOS 10.13 High Sierra";
        case 18: return "macOS 10.14 Mojave";
        case 19: return "macOS 10.15 Catalina";
        case 20: return "macOS 11 Big Sur";
        case 21: return "macOS 12 Monterey";
        case 22: return "macOS 13 Ventura";
        case 23: return "macOS 14 Sonoma";
        case 24: return "macOS 15 Sequoia";
        default: return d >= 25 ? "macOS 26+" : "OS X (Legacy)";
    }
}

void cv_macos_init(void) {
    if (g_inited) return;
    memset(&g_caps, 0, sizeof(g_caps));
    mach_timebase_info(&g_tb);
    g_pfn_cont = (pfn_mach_cont_t)dlsym(RTLD_DEFAULT, "mach_continuous_time");
    g_caps.has_continuous_time = (g_pfn_cont != NULL);

#if defined(__arm64__)
    g_caps.is_arm64 = 1;
#endif

    char rel[64] = {0};
    size_t rsz = sizeof(rel) - 1;
    if (sysctlbyname("kern.osrelease", rel, &rsz, NULL, 0) == 0) {
        g_caps.darwin_major = atoi(rel);
    }

    char prod[64] = {0};
    size_t psz = sizeof(prod) - 1;
    if (sysctlbyname("kern.osproductversion", prod, &psz, NULL, 0) == 0 && prod[0]) {
        sscanf(prod, "%d.%d", &g_caps.major, &g_caps.minor);
    } else if (g_caps.darwin_major >= 13 && g_caps.darwin_major <= 19) {
        g_caps.major = 10;
        g_caps.minor = g_caps.darwin_major - 4;
    } else if (g_caps.darwin_major >= 20) {
        g_caps.major = g_caps.darwin_major - 9;
        g_caps.minor = 0;
    }
    g_caps.is_sonoma_or_newer = (g_caps.major >= 14);

    snprintf(g_caps.label, sizeof(g_caps.label), "%s (%s%s%s)",
             darwin_to_name(g_caps.darwin_major),
             g_caps.is_arm64 ? "Apple Silicon arm64" : "Intel x86_64",
             prod[0] ? ", " : "",
             prod[0] ? prod : "");

    if (geteuid() == 0) {
        snprintf(g_data_dir, sizeof(g_data_dir), "%s", COREVETO_DATA_DIR);
    } else {
        /* If root data dir already exists and is readable, prefer it; else fall back to user dir */
        struct stat st;
        if (stat(COREVETO_DATA_DIR, &st) == 0 && access(COREVETO_DATA_DIR, R_OK) == 0) {
            snprintf(g_data_dir, sizeof(g_data_dir), "%s", COREVETO_DATA_DIR);
        } else {
            const char *home = getenv("HOME");
            if (!home) {
                struct passwd *pw = getpwuid(getuid());
                home = pw ? pw->pw_dir : "/tmp";
            }
            snprintf(g_data_dir, sizeof(g_data_dir), "%s/Library/Application Support/CoreVetoClassic", home);
        }
    }
    snprintf(g_state_path, sizeof(g_state_path), "%s/classic-state.ini", g_data_dir);
    snprintf(g_lists_dir, sizeof(g_lists_dir), "%s/remote-lists", g_data_dir);
    cv_ensure_dir(g_data_dir, 0755);
    cv_ensure_dir(g_lists_dir, 0755);
    g_inited = 1;
}

const cv_macos_caps_t *cv_get_os_caps(void) {
    if (!g_inited) cv_macos_init();
    return &g_caps;
}

uint64_t cv_monotonic_ms(void) {
    if (!g_inited) cv_macos_init();
    uint64_t ticks = g_pfn_cont ? g_pfn_cont() : mach_absolute_time();
    if (g_tb.denom == 0) return ticks / 1000000ULL;
    __uint128_t ns = (__uint128_t)ticks * (__uint128_t)g_tb.numer / (__uint128_t)g_tb.denom;
    return (uint64_t)(ns / 1000000ULL);
}

void cv_now_timestamp(char *out, size_t cap) {
    time_t t = time(NULL);
    struct tm tmv;
    localtime_r(&t, &tmv);
    strftime(out, cap, "%Y-%m-%d %H:%M:%S", &tmv);
}

const char *cv_get_data_dir(void) { if (!g_inited) cv_macos_init(); return g_data_dir; }
const char *cv_get_state_path(void) { if (!g_inited) cv_macos_init(); return g_state_path; }
const char *cv_get_lists_dir(void) { if (!g_inited) cv_macos_init(); return g_lists_dir; }

int cv_ensure_dir(const char *path, int mode) {
    if (!path || !path[0]) return 0;
    if (mkdir(path, (mode_t)mode) == 0) return 1;
    return errno == EEXIST;
}

char *cv_read_file_all(const char *path, size_t *out_len) {
    FILE *fp = fopen(path, "rb");
    if (!fp) return NULL;
    fseek(fp, 0, SEEK_END);
    long sz = ftell(fp);
    if (sz < 0 || sz > 32L * 1024 * 1024) { fclose(fp); return NULL; }
    fseek(fp, 0, SEEK_SET);
    char *buf = (char *)malloc((size_t)sz + 1);
    if (!buf) { fclose(fp); return NULL; }
    size_t rd = sz > 0 ? fread(buf, 1, (size_t)sz, fp) : 0;
    fclose(fp);
    buf[rd] = '\0';
    if (out_len) *out_len = rd;
    return buf;
}

int cv_write_file_atomic(const char *path, const void *data, size_t len, int mode) {
    char tmp[640];
    snprintf(tmp, sizeof(tmp), "%s.tmp.%d", path, (int)getpid());
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, (mode_t)mode);
    if (fd < 0) return 0;
    size_t written = 0;
    const uint8_t *p = (const uint8_t *)data;
    while (written < len) {
        ssize_t w = write(fd, p + written, len - written);
        if (w <= 0) { close(fd); unlink(tmp); return 0; }
        written += (size_t)w;
    }
    fsync(fd);
    close(fd);
    chmod(tmp, (mode_t)mode);
    if (rename(tmp, path) != 0) { unlink(tmp); return 0; }
    return 1;
}

int cv_set_schg(const char *path, int lock) {
    struct stat st;
    if (stat(path, &st) != 0) return 0;
    u_int flags = st.st_flags;
    if (lock) flags |= SF_IMMUTABLE;
    else flags &= ~(u_int)(SF_IMMUTABLE | UF_IMMUTABLE);
    return chflags(path, flags) == 0 ? 1 : 0;
}

int cv_run_cmd(const char *const argv[], int timeout_ms) {
    pid_t pid = 0;
    if (posix_spawn(&pid, argv[0], NULL, NULL, (char *const *)argv, environ) != 0) {
        return -1;
    }
    int elapsed = 0;
    int status = 0;
    while (elapsed < timeout_ms) {
        pid_t r = waitpid(pid, &status, WNOHANG);
        if (r == pid) return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
        if (r < 0) return -1;
        usleep(25000);
        elapsed += 25;
    }
    kill(pid, SIGTERM);
    usleep(100000);
    kill(pid, SIGKILL);
    waitpid(pid, &status, 0);
    return -1;
}

int cv_run_shell(const char *cmd, int timeout_ms) {
    const char *argv[] = { "/bin/sh", "-c", cmd, NULL };
    return cv_run_cmd(argv, timeout_ms);
}
