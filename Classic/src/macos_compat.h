/* Copyright (c) 2026 Blocker Lab and CoreVeto Contributors.
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef COREVETO_MACOS_COMPAT_H
#define COREVETO_MACOS_COMPAT_H

#include <stddef.h>
#include <stdint.h>

typedef struct cv_macos_caps {
    int major;
    int minor;
    int darwin_major;
    int is_arm64;
    int has_continuous_time; /* macOS 10.12+ (resolved via dlsym!) */
    int is_sonoma_or_newer;
    char label[96];
} cv_macos_caps_t;

void cv_macos_init(void);
const cv_macos_caps_t *cv_get_os_caps(void);

/* 10.9-safe monotonic ms (dlsym mach_continuous_time on 10.12+, mach_absolute_time on 10.9-10.11). */
uint64_t cv_monotonic_ms(void);
void cv_now_timestamp(char *out, size_t cap);

const char *cv_get_data_dir(void);
const char *cv_get_state_path(void);
const char *cv_get_lists_dir(void);
int cv_ensure_dir(const char *path, int mode);

char *cv_read_file_all(const char *path, size_t *out_len);
int cv_write_file_atomic(const char *path, const void *data, size_t len, int mode);
int cv_set_schg(const char *path, int lock);
int cv_run_cmd(const char *const argv[], int timeout_ms);
int cv_run_shell(const char *cmd, int timeout_ms);

#endif /* COREVETO_MACOS_COMPAT_H */
