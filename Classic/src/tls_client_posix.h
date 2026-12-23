/* Copyright (c) 2026 Blocker Lab and CoreVeto Contributors.
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef COREVETO_TLS_CLIENT_POSIX_H
#define COREVETO_TLS_CLIENT_POSIX_H

#include <stddef.h>
#include <stdint.h>

int cv_tls_global_init(void);

int cv_https_request(
    const char *method,
    const char *connect_host,
    const char *sni_host,
    const char *port_str,
    const char *path,
    const char *content_type,
    const uint8_t *req_body,
    size_t req_body_len,
    uint8_t **out_body,
    size_t *out_body_len,
    size_t max_body_bytes,
    int timeout_ms);

#endif /* COREVETO_TLS_CLIENT_POSIX_H */
