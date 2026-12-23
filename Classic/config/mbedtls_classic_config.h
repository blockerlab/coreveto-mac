/* Copyright (c) 2026 Blocker Lab and CoreVeto Contributors.
 * SPDX-License-Identifier: Apache-2.0
 *
 * User config overlay for mbedTLS 3.6.x (TLS 1.2 + TLS 1.3, OS X 10.9 Mavericks compatible).
 * CRITICAL: Disables platform entropy & clock_gettime so zero macOS 10.12+ symbols are imported.
 */
#ifndef COREVETO_MACOS_MBEDTLS_CLASSIC_CONFIG_H
#define COREVETO_MACOS_MBEDTLS_CLASSIC_CONFIG_H

#ifndef MBEDTLS_NO_PLATFORM_ENTROPY
#define MBEDTLS_NO_PLATFORM_ENTROPY
#endif
#ifndef MBEDTLS_ENTROPY_HARDWARE_ALT
#define MBEDTLS_ENTROPY_HARDWARE_ALT
#endif
#ifndef MBEDTLS_PLATFORM_MS_TIME_ALT
#define MBEDTLS_PLATFORM_MS_TIME_ALT
#endif

#ifdef MBEDTLS_THREADING_PTHREAD
#undef MBEDTLS_THREADING_PTHREAD
#endif
#ifdef MBEDTLS_THREADING_C
#undef MBEDTLS_THREADING_C
#endif

#ifndef MBEDTLS_SSL_PROTO_TLS1_2
#define MBEDTLS_SSL_PROTO_TLS1_2
#endif
#ifndef MBEDTLS_SSL_PROTO_TLS1_3
#define MBEDTLS_SSL_PROTO_TLS1_3
#endif
#ifndef MBEDTLS_SSL_SERVER_NAME_INDICATION
#define MBEDTLS_SSL_SERVER_NAME_INDICATION
#endif
#ifndef MBEDTLS_BASE64_C
#define MBEDTLS_BASE64_C
#endif
#ifndef MBEDTLS_SHA256_C
#define MBEDTLS_SHA256_C
#endif
#ifndef MBEDTLS_SHA512_C
#define MBEDTLS_SHA512_C
#endif
#ifndef MBEDTLS_CHACHA20_C
#define MBEDTLS_CHACHA20_C
#endif
#ifndef MBEDTLS_POLY1305_C
#define MBEDTLS_POLY1305_C
#endif
#ifndef MBEDTLS_CHACHAPOLY_C
#define MBEDTLS_CHACHAPOLY_C
#endif

#endif /* COREVETO_MACOS_MBEDTLS_CLASSIC_CONFIG_H */
