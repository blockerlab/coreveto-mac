/* Copyright (c) 2026 Blocker Lab and CoreVeto Contributors.
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef COREVETO_LEGACY_PREREQS_MACOS_H
#define COREVETO_LEGACY_PREREQS_MACOS_H

#include <stddef.h>

int cv_macos_install_root_cas(char *report_buf, size_t report_cap);
void cv_macos_run_diagnostics(char *report_buf, size_t report_cap);

#endif /* COREVETO_LEGACY_PREREQS_MACOS_H */
