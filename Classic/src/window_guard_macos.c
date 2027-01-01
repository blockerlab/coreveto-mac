/* Copyright (c) 2026 Blocker Lab and CoreVeto Contributors.
 * SPDX-License-Identifier: Apache-2.0
 */
#include "window_guard_macos.h"
#include "context_brain.h"
#include "macos_compat.h"
#include <ApplicationServices/ApplicationServices.h>
#include <CoreGraphics/CoreGraphics.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *const MONITORED_OWNERS[] = {
    "Safari",
    "Google Chrome",
    "Microsoft Edge",
    "Brave Browser",
    "Firefox",
    "Firefox Dynasty",
    "Waterfox",
    "Chromium",
    "Opera",
    "Vivaldi",
};

static int is_monitored_owner(const char *owner) {
    if (!owner || !owner[0]) return 0;
    for (size_t i = 0; i < sizeof(MONITORED_OWNERS) / sizeof(MONITORED_OWNERS[0]); i++) {
        if (strcasecmp(owner, MONITORED_OWNERS[i]) == 0) return 1;
    }
    return 0;
}

static int cf_to_utf8(CFTypeRef ref, char *buf, size_t cap) {
    if (!ref || !buf || cap == 0) return 0;
    buf[0] = '\0';
    if (CFGetTypeID(ref) != CFStringGetTypeID()) return 0;
    return CFStringGetCString((CFStringRef)ref, buf, (CFIndex)cap, kCFStringEncodingUTF8) ? 1 : 0;
}

int cv_window_guard_macos_ax_trusted(void) {
    return AXIsProcessTrusted() ? 1 : 0;
}

static int try_close_ax_window(AXUIElementRef win) {
    CFTypeRef closeBtn = NULL;
    if (AXUIElementCopyAttributeValue(win, kAXCloseButtonAttribute, &closeBtn) == kAXErrorSuccess && closeBtn) {
        AXError err = AXUIElementPerformAction((AXUIElementRef)closeBtn, kAXPressAction);
        CFRelease(closeBtn);
        if (err == kAXErrorSuccess) return 1;
    }
    return 0;
}

static int check_ax_browser_pid(pid_t pid, const char *owner, cv_policy_t *policy, const cv_keyword_matcher_t *kw) {
    AXUIElementRef app = AXUIElementCreateApplication(pid);
    if (!app) return 0;
    int closed = 0;
    CFTypeRef focusedWin = NULL;
    if (AXUIElementCopyAttributeValue(app, kAXFocusedWindowAttribute, &focusedWin) == kAXErrorSuccess && focusedWin) {
        AXUIElementRef win = (AXUIElementRef)focusedWin;
        char title[1024] = {0};
        char doc_url[1024] = {0};
        CFTypeRef tRef = NULL, dRef = NULL;
        if (AXUIElementCopyAttributeValue(win, kAXTitleAttribute, &tRef) == kAXErrorSuccess && tRef) {
            cf_to_utf8(tRef, title, sizeof(title));
            CFRelease(tRef);
        }
        if (AXUIElementCopyAttributeValue(win, kAXDocumentAttribute, &dRef) == kAXErrorSuccess && dRef) {
            cf_to_utf8(dRef, doc_url, sizeof(doc_url));
            CFRelease(dRef);
        }
        char hit[128] = {0};
        int matched = 0;
        if (title[0] && cv_kw_match(kw, title, hit, sizeof(hit))) matched = 1;
        else if (doc_url[0] && cv_kw_match(kw, doc_url, hit, sizeof(hit))) matched = 1;

        int should_block = 0;
        char reason[128] = {0};
        if (matched && !cv_context_brain_should_allow(owner, title, doc_url, hit)) {
            should_block = 1;
            snprintf(reason, sizeof(reason), "Keyword match: %s", hit);
        } else if (!matched && cv_context_brain_evaluate_proactive(owner, title, doc_url)) {
            should_block = 1;
            snprintf(reason, sizeof(reason), "Smart Shield: explicit content detected");
        }
        if (should_block) {
            if (!try_close_ax_window(win)) {
                kill(pid, SIGTERM);
            }
            char ts[24];
            cv_now_timestamp(ts, sizeof(ts));
            cv_policy_log_event(policy, ts, "KeywordBlocked", owner, reason);
            closed = 1;
        }
        CFRelease(focusedWin);
    }
    CFRelease(app);
    return closed;
}

int cv_window_guard_macos_check(cv_policy_t *policy, const cv_keyword_matcher_t *kw) {
    if (!policy || !kw || !policy->keyword_guard_enabled) return 0;

    CFArrayRef winList = CGWindowListCopyWindowInfo(
        kCGWindowListOptionOnScreenOnly | kCGWindowListExcludeDesktopElements,
        kCGNullWindowID);
    if (!winList) return 0;

    int ax_ok = cv_window_guard_macos_ax_trusted();
    CFIndex count = CFArrayGetCount(winList);
    pid_t checked_pids[32];
    int checked_count = 0;
    int actions = 0;

    for (CFIndex i = 0; i < count; i++) {
        CFDictionaryRef dict = (CFDictionaryRef)CFArrayGetValueAtIndex(winList, i);
        if (!dict) continue;
        CFTypeRef ownerRef = CFDictionaryGetValue(dict, kCGWindowOwnerName);
        char owner[128] = {0};
        if (!cf_to_utf8(ownerRef, owner, sizeof(owner)) || !is_monitored_owner(owner)) continue;

        CFTypeRef pidRef = CFDictionaryGetValue(dict, kCGWindowOwnerPID);
        int pid_int = 0;
        if (!pidRef || CFGetTypeID(pidRef) != CFNumberGetTypeID()) continue;
        CFNumberGetValue((CFNumberRef)pidRef, kCFNumberIntType, &pid_int);
        if (pid_int <= 1) continue;

        /* Check CGWindowName title (available without AX when Screen Recording/title exposed) */
        CFTypeRef nameRef = CFDictionaryGetValue(dict, kCGWindowName);
        char wtitle[1024] = {0};
        if (nameRef && cf_to_utf8(nameRef, wtitle, sizeof(wtitle)) && wtitle[0]) {
            char hit[128] = {0};
            int kw_hit = cv_kw_match(kw, wtitle, hit, sizeof(hit));
            int proactive_hit = (!kw_hit && cv_context_brain_evaluate_proactive(owner, wtitle, ""));
            if ((kw_hit && !cv_context_brain_should_allow(owner, wtitle, "", hit)) || proactive_hit) {
                kill((pid_t)pid_int, SIGTERM);
                char ts[24], reason[128];
                cv_now_timestamp(ts, sizeof(ts));
                if (proactive_hit) {
                    snprintf(reason, sizeof(reason), "Smart Shield: explicit content detected");
                } else {
                    snprintf(reason, sizeof(reason), "Window title keyword match: %s", hit);
                }
                cv_policy_log_event(policy, ts, "KeywordBlocked", owner, reason);
                actions++;
                continue;
            }
        }

        if (ax_ok) {
            int seen = 0;
            for (int k = 0; k < checked_count; k++) {
                if (checked_pids[k] == (pid_t)pid_int) { seen = 1; break; }
            }
            if (!seen && checked_count < 32) {
                checked_pids[checked_count++] = (pid_t)pid_int;
                actions += check_ax_browser_pid((pid_t)pid_int, owner, policy, kw);
            }
        }
    }
    CFRelease(winList);
    return actions;
}
