/* Copyright (c) 2026 Blocker Lab and CoreVeto Contributors.
 * SPDX-License-Identifier: Apache-2.0
 *
 * Native Objective-C (MRC, -fno-objc-arc) AppKit Control Panel + Menu Bar item
 * + Frozen Screen Overlay + Safari/AX Keyword Guard
 * compatible with OS X 10.9 Mavericks through macOS 13 Ventura (x86_64) & 11-26 (arm64).
 */
#import <Cocoa/Cocoa.h>
#include "browser_policy_macos.h"
#include "classic_common.h"
#include "daemon_macos.h"
#include "hosts_macos.h"
#include "legacy_prereqs_macos.h"
#include "macos_compat.h"
#include "pf_firewall.h"
#include "policy.h"
#include "tls_client_posix.h"
#include "window_guard_macos.h"
#include <time.h>

static const int STD_COOLDOWNS[] = { 0, 15, 30, 60, 240 };
static const int CRIT_COOLDOWNS[] = { 0, 30, 60, 240, 1440 };
static const int FREEZE_MINS[] = { 15, 30, 60, 120 };

static const char *const PRESET_LABELS[CV_PRESET_COUNT] = {
    "YT Shorts",
    "YT Home Feed",
    "YT Sidebar & End",
    "YT Comments",
    "Instagram Reels",
    "Facebook Feed/Reels",
    "Reddit Home Feed",
    "X / Twitter Feed",
    "LinkedIn Feed",
};

@interface CVClassicAppDelegate : NSObject <NSApplicationDelegate> {
    NSWindow *_window;
    NSStatusItem *_statusItem;
    NSTabView *_tabs;
    NSTextView *_overviewText;
    NSButton *_chkDns, *_chkFw, *_chkSs, *_chkBr, *_chkExt, *_chkWatchdog, *_chkVpn, *_chkUnman, *_chkKw, *_chkDacl;
    NSButton *_chkPreset[CV_PRESET_COUNT];
    NSPopUpButton *_popDoh, *_popYt, *_popPageStyle, *_popStdCd, *_popCritCd, *_popFreezeDur;
    NSTextField *_txtMediaRules;
    NSTextView *_txtBlockDom, *_txtAllowDom, *_txtKw, *_txtDiag;
    NSSecureTextField *_txtNewPass, *_txtOverridePass;
    NSPopUpButton *_popPending;
    /* Budgets & Insights tab */
    NSTextField *_txtBsName, *_txtBsDomains, *_txtBsApps, *_txtBsStart, *_txtBsEnd, *_txtBsAllowMin, *_txtBsWinMin;
    NSButton *_chkBsSched, *_chkBsFrozen;
    NSPopUpButton *_popBsBudget, *_popBsList;
    NSTextView *_txtHeatmap;
    int _bsIndices[CV_MAX_BLOCK_SETS];
    int _bsCount;
    /* Frozen Screen overlay */
    NSMutableArray *_freezeWindows;
    NSTextField *_freezeLabel;
    NSSecureTextField *_freezePass;
    BOOL _freezeActive;
    /* Timers & state */
    NSTimer *_timer;
    NSTimer *_fastTimer;
    unsigned int _tickCount;
    cv_policy_t _policy;
    cv_blocklist_t _bl;
    cv_keyword_matcher_t _kw;
    uint32_t _pendingIds[CV_MAX_PENDING_CHANGES];
    int _pendingCount;
}
- (void)showMainWindow:(id)sender;
@end

static NSString *cv_ns(const char *s) {
    return s ? [NSString stringWithUTF8String:s] : @"";
}

static void cv_alert(NSString *title, NSString *msg) {
    NSAlert *a = [[[NSAlert alloc] init] autorelease];
    [a setMessageText:title];
    [a setInformativeText:msg];
    [a runModal];
}

static int cv_run_admin_script(NSString *shellCmd) {
    NSString *esc = [shellCmd stringByReplacingOccurrencesOfString:@"\\" withString:@"\\\\"];
    esc = [esc stringByReplacingOccurrencesOfString:@"\"" withString:@"\\\""];
    NSString *script = [NSString stringWithFormat:@"do shell script \"%@\" with administrator privileges", esc];
    NSAppleScript *as = [[[NSAppleScript alloc] initWithSource:script] autorelease];
    NSDictionary *err = nil;
    NSAppleEventDescriptor *res = [as executeAndReturnError:&err];
    (void)res;
    return err == nil ? 1 : 0;
}

static NSButton *make_check(NSString *title, NSRect frame) {
    NSButton *b = [[[NSButton alloc] initWithFrame:frame] autorelease];
    [b setButtonType:NSSwitchButton];
    [b setTitle:title];
    return b;
}

static NSButton *make_btn(NSString *title, NSRect frame, id target, SEL action) {
    NSButton *b = [[[NSButton alloc] initWithFrame:frame] autorelease];
    [b setBezelStyle:NSRoundedBezelStyle];
    [b setTitle:title];
    [b setTarget:target];
    [b setAction:action];
    return b;
}

static NSTextField *make_label(NSString *text, NSRect frame) {
    NSTextField *l = [[[NSTextField alloc] initWithFrame:frame] autorelease];
    [l setStringValue:text];
    [l setBezeled:NO];
    [l setDrawsBackground:NO];
    [l setEditable:NO];
    [l setSelectable:NO];
    return l;
}

static NSTextField *make_input(NSRect frame, NSString *placeholder) {
    NSTextField *f = [[[NSTextField alloc] initWithFrame:frame] autorelease];
    if (placeholder && [[f cell] respondsToSelector:@selector(setPlaceholderString:)]) {
        [[f cell] setPlaceholderString:placeholder];
    }
    return f;
}

static NSScrollView *make_textview(NSRect frame, BOOL editable, NSTextView **outTv) {
    NSScrollView *sv = [[[NSScrollView alloc] initWithFrame:frame] autorelease];
    [sv setHasVerticalScroller:YES];
    [sv setBorderType:NSBezelBorder];
    NSTextView *tv = [[[NSTextView alloc] initWithFrame:NSMakeRect(0, 0, frame.size.width - 18, frame.size.height)] autorelease];
    [tv setEditable:editable];
    [tv setFont:[NSFont fontWithName:@"Menlo" size:11.0] ?: [NSFont systemFontOfSize:11.0]];
    [sv setDocumentView:tv];
    *outTv = tv;
    return sv;
}

static int parse_hhmm(const char *s, int fallback) {
    int hh = 0, mm = 0;
    if (!s || sscanf(s, "%d:%d", &hh, &mm) != 2) return fallback;
    if (hh < 0) hh = 0;
    if (hh > 23) hh = 23;
    if (mm < 0) mm = 0;
    if (mm > 59) mm = 59;
    return hh * 60 + mm;
}

@implementation CVClassicAppDelegate

- (int)comboIdxFor:(const int *)arr count:(int)n val:(int)v {
    for (int i = 0; i < n; i++) if (arr[i] == v) return i;
    return 0;
}

- (void)refreshOverview {
    const cv_macos_caps_t *caps = cv_get_os_caps();
    cv_habit_summary_t hs;
    cv_policy_compute_habit_insights(&_policy, &hs);
    char buf[1536];
    snprintf(buf, sizeof(buf),
        "CoreVeto Classic for macOS v%s (Zero-Swift Universal Edition)\n"
        "Detected OS: %s\n"
        "Monotonic Clock: %s\n"
        "Root LaunchDaemon (%s): %s\n"
        "Firewall: Native pf | Local DNS: %s | Browser Hardening: %s\n"
        "CoreVeto Extension Force-Install: %s | Tamper Watchdog: %s\n"
        "Safari / Window AX Keyword Guard: %s\n"
        "Standard Cooldown: %d min | Critical Cooldown: %d min\n"
        "Recorded Blocked Events (24h Insights): %u\n\n"
        "Weakening changes respect your cooldown delays (or Override Passcode).\n"
        "Open Legacy Readiness to install modern Root CAs into System.keychain offline.",
        COREVETO_CLASSIC_VERSION, caps->label,
        caps->has_continuous_time ? "mach_continuous_time (10.12+)" : "mach_absolute_time (10.9-10.11)",
        COREVETO_DAEMON_LABEL,
        cv_daemon_is_running() ? "Running" : "Not Installed / Stopped",
        _policy.dns_enabled ? "Enabled" : "Off",
        _policy.browser_hardening_enabled ? "Enabled" : "Off",
        _policy.force_coreveto_extension ? "Enabled" : "Off",
        _policy.extension_tamper_watchdog_enabled ? "On" : "Off",
        cv_window_guard_macos_ax_trusted() ? "AX Trusted (Title + Safari URL)" : "Title-only (grant Accessibility for URL)",
        _policy.standard_cooldown_minutes, _policy.critical_cooldown_minutes,
        hs.total_blocks);
    [_overviewText setString:cv_ns(buf)];
}

- (void)refreshBlockSetsAndInsights {
    [_popBsList removeAllItems];
    _bsCount = 0;
    for (int i = 0; i < CV_MAX_BLOCK_SETS; i++) {
        if (!_policy.block_sets[i].active) continue;
        const cv_block_set_t *bs = &_policy.block_sets[i];
        char bmode[48];
        if (bs->budget_mode == CV_BUDGET_DAILY) snprintf(bmode, sizeof(bmode), "Daily %dm", bs->allowed_minutes);
        else if (bs->budget_mode == CV_BUDGET_ROLLING) snprintf(bmode, sizeof(bmode), "%dm/%dm rolling", bs->allowed_minutes, bs->window_minutes);
        else snprintf(bmode, sizeof(bmode), "Always");
        char line[256];
        snprintf(line, sizeof(line), "%s [%s, %02d:%02d-%02d:%02d%s]",
                 bs->name, bmode,
                 bs->start_minute / 60, bs->start_minute % 60,
                 bs->end_minute / 60, bs->end_minute % 60,
                 bs->enforce_frozen_screen ? ", FROZEN" : "");
        [_popBsList addItemWithTitle:cv_ns(line)];
        _bsIndices[_bsCount++] = i;
    }
    if (_bsCount == 0) [_popBsList addItemWithTitle:@"(No Block Sets configured)"];

    cv_habit_summary_t hs;
    cv_policy_compute_habit_insights(&_policy, &hs);
    uint32_t maxH = 1;
    for (int h = 0; h < 24; h++) if (_policy.hourly_blocks[h] > maxH) maxH = _policy.hourly_blocks[h];

    NSMutableString *rep = [NSMutableString string];
    [rep appendFormat:@"Local 24-Hour Activity Heatmap (100%% offline — %u total events)\n", hs.total_blocks];
    [rep appendFormat:@"Insight: %s\n\n", hs.coaching_hint];
    for (int h = 0; h < 24; h++) {
        int bars = (int)((_policy.hourly_blocks[h] * 24U) / maxH);
        char barbuf[32];
        for (int b = 0; b < 24; b++) barbuf[b] = (b < bars) ? '#' : '.';
        barbuf[24] = '\0';
        [rep appendFormat:@"%02d:00 |%s| %u\n", h, barbuf, _policy.hourly_blocks[h]];
    }
    [_txtHeatmap setString:rep];
}

- (void)refreshPending {
    [_popPending removeAllItems];
    _pendingCount = 0;
    uint64_t now = cv_monotonic_ms();
    cv_policy_prune_expired(&_policy, now);
    for (int i = 0; i < CV_MAX_PENDING_CHANGES; i++) {
        if (!_policy.pending[i].active) continue;
        const cv_pending_change_t *pc = &_policy.pending[i];
        char line[220];
        if (now >= pc->ready_at_mono_ms) {
            snprintf(line, sizeof(line), "[READY] #%u %s", pc->id, pc->description);
        } else {
            unsigned long mins = (unsigned long)((pc->ready_at_mono_ms - now + 59999ULL) / 60000ULL);
            snprintf(line, sizeof(line), "[%lum left] #%u %s", mins, pc->id, pc->description);
        }
        [_popPending addItemWithTitle:cv_ns(line)];
        _pendingIds[_pendingCount++] = pc->id;
    }
    if (_pendingCount == 0) [_popPending addItemWithTitle:@"(No pending cooldown changes)"];
}

- (void)refreshDiagnostics {
    char buf[2048];
    cv_macos_run_diagnostics(buf, sizeof(buf));
    [_txtDiag setString:cv_ns(buf)];
}

- (void)syncUiFromPolicy {
    [_chkDns setState:_policy.dns_enabled ? NSOnState : NSOffState];
    [_chkFw setState:_policy.firewall_lock_enabled ? NSOnState : NSOffState];
    [_chkSs setState:_policy.safe_search_enabled ? NSOnState : NSOffState];
    [_chkBr setState:_policy.browser_hardening_enabled ? NSOnState : NSOffState];
    [_chkExt setState:_policy.force_coreveto_extension ? NSOnState : NSOffState];
    [_chkWatchdog setState:_policy.extension_tamper_watchdog_enabled ? NSOnState : NSOffState];
    [_chkVpn setState:_policy.block_vpns_enabled ? NSOnState : NSOffState];
    [_chkUnman setState:_policy.block_unmanaged_browsers ? NSOnState : NSOffState];
    [_chkKw setState:_policy.keyword_guard_enabled ? NSOnState : NSOffState];
    [_chkDacl setState:_policy.service_dacl_locked ? NSOnState : NSOffState];

    for (int i = 0; i < CV_PRESET_COUNT; i++) {
        [_chkPreset[i] setState:(_policy.distraction_presets_mask & (1u << i)) ? NSOnState : NSOffState];
    }
    if (strcmp(_policy.block_page_style, "simple") == 0) [_popPageStyle selectItemAtIndex:1];
    else if (strcmp(_policy.block_page_style, "blank") == 0) [_popPageStyle selectItemAtIndex:2];
    else [_popPageStyle selectItemAtIndex:0];
    [_txtMediaRules setStringValue:cv_ns(_policy.media_rules_spec)];

    int dohIdx = 0;
    for (size_t i = 0; i < COREVETO_DOH_PROVIDER_COUNT; i++) {
        if (strcmp(COREVETO_DOH_PROVIDERS[i].id, _policy.doh_provider_id) == 0) { dohIdx = (int)i; break; }
    }
    [_popDoh selectItemAtIndex:dohIdx];
    [_popYt selectItemAtIndex:_policy.youtube_restricted_mode];
    [_popStdCd selectItemAtIndex:[self comboIdxFor:STD_COOLDOWNS count:5 val:_policy.standard_cooldown_minutes]];
    [_popCritCd selectItemAtIndex:[self comboIdxFor:CRIT_COOLDOWNS count:5 val:_policy.critical_cooldown_minutes]];
    [_txtBlockDom setString:cv_ns(_policy.custom_blocked_domains)];
    [_txtAllowDom setString:cv_ns(_policy.custom_allowed_domains)];
    [_txtKw setString:cv_ns(_policy.custom_blocked_keywords)];
    [self refreshBlockSetsAndInsights];
    [self refreshPending];
    [self refreshOverview];
    [self refreshDiagnostics];
}

- (int)checkOverride {
    NSString *ov = [_txtOverridePass stringValue];
    if (!ov || [ov length] == 0) return 0;
    int ok = cv_policy_verify_passcode(&_policy, [ov UTF8String]);
    if (ok) [_txtOverridePass setStringValue:@""];
    return ok;
}

- (void)submitToggle:(const char *)key desc:(const char *)desc cur:(int)cur want:(int)want sev:(cv_severity_t)sev override:(int)ov now:(uint64_t)now applied:(int *)applied queued:(int *)queued {
    if (cur == want) return;
    char vbuf[8]; snprintf(vbuf, sizeof(vbuf), "%d", want ? 1 : 0);
    if (want > cur || ov) { cv_policy_apply_change_now(&_policy, key, vbuf); (*applied)++; }
    else {
        int rc = cv_policy_request_change(&_policy, key, desc, vbuf, sev, 0, now);
        if (rc == 1) (*applied)++; else if (rc == 2) (*queued)++;
    }
}

- (void)onSaveApply:(id)sender {
    (void)sender;
    uint64_t now = cv_monotonic_ms();
    int ov = [self checkOverride];
    int applied = 0, queued = 0;

    [self submitToggle:"dns_enabled" desc:"Disable Local DNS Lock" cur:_policy.dns_enabled want:([_chkDns state]==NSOnState) sev:CV_SEV_STANDARD override:ov now:now applied:&applied queued:&queued];
    [self submitToggle:"firewall_lock_enabled" desc:"Disable pf Firewall Lock" cur:_policy.firewall_lock_enabled want:([_chkFw state]==NSOnState) sev:CV_SEV_CRITICAL override:ov now:now applied:&applied queued:&queued];
    [self submitToggle:"safe_search_enabled" desc:"Disable SafeSearch" cur:_policy.safe_search_enabled want:([_chkSs state]==NSOnState) sev:CV_SEV_STANDARD override:ov now:now applied:&applied queued:&queued];
    [self submitToggle:"browser_hardening_enabled" desc:"Disable Browser Hardening" cur:_policy.browser_hardening_enabled want:([_chkBr state]==NSOnState) sev:CV_SEV_STANDARD override:ov now:now applied:&applied queued:&queued];
    [self submitToggle:"force_coreveto_extension" desc:"Disable CoreVeto Extension" cur:_policy.force_coreveto_extension want:([_chkExt state]==NSOnState) sev:CV_SEV_STANDARD override:ov now:now applied:&applied queued:&queued];
    [self submitToggle:"extension_tamper_watchdog_enabled" desc:"Disable Extension Tamper Watchdog" cur:_policy.extension_tamper_watchdog_enabled want:([_chkWatchdog state]==NSOnState) sev:CV_SEV_STANDARD override:ov now:now applied:&applied queued:&queued];
    [self submitToggle:"block_vpns_enabled" desc:"Disable VPN Blocking" cur:_policy.block_vpns_enabled want:([_chkVpn state]==NSOnState) sev:CV_SEV_STANDARD override:ov now:now applied:&applied queued:&queued];
    [self submitToggle:"block_unmanaged_browsers" desc:"Disable Unmanaged Browser Block" cur:_policy.block_unmanaged_browsers want:([_chkUnman state]==NSOnState) sev:CV_SEV_STANDARD override:ov now:now applied:&applied queued:&queued];
    [self submitToggle:"keyword_guard_enabled" desc:"Disable Keyword Guard" cur:_policy.keyword_guard_enabled want:([_chkKw state]==NSOnState) sev:CV_SEV_STANDARD override:ov now:now applied:&applied queued:&queued];
    [self submitToggle:"service_dacl_locked" desc:"Disable Anti-Tamper Lock" cur:_policy.service_dacl_locked want:([_chkDacl state]==NSOnState) sev:CV_SEV_CRITICAL override:ov now:now applied:&applied queued:&queued];

    uint32_t mask = 0;
    for (int i = 0; i < CV_PRESET_COUNT; i++) {
        if ([_chkPreset[i] state] == NSOnState) mask |= (1u << i);
    }
    _policy.distraction_presets_mask = mask;

    NSInteger si = [_popPageStyle indexOfSelectedItem];
    snprintf(_policy.block_page_style, sizeof(_policy.block_page_style), "%s",
             si == 1 ? "simple" : (si == 2 ? "blank" : "standard"));
    snprintf(_policy.media_rules_spec, sizeof(_policy.media_rules_spec), "%s", [[_txtMediaRules stringValue] UTF8String]);

    NSInteger di = [_popDoh indexOfSelectedItem];
    if (di >= 0 && (size_t)di < COREVETO_DOH_PROVIDER_COUNT) {
        snprintf(_policy.doh_provider_id, sizeof(_policy.doh_provider_id), "%s", COREVETO_DOH_PROVIDERS[di].id);
    }
    int yt = (int)[_popYt indexOfSelectedItem];
    if (yt != _policy.youtube_restricted_mode) {
        char vb[8]; snprintf(vb, sizeof(vb), "%d", yt);
        if (yt > _policy.youtube_restricted_mode || ov) { cv_policy_apply_change_now(&_policy, "youtube_restricted_mode", vb); applied++; }
        else { int rc = cv_policy_request_change(&_policy, "youtube_restricted_mode", "Lower YouTube Restricted Mode", vb, CV_SEV_STANDARD, 0, now); if (rc==1) applied++; else if (rc==2) queued++; }
    }
    int stdMin = STD_COOLDOWNS[[_popStdCd indexOfSelectedItem]];
    if (stdMin != _policy.standard_cooldown_minutes) {
        char vb[16]; snprintf(vb, sizeof(vb), "%d", stdMin);
        if (stdMin > _policy.standard_cooldown_minutes || ov) { cv_policy_apply_change_now(&_policy, "standard_cooldown_minutes", vb); applied++; }
        else { int rc = cv_policy_request_change(&_policy, "standard_cooldown_minutes", "Lower Standard Cooldown", vb, CV_SEV_STANDARD, 0, now); if (rc==1) applied++; else if (rc==2) queued++; }
    }
    int critMin = CRIT_COOLDOWNS[[_popCritCd indexOfSelectedItem]];
    if (critMin != _policy.critical_cooldown_minutes) {
        char vb[16]; snprintf(vb, sizeof(vb), "%d", critMin);
        if (critMin > _policy.critical_cooldown_minutes || ov) { cv_policy_apply_change_now(&_policy, "critical_cooldown_minutes", vb); applied++; }
        else { int rc = cv_policy_request_change(&_policy, "critical_cooldown_minutes", "Lower Critical Cooldown", vb, CV_SEV_CRITICAL, 0, now); if (rc==1) applied++; else if (rc==2) queued++; }
    }

    snprintf(_policy.custom_blocked_domains, sizeof(_policy.custom_blocked_domains), "%s", [[_txtBlockDom string] UTF8String]);
    snprintf(_policy.custom_allowed_domains, sizeof(_policy.custom_allowed_domains), "%s", [[_txtAllowDom string] UTF8String]);
    snprintf(_policy.custom_blocked_keywords, sizeof(_policy.custom_blocked_keywords), "%s", [[_txtKw string] UTF8String]);

    NSString *np = [_txtNewPass stringValue];
    if (np && [np length] > 0) {
        uint8_t salt[16]; size_t olen = 0;
        extern int mbedtls_hardware_poll(void *, unsigned char *, size_t, size_t *);
        mbedtls_hardware_poll(NULL, salt, sizeof(salt), &olen);
        cv_policy_set_passcode(&_policy, [np UTF8String], salt);
        [_txtNewPass setStringValue:@""];
        applied++;
    }

    cv_state_save(&_policy);
    cv_load_all_rules(&_policy, &_bl, &_kw);
    [self syncUiFromPolicy];
    NSString *msg = queued > 0
        ? [NSString stringWithFormat:@"Saved. %d change(s) applied; %d weakening change(s) queued under Cooldown & Locks.", applied, queued]
        : @"Settings saved. The root daemon reloads policy automatically.";
    cv_alert(@"CoreVeto Classic", msg);
}

- (void)onProfileFocus:(id)sender { (void)sender; cv_policy_apply_starter_profile(&_policy, "focus"); [self syncUiFromPolicy]; }
- (void)onProfileMinimalist:(id)sender { (void)sender; cv_policy_apply_starter_profile(&_policy, "minimalist"); [self syncUiFromPolicy]; }
- (void)onProfileFamily:(id)sender { (void)sender; cv_policy_apply_starter_profile(&_policy, "family"); [self syncUiFromPolicy]; }
- (void)onProfileStrict:(id)sender { (void)sender; cv_policy_apply_starter_profile(&_policy, "strict"); [self syncUiFromPolicy]; }

- (void)onAddBlockSet:(id)sender {
    (void)sender;
    int slot = -1;
    for (int i = 0; i < CV_MAX_BLOCK_SETS; i++) {
        if (!_policy.block_sets[i].active) { slot = i; break; }
    }
    if (slot < 0) {
        cv_alert(@"CoreVeto Classic", @"Maximum of 6 Block Sets reached. Remove one first.");
        return;
    }
    cv_block_set_t *bs = &_policy.block_sets[slot];
    memset(bs, 0, sizeof(*bs));
    bs->active = 1;
    bs->enabled = 1;
    const char *nm = [[_txtBsName stringValue] UTF8String];
    snprintf(bs->name, sizeof(bs->name), "%s", (nm && nm[0]) ? nm : "Focus Set");
    snprintf(bs->domains, sizeof(bs->domains), "%s", [[_txtBsDomains stringValue] UTF8String]);
    snprintf(bs->apps, sizeof(bs->apps), "%s", [[_txtBsApps stringValue] UTF8String]);
    bs->schedule_enabled = ([_chkBsSched state] == NSOnState) ? 1 : 0;
    bs->start_minute = parse_hhmm([[_txtBsStart stringValue] UTF8String], 9 * 60);
    bs->end_minute = parse_hhmm([[_txtBsEnd stringValue] UTF8String], 17 * 60);
    bs->enforce_frozen_screen = ([_chkBsFrozen state] == NSOnState) ? 1 : 0;
    NSInteger bm = [_popBsBudget indexOfSelectedItem];
    bs->budget_mode = (bm == 1) ? CV_BUDGET_DAILY : ((bm == 2) ? CV_BUDGET_ROLLING : CV_BUDGET_ALWAYS);
    bs->allowed_minutes = atoi([[_txtBsAllowMin stringValue] UTF8String]);
    if (bs->allowed_minutes <= 0 && bs->budget_mode != CV_BUDGET_ALWAYS) bs->allowed_minutes = 10;
    bs->window_minutes = atoi([[_txtBsWinMin stringValue] UTF8String]);
    if (bs->window_minutes <= 0) bs->window_minutes = 60;
    cv_state_save(&_policy);
    [self refreshBlockSetsAndInsights];
    [_txtBsName setStringValue:@""];
}

- (void)onRemoveBlockSet:(id)sender {
    (void)sender;
    NSInteger idx = [_popBsList indexOfSelectedItem];
    if (idx < 0 || idx >= _bsCount) return;
    _policy.block_sets[_bsIndices[idx]].active = 0;
    cv_state_save(&_policy);
    [self refreshBlockSetsAndInsights];
}

- (void)onAutoSchedulePeak:(id)sender {
    (void)sender;
    cv_habit_summary_t hs;
    cv_policy_compute_habit_insights(&_policy, &hs);
    if (hs.total_blocks == 0) {
        cv_alert(@"CoreVeto Classic", @"No blocked events recorded yet. Peak auto-schedule activates once events are logged.");
        return;
    }
    int slot = -1;
    for (int i = 0; i < CV_MAX_BLOCK_SETS; i++) {
        if (!_policy.block_sets[i].active) { slot = i; break; }
    }
    if (slot < 0) slot = CV_MAX_BLOCK_SETS - 1;
    cv_block_set_t *bs = &_policy.block_sets[slot];
    memset(bs, 0, sizeof(*bs));
    bs->active = 1;
    bs->enabled = 1;
    snprintf(bs->name, sizeof(bs->name), "Peak Window Lock");
    bs->schedule_enabled = 1;
    bs->start_minute = ((hs.peak_start_hour * 60) + 1440 - 30) % 1440;
    bs->end_minute = (hs.peak_end_hour * 60) % 1440;
    bs->enforce_frozen_screen = 1;
    bs->budget_mode = CV_BUDGET_ALWAYS;
    cv_state_save(&_policy);
    [self refreshBlockSetsAndInsights];
    cv_alert(@"CoreVeto Classic", [NSString stringWithFormat:@"Scheduled Frozen Screen Lock %02d:%02d - %02d:%02d.",
                                   bs->start_minute / 60, bs->start_minute % 60,
                                   bs->end_minute / 60, bs->end_minute % 60]);
}

- (void)onFreezeQuick30:(id)sender {
    (void)sender;
    cv_policy_start_freeze(&_policy, (uint64_t)time(NULL), 30, "Deep Work Freeze (30m)");
    cv_state_save(&_policy);
    [self updateFrozenOverlay];
}

- (void)onFreezeCustom:(id)sender {
    (void)sender;
    NSInteger idx = [_popFreezeDur indexOfSelectedItem];
    int mins = (idx >= 0 && idx < 4) ? FREEZE_MINS[idx] : 30;
    cv_policy_start_freeze(&_policy, (uint64_t)time(NULL), mins, "Manual Deep-Work Lock");
    cv_state_save(&_policy);
    [self updateFrozenOverlay];
}

- (void)onUnlockFrozen:(id)sender {
    (void)sender;
    const char *pw = _freezePass ? [[_freezePass stringValue] UTF8String] : "";
    if (cv_policy_unlock_frozen(&_policy, pw)) {
        cv_state_save(&_policy);
        if (_freezePass) [_freezePass setStringValue:@""];
        [self releaseFrozenOverlay];
    } else {
        [_freezeLabel setStringValue:@"Incorrect Override Passcode. Lock remains active."];
    }
}

- (void)releaseFrozenOverlay {
    if (!_freezeActive) return;
    _freezeActive = NO;
    [NSApp setPresentationOptions:NSApplicationPresentationDefault];
    for (NSWindow *w in _freezeWindows) {
        [w orderOut:nil];
        [w close];
    }
    [_freezeWindows removeAllObjects];
    _freezeLabel = nil;
    _freezePass = nil;
}

- (void)updateFrozenOverlay {
    time_t now_t = time(NULL);
    struct tm ltm;
    localtime_r(&now_t, &ltm);
    int cur_min = ltm.tm_hour * 60 + ltm.tm_min;
    uint64_t rem = 0;
    char reason[128] = {0};
    int frozen = cv_policy_is_frozen_now(&_policy, (uint64_t)now_t, cur_min, &rem, reason, sizeof(reason));
    if (!frozen) {
        if (_freezeActive) [self releaseFrozenOverlay];
        return;
    }

    char status[256];
    unsigned long rm = (unsigned long)(rem / 60ULL);
    unsigned long rs = (unsigned long)(rem % 60ULL);
    snprintf(status, sizeof(status), "%s\nTime remaining: %02lu:%02lu", reason[0] ? reason : "CoreVeto Frozen Screen Lock", rm, rs);

    if (!_freezeActive) {
        _freezeActive = YES;
        if (!_freezeWindows) _freezeWindows = [[NSMutableArray alloc] init];
        [NSApp setPresentationOptions:(NSApplicationPresentationHideDock |
                                       NSApplicationPresentationHideMenuBar |
                                       NSApplicationPresentationDisableProcessSwitching |
                                       NSApplicationPresentationDisableForceQuit |
                                       NSApplicationPresentationDisableHideApplication)];
        NSArray *screens = [NSScreen screens];
        for (NSUInteger i = 0; i < [screens count]; i++) {
            NSScreen *scr = [screens objectAtIndex:i];
            NSRect fr = [scr frame];
            NSWindow *ov = [[[NSWindow alloc] initWithContentRect:fr
                                                        styleMask:NSBorderlessWindowMask
                                                          backing:NSBackingStoreBuffered
                                                            defer:NO] autorelease];
            [ov setLevel:NSScreenSaverWindowLevel];
            [ov setBackgroundColor:[NSColor colorWithCalibratedRed:0.06 green:0.08 blue:0.12 alpha:0.98]];
            [ov setOpaque:YES];
            [ov setCollectionBehavior:NSWindowCollectionBehaviorCanJoinAllSpaces | NSWindowCollectionBehaviorFullScreenAuxiliary];
            if (i == 0) {
                NSView *cv = [ov contentView];
                NSTextField *hdr = make_label(@"CoreVeto — Frozen Screen Lock", NSMakeRect(fr.size.width/2 - 220, fr.size.height/2 + 64, 440, 36));
                [hdr setFont:[NSFont boldSystemFontOfSize:24]];
                [hdr setTextColor:[NSColor whiteColor]];
                [hdr setAlignment:NSCenterTextAlignment];
                [cv addSubview:hdr];

                _freezeLabel = make_label(cv_ns(status), NSMakeRect(fr.size.width/2 - 260, fr.size.height/2 + 4, 520, 52));
                [_freezeLabel setFont:[NSFont systemFontOfSize:15]];
                [_freezeLabel setTextColor:[NSColor colorWithCalibratedWhite:0.86 alpha:1.0]];
                [_freezeLabel setAlignment:NSCenterTextAlignment];
                [cv addSubview:_freezeLabel];

                _freezePass = [[[NSSecureTextField alloc] initWithFrame:NSMakeRect(fr.size.width/2 - 120, fr.size.height/2 - 40, 150, 26)] autorelease];
                [cv addSubview:_freezePass];
                [cv addSubview:make_btn(@"Unlock", NSMakeRect(fr.size.width/2 + 40, fr.size.height/2 - 42, 84, 30), self, @selector(onUnlockFrozen:))];
            }
            [ov makeKeyAndOrderFront:nil];
            [_freezeWindows addObject:ov];
        }
        [NSApp activateIgnoringOtherApps:YES];
    } else if (_freezeLabel) {
        [_freezeLabel setStringValue:cv_ns(status)];
    }
}

- (void)onInstallDaemon:(id)sender {
    (void)sender;
    NSString *bundle = [[NSBundle mainBundle] bundlePath];
    NSString *helper = [bundle stringByAppendingPathComponent:@"Contents/Helpers/coreveto-classicd"];
    NSString *cmd = [NSString stringWithFormat:@"\"%@\" --install-daemon \"%@\"", helper, bundle];
    if (cv_run_admin_script(cmd)) {
        [self refreshOverview];
        [self refreshDiagnostics];
        cv_alert(@"CoreVeto Classic", @"Root LaunchDaemon installed and started.");
    }
}

- (void)onCheckUpdate:(id)sender {
    (void)sender;
    char buf[512];
    cv_check_latest_release(buf, sizeof(buf));
    cv_alert(@"CoreVeto Classic — Update Check", cv_ns(buf));
}

- (void)onDownloadUpdate:(id)sender {
    (void)sender;
    char buf[512], staged[320];
    int ok = cv_download_verified_update(buf, sizeof(buf), staged, sizeof(staged));
    cv_alert(@"CoreVeto Classic — Verified Update", cv_ns(buf));
    if (ok && staged[0]) {
        [[NSWorkspace sharedWorkspace] openFile:cv_ns(staged)];
    }
}

- (void)onSyncLists:(id)sender {
    (void)sender;
    char buf[512];
    cv_sync_remote_lists(buf, sizeof(buf));
    cv_load_all_rules(&_policy, &_bl, &_kw);
    cv_alert(@"CoreVeto Classic — Blocklist Sync", cv_ns(buf));
}

- (void)onInstallRootCAs:(id)sender {
    (void)sender;
    NSString *helper = [[[NSBundle mainBundle] bundlePath] stringByAppendingPathComponent:@"Contents/Helpers/coreveto-classicd"];
    NSString *cmd = [NSString stringWithFormat:@"\"%@\" --install-root-cas", helper];
    if (cv_run_admin_script(cmd)) {
        [self refreshDiagnostics];
        cv_alert(@"CoreVeto Classic", @"Modern Root CAs installed into System.keychain.");
    }
}

- (void)onRefreshDiag:(id)sender { (void)sender; [self refreshDiagnostics]; }

- (void)onConfirmPending:(id)sender {
    (void)sender;
    NSInteger idx = [_popPending indexOfSelectedItem];
    if (idx >= 0 && idx < _pendingCount) {
        if (cv_policy_confirm_change(&_policy, _pendingIds[idx], cv_monotonic_ms())) {
            cv_state_save(&_policy);
            [self syncUiFromPolicy];
            if (_policy.uninstall_authorized) {
                cv_alert(@"CoreVeto Classic", @"Uninstall is now authorized. Click Request Uninstall again to remove CoreVeto Classic.");
            }
        } else {
            cv_alert(@"CoreVeto Classic", @"That change is still waiting for its cooldown delay.");
        }
    }
}

- (void)onCancelPending:(id)sender {
    (void)sender;
    NSInteger idx = [_popPending indexOfSelectedItem];
    if (idx >= 0 && idx < _pendingCount) {
        cv_policy_cancel_change(&_policy, _pendingIds[idx]);
        cv_state_save(&_policy);
        [self refreshPending];
    }
}

- (void)onUninstall:(id)sender {
    (void)sender;
    int ov = [self checkOverride];
    if (!_policy.service_dacl_locked || _policy.uninstall_authorized || ov || _policy.critical_cooldown_minutes <= 0) {
        _policy.uninstall_authorized = 1;
        cv_state_save(&_policy);
        NSString *helper = [[[NSBundle mainBundle] bundlePath] stringByAppendingPathComponent:@"Contents/Helpers/coreveto-classicd"];
        NSString *cmd = [NSString stringWithFormat:@"\"%@\" --uninstall-daemon", helper];
        if (cv_run_admin_script(cmd)) {
            cv_alert(@"CoreVeto Classic", @"Root daemon, pf rules, hosts entries, and browser policies removed.");
            [self refreshOverview];
        }
    } else {
        cv_policy_request_change(&_policy, "uninstall_authorized", "Authorize CoreVeto Uninstall", "1", CV_SEV_CRITICAL, 0, cv_monotonic_ms());
        cv_state_save(&_policy);
        [self refreshPending];
        cv_alert(@"CoreVeto Classic", @"Uninstall queued under Critical cooldown. Confirm when ready (or enter your Override Passcode).");
    }
}

- (void)onFastTimer:(NSTimer *)t {
    (void)t;
    _tickCount++;
    [self updateFrozenOverlay];
    if ((_tickCount % 2) == 0 && _policy.keyword_guard_enabled) {
        if (cv_window_guard_macos_check(&_policy, &_kw) > 0) {
            cv_state_save(&_policy);
            [self refreshBlockSetsAndInsights];
        }
    }
}

- (void)onTimer:(NSTimer *)t {
    (void)t;
    [self refreshPending];
    [self refreshBlockSetsAndInsights];
    [self refreshOverview];
}

- (void)showMainWindow:(id)sender { (void)sender; [_window makeKeyAndOrderFront:nil]; [NSApp activateIgnoringOtherApps:YES]; }

- (void)applicationDidFinishLaunching:(NSNotification *)note {
    (void)note;
    cv_macos_init();
    cv_tls_global_init();
    cv_blocklist_init(&_bl);
    cv_kw_init(&_kw);
    cv_state_load(&_policy);
    cv_load_all_rules(&_policy, &_bl, &_kw);

    _window = [[NSWindow alloc] initWithContentRect:NSMakeRect(180, 160, 740, 520)
                                          styleMask:(NSTitledWindowMask | NSClosableWindowMask | NSMiniaturizableWindowMask)
                                            backing:NSBackingStoreBuffered defer:NO];
    [_window setTitle:@"CoreVeto Classic for macOS (OS X 10.9 – macOS 13)"];
    [_window setReleasedWhenClosed:NO];

    NSView *cv = [_window contentView];
    _tabs = [[[NSTabView alloc] initWithFrame:NSMakeRect(14, 52, 712, 454)] autorelease];
    [cv addSubview:_tabs];

    /* Tab 0: Overview */
    NSTabViewItem *t0 = [[[NSTabViewItem alloc] initWithIdentifier:@"0"] autorelease];
    [t0 setLabel:@"Overview"];
    NSView *v0 = [t0 view];
    [v0 addSubview:make_textview(NSMakeRect(16, 114, 672, 290), NO, &_overviewText)];
    [v0 addSubview:make_btn(@"Focus", NSMakeRect(16, 66, 108, 30), self, @selector(onProfileFocus:))];
    [v0 addSubview:make_btn(@"Minimalist", NSMakeRect(130, 66, 112, 30), self, @selector(onProfileMinimalist:))];
    [v0 addSubview:make_btn(@"Family", NSMakeRect(248, 66, 108, 30), self, @selector(onProfileFamily:))];
    [v0 addSubview:make_btn(@"Strict", NSMakeRect(362, 66, 108, 30), self, @selector(onProfileStrict:))];
    [v0 addSubview:make_btn(@"Freeze 30m", NSMakeRect(486, 66, 104, 30), self, @selector(onFreezeQuick30:))];
    [v0 addSubview:make_btn(@"Check Updates", NSMakeRect(16, 20, 146, 30), self, @selector(onCheckUpdate:))];
    [v0 addSubview:make_btn(@"Download Verified Update", NSMakeRect(170, 20, 210, 30), self, @selector(onDownloadUpdate:))];
    [v0 addSubview:make_btn(@"Install / Repair Root Daemon", NSMakeRect(390, 20, 250, 30), self, @selector(onInstallDaemon:))];
    [_tabs addTabViewItem:t0];

    /* Tab 1: DNS & pf */
    NSTabViewItem *t1 = [[[NSTabViewItem alloc] initWithIdentifier:@"1"] autorelease];
    [t1 setLabel:@"DNS & pf"];
    NSView *v1 = [t1 view];
    _chkDns = make_check(@"Enable Local Encrypted DNS Proxy (127.0.0.1:53 -> DoH)", NSMakeRect(18, 368, 560, 24)); [v1 addSubview:_chkDns];
    [v1 addSubview:make_label(@"Encrypted DNS Provider:", NSMakeRect(18, 330, 175, 20))];
    _popDoh = [[[NSPopUpButton alloc] initWithFrame:NSMakeRect(200, 326, 340, 26) pullsDown:NO] autorelease];
    for (size_t i = 0; i < COREVETO_DOH_PROVIDER_COUNT; i++) [_popDoh addItemWithTitle:cv_ns(COREVETO_DOH_PROVIDERS[i].display_name)];
    [v1 addSubview:_popDoh];
    _chkFw = make_check(@"Lock Outbound Port 53/853, QUIC & DoH IPs via native pf", NSMakeRect(18, 286, 560, 24)); [v1 addSubview:_chkFw];
    _chkSs = make_check(@"Force SafeSearch (Google, Bing, DuckDuckGo, Brave)", NSMakeRect(18, 252, 560, 24)); [v1 addSubview:_chkSs];
    [v1 addSubview:make_label(@"YouTube Restricted Mode:", NSMakeRect(18, 214, 175, 20))];
    _popYt = [[[NSPopUpButton alloc] initWithFrame:NSMakeRect(200, 210, 180, 26) pullsDown:NO] autorelease];
    [_popYt addItemsWithTitles:@[@"Off", @"Moderate", @"Strict"]];
    [v1 addSubview:_popYt];
    [v1 addSubview:make_btn(@"Sync 14 Blocker Lab Lists Now", NSMakeRect(18, 152, 260, 32), self, @selector(onSyncLists:))];
    [_tabs addTabViewItem:t1];

    /* Tab 2: Browsers & Web */
    NSTabViewItem *t2 = [[[NSTabViewItem alloc] initWithIdentifier:@"2"] autorelease];
    [t2 setLabel:@"Browsers & Web"];
    NSView *v2 = [t2 view];
    _chkBr = make_check(@"Harden Chrome, Edge, Brave, Chromium, Firefox & Waterfox", NSMakeRect(18, 378, 560, 22)); [v2 addSubview:_chkBr];
    _chkExt = make_check(@"Force-Install Official CoreVeto Companion Extension", NSMakeRect(18, 352, 340, 22)); [v2 addSubview:_chkExt];
    _chkWatchdog = make_check(@"Extension Tamper Watchdog", NSMakeRect(380, 352, 260, 22)); [v2 addSubview:_chkWatchdog];
    [v2 addSubview:make_label(@"1-Click Distraction Removal Presets (via CoreVeto Extension):", NSMakeRect(18, 324, 480, 18))];
    for (int i = 0; i < CV_PRESET_COUNT; i++) {
        int col = i % 3;
        int row = i / 3;
        _chkPreset[i] = make_check(cv_ns(PRESET_LABELS[i]), NSMakeRect(18 + col * 218, 298 - row * 22, 210, 20));
        [v2 addSubview:_chkPreset[i]];
    }
    [v2 addSubview:make_label(@"Block Page Style:", NSMakeRect(18, 222, 120, 20))];
    _popPageStyle = [[[NSPopUpButton alloc] initWithFrame:NSMakeRect(138, 218, 140, 24) pullsDown:NO] autorelease];
    [_popPageStyle addItemsWithTitles:@[@"Standard", @"Simple", @"Blank"]];
    [v2 addSubview:_popPageStyle];
    [v2 addSubview:make_label(@"Media/CSS Rules:", NSMakeRect(294, 222, 118, 20))];
    _txtMediaRules = make_input(NSMakeRect(412, 220, 272, 22), @"host|blockMedia|sel1,sel2|0");
    [v2 addSubview:_txtMediaRules];
    [v2 addSubview:make_label(@"Custom Blocked Domains (comma-separated):", NSMakeRect(18, 188, 360, 18))];
    [v2 addSubview:make_textview(NSMakeRect(18, 108, 666, 76), YES, &_txtBlockDom)];
    [v2 addSubview:make_label(@"Custom Allowed Domains (comma-separated):", NSMakeRect(18, 84, 360, 18))];
    [v2 addSubview:make_textview(NSMakeRect(18, 12, 666, 68), YES, &_txtAllowDom)];
    [_tabs addTabViewItem:t2];

    /* Tab 3: Apps & Keywords */
    NSTabViewItem *t3 = [[[NSTabViewItem alloc] initWithIdentifier:@"3"] autorelease];
    [t3 setLabel:@"Apps & Keywords"];
    NSView *v3 = [t3 view];
    _chkVpn = make_check(@"Block VPN & DNS-Proxy Bypass Apps", NSMakeRect(18, 368, 460, 24)); [v3 addSubview:_chkVpn];
    _chkUnman = make_check(@"Block Unmanaged Browsers (Opera, Vivaldi, Tor, LibreWolf, etc.)", NSMakeRect(18, 336, 560, 24)); [v3 addSubview:_chkUnman];
    _chkKw = make_check(@"Enable Safari/Browser Window & URL Keyword Guard", NSMakeRect(18, 304, 520, 24)); [v3 addSubview:_chkKw];
    [v3 addSubview:make_label(@"Custom Blocked Keywords (comma-separated):", NSMakeRect(18, 268, 360, 18))];
    [v3 addSubview:make_textview(NSMakeRect(18, 40, 666, 220), YES, &_txtKw)];
    [_tabs addTabViewItem:t3];

    /* Tab 4: Budgets & Insights */
    NSTabViewItem *t4b = [[[NSTabViewItem alloc] initWithIdentifier:@"6"] autorelease];
    [t4b setLabel:@"Budgets & Insights"];
    NSView *v4b = [t4b view];
    [v4b addSubview:make_label(@"Name:", NSMakeRect(16, 376, 48, 20))];
    _txtBsName = make_input(NSMakeRect(66, 374, 150, 22), @"Work Focus"); [v4b addSubview:_txtBsName];
    [v4b addSubview:make_label(@"Domains:", NSMakeRect(226, 376, 62, 20))];
    _txtBsDomains = make_input(NSMakeRect(290, 374, 180, 22), @"reddit.com,x.com"); [v4b addSubview:_txtBsDomains];
    [v4b addSubview:make_label(@"Apps:", NSMakeRect(480, 376, 44, 20))];
    _txtBsApps = make_input(NSMakeRect(524, 374, 160, 22), @"discord"); [v4b addSubview:_txtBsApps];

    _chkBsSched = make_check(@"Schedule", NSMakeRect(16, 344, 88, 22)); [_chkBsSched setState:NSOnState]; [v4b addSubview:_chkBsSched];
    _txtBsStart = make_input(NSMakeRect(104, 344, 58, 22), @"09:00"); [_txtBsStart setStringValue:@"09:00"]; [v4b addSubview:_txtBsStart];
    [v4b addSubview:make_label(@"-", NSMakeRect(166, 346, 14, 18))];
    _txtBsEnd = make_input(NSMakeRect(178, 344, 58, 22), @"17:00"); [_txtBsEnd setStringValue:@"17:00"]; [v4b addSubview:_txtBsEnd];
    _chkBsFrozen = make_check(@"Frozen Screen", NSMakeRect(246, 344, 118, 22)); [v4b addSubview:_chkBsFrozen];
    _popBsBudget = [[[NSPopUpButton alloc] initWithFrame:NSMakeRect(368, 342, 112, 24) pullsDown:NO] autorelease];
    [_popBsBudget addItemsWithTitles:@[@"Always Block", @"Daily Limit", @"Rolling Limit"]];
    [_popBsBudget selectItemAtIndex:2];
    [v4b addSubview:_popBsBudget];
    _txtBsAllowMin = make_input(NSMakeRect(488, 344, 42, 22), @"10"); [_txtBsAllowMin setStringValue:@"10"]; [v4b addSubview:_txtBsAllowMin];
    [v4b addSubview:make_label(@"m/", NSMakeRect(533, 346, 18, 18))];
    _txtBsWinMin = make_input(NSMakeRect(552, 344, 44, 22), @"60"); [_txtBsWinMin setStringValue:@"60"]; [v4b addSubview:_txtBsWinMin];
    [v4b addSubview:make_btn(@"Add", NSMakeRect(604, 340, 80, 28), self, @selector(onAddBlockSet:))];

    _popBsList = [[[NSPopUpButton alloc] initWithFrame:NSMakeRect(16, 306, 560, 26) pullsDown:NO] autorelease];
    [v4b addSubview:_popBsList];
    [v4b addSubview:make_btn(@"Remove", NSMakeRect(588, 304, 96, 28), self, @selector(onRemoveBlockSet:))];

    [v4b addSubview:make_label(@"Manual Frozen Screen:", NSMakeRect(16, 272, 150, 20))];
    _popFreezeDur = [[[NSPopUpButton alloc] initWithFrame:NSMakeRect(168, 268, 110, 26) pullsDown:NO] autorelease];
    [_popFreezeDur addItemsWithTitles:@[@"15 min", @"30 min", @"60 min", @"120 min"]];
    [_popFreezeDur selectItemAtIndex:1];
    [v4b addSubview:_popFreezeDur];
    [v4b addSubview:make_btn(@"Freeze Screen Now", NSMakeRect(288, 266, 160, 28), self, @selector(onFreezeCustom:))];
    [v4b addSubview:make_btn(@"Auto-Schedule Peak Lock", NSMakeRect(464, 266, 220, 28), self, @selector(onAutoSchedulePeak:))];

    [v4b addSubview:make_textview(NSMakeRect(16, 12, 668, 246), NO, &_txtHeatmap)];
    [_tabs addTabViewItem:t4b];

    /* Tab 5: Cooldown & Locks */
    NSTabViewItem *t4 = [[[NSTabViewItem alloc] initWithIdentifier:@"4"] autorelease];
    [t4 setLabel:@"Cooldown & Locks"];
    NSView *v4 = [t4 view];
    _chkDacl = make_check(@"Lock daemon, plist, and /etc/hosts with chflags schg", NSMakeRect(18, 368, 520, 24)); [v4 addSubview:_chkDacl];
    [v4 addSubview:make_label(@"Standard Cooldown:", NSMakeRect(18, 326, 130, 20))];
    _popStdCd = [[[NSPopUpButton alloc] initWithFrame:NSMakeRect(154, 322, 130, 26) pullsDown:NO] autorelease];
    [_popStdCd addItemsWithTitles:@[@"0 min", @"15 min", @"30 min", @"60 min", @"4 hours"]];
    [v4 addSubview:_popStdCd];
    [v4 addSubview:make_label(@"Critical Cooldown:", NSMakeRect(310, 326, 130, 20))];
    _popCritCd = [[[NSPopUpButton alloc] initWithFrame:NSMakeRect(442, 322, 130, 26) pullsDown:NO] autorelease];
    [_popCritCd addItemsWithTitles:@[@"0 min", @"30 min", @"60 min", @"4 hours", @"24 hours"]];
    [v4 addSubview:_popCritCd];
    [v4 addSubview:make_label(@"Set New Passcode:", NSMakeRect(18, 286, 130, 20))];
    _txtNewPass = [[[NSSecureTextField alloc] initWithFrame:NSMakeRect(154, 282, 140, 24)] autorelease]; [v4 addSubview:_txtNewPass];
    [v4 addSubview:make_label(@"Override Passcode:", NSMakeRect(310, 286, 130, 20))];
    _txtOverridePass = [[[NSSecureTextField alloc] initWithFrame:NSMakeRect(442, 282, 140, 24)] autorelease]; [v4 addSubview:_txtOverridePass];
    [v4 addSubview:make_label(@"Pending Cooldown Queue:", NSMakeRect(18, 242, 220, 20))];
    _popPending = [[[NSPopUpButton alloc] initWithFrame:NSMakeRect(18, 210, 666, 26) pullsDown:NO] autorelease]; [v4 addSubview:_popPending];
    [v4 addSubview:make_btn(@"Confirm Ready", NSMakeRect(18, 160, 140, 30), self, @selector(onConfirmPending:))];
    [v4 addSubview:make_btn(@"Cancel Selected", NSMakeRect(170, 160, 140, 30), self, @selector(onCancelPending:))];
    [v4 addSubview:make_btn(@"Request Uninstall", NSMakeRect(504, 160, 180, 30), self, @selector(onUninstall:))];
    [_tabs addTabViewItem:t4];

    /* Tab 6: Legacy Readiness */
    NSTabViewItem *t5 = [[[NSTabViewItem alloc] initWithIdentifier:@"5"] autorelease];
    [t5 setLabel:@"Legacy Readiness"];
    NSView *v5 = [t5 view];
    [v5 addSubview:make_textview(NSMakeRect(16, 72, 668, 330), NO, &_txtDiag)];
    [v5 addSubview:make_btn(@"Install Modern Root CAs into System Keychain", NSMakeRect(16, 26, 340, 30), self, @selector(onInstallRootCAs:))];
    [v5 addSubview:make_btn(@"Refresh Diagnostics", NSMakeRect(370, 26, 180, 30), self, @selector(onRefreshDiag:))];
    [_tabs addTabViewItem:t5];

    [cv addSubview:make_btn(@"Save & Apply", NSMakeRect(578, 14, 148, 32), self, @selector(onSaveApply:))];

    /* Menu bar status item */
    _statusItem = [[[NSStatusBar systemStatusBar] statusItemWithLength:NSVariableStatusItemLength] retain];
    [_statusItem setTitle:@"CV"];
    NSMenu *menu = [[[NSMenu alloc] init] autorelease];
    NSMenuItem *openItem = [[[NSMenuItem alloc] initWithTitle:@"Open CoreVeto Classic" action:@selector(showMainWindow:) keyEquivalent:@""] autorelease];
    [openItem setTarget:self];
    [menu addItem:openItem];
    [menu addItemWithTitle:@"Quit Window" action:@selector(terminate:) keyEquivalent:@"q"];
    [_statusItem setMenu:menu];

    [self syncUiFromPolicy];
    [self showMainWindow:nil];
    _timer = [NSTimer scheduledTimerWithTimeInterval:15.0 target:self selector:@selector(onTimer:) userInfo:nil repeats:YES];
    _fastTimer = [NSTimer scheduledTimerWithTimeInterval:2.0 target:self selector:@selector(onFastTimer:) userInfo:nil repeats:YES];
}

- (BOOL)applicationShouldTerminateAfterLastWindowClosed:(NSApplication *)sender {
    (void)sender;
    return NO;
}

@end

int cv_appkit_run(void) {
    NSAutoreleasePool *pool = [[NSAutoreleasePool alloc] init];
    NSApplication *app = [NSApplication sharedApplication];
    [app setActivationPolicy:NSApplicationActivationPolicyRegular];
    CVClassicAppDelegate *del = [[CVClassicAppDelegate alloc] init];
    [app setDelegate:del];
    [app run];
    [del release];
    [pool drain];
    return 0;
}
