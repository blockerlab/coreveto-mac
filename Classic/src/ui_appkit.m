/* Copyright (c) 2026 Blocker Lab and CoreVeto Contributors.
 * SPDX-License-Identifier: Apache-2.0
 *
 * Native Objective-C (MRC, -fno-objc-arc) AppKit Control Panel + Menu Bar item
 * compatible with OS X 10.9 Mavericks through macOS 13 Ventura (x86_64) & 11–26 (arm64).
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

static const int STD_COOLDOWNS[] = { 0, 15, 30, 60, 240 };
static const int CRIT_COOLDOWNS[] = { 0, 30, 60, 240, 1440 };

@interface CVClassicAppDelegate : NSObject <NSApplicationDelegate> {
    NSWindow *_window;
    NSStatusItem *_statusItem;
    NSTabView *_tabs;
    NSTextView *_overviewText;
    NSButton *_chkDns, *_chkFw, *_chkSs, *_chkBr, *_chkExt, *_chkVpn, *_chkUnman, *_chkKw, *_chkDacl;
    NSPopUpButton *_popDoh, *_popYt, *_popStdCd, *_popCritCd;
    NSTextView *_txtBlockDom, *_txtAllowDom, *_txtKw, *_txtDiag;
    NSSecureTextField *_txtNewPass, *_txtOverridePass;
    NSPopUpButton *_popPending;
    NSTimer *_timer;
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

@implementation CVClassicAppDelegate

- (int)comboIdxFor:(const int *)arr count:(int)n val:(int)v {
    for (int i = 0; i < n; i++) if (arr[i] == v) return i;
    return 0;
}

- (void)refreshOverview {
    const cv_macos_caps_t *caps = cv_get_os_caps();
    char buf[1024];
    snprintf(buf, sizeof(buf),
        "CoreVeto Classic for macOS v%s (Zero-Swift Edition)\n"
        "Detected OS: %s\n"
        "Monotonic Clock: %s\n"
        "Root LaunchDaemon (%s): %s\n"
        "Firewall: Native pf | Local DNS: %s | Browser Hardening: %s\n"
        "CoreVeto Extension Force-Install: %s\n"
        "Standard Cooldown: %d min | Critical Cooldown: %d min\n\n"
        "Weakening changes respect your cooldown delays (or Override Passcode).\n"
        "Open Legacy Readiness to install modern Root CAs into System.keychain offline.",
        COREVETO_CLASSIC_VERSION, caps->label,
        caps->has_continuous_time ? "mach_continuous_time (10.12+)" : "mach_absolute_time (10.9-10.11)",
        COREVETO_DAEMON_LABEL,
        cv_daemon_is_running() ? "Running" : "Not Installed / Stopped",
        _policy.dns_enabled ? "Enabled" : "Off",
        _policy.browser_hardening_enabled ? "Enabled" : "Off",
        _policy.force_coreveto_extension ? "Enabled" : "Off",
        _policy.standard_cooldown_minutes, _policy.critical_cooldown_minutes);
    [_overviewText setString:cv_ns(buf)];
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
    [_chkVpn setState:_policy.block_vpns_enabled ? NSOnState : NSOffState];
    [_chkUnman setState:_policy.block_unmanaged_browsers ? NSOnState : NSOffState];
    [_chkKw setState:_policy.keyword_guard_enabled ? NSOnState : NSOffState];
    [_chkDacl setState:_policy.service_dacl_locked ? NSOnState : NSOffState];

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
    [self submitToggle:"block_vpns_enabled" desc:"Disable VPN Blocking" cur:_policy.block_vpns_enabled want:([_chkVpn state]==NSOnState) sev:CV_SEV_STANDARD override:ov now:now applied:&applied queued:&queued];
    [self submitToggle:"block_unmanaged_browsers" desc:"Disable Unmanaged Browser Block" cur:_policy.block_unmanaged_browsers want:([_chkUnman state]==NSOnState) sev:CV_SEV_STANDARD override:ov now:now applied:&applied queued:&queued];
    [self submitToggle:"keyword_guard_enabled" desc:"Disable Keyword Guard" cur:_policy.keyword_guard_enabled want:([_chkKw state]==NSOnState) sev:CV_SEV_STANDARD override:ov now:now applied:&applied queued:&queued];
    [self submitToggle:"service_dacl_locked" desc:"Disable Anti-Tamper Lock" cur:_policy.service_dacl_locked want:([_chkDacl state]==NSOnState) sev:CV_SEV_CRITICAL override:ov now:now applied:&applied queued:&queued];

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
- (void)onProfileFamily:(id)sender { (void)sender; cv_policy_apply_starter_profile(&_policy, "family"); [self syncUiFromPolicy]; }
- (void)onProfileStrict:(id)sender { (void)sender; cv_policy_apply_starter_profile(&_policy, "strict"); [self syncUiFromPolicy]; }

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

- (void)onTimer:(NSTimer *)t { (void)t; [self refreshPending]; }
- (void)showMainWindow:(id)sender { (void)sender; [_window makeKeyAndOrderFront:nil]; [NSApp activateIgnoringOtherApps:YES]; }

- (void)applicationDidFinishLaunching:(NSNotification *)note {
    (void)note;
    cv_macos_init();
    cv_tls_global_init();
    cv_blocklist_init(&_bl);
    cv_kw_init(&_kw);
    cv_state_load(&_policy);
    cv_load_all_rules(&_policy, &_bl, &_kw);

    _window = [[NSWindow alloc] initWithContentRect:NSMakeRect(200, 200, 660, 460)
                                          styleMask:(NSTitledWindowMask | NSClosableWindowMask | NSMiniaturizableWindowMask)
                                            backing:NSBackingStoreBuffered defer:NO];
    [_window setTitle:@"CoreVeto Classic for macOS (OS X 10.9 – macOS 13)"];
    [_window setReleasedWhenClosed:NO];

    NSView *cv = [_window contentView];
    _tabs = [[[NSTabView alloc] initWithFrame:NSMakeRect(14, 52, 632, 394)] autorelease];
    [cv addSubview:_tabs];

    /* Tab 0: Overview */
    NSTabViewItem *t0 = [[[NSTabViewItem alloc] initWithIdentifier:@"0"] autorelease];
    [t0 setLabel:@"Overview"];
    NSView *v0 = [t0 view];
    [v0 addSubview:make_textview(NSMakeRect(16, 108, 592, 236), NO, &_overviewText)];
    [v0 addSubview:make_btn(@"Focus Profile", NSMakeRect(16, 62, 138, 30), self, @selector(onProfileFocus:))];
    [v0 addSubview:make_btn(@"Family Profile", NSMakeRect(166, 62, 138, 30), self, @selector(onProfileFamily:))];
    [v0 addSubview:make_btn(@"Strict Profile", NSMakeRect(316, 62, 138, 30), self, @selector(onProfileStrict:))];
    [v0 addSubview:make_btn(@"Check Updates", NSMakeRect(466, 62, 142, 30), self, @selector(onCheckUpdate:))];
    [v0 addSubview:make_btn(@"Install / Repair Root Daemon", NSMakeRect(16, 20, 260, 30), self, @selector(onInstallDaemon:))];
    [_tabs addTabViewItem:t0];

    /* Tab 1: DNS & Firewall */
    NSTabViewItem *t1 = [[[NSTabViewItem alloc] initWithIdentifier:@"1"] autorelease];
    [t1 setLabel:@"DNS & pf"];
    NSView *v1 = [t1 view];
    _chkDns = make_check(@"Enable Local Encrypted DNS Proxy (127.0.0.1:53 -> DoH)", NSMakeRect(18, 312, 520, 24)); [v1 addSubview:_chkDns];
    [v1 addSubview:make_label(@"Encrypted DNS Provider:", NSMakeRect(18, 276, 165, 20))];
    _popDoh = [[[NSPopUpButton alloc] initWithFrame:NSMakeRect(190, 272, 310, 26) pullsDown:NO] autorelease];
    for (size_t i = 0; i < COREVETO_DOH_PROVIDER_COUNT; i++) [_popDoh addItemWithTitle:cv_ns(COREVETO_DOH_PROVIDERS[i].display_name)];
    [v1 addSubview:_popDoh];
    _chkFw = make_check(@"Lock Outbound Port 53/853, QUIC & DoH IPs via native pf", NSMakeRect(18, 232, 520, 24)); [v1 addSubview:_chkFw];
    _chkSs = make_check(@"Force SafeSearch (Google, Bing, DuckDuckGo, Brave)", NSMakeRect(18, 198, 520, 24)); [v1 addSubview:_chkSs];
    [v1 addSubview:make_label(@"YouTube Restricted Mode:", NSMakeRect(18, 162, 170, 20))];
    _popYt = [[[NSPopUpButton alloc] initWithFrame:NSMakeRect(190, 158, 180, 26) pullsDown:NO] autorelease];
    [_popYt addItemsWithTitles:@[@"Off", @"Moderate", @"Strict"]];
    [v1 addSubview:_popYt];
    [v1 addSubview:make_btn(@"Sync 14 Blocker Lab Lists Now", NSMakeRect(18, 108, 250, 32), self, @selector(onSyncLists:))];
    [_tabs addTabViewItem:t1];

    /* Tab 2: Browsers & Web */
    NSTabViewItem *t2 = [[[NSTabViewItem alloc] initWithIdentifier:@"2"] autorelease];
    [t2 setLabel:@"Browsers & Web"];
    NSView *v2 = [t2 view];
    _chkBr = make_check(@"Harden Chrome, Edge, Brave, Chromium Legacy, Firefox & Waterfox", NSMakeRect(18, 312, 580, 24)); [v2 addSubview:_chkBr];
    _chkExt = make_check(@"Force-Install Official CoreVeto Browser Extension", NSMakeRect(18, 282, 520, 24)); [v2 addSubview:_chkExt];
    [v2 addSubview:make_label(@"Custom Blocked Domains (comma-separated):", NSMakeRect(18, 248, 360, 18))];
    [v2 addSubview:make_textview(NSMakeRect(18, 148, 588, 94), YES, &_txtBlockDom)];
    [v2 addSubview:make_label(@"Custom Allowed Domains (comma-separated):", NSMakeRect(18, 120, 360, 18))];
    [v2 addSubview:make_textview(NSMakeRect(18, 20, 588, 94), YES, &_txtAllowDom)];
    [_tabs addTabViewItem:t2];

    /* Tab 3: Apps & Keywords */
    NSTabViewItem *t3 = [[[NSTabViewItem alloc] initWithIdentifier:@"3"] autorelease];
    [t3 setLabel:@"Apps & Keywords"];
    NSView *v3 = [t3 view];
    _chkVpn = make_check(@"Block VPN & DNS-Proxy Bypass Apps", NSMakeRect(18, 312, 460, 24)); [v3 addSubview:_chkVpn];
    _chkUnman = make_check(@"Block Unmanaged Browsers (Opera, Vivaldi, Tor, LibreWolf, etc.)", NSMakeRect(18, 282, 520, 24)); [v3 addSubview:_chkUnman];
    _chkKw = make_check(@"Enable Keyword Filter Matching", NSMakeRect(18, 252, 460, 24)); [v3 addSubview:_chkKw];
    [v3 addSubview:make_label(@"Custom Blocked Keywords (comma-separated):", NSMakeRect(18, 218, 360, 18))];
    [v3 addSubview:make_textview(NSMakeRect(18, 40, 588, 170), YES, &_txtKw)];
    [_tabs addTabViewItem:t3];

    /* Tab 4: Cooldown & Locks */
    NSTabViewItem *t4 = [[[NSTabViewItem alloc] initWithIdentifier:@"4"] autorelease];
    [t4 setLabel:@"Cooldown & Locks"];
    NSView *v4 = [t4 view];
    _chkDacl = make_check(@"Lock daemon, plist, and /etc/hosts with chflags schg", NSMakeRect(18, 312, 520, 24)); [v4 addSubview:_chkDacl];
    [v4 addSubview:make_label(@"Standard Cooldown:", NSMakeRect(18, 272, 130, 20))];
    _popStdCd = [[[NSPopUpButton alloc] initWithFrame:NSMakeRect(154, 268, 130, 26) pullsDown:NO] autorelease];
    [_popStdCd addItemsWithTitles:@[@"0 min", @"15 min", @"30 min", @"60 min", @"4 hours"]];
    [v4 addSubview:_popStdCd];
    [v4 addSubview:make_label(@"Critical Cooldown:", NSMakeRect(310, 272, 130, 20))];
    _popCritCd = [[[NSPopUpButton alloc] initWithFrame:NSMakeRect(442, 268, 130, 26) pullsDown:NO] autorelease];
    [_popCritCd addItemsWithTitles:@[@"0 min", @"30 min", @"60 min", @"4 hours", @"24 hours"]];
    [v4 addSubview:_popCritCd];
    [v4 addSubview:make_label(@"Set New Passcode:", NSMakeRect(18, 232, 130, 20))];
    _txtNewPass = [[[NSSecureTextField alloc] initWithFrame:NSMakeRect(154, 228, 140, 24)] autorelease]; [v4 addSubview:_txtNewPass];
    [v4 addSubview:make_label(@"Override Passcode:", NSMakeRect(310, 232, 130, 20))];
    _txtOverridePass = [[[NSSecureTextField alloc] initWithFrame:NSMakeRect(442, 228, 140, 24)] autorelease]; [v4 addSubview:_txtOverridePass];
    [v4 addSubview:make_label(@"Pending Cooldown Queue:", NSMakeRect(18, 192, 220, 20))];
    _popPending = [[[NSPopUpButton alloc] initWithFrame:NSMakeRect(18, 160, 588, 26) pullsDown:NO] autorelease]; [v4 addSubview:_popPending];
    [v4 addSubview:make_btn(@"Confirm Ready", NSMakeRect(18, 112, 140, 30), self, @selector(onConfirmPending:))];
    [v4 addSubview:make_btn(@"Cancel Selected", NSMakeRect(170, 112, 140, 30), self, @selector(onCancelPending:))];
    [v4 addSubview:make_btn(@"Request Uninstall", NSMakeRect(426, 112, 180, 30), self, @selector(onUninstall:))];
    [_tabs addTabViewItem:t4];

    /* Tab 5: Legacy Readiness */
    NSTabViewItem *t5 = [[[NSTabViewItem alloc] initWithIdentifier:@"5"] autorelease];
    [t5 setLabel:@"Legacy Readiness"];
    NSView *v5 = [t5 view];
    [v5 addSubview:make_textview(NSMakeRect(16, 72, 592, 272), NO, &_txtDiag)];
    [v5 addSubview:make_btn(@"Install Modern Root CAs into System Keychain", NSMakeRect(16, 26, 330, 30), self, @selector(onInstallRootCAs:))];
    [v5 addSubview:make_btn(@"Refresh Diagnostics", NSMakeRect(360, 26, 170, 30), self, @selector(onRefreshDiag:))];
    [_tabs addTabViewItem:t5];

    [cv addSubview:make_btn(@"Save & Apply", NSMakeRect(500, 14, 146, 32), self, @selector(onSaveApply:))];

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
