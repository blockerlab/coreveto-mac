/* Copyright (c) 2026 Blocker Lab and CoreVeto Contributors.
 * SPDX-License-Identifier: Apache-2.0
 */
#include "browser_policy_macos.h"
#include "classic_common.h"
#include "macos_compat.h"
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define MANAGED_PREFS_DIR "/Library/Managed Preferences"

static const char *const CHROMIUM_PLISTS[] = {
    MANAGED_PREFS_DIR "/com.google.Chrome.plist",
    MANAGED_PREFS_DIR "/com.microsoft.Edge.plist",
    MANAGED_PREFS_DIR "/com.brave.Browser.plist",
    MANAGED_PREFS_DIR "/org.chromium.Chromium.plist",
};

static const char *const GECKO_APPS[] = {
    "/Applications/Firefox.app",
    "/Applications/Firefox Dynasty.app",
    "/Applications/Waterfox.app",
};

static void write_chromium_plist(const char *path, int is_edge, const cv_policy_t *p) {
    char xml[16384];
    char companion_xml[8192];
    const char *ext_id = is_edge ? COREVETO_EXT_EDGE_ID : COREVETO_EXT_CHROME_ID;
    const char *ext_entry = is_edge
        ? COREVETO_EXT_EDGE_ID ";" COREVETO_EXT_EDGE_URL
        : COREVETO_EXT_CHROME_ID ";" COREVETO_EXT_CHROME_URL;

    int has_companion = 0;
    if (p->force_coreveto_extension &&
        cv_policy_build_companion_plist_xml(p, companion_xml, sizeof(companion_xml)) > 0) {
        has_companion = 1;
    }

    int len = snprintf(xml, sizeof(xml),
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
        "<plist version=\"1.0\"><dict>\n"
        "  <key>IncognitoModeAvailability</key><integer>1</integer>\n"
        "  <key>InPrivateModeAvailability</key><integer>1</integer>\n"
        "  <key>BrowserGuestModeEnabled</key><false/>\n"
        "  <key>AllowDeletingBrowserHistory</key><false/>\n"
        "  <key>DeveloperToolsAvailability</key><integer>2</integer>\n"
        "  <key>DnsOverHttpsMode</key><string>off</string>\n"
        "  <key>ForceGoogleSafeSearch</key>%s\n"
        "  <key>ForceYouTubeRestrict</key><integer>%d</integer>\n"
        "%s%s%s"
        "%s%s%s%s%s"
        "  <key>URLBlocklist</key><array>\n"
        "    <string>chrome://flags</string>\n"
        "    <string>edge://flags</string>\n"
        "    <string>brave://flags</string>\n"
        "    <string>doh.cleanbrowsing.org</string>\n"
        "    <string>dns.nextdns.io</string>\n"
        "    <string>freedns.controld.com</string>\n"
        "    <string>cloudflare-dns.com</string>\n"
        "    <string>dns.google</string>\n"
        "    <string>dns.quad9.net</string>\n"
        "  </array>\n"
        "</dict></plist>\n",
        p->safe_search_enabled ? "<true/>" : "<false/>",
        p->youtube_restricted_mode,
        p->force_coreveto_extension ? "  <key>ExtensionInstallForcelist</key><array><string>" : "",
        p->force_coreveto_extension ? ext_entry : "",
        p->force_coreveto_extension ? "</string></array>\n" : "",
        has_companion ? "  <key>3rdparty</key><dict><key>extensions</key><dict><key>" : "",
        has_companion ? ext_id : "",
        has_companion ? "</key>" : "",
        has_companion ? companion_xml : "",
        has_companion ? "</dict></dict>\n" : "");
    if (len > 0 && (size_t)len < sizeof(xml)) {
        cv_set_schg(path, 0);
        cv_write_file_atomic(path, xml, (size_t)len, 0644);
    }
}

static void write_gecko_policies(const cv_policy_t *p) {
    char json[12288];
    char companion_json[8192];
    const char *yt = (p->youtube_restricted_mode == 2) ? "Strict" : (p->youtube_restricted_mode == 1 ? "Moderate" : "Off");

    int has_companion = 0;
    if (p->force_coreveto_extension &&
        cv_policy_build_companion_json(p, companion_json, sizeof(companion_json)) > 0) {
        has_companion = 1;
    }

    int len = snprintf(json, sizeof(json),
        "{\n"
        "  \"policies\": {\n"
        "    \"DisablePrivateBrowsing\": true,\n"
        "    \"DisableDeveloperTools\": true,\n"
        "    \"DisableFirefoxStudies\": true,\n"
        "    \"DNSOverHTTPS\": { \"Enabled\": false, \"Locked\": true },\n"
        "    \"SupportMenu\": { \"Title\": \"CoreVeto Classic (%s)\", \"URL\": \"https://blockerlab.com/macos/coreveto/\" },\n"
        "    \"ExtensionSettings\": {\n"
        "      \"%s\": {\n"
        "        \"installation_mode\": \"%s\",\n"
        "        \"install_url\": \"%s\"\n"
        "      }\n"
        "    }%s%s%s%s%s\n"
        "  }\n"
        "}\n",
        yt, COREVETO_EXT_GECKO_ID,
        p->force_coreveto_extension ? "force_installed" : "allowed",
        COREVETO_EXT_GECKO_URL,
        has_companion ? ",\n    \"3rdparty\": {\n      \"Extensions\": {\n        \"" : "",
        has_companion ? COREVETO_EXT_GECKO_ID : "",
        has_companion ? "\": " : "",
        has_companion ? companion_json : "",
        has_companion ? "\n      }\n    }" : "");
    if (len <= 0 || (size_t)len >= sizeof(json)) return;

    for (size_t i = 0; i < sizeof(GECKO_APPS) / sizeof(GECKO_APPS[0]); i++) {
        struct stat st;
        if (stat(GECKO_APPS[i], &st) != 0) continue;
        char dist[512], pol[560];
        snprintf(dist, sizeof(dist), "%s/Contents/Resources/distribution", GECKO_APPS[i]);
        cv_ensure_dir(dist, 0755);
        snprintf(pol, sizeof(pol), "%s/policies.json", dist);
        cv_set_schg(pol, 0);
        cv_write_file_atomic(pol, json, (size_t)len, 0644);
    }
}

int cv_browser_policies_apply(const cv_policy_t *policy) {
    if (!policy || !policy->browser_hardening_enabled) return cv_browser_policies_remove();
    cv_ensure_dir(MANAGED_PREFS_DIR, 0755);
    for (size_t i = 0; i < sizeof(CHROMIUM_PLISTS) / sizeof(CHROMIUM_PLISTS[0]); i++) {
        write_chromium_plist(CHROMIUM_PLISTS[i], strstr(CHROMIUM_PLISTS[i], "Edge") != NULL, policy);
    }
    write_gecko_policies(policy);
    return 1;
}

int cv_browser_policies_remove(void) {
    for (size_t i = 0; i < sizeof(CHROMIUM_PLISTS) / sizeof(CHROMIUM_PLISTS[0]); i++) {
        cv_set_schg(CHROMIUM_PLISTS[i], 0);
        unlink(CHROMIUM_PLISTS[i]);
    }
    for (size_t i = 0; i < sizeof(GECKO_APPS) / sizeof(GECKO_APPS[0]); i++) {
        char pol[560];
        snprintf(pol, sizeof(pol), "%s/Contents/Resources/distribution/policies.json", GECKO_APPS[i]);
        cv_set_schg(pol, 0);
        unlink(pol);
    }
    return 1;
}
