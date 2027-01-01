import CorePolicy
import Foundation
import os
import Testing
@testable import coreguardd

private final class MockRemoteURLFetcher: RemoteURLFetching, @unchecked Sendable {
    private let lock = NSLock()
    var responsesByFileName: [String: (Data, Int)] = [:]
    var requestedURLs: [URL] = []

    func fetch(url: URL) async throws -> (data: Data, statusCode: Int) {
        let response = lock.withLock { () -> (Data, Int)? in
            requestedURLs.append(url)
            return responsesByFileName[url.lastPathComponent]
        }

        if let response {
            return response
        }
        return (Data(), 404)
    }
}

@Suite("Remote GitLab Plain-Text Feeds Sync & Enforcement")
struct RemoteBlocklistSyncTests {
    @Test("RemoteBlocklistSyncManager downloads, caches, rejects HTML errors without wiping cache, and reloads from disk")
    func syncManagerFetchCacheAndPreservation() async throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("cg-remote-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let fetcher = MockRemoteURLFetcher()
        fetcher.responsesByFileName = [
            "adult_domains.txt": (Data("adult-one.com\nadult-two.org\n".utf8), 200),
            "adult_keywords.txt": (Data("adultkeyword1\nadult phrase two\n".utf8), 200),
            "adult_url_substrings.txt": (Data("camsoda\n".utf8), 200),
            "proxy_domains.txt": (Data("proxy-one.net\n".utf8), 200),
            "proxy_keywords.txt": (Data("free web proxy\n".utf8), 200),
            "proxy_url_substrings.txt": (Data("croxyproxy\n".utf8), 200),
            "ai_nsfw_domains.txt": (Data("ai-undress.example\n".utf8), 200),
            "ai_nsfw_keywords.txt": (Data("nudify ai\n".utf8), 200),
            "ai_nsfw_url_substrings.txt": (Data("deepnude\n".utf8), 200),
            "anon_viewer_domains.txt": (Data("picuki.com\n".utf8), 200),
            "anon_viewer_url_substrings.txt": (Data("iganony\n".utf8), 200),
            "search_engines_high_priority_domains.txt": (Data("perplexity.ai\nyou.com\n".utf8), 200),
            "unmanaged_proxy_browsers.txt": (Data("com.vivaldi.browser\norg.mozilla.firefox\n".utf8), 200),
        ]

        var policy = RemoteBlocklistsPolicy(enabled: true)
        policy.searchEngineFeedMode = .highPriorityOnly

        let manager = RemoteBlocklistSyncManager(stateDirectoryURL: root, fetcher: fetcher)
        let t0 = Date(timeIntervalSince1970: 1_750_000_000)
        let first = await manager.syncNow(for: policy, at: t0)

        #expect(first.status.lastError == nil)
        #expect(first.status.lastSucceededAt == t0)
        #expect(first.bundle.domains.contains("adult-one.com"))
        #expect(first.bundle.domains.contains("proxy-one.net"))
        #expect(first.bundle.highPriorityDomains.contains("perplexity.ai"))
        #expect(first.bundle.keywords.contains("adultkeyword1"))
        #expect(first.bundle.urlSubstrings.contains("croxyproxy"))
        #expect(first.bundle.unmanagedBrowserTokens.contains("vivaldi"))
        #expect(!first.bundle.unmanagedBrowserTokens.contains("org.mozilla.firefox"))

        // If captive portal returns 200 HTML for adult_domains.txt later, cached adult-one.com must remain intact!
        fetcher.responsesByFileName["adult_domains.txt"] = (Data("<!DOCTYPE html><html>Sign in</html>".utf8), 200)
        let degraded = await manager.syncNow(for: policy, at: t0.addingTimeInterval(3_600))
        #expect(degraded.status.lastError != nil)
        #expect(degraded.bundle.domains.contains("adult-one.com"))

        // Fresh manager instance loads previously cached files directly from disk offline.
        let offlineManager = RemoteBlocklistSyncManager(stateDirectoryURL: root, fetcher: MockRemoteURLFetcher())
        let reloaded = offlineManager.currentBundleAndStatus(for: policy)
        #expect(reloaded.bundle.domains.contains("adult-one.com"))
        #expect(reloaded.status.revisionID == degraded.status.revisionID)
    }

    @Test("BrowserPolicyWriter keeps escape routes and URL substrings prioritized under 1,000 cap while hosts enforces 1,500+ remote domains")
    func prioritizedBrowserPolicyAndLargeHostsAndProcessEnforcer() async throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("cg-largefeed-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let env = EnforcementEnvironment.testing(rootURL: root)
        let largeDomains = (0 ..< 1_400).map { String(format: "0000-domain-%04d.example", $0) }
        let remoteBundle = RemoteBlocklistBundle(
            revisionID: "large-rev",
            highPriorityDomains: ["perplexity.ai", "ai-nsfw.example"],
            domains: largeDomains + ["perplexity.ai", "ai-nsfw.example"],
            keywords: ["adultphrase99"],
            urlSubstrings: ["croxyproxy", "ahegao"],
            unmanagedBrowserTokens: ["vivaldi", "com.vivaldi.vivaldi"]
        )

        var config = PolicyConfiguration.recommendedHardened
        config.browserHardening.browserDoHMode = .directProvider
        config.browserHardening.blockInternalBrowserEscapeRoutes = true
        config.browserHardening.blockInstallerDownloads = true
        config.webFilter.blockedDomains = ["custom-site.org"]
        config.webFilter.allowedWebPatterns = ["custom-exempt.example"]
        config.webFilter.blockedKeywords = ["customkw"]

        let writer = BrowserPolicyWriter()
        try writer.sync(config: config, in: env, remoteBundle: remoteBundle, writeFirefoxIfMissingBundle: true)

        // Check Chromium plist stays within 1,000 rules AND retains escape routes, substrings, custom rules, and high-priority domains
        let chromePlistURL = env.managedPreferencesDirectory.appendingPathComponent("com.google.Chrome.plist")
        let chromeData = try Data(contentsOf: chromePlistURL)
        let chromeDict = try #require(PropertyListSerialization.propertyList(from: chromeData, format: nil) as? [String: Any])
        let chromeBlocks = try #require(chromeDict["URLBlocklist"] as? [String])
        #expect(chromeBlocks.count == 1_000)
        #expect(chromeBlocks.contains("chrome://extensions"))
        #expect(chromeBlocks.contains("*://*/*.dmg*"))
        #expect(chromeBlocks.contains("custom-site.org"))
        #expect(chromeBlocks.contains("*://*/*customkw*"))
        #expect(chromeBlocks.contains("*://*/*croxyproxy*"))
        #expect(chromeBlocks.contains("perplexity.ai"))

        // Check EnforcementCoordinator writes ALL 1,400+ domains into /etc/hosts cleanly
        let coordinator = EnforcementCoordinator(
            environment: env,
            runner: MockCommandRunner(),
            captivePortalChecker: MockCaptivePortalChecker(),
            processController: MockProcessController(),
            writeFirefoxIfMissingBundle: true
        )
        let report = await coordinator.reconcile(with: config, remoteBundle: remoteBundle, uninstallAuthorized: false)
        #expect(report.hostsProtectionActive == true)
        let hostsText = try String(contentsOf: env.hostsURL, encoding: .utf8)
        #expect(hostsText.contains("0.0.0.0 0000-domain-1399.example"))
        #expect(hostsText.contains("0.0.0.0 perplexity.ai"))

        // Check ProcessEnforcer enforces remote keywords and remote unmanaged proxy browsers while sparing Firefox
        let controller = MockProcessController()
        controller.processes = [
            RunningProcessInfo(
                pid: 901,
                executablePath: "/Applications/Vivaldi.app/Contents/MacOS/Vivaldi",
                bundleName: "Vivaldi",
                bundleIdentifier: "com.vivaldi.Vivaldi",
                signingIdentifier: "com.vivaldi.Vivaldi",
                hasValidCodeSignature: true
            ),
            RunningProcessInfo(
                pid: 902,
                executablePath: "/Applications/Firefox.app/Contents/MacOS/firefox",
                bundleName: "Firefox",
                bundleIdentifier: "org.mozilla.firefox",
                signingIdentifier: "org.mozilla.firefox",
                hasValidCodeSignature: true
            ),
            RunningProcessInfo(
                pid: 903,
                executablePath: "/Applications/CustomApp.app/Contents/MacOS/CustomApp",
                bundleName: "adultphrase99 Viewer",
                bundleIdentifier: "com.example.viewer",
                signingIdentifier: "com.example.viewer",
                hasValidCodeSignature: true
            ),
            RunningProcessInfo(
                pid: 904,
                executablePath: "/Applications/MasterNotes.app/Contents/MacOS/MasterNotes",
                bundleName: "MasterNotes",
                bundleIdentifier: "com.example.masternotes",
                signingIdentifier: "com.example.masternotes",
                hasValidCodeSignature: true
            ),
            RunningProcessInfo(
                pid: 905,
                executablePath: "/Applications/EarlMillerStudio.app/Contents/MacOS/EarlMillerStudio",
                bundleName: "Earl Miller Studio",
                bundleIdentifier: "com.example.earlmiller",
                signingIdentifier: "com.example.earlmiller",
                hasValidCodeSignature: true
            ),
        ]
        var procConfig = config
        procConfig.webFilter.keywordScope = .allApps
        let safeBundle = RemoteBlocklistBundle(
            revisionID: remoteBundle.revisionID,
            highPriorityDomains: remoteBundle.highPriorityDomains,
            domains: remoteBundle.domains,
            communityDNSDomains: remoteBundle.communityDNSDomains,
            customSubscriptionDomains: remoteBundle.customSubscriptionDomains,
            keywords: remoteBundle.keywords + ["master", "earl miller"],
            urlSubstrings: remoteBundle.urlSubstrings,
            unmanagedBrowserTokens: remoteBundle.unmanagedBrowserTokens
        )
        let enforcer = ProcessEnforcer(controller: controller, selfPID: 999, gracePeriod: 2.0)
        let outcome = enforcer.enforce(with: procConfig, remoteBundle: safeBundle, at: Date())
        #expect(Set(outcome.sentSIGTERM) == Set([901, 903]))
        #expect(!outcome.sentSIGTERM.contains(902))
        #expect(!outcome.sentSIGTERM.contains(904))
        #expect(!outcome.sentSIGTERM.contains(905))
    }

    @Test("DaemonStateActor fetches GitLab feeds over IPC, serves GetRemoteBlocklistBundle, and accepts remote keyword violation reports")
    func daemonStateActorRemoteFeedEndToEnd() async throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("cg-actor-remote-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let stateDir = root.appendingPathComponent("state", isDirectory: true)
        let fetcher = MockRemoteURLFetcher()
        fetcher.responsesByFileName = [
            "adult_domains.txt": (Data("remote-adult.example\n".utf8), 200),
            "adult_keywords.txt": (Data("remotekw123\n".utf8), 200),
            "adult_url_substrings.txt": (Data("badsub\n".utf8), 200),
            "proxy_domains.txt": (Data("remote-proxy.example\n".utf8), 200),
            "proxy_keywords.txt": (Data("free proxy\n".utf8), 200),
            "proxy_url_substrings.txt": (Data("croxy\n".utf8), 200),
            "ai_nsfw_domains.txt": (Data("remote-ai.example\n".utf8), 200),
            "ai_nsfw_keywords.txt": (Data("ai nsfw\n".utf8), 200),
            "ai_nsfw_url_substrings.txt": (Data("undress\n".utf8), 200),
            "anon_viewer_domains.txt": (Data("picuki.com\n".utf8), 200),
            "anon_viewer_url_substrings.txt": (Data("iganony\n".utf8), 200),
            "search_engines_high_priority_domains.txt": (Data("perplexity.ai\n".utf8), 200),
            "unmanaged_proxy_browsers.txt": (Data("com.vivaldi.browser\n".utf8), 200),
        ]

        struct LocalEmptyProfileInspector: InstalledProfileChecking {
            func installedProfileIdentifiers() -> Set<String> { [] }
        }
        let emptyInspector = LocalEmptyProfileInspector()
        let actor = try DaemonStateActor(
            stateDirectoryPath: stateDir.path,
            coordinator: EnforcementCoordinator(
                environment: .testing(rootURL: root),
                runner: MockCommandRunner(),
                captivePortalChecker: MockCaptivePortalChecker(),
                profileInspector: emptyInspector,
                processController: MockProcessController()
            ),
            profileInspector: emptyInspector,
            remoteURLFetcher: fetcher,
            enableFileTamperWatcher: false
        )

        _ = await actor.handle(.submitAction(.setRemoteListsEnabled(true)))
        _ = await actor.handle(.submitAction(.setKeywordScope(.allApps)))
        _ = await actor.syncRemoteBlocklistsNow()

        let bundleResp = await actor.handle(.getRemoteBlocklistBundle)
        guard case let .remoteBlocklistBundle(bundle, snap) = bundleResp else {
            Issue.record("Expected remoteBlocklistBundle IPC response")
            return
        }
        #expect(bundle.domains.contains("remote-adult.example"))
        #expect(bundle.keywords.contains("remotekw123"))
        #expect(snap.remoteListsStatus.activeKeywordCount >= 3)

        // ContentKeywordScanner reporting a synced remote keyword must be accepted cleanly!
        let reportResp = await actor.handle(.reportKeywordViolation(pid: -1, processName: "Safari", keyword: "remotekw123"))
        guard case let .actionApplied(msg, updatedSnap) = reportResp else {
            Issue.record("Expected synced remote keyword violation to succeed")
            return
        }
        #expect(msg.contains("Safari"))
        #expect(msg.contains("remotekw123"))
        #expect(updatedSnap.stats.totalKeywordBlocks == 1)
        #expect(updatedSnap.auditLog.contains { $0.summary.contains("matched keyword 'remotekw123'") })
        #expect(updatedSnap.stats.recentBlockedEvents.contains { $0.kind == .keywordMatch && $0.target == "remotekw123" })

        // Graceful browser tab redirect / close reporting records audit event without killing processes
        let redirectResp = await actor.handle(
            .reportBrowserKeywordRedirected(
                pid: 4242,
                processName: "Microsoft Edge",
                keyword: "remotekw123",
                actionDescription: "Redirected tab to about:blank"
            )
        )
        guard case let .actionApplied(redirectMsg, redirectSnap) = redirectResp else {
            Issue.record("Expected graceful browser keyword redirect to be accepted")
            return
        }
        #expect(redirectMsg.contains("Redirected tab to about:blank"))
        #expect(redirectMsg.contains("remotekw123"))
        #expect(redirectSnap.stats.totalKeywordBlocks == 2)
        #expect(redirectSnap.auditLog.contains {
            $0.summary.contains("Redirected tab to about:blank") && $0.summary.contains("matched keyword 'remotekw123'")
        })
        #expect(redirectSnap.stats.recentBlockedEvents.contains {
            $0.kind == .keywordMatch && $0.target == "remotekw123" && $0.reason.contains("Microsoft Edge")
        })

        // Spoofed/non-blocklisted keyword in browser redirect report must still be rejected
        let bogusRedirect = await actor.handle(
            .reportBrowserKeywordRedirected(
                pid: 4242,
                processName: "Microsoft Edge",
                keyword: "notblockedword",
                actionDescription: "Redirected tab to about:blank"
            )
        )
        if case .error = bogusRedirect {
            // expected
        } else {
            Issue.record("Expected non-blocklisted keyword redirect report to be rejected")
        }

        // Optional bundleIdentifier and isBrowserOrWebEngine metadata is persisted on keywordMatch records
        let metaResp = await actor.handle(
            .reportKeywordViolation(
                pid: -1,
                processName: "Antigravity",
                keyword: "remotekw123",
                bundleIdentifier: "com.google.antigravity",
                isBrowserOrWebEngine: true
            )
        )
        guard case let .actionApplied(_, metaSnap) = metaResp else {
            Issue.record("Expected keyword violation with metadata to succeed")
            return
        }
        #expect(metaSnap.stats.recentBlockedEvents.contains {
            $0.kind == .keywordMatch
                && $0.target == "remotekw123"
                && $0.bundleIdentifier == "com.google.antigravity"
                && $0.displayName == "Antigravity"
                && $0.isBrowserOrWebEngine == true
        })
    }

    @Test("RemoteBlocklistParser strips noisy brand/slang terms and <3-char remote keywords while keeping valid terms")
    func remoteKeywordHygieneFilter() {
        let raw = Data("""
        # Comment
        ab
        ok
        mofo
        bikini bottom
        la perla
        LaPerla
        pornography
        adultkeyword1
        xxx
        """.utf8)
        let parsed = RemoteBlocklistParser.parseEntries(from: raw, feed: .adultKeywords)
        #expect(!parsed.contains("ab"))
        #expect(!parsed.contains("ok"))
        #expect(!parsed.contains("mofo"))
        #expect(!parsed.contains("bikini bottom"))
        #expect(!parsed.contains("la perla"))
        #expect(!parsed.contains("laperla"))
        #expect(parsed.contains("pornography"))
        #expect(parsed.contains("adultkeyword1"))
        #expect(parsed.contains("xxx"))
    }

    @Test("HTTP 429 aborts remaining feeds immediately, preserves cache, and enforces persisted backoff")
    func remoteSyncRateLimitAndFailureBackoff() async throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("cg-ratelimit-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let fetcher = MockRemoteURLFetcher()
        fetcher.responsesByFileName = [
            "adult_domains.txt": (Data("adult-one.com\n".utf8), 200),
            "adult_keywords.txt": (Data("adultkeyword1\n".utf8), 200),
            "adult_url_substrings.txt": (Data("camsoda\n".utf8), 200),
            "proxy_domains.txt": (Data("proxy-one.net\n".utf8), 200),
            "proxy_keywords.txt": (Data("free web proxy\n".utf8), 200),
            "proxy_url_substrings.txt": (Data("croxyproxy\n".utf8), 200),
            "ai_nsfw_domains.txt": (Data("ai-undress.example\n".utf8), 200),
            "ai_nsfw_keywords.txt": (Data("nudify ai\n".utf8), 200),
            "ai_nsfw_url_substrings.txt": (Data("deepnude\n".utf8), 200),
            "anon_viewer_domains.txt": (Data("picuki.com\n".utf8), 200),
            "anon_viewer_url_substrings.txt": (Data("iganony\n".utf8), 200),
            "search_engines_high_priority_domains.txt": (Data("perplexity.ai\n".utf8), 200),
            "unmanaged_proxy_browsers.txt": (Data("com.vivaldi.browser\n".utf8), 200),
        ]

        var policy = RemoteBlocklistsPolicy(enabled: true)
        policy.autoSyncEnabled = true
        policy.autoSyncIntervalHours = 12
        policy.searchEngineFeedMode = .highPriorityOnly

        let manager = RemoteBlocklistSyncManager(stateDirectoryURL: root, fetcher: fetcher)
        let t0 = Date(timeIntervalSince1970: 1_750_000_000)
        _ = await manager.syncNow(for: policy, at: t0)

        // Reset request log and simulate stale interval + HTTP 429 on every feed
        fetcher.requestedURLs.removeAll()
        for fileName in fetcher.responsesByFileName.keys {
            fetcher.responsesByFileName[fileName] = (Data(), 429)
        }

        let tStale = t0.addingTimeInterval(13 * 3600)
        #expect(manager.isAutoSyncDue(for: policy, at: tStale) == true)

        let rateLimited = await manager.syncNow(for: policy, at: tStale)
        // Must try primary + GitHub mirror fallback for the first feed, then abort remaining feeds immediately on HTTP 429
        #expect(fetcher.requestedURLs.count == 2)
        #expect(Set(fetcher.requestedURLs.compactMap(\.host)) == Set(["gitlab.com", "raw.githubusercontent.com"]))
        #expect(fetcher.requestedURLs[0].lastPathComponent == fetcher.requestedURLs[1].lastPathComponent)
        #expect(rateLimited.bundle.keywords.contains("adultkeyword1"))
        #expect(rateLimited.status.lastError?.contains("HTTP 429") == true)
        #expect(manager.isRetryBackoffActive(at: tStale.addingTimeInterval(30)) == true)
        #expect(manager.isAutoSyncDue(for: policy, at: tStale.addingTimeInterval(15)) == false)
        #expect(manager.isAutoSyncDue(for: policy, at: tStale.addingTimeInterval(59 * 60)) == false)
        #expect(manager.isAutoSyncDue(for: policy, at: tStale.addingTimeInterval(61 * 60)) == true)

        // Reload from disk and verify persisted backoff survives daemon restart
        let reloaded = RemoteBlocklistSyncManager(stateDirectoryURL: root, fetcher: fetcher)
        #expect(reloaded.isRetryBackoffActive(at: tStale.addingTimeInterval(30)) == true)
        #expect(reloaded.isAutoSyncDue(for: policy, at: tStale.addingTimeInterval(30)) == false)
        #expect(reloaded.isAutoSyncDue(for: policy, at: tStale.addingTimeInterval(61 * 60)) == true)

        // Non-429 total failure on a stale prior sync must also enforce >= 10m backoff
        for fileName in fetcher.responsesByFileName.keys {
            fetcher.responsesByFileName[fileName] = (Data(), 503)
        }
        let tSecond = tStale.addingTimeInterval(62 * 60)
        let serviceUnavailable = await reloaded.syncNow(for: policy, at: tSecond)
        #expect(serviceUnavailable.bundle.keywords.contains("adultkeyword1"))
        #expect(reloaded.isAutoSyncDue(for: policy, at: tSecond.addingTimeInterval(15)) == false)
    }

    @Test("DoHBypassIPSyncManager uses backoff on failure instead of 24-hour lockout")
    func dohBypassSyncFailureAndRateLimitBackoff() async throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("cg-dohsync-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let fetcher = MockRemoteURLFetcher()
        fetcher.responsesByFileName["doh.txt"] = (Data(), 503)
        let manager = DoHBypassIPSyncManager(
            stateDirectoryURL: root,
            feedURL: URL(string: "https://example.org/doh.txt")!,
            syncIntervalSeconds: 24 * 3600,
            fetcher: fetcher
        )
        let t0 = Date(timeIntervalSince1970: 1_750_000_000)
        _ = await manager.syncNow(at: t0)
        #expect(manager.isSyncDue(at: t0.addingTimeInterval(60)) == false)
        // Retries after 15m backoff rather than waiting 24h!
        #expect(manager.isSyncDue(at: t0.addingTimeInterval(16 * 60)) == true)

        fetcher.responsesByFileName["doh.txt"] = (Data(), 429)
        let t1 = t0.addingTimeInterval(20 * 60)
        _ = await manager.syncNow(at: t1)
        #expect(manager.isSyncDue(at: t1.addingTimeInterval(30 * 60)) == false)
        #expect(manager.isSyncDue(at: t1.addingTimeInterval(2 * 3600 + 60)) == true)
    }
}
