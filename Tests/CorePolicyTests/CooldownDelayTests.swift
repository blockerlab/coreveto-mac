import Foundation
import Testing
@testable import CorePolicy

@Suite("Asymmetric Cooldown Delay & Bounds")
struct CooldownDelayTests {
    private let baseTime = Date(timeIntervalSince1970: 1_700_000_000)

    @Test("Rejects cooldown delays outside 0m–48h bounds and supports zero delay")
    func rejectsOutOfBoundsDelays() throws {
        #expect(throws: PolicyError.self) {
            _ = try CooldownSettings(standardDelay: -1, criticalMinimumDelay: 0)
        }
        #expect(throws: PolicyError.self) {
            _ = try CooldownSettings(standardDelay: 0, criticalMinimumDelay: 172_801)
        }
        #expect(throws: PolicyError.self) {
            _ = try CooldownSettings(standardDelay: .nan, criticalMinimumDelay: 300)
        }
        #expect(throws: PolicyError.self) {
            _ = try CooldownSettings(standardDelay: 300, criticalMinimumDelay: .infinity)
        }

        let zeroBounds = try CooldownSettings(standardDelay: 0, criticalMinimumDelay: 0)
        #expect(zeroBounds.standardDelay == 0)
        #expect(zeroBounds.effectiveDelay(for: .critical) == 0)
        let maxBounds = try CooldownSettings(standardDelay: 172_800, criticalMinimumDelay: 172_800)
        #expect(maxBounds.criticalMinimumDelay == 172_800)
    }

    @Test("Zero delay permits immediate confirmation within the 30-minute window")
    func zeroDelayAllowsImmediateConfirmation() throws {
        let cooldown = try CooldownSettings(standardDelay: 0, criticalMinimumDelay: 0)
        var engine = PolicyEngine(configuration: .recommendedHardened, cooldown: cooldown)

        guard case let .queuedPending(change) = try engine.submit(.setDNSEnforcement(false), at: baseTime) else {
            Issue.record("Expected queuedPending")
            return
        }
        #expect(change.readyAt == baseTime)
        #expect(engine.pendingStatus(for: change.id, at: baseTime) == .readyToConfirm(expiresIn: 1_800))

        let confirmed = try engine.confirmPendingChange(id: change.id, at: baseTime)
        #expect(confirmed.kind == .confirmedPending)
        #expect(engine.configuration.dns.enforcementEnabled == false)
    }

    @Test("Tightening rules and raising delays apply immediately without pending cooldown")
    func tighteningAppliesImmediately() throws {
        var engine = PolicyEngine()

        let dnsOutcome = try engine.submit(.setDNSEnforcement(true), at: baseTime)
        if case .appliedImmediately = dnsOutcome {} else {
            Issue.record("Expected immediate application when enabling DNS enforcement")
        }
        #expect(engine.configuration.dns.enforcementEnabled == true)

        let domainOutcome = try engine.submit(.addBlockedDomains([" Example.COM. ", "bad.org"]), at: baseTime)
        if case .appliedImmediately = domainOutcome {} else {
            Issue.record("Expected immediate application when adding blocked domains")
        }
        #expect(engine.configuration.webFilter.blockedDomains == ["example.com", "bad.org"])

        let raiseDelayOutcome = try engine.submit(.setStandardDelay(3_600), at: baseTime)
        if case .appliedImmediately = raiseDelayOutcome {} else {
            Issue.record("Expected immediate application when raising standard delay")
        }
        #expect(engine.cooldown.standardDelay == 3_600)
        #expect(engine.pendingChanges.isEmpty)
    }

    @Test("No-op transitions do not create pending changes or mutate state")
    func noOpTransitions() throws {
        var engine = PolicyEngine()
        #expect(try engine.submit(.setDNSEnforcement(false), at: baseTime) == .noOp)
        #expect(try engine.submit(.removeBlockedDomains(["missing.com"]), at: baseTime) == .noOp)
        #expect(try engine.submit(.addBlockedDomains(["   ", ""]), at: baseTime) == .noOp)
        #expect(engine.auditLog.isEmpty)
    }

    @Test("Loosening creates pending change and leaves active policy restricted until confirmed")
    func looseningDefersModification() throws {
        var engine = PolicyEngine(
            configuration: .recommendedHardened,
            cooldown: try CooldownSettings(standardDelay: 600, criticalMinimumDelay: 14_400)
        )

        _ = try engine.submit(.addBlockedDomains(["distraction.com"]), at: baseTime)
        let outcome = try engine.submit(.removeBlockedDomains(["distraction.com"]), at: baseTime)

        guard case let .queuedPending(change) = outcome else {
            Issue.record("Expected queuedPending when removing a blocked domain")
            return
        }

        #expect(change.tier == .standard)
        #expect(change.readyAt == baseTime.addingTimeInterval(600))
        #expect(change.expiresAt == baseTime.addingTimeInterval(600 + 1_800))
        #expect(engine.configuration.webFilter.blockedDomains.contains("distraction.com"))
    }

    @Test("Duplicate pending loosening requests are rejected and cancellation leaves policy locked")
    func duplicateRejectionAndCancellation() throws {
        var engine = PolicyEngine(configuration: .recommendedHardened)

        let outcome = try engine.submit(.setDNSEnforcement(false), at: baseTime)
        guard case let .queuedPending(change) = outcome else {
            Issue.record("Expected queuedPending")
            return
        }

        #expect(throws: PolicyError.duplicatePendingChange(existingID: change.id)) {
            _ = try engine.submit(.setDNSEnforcement(false), at: baseTime.addingTimeInterval(60))
        }

        let cancelEntry = try engine.cancelPendingChange(id: change.id, at: baseTime.addingTimeInterval(120))
        #expect(cancelEntry.kind == .cancelledPending)
        #expect(engine.pendingChanges.isEmpty)
        #expect(engine.configuration.dns.enforcementEnabled == true)
    }

    @Test("FirewallMode tightening is immediate while stepping down requires critical cooldown")
    func firewallModeTransitions() throws {
        var engine = PolicyEngine(
            configuration: .default,
            cooldown: try CooldownSettings(standardDelay: 300, criticalMinimumDelay: 7_200)
        )

        // Escalating Standard -> Allowlist-Only applies immediately
        _ = try engine.submit(.setFirewallMode(.allowlistOnly), at: baseTime)
        #expect(engine.configuration.dns.firewallMode == .allowlistOnly)

        // Adding allowed domain during Allowlist-Only is critical loosening
        guard case let .queuedPending(allowChange) = try engine.submit(.addAllowedDomains(["github.com"]), at: baseTime) else {
            Issue.record("Expected critical cooldown when adding entry to Allowlist-Only firewall")
            return
        }
        #expect(allowChange.tier == .critical)

        // Stepping down Allowlist-Only -> Standard queues critical cooldown
        guard case let .queuedPending(modeChange) = try engine.submit(.setFirewallMode(.standard), at: baseTime) else {
            Issue.record("Expected critical cooldown when stepping down FirewallMode")
            return
        }
        #expect(modeChange.tier == .critical)
        #expect(engine.configuration.dns.firewallMode == .allowlistOnly)
    }

    @Test("Timed Commitment Lock prevents confirming loosening changes until lock expires")
    func timedCommitmentLock() throws {
        var engine = PolicyEngine(
            configuration: .recommendedHardened,
            cooldown: try CooldownSettings(standardDelay: 0, criticalMinimumDelay: 0)
        )

        let lockEnd = baseTime.addingTimeInterval(3_600)
        _ = try engine.submit(.lockFocusSession(until: lockEnd), at: baseTime)
        #expect(engine.configuration.appBlocker.isLocked(at: baseTime.addingTimeInterval(1_800)) == true)

        guard case let .queuedPending(change) = try engine.submit(.setSafeSearchEnforced(false), at: baseTime) else {
            Issue.record("Expected queuedPending")
            return
        }

        // Even with 0s cooldown, confirming before lockEnd fails because the commitment lock is active
        #expect(throws: PolicyError.focusSessionLocked(until: lockEnd)) {
            _ = try engine.confirmPendingChange(id: change.id, at: baseTime.addingTimeInterval(60))
        }

        // Once lockEnd arrives, the 30-minute confirmation window opens and confirmation succeeds
        #expect(engine.pendingStatus(for: change.id, at: lockEnd) == .readyToConfirm(expiresIn: 1_800))
        _ = try engine.confirmPendingChange(id: change.id, at: lockEnd)
        #expect(engine.configuration.webFilter.safeSearchEnforced == false)
    }

    @Test("NewAppGuardMode enforces baseline delay, critical browser approval, and complete lock")
    func newAppGuardTransitions() throws {
        var engine = PolicyEngine(
            configuration: .default,
            cooldown: try CooldownSettings(standardDelay: 300, criticalMinimumDelay: 3_600)
        )

        _ = try engine.submit(
            .setNewAppGuardMode(.delayBeforeLaunch, baselineApprovedApps: ["com.apple.Notes"]),
            at: baseTime
        )
        #expect(engine.configuration.appBlocker.newAppGuardMode == .delayBeforeLaunch)
        #expect(engine.configuration.appBlocker.approvedAppIdentifiers.contains("com.apple.Notes"))

        // Approving a new browser requires critical cooldown
        guard case let .queuedPending(browserApprove) = try engine.submit(
            .approveNewApp(identifier: "company.thebrowser.Browser", isBrowserOrWebEngine: true),
            at: baseTime
        ) else {
            Issue.record("Expected critical cooldown when approving new browser under NewAppGuard")
            return
        }
        #expect(browserApprove.tier == .critical)
        #expect(browserApprove.readyAt == baseTime.addingTimeInterval(3_600))

        // Stepping up to lockCompletely is immediate and forbids new app approvals
        _ = try engine.submit(.setNewAppGuardMode(.lockCompletely, baselineApprovedApps: []), at: baseTime)
        #expect(throws: PolicyError.newAppsLockedCompletely) {
            _ = try engine.submit(.approveNewApp(identifier: "com.example.App", isBrowserOrWebEngine: false), at: baseTime)
        }

        // Stepping down NewAppGuardMode requires critical cooldown
        guard case let .queuedPending(stepDown) = try engine.submit(
            .setNewAppGuardMode(.off, baselineApprovedApps: []),
            at: baseTime
        ) else {
            Issue.record("Expected critical cooldown when turning NewAppGuard off")
            return
        }
        #expect(stepDown.tier == .critical)
    }

    @Test("Monotonic clock-tamper defense preserves cooldowns and locks across forward/backward jumps while surviving sleep and reboots")
    func monotonicClockTamperDefense() throws {
        var config = PolicyConfiguration.recommendedHardened
        config.appBlocker.lockedUntil = baseTime.addingTimeInterval(3_600)
        config.appBlocker.dailyAllowance = DailyAllowanceConfig(enabled: true, dailyBudgetMinutes: 15, eligibleAppIdentifiers: ["com.example.game"])
        config.appBlocker.activeAllowanceLease = TemporaryAllowanceLease(
            dayKey: TemporaryAllowanceLease.dayKey(for: baseTime),
            secondsUsedToday: 60,
            activeUntil: baseTime.addingTimeInterval(300)
        )

        var engine = PolicyEngine(
            configuration: config,
            cooldown: try CooldownSettings(standardDelay: 900, criticalMinimumDelay: 7_200)
        )

        guard case let .queuedPending(change) = try engine.submit(.setLockEnforcementFilesImmutable(false), at: baseTime) else {
            // Note: lockEnforcementFilesImmutable starts false; enable then queue disable.
            _ = try engine.submit(.setLockEnforcementFilesImmutable(true), at: baseTime)
            guard case let .queuedPending(disableLock) = try engine.submit(.setLockEnforcementFilesImmutable(false), at: baseTime) else {
                Issue.record("Expected critical cooldown when disabling immutable enforcement file lock")
                return
            }
            #expect(disableLock.tier == .critical)

            // Establish monotonic baseline
            #expect(engine.defendClockTamper(wallNow: baseTime, continuousSeconds: 100, bootSessionID: "BOOT-1") == nil)

            // Normal elapsed time (including Mac sleep where continuousSeconds advances together) -> no shift
            let tNormal = baseTime.addingTimeInterval(600)
            #expect(engine.defendClockTamper(wallNow: tNormal, continuousSeconds: 700, bootSessionID: "BOOT-1") == nil)

            // Attack 1: user sets Mac clock +3 hours ahead while only 10s monotonic elapsed
            let tSpoofedForward = tNormal.addingTimeInterval(10_810)
            let forwardSkew = engine.defendClockTamper(wallNow: tSpoofedForward, continuousSeconds: 710, bootSessionID: "BOOT-1")
            #expect(forwardSkew != nil)
            #expect(engine.stats.totalTamperBlocks == 1)
            #expect(engine.auditLog.last?.kind == .tamperDefended)

            // Cooldown & lock must STILL enforce remaining real duration instead of unlocking immediately
            let tracked = try #require(engine.pendingChanges.first { $0.id == disableLock.id })
            if case let .coolingDown(remaining) = tracked.status(at: tSpoofedForward) {
                #expect(abs(remaining - (7_200 - 610)) < 2)
            } else {
                Issue.record("Expected cooldown to still block after forward clock jump")
            }
            #expect(engine.configuration.appBlocker.isLocked(at: tSpoofedForward) == true)

            // Attack 2: user sets Mac clock backward 4,000s to stretch remaining allowance lease
            let tSpoofedBackward = tSpoofedForward.addingTimeInterval(-3_995)
            let backwardSkew = engine.defendClockTamper(wallNow: tSpoofedBackward, continuousSeconds: 715, bootSessionID: "BOOT-1")
            #expect(backwardSkew != nil)
            #expect(engine.stats.totalTamperBlocks == 2)
            let leaseEnd = try #require(engine.configuration.appBlocker.activeAllowanceLease.activeUntil)
            #expect(leaseEnd.timeIntervalSince(tSpoofedBackward) < 0) // Already expired in real elapsed time

            // Legitimate reboot resets continuous clock to near 0 without triggering false tamper
            let rebootWall = tSpoofedBackward.addingTimeInterval(120)
            #expect(engine.defendClockTamper(wallNow: rebootWall, continuousSeconds: 12, bootSessionID: "BOOT-2") == nil)
            #expect(engine.stats.totalTamperBlocks == 2)
            return
        }
        _ = change
    }

    @Test("RemoteBlocklistsPolicy enforces HTTPS validation, critical asymmetric cooldown, URL resolution, and fast CompiledKeywordMatcher")
    func remoteBlocklistsPolicyAndCompiledMatcher() throws {
        // URL normalization & fallback candidates for both `.../raw/main` and `.../raw/main/lists`
        let defaultCandidates = RemoteBlocklistFeed.adultDomains.candidateURLs(baseURL: RemoteBlocklistFeed.defaultBaseURL)
        #expect(defaultCandidates.first?.absoluteString == "https://gitlab.com/blockerlab/coredpc/-/raw/main/lists/adult_domains.txt")

        let rootCandidates = RemoteBlocklistFeed.proxyDomains.candidateURLs(baseURL: "https://gitlab.com/blockerlab/coredpc/-/raw/main/")
        #expect(rootCandidates.map(\.absoluteString) == [
            "https://gitlab.com/blockerlab/coredpc/-/raw/main/lists/proxy_domains.txt",
            "https://gitlab.com/blockerlab/coredpc/-/raw/main/proxy_domains.txt",
        ])

        // Legacy saved blockerguy/coredpc URL migrates seamlessly to blockerlab/coredpc
        let migrated = RemoteBlocklistsPolicy.sanitizeBaseURL("https://gitlab.com/blockerguy/coredpc/-/raw/main/lists")
        #expect(migrated == "https://gitlab.com/blockerlab/coredpc/-/raw/main/lists")

        // Parser & macOS proxy-browser mapper (spares org.mozilla.firefox, maps Vivaldi & Tor Browser)
        let parsedDomains = RemoteBlocklistParser.parseEntries(
            from: Data("# comment\r\n0.0.0.0 ExampleBad.COM\r\nproxy.example.net.\r\nnot a domain\r\n".utf8),
            feed: .adultDomains
        )
        #expect(parsedDomains == ["examplebad.com", "proxy.example.net"])

        let mappedBrowsers = UnmanagedBrowserPackageMapper.macOSTokens(from: [
            "org.mozilla.firefox",
            "com.vivaldi.browser",
            "org.torproject.torbrowser",
            "net.mullvad.MullvadBrowser",
        ])
        #expect(!mappedBrowsers.contains("org.mozilla.firefox"))
        #expect(mappedBrowsers.contains("vivaldi"))
        #expect(mappedBrowsers.contains("com.vivaldi.vivaldi"))
        #expect(mappedBrowsers.contains("tor browser"))
        #expect(mappedBrowsers.contains("net.mullvad.mullvadbrowser"))

        // CompiledKeywordMatcher scales to 10,000+ keywords accurately
        var bigKeywords = Set((0 ..< 10_000).map { "syntheticword\($0)" })
        bigKeywords.formUnion(["adult phrase", "step sister", "18+ discord", "lana rhoades"])
        let matcher = CompiledKeywordMatcher(
            blockedKeywords: bigKeywords,
            ignoredKeywords: ["chicken breast"],
            allowedWebPatterns: ["swift.org"],
            allowlistExemptsKeywords: true
        )
        #expect(matcher.findMatch(in: ["Watch stepSisterVideo now"]) == nil) // "stepSisterVideo" != "step sister" (missing space)
        #expect(matcher.findMatch(in: ["Watch adult phrase now"]) == "adult phrase")
        #expect(matcher.findMatch(in: ["Visit https://swift.org for adult phrase docs"]) == nil)
        #expect(matcher.findMatch(in: ["Join 18+ discord server"]) == "18+ discord")
        #expect(matcher.findMatch(in: ["Open syntheticword4242 item"]) == "syntheticword4242")
        #expect(matcher.findMatch(in: ["lana rhoades - Google Search - Work - Microsoft Edge"]) == "lana rhoades")
        #expect(matcher.findMatch(in: ["https://www.google.com/search?q=lana+rhoades&oq=lana"]) == "lana rhoades")
        #expect(matcher.findMatch(in: ["https://www.google.com/search?q=lana%20rhoades"]) == "lana rhoades")

        // RuleEvaluator checks remoteBundle domains, URL substrings, and keywords
        var config = PolicyConfiguration.default
        config.webFilter.hostsProtectionEnabled = true
        config.browserHardening.managedBrowsersEnabled = true
        let bundle = RemoteBlocklistBundle(
            revisionID: "rev1",
            highPriorityDomains: ["perplexity.ai"],
            domains: ["bad-adult-site.com", "perplexity.ai"],
            keywords: ["adultphrase", "lana rhoades"],
            urlSubstrings: ["croxyproxy"],
            unmanagedBrowserTokens: ["vivaldi"]
        )
        #expect(RuleEvaluator.evaluateURL("https://sub.bad-adult-site.com/page", configuration: config, remoteBundle: bundle).isBlocked == true)
        #expect(RuleEvaluator.evaluateURL("https://proxy-mirror.org/croxyproxy/go", configuration: config, remoteBundle: bundle).isBlocked == true)
        #expect(RuleEvaluator.evaluateURL("https://www.google.com/search?q=lana+rhoades", configuration: config, remoteBundle: bundle).isBlocked == true)

        // Asymmetric cooldown rules on RemoteBlocklistsPolicy
        var engine = PolicyEngine(
            configuration: .default,
            cooldown: try CooldownSettings(standardDelay: 300, criticalMinimumDelay: 7_200)
        )
        #expect(throws: PolicyError.self) {
            _ = try engine.submit(.setRemoteListsBaseURL("http://insecure.example.com"), at: baseTime)
        }
        // Enabling is immediate
        _ = try engine.submit(.setRemoteListsEnabled(true), at: baseTime)
        #expect(engine.configuration.remoteLists.enabled == true)
        // Strictening search engine feed to .allDomains is immediate
        _ = try engine.submit(.setRemoteSearchEngineFeedMode(.allDomains), at: baseTime)
        #expect(engine.configuration.remoteLists.searchEngineFeedMode == .allDomains)

        // Disabling active feed, changing URL, disabling group, or loosening search feed waits out critical delay
        for action: PolicyAction in [
            .setRemoteListsEnabled(false),
            .setRemoteListsBaseURL("https://gitlab.com/mirror/lists"),
            .setRemoteAutoSync(enabled: false, intervalHours: 6),
            .setRemoteFeedGroup(.adult, enabled: false),
            .setRemoteSearchEngineFeedMode(.highPriorityOnly),
        ] {
            guard case let .queuedPending(pending) = try engine.submit(action, at: baseTime) else {
                Issue.record("Expected critical cooldown when loosening \(action)")
                return
            }
            #expect(pending.tier == .critical)
        }
    }

    @Test("CompiledKeywordMatcher restricts allowlist exemption to real browser tab URL when requested")
    func compiledKeywordMatcherRestrictAllowlistToBrowserURL() {
        let matcher = CompiledKeywordMatcher(
            blockedKeywords: ["blocked phrase"],
            ignoredKeywords: [],
            allowedWebPatterns: ["youtube.com", "github.com"],
            allowlistExemptsKeywords: true
        )
        let telegramChatTexts = [
            "Telegram Web",
            "Check this out https://youtube.com/watch?v=dQw4w9WgXcQ and also blocked phrase here",
        ]

        // Legacy unfiltered mode exempts because texts[1] contains youtube.com.
        #expect(matcher.findMatch(in: telegramChatTexts) == nil)

        // Browser-URL-restricted mode does NOT allow embedded chat links to exempt a Telegram Web tab.
        #expect(
            matcher.findMatch(
                in: telegramChatTexts,
                browserTabURL: "https://web.telegram.org/a/",
                restrictAllowlistToBrowserURL: true
            ) == "blocked phrase"
        )

        // Genuine allowlisted browser tab URL STILL exempts the page.
        #expect(
            matcher.findMatch(
                in: telegramChatTexts,
                browserTabURL: "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
                restrictAllowlistToBrowserURL: true
            ) == nil
        )

        // contentFingerprint changes whenever keywords or allowlist patterns change.
        let differentMatcher = CompiledKeywordMatcher(
            blockedKeywords: ["blocked phrase", "second phrase"],
            ignoredKeywords: [],
            allowedWebPatterns: ["youtube.com", "github.com"],
            allowlistExemptsKeywords: true
        )
        #expect(matcher.contentFingerprint != differentMatcher.contentFingerprint)
    }
}
