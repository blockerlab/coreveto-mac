import CorePolicy
import Foundation
import Testing

private func buildDNSWireQuery(qname: String, qtype: UInt16, txID: UInt16 = 0x1234) -> Data {
    var data = Data()
    data.append(UInt8(txID >> 8))
    data.append(UInt8(txID & 0xFF))
    data.append(0x01) // RD=1
    data.append(0x00)
    data.append(0x00); data.append(0x01) // QDCOUNT=1
    data.append(0x00); data.append(0x00) // ANCOUNT=0
    data.append(0x00); data.append(0x00) // NSCOUNT=0
    data.append(0x00); data.append(0x00) // ARCOUNT=0
    for label in qname.split(separator: ".") {
        let utf8 = Array(label.utf8)
        data.append(UInt8(utf8.count))
        data.append(contentsOf: utf8)
    }
    data.append(0x00)
    data.append(UInt8(qtype >> 8))
    data.append(UInt8(qtype & 0xFF))
    data.append(0x00); data.append(0x01) // QCLASS=IN
    return data
}

@Suite("Batch M2: DNS Wire Codec, Filter Engine, & Boot Circuit Breaker Policy State")
struct BatchM2PolicyAndDNSTests {
    @Test("DNSWireCodec parses queries, builds CNAME+A responses, and guards compression pointer loops")
    func wireCodecRoundTripAndLoopGuard() throws {
        let queryPacket = buildDNSWireQuery(qname: "www.example.com", qtype: DNSRecordType.a, txID: 0xABCD)
        let parsed = try #require(DNSWireCodec.parseQuery(queryPacket))
        #expect(parsed.transactionID == 0xABCD)
        #expect(parsed.qname == "www.example.com")
        #expect(parsed.qtype == DNSRecordType.a)

        let built = DNSWireCodec.buildCnameAndAddressResponse(
            for: parsed,
            cnameTarget: "forcesafesearch.google.com",
            ipv4s: ["216.239.38.120"],
            ipv6s: [],
            ttl: 300
        )
        #expect(DNSWireCodec.extractCnameTargets(built) == ["forcesafesearch.google.com"])
        #expect(DNSWireCodec.extractAnswerIPAddresses(built).ipv4s == ["216.239.38.120"])
        #expect(DNSWireCodec.extractMinimumAnswerTTL(built) == 300)

        let rewrittenQuery = DNSWireCodec.rewriteTransactionID(queryPacket, to: 0xBEEF)
        let reparsed = try #require(DNSWireCodec.parseQuery(rewrittenQuery))
        #expect(reparsed.transactionID == 0xBEEF)
        let rewrittenResponse = DNSWireCodec.rewriteTransactionID(built, to: 0xBEEF)
        #expect(rewrittenResponse[0] == 0xBE && rewrittenResponse[1] == 0xEF)

        // Malformed self-referential pointer loop inside ANCOUNT=1 must not crash or loop infinitely.
        var evil = Data(queryPacket)
        evil[6] = 0x00; evil[7] = 0x01 // ANCOUNT=1
        evil.append(contentsOf: [0xC0, UInt8(queryPacket.count & 0xFF)]) // Pointer to itself
        evil.append(contentsOf: [0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x02, 0xC0, UInt8(queryPacket.count & 0xFF)])
        let cnames = DNSWireCodec.extractCnameTargets(evil)
        #expect(cnames.isEmpty)
    }

    @Test("DNSFilterEngine enforces HTTPS/SVCB stripping, SafeSearch non-A/AAAA preservation, CNAME chasing, and Unrestricted YouTube override")
    func filterEngineRulesAndOverrides() {
        var config = PolicyConfiguration.default
        config.dns.enforcementEnabled = true
        config.dns.firewallMode = .allowlistOnly
        config.dns.provider = .cleanBrowsingFamily
        config.dns.allowedDomains = ["allowed.example"]
        config.webFilter.allowedWebPatterns = ["allowed.example"]
        config.webFilter.blockedDomains = ["explicit-bad.example"]
        config.browserHardening.youtubeMode = .unrestricted
        config.webFilter.safeSearchEnforced = true

        let engine = DNSFilterEngine(
            configuration: config,
            remoteBundle: RemoteBlocklistBundle(
                revisionID: "test",
                highPriorityDomains: [],
                domains: ["remote-bad.example", "cdn-bypass.unrelated.net"],
                keywords: [],
                urlSubstrings: [],
                unmanagedBrowserTokens: []
            )
        )

        // 1. HTTPS / SVCB stripped cleanly on any blocked or filtered policy.
        #expect(engine.evaluate(qname: "allowed.example", qtype: DNSRecordType.https).kind == .returnNodata)
        #expect(engine.evaluate(qname: "allowed.example", qtype: DNSRecordType.svcb).kind == .returnNodata)

        // 2. Non-allowlisted domain is blocked in AllowlistOnly without captive grace, but captive probe passes during captive grace.
        #expect(engine.evaluate(qname: "captive.apple.com", qtype: DNSRecordType.a).kind == .blockSinkhole)
        let captiveGraceEngine = DNSFilterEngine(configuration: config, remoteBundle: .empty, captivePortalGraceActive: true)
        #expect(captiveGraceEngine.evaluate(qname: "captive.apple.com", qtype: DNSRecordType.a).kind == .forwardUpstream)

        // 3. DoH canary domain blocked.
        #expect(engine.evaluate(qname: "use-application-dns.net", qtype: DNSRecordType.a).kind == .blockSinkhole)

        // 4. SafeSearch rewrites A/AAAA/CNAME on google.com, but preserves non-address types like MX/TXT.
        config.dns.firewallMode = .standard
        let safeEngine = DNSFilterEngine(configuration: config, remoteBundle: .empty)
        let safeDecision = safeEngine.evaluate(qname: "www.google.com", qtype: DNSRecordType.a)
        #expect(safeDecision.kind == .rewriteSafeSearchCname)
        #expect(safeDecision.cnameTarget == "forcesafesearch.google.com")
        #expect(safeEngine.evaluate(qname: "www.google.com", qtype: DNSRecordType.mx).kind == .forwardUpstream)
        #expect(safeEngine.evaluate(qname: "www.google.com", qtype: DNSRecordType.txt).kind == .forwardUpstream)

        // 5. AllowlistOnly CNAME chasing blocks CNAME cloaking targeting blocked domains while permitting unblocked CDN CNAMEs.
        #expect(engine.evaluate(qname: "allowed.example", qtype: DNSRecordType.a).kind == .forwardUpstream)
        #expect(engine.evaluateCnameTarget("cdn-bypass.unrelated.net").kind == .blockSinkhole)
        #expect(engine.evaluateCnameTarget("d1234.cloudfront.net").kind == .forwardUpstream)
        #expect(engine.evaluateCnameTarget("edge.allowed.example").kind == .forwardUpstream)

        // 6. Unrestricted YouTube provider override respects non-forcing providers and switches forcing providers.
        let cbOverride = SafeSearchDNSCatalog.unrestrictedYouTubeUpstreamOverride(for: .cleanBrowsingFamily)
        #expect(cbOverride?.url.contains("adult-filter") == true)
        #expect(SafeSearchDNSCatalog.forcesUpstreamYouTubeRestriction(.cleanBrowsingFamily) == true)
        let cdOverride = SafeSearchDNSCatalog.unrestrictedYouTubeUpstreamOverride(for: .controlDFamily)
        #expect(cdOverride?.url.contains("/p2") == true)
        #expect(SafeSearchDNSCatalog.forcesUpstreamYouTubeRestriction(.controlDFamily) == true)
        let agOverride = SafeSearchDNSCatalog.unrestrictedYouTubeUpstreamOverride(for: .adGuardFamily)
        #expect(agOverride?.url == DNSProvider.cloudflareFamily.serverURL)
        #expect(agOverride?.addresses == DNSProvider.cloudflareFamily.serverAddresses)
        #expect(SafeSearchDNSCatalog.forcesUpstreamYouTubeRestriction(.adGuardFamily) == true)
        #expect(SafeSearchDNSCatalog.unrestrictedYouTubeUpstreamOverride(for: .cloudflareFamily) == nil)
        #expect(SafeSearchDNSCatalog.forcesUpstreamYouTubeRestriction(.cloudflareFamily) == false)
        #expect(SafeSearchDNSCatalog.forcesUpstreamYouTubeRestriction(.cleanBrowsingAdult) == false)
        #expect(SafeSearchDNSCatalog.forcesUpstreamYouTubeRestriction(.quad9) == false)
    }

    @Test("BootHealthCircuitBreakerState and AppUpdateStatus preserve backward-compatible decoding and clean lifecycle")
    func bootBreakerPolicyAndBackwardCompatDecoding() throws {
        var engine = PolicyEngine()
        let base = Date(timeIntervalSince1970: 1_750_000_000)

        engine.recordDaemonBootStart(at: base)
        engine.recordDaemonBootStart(at: base.addingTimeInterval(60))
        engine.recordDaemonBootStart(at: base.addingTimeInterval(120))
        #expect(engine.bootCircuitBreaker.recentDaemonBootTimestamps.count == 3)

        // Confirming healthy boot clears counter before tripping.
        #expect(engine.confirmHealthyBoot() == true)
        #expect(engine.bootCircuitBreaker.recentDaemonBootTimestamps.isEmpty)

        // Tripping records audit entry and manual re-arm restores clean state.
        engine.tripBootCircuitBreaker(reason: "Test crash loop", at: base.addingTimeInterval(200))
        #expect(engine.bootCircuitBreaker.isTripped == true)
        #expect(engine.bootCircuitBreaker.tripReason == "Test crash loop")

        engine.rearmBootCircuitBreaker(at: base.addingTimeInterval(250))
        #expect(engine.bootCircuitBreaker.isTripped == false)
        #expect(engine.bootCircuitBreaker.tripReason == nil)

        // Old AppUpdateStatus JSON without progress fields decodes cleanly.
        let legacyUpdateJSON = """
        {
          "currentVersion": "1.2.0",
          "latestVersion": "1.3.0",
          "updateAvailable": true,
          "checkedAt": "2026-01-01T00:00:00Z"
        }
        """
        let decodedUpdate = try CoreGuardCodec.makeDecoder().decode(AppUpdateStatus.self, from: Data(legacyUpdateJSON.utf8))
        #expect(decodedUpdate.isBusy == false)
        #expect(decodedUpdate.state == "Idle")
        #expect(decodedUpdate.downloadedBytes == nil)
    }

    @Test("DNSPolicy legacy decode, NextDNS profile ID normalization, and DNS bundle + QUIC opt-out cooldowns")
    func dnsSimplificationBundleQuicOptOutAndNextDNS() throws {
        // 1. Legacy DNSPolicy JSON without allowQUICCompatibilityOptOut decodes with false
        let legacyDNSJSON = """
        {
          "enforcementEnabled": true,
          "provider": { "cleanBrowsingFamily": {} },
          "pfPortBlockEnabled": true,
          "captivePortalBypassAllowed": true,
          "firewallMode": "strictAntiBypass",
          "blockQUICAndDoHBypassIPs": true
        }
        """
        let decodedDNS = try CoreGuardCodec.makeDecoder().decode(DNSPolicy.self, from: Data(legacyDNSJSON.utf8))
        #expect(decodedDNS.allowQUICCompatibilityOptOut == false)
        #expect(decodedDNS.isFullAntiBypassActive == true)
        #expect(decodedDNS.isEmergencyLockdownActive == false)

        // 2. NextDNS profile ID validation & URL normalization
        #expect(DNSProvider.normalizeNextDNSProfileID("A1B2C3") == "a1b2c3")
        #expect(DNSProvider.normalizeNextDNSProfileID("https://dns.nextdns.io/A1B2C3") == "a1b2c3")
        #expect(DNSProvider.normalizeNextDNSProfileID("https://dns.nextdns.io/a1b2c3/MacBook-Pro") == "a1b2c3")
        #expect(DNSProvider.normalizeNextDNSProfileID("dns.nextdns.io/deadbf") == "deadbf")
        #expect(DNSProvider.normalizeNextDNSProfileID("12345") == nil)
        #expect(DNSProvider.normalizeNextDNSProfileID("zzzzzz") == nil)
        #expect(DNSProvider.normalizeNextDNSProfileID("https://dns.example/a1b2c3") == nil)
        #expect(DNSProvider.normalizeNextDNSProfileID("") == nil)

        let nextDNS = try #require(DNSProvider.nextDNS(profileID: "https://dns.nextdns.io/A1B2C3/Device"))
        #expect(nextDNS.serverURL == "https://dns.nextdns.io/a1b2c3")
        #expect(nextDNS.serverAddresses == DNSProvider.nextDNSServerAddresses)
        #expect(nextDNS.extractedNextDNSProfileID == "a1b2c3")

        // 3. Bundle enable applies full anti-bypass immediately; bundle disable queues 1 Critical cooldown
        var engine = PolicyEngine()
        let t0 = Date(timeIntervalSince1970: 1_760_000_000)

        // Configure emergency passcode while no restrictions are active yet (immediate)
        _ = try engine.submit(.setPasscode(newPasscode: "secret123", currentPasscode: nil), at: t0)

        let enableOutcome = try engine.submit(.setDNSProtectionBundle(true), at: t0.addingTimeInterval(1))
        guard case .appliedImmediately = enableOutcome else {
            Issue.record("Expected immediate apply for setDNSProtectionBundle(true)")
            return
        }
        #expect(engine.configuration.dns.enforcementEnabled == true)
        #expect(engine.configuration.dns.pfPortBlockEnabled == true)
        #expect(engine.configuration.dns.blockQUICAndDoHBypassIPs == true)
        #expect(engine.configuration.dns.firewallMode == .strictAntiBypass)
        #expect(engine.configuration.dns.allowQUICCompatibilityOptOut == false)
        #expect(engine.configuration.dns.isFullAntiBypassActive == true)

        // Enabling QUIC compatibility opt-out requires Critical cooldown
        let quicOptOutOutcome = try engine.submit(.setAllowQUICCompatibilityOptOut(true), at: t0.addingTimeInterval(5))
        guard case let .queuedPending(quicChange) = quicOptOutOutcome else {
            Issue.record("Expected Critical cooldown for setAllowQUICCompatibilityOptOut(true)")
            return
        }
        #expect(quicChange.tier == .critical)
        #expect(quicChange.mutation.isDNSOrFirewallRelated == true)
        try engine.confirmPendingChange(id: quicChange.id, at: quicChange.readyAt)
        #expect(engine.configuration.dns.allowQUICCompatibilityOptOut == true)
        #expect(engine.configuration.dns.isFullAntiBypassActive == false)

        // Check #2: setDNSProtectionBundle(true) when allowQUICCompatibilityOptOut == true is a real tightening change (NOT .noOp)
        let restoreOutcome = try engine.submit(.setDNSProtectionBundle(true), at: quicChange.readyAt.addingTimeInterval(5))
        guard case .appliedImmediately = restoreOutcome else {
            Issue.record("Expected setDNSProtectionBundle(true) to re-block QUIC immediately, not return .noOp")
            return
        }
        #expect(engine.configuration.dns.allowQUICCompatibilityOptOut == false)

        // Check #2: setDNSProtectionBundle(true) preserves active Allowlist-Only lockdown without downgrading or loosening
        let lockOutcome = try engine.submit(.setFirewallMode(.allowlistOnly), at: quicChange.readyAt.addingTimeInterval(10))
        guard case .appliedImmediately = lockOutcome else {
            Issue.record("Expected immediate escalation to allowlistOnly")
            return
        }
        let bundleWhileLocked = try engine.submit(.setDNSProtectionBundle(true), at: quicChange.readyAt.addingTimeInterval(15))
        #expect(bundleWhileLocked == .noOp)
        #expect(engine.configuration.dns.firewallMode == .allowlistOnly)

        // Turning bundle OFF while Allowlist-Only is active queues 1 Critical cooldown naming Emergency Lockdown, respects Commitment Lock, and supports passcode override
        let lockUntil = quicChange.readyAt.addingTimeInterval(86_400)
        _ = try engine.submit(.lockFocusSession(until: lockUntil), at: quicChange.readyAt.addingTimeInterval(20))

        let disableOutcome = try engine.submit(.setDNSProtectionBundle(false), at: quicChange.readyAt.addingTimeInterval(30))
        guard case let .queuedPending(disableChange) = disableOutcome else {
            Issue.record("Expected single Critical cooldown for setDNSProtectionBundle(false)")
            return
        }
        #expect(engine.pendingChanges.count == 1)
        #expect(disableChange.tier == .critical)
        #expect(disableChange.readyAt >= lockUntil)
        #expect(disableChange.mutation.summary == "Disable DNS Filtering, Firewall & Emergency Lockdown")
        #expect(disableChange.mutation.isDNSOrFirewallRelated == true)

        #expect(throws: PolicyError.self) {
            try engine.confirmPendingChange(id: disableChange.id, at: quicChange.readyAt.addingTimeInterval(15_000))
        }
        try engine.overridePendingChange(id: disableChange.id, passcode: "secret123", at: quicChange.readyAt.addingTimeInterval(35))
        #expect(engine.configuration.dns.hasActiveRestrictions == false)
        #expect(engine.configuration.dns.firewallMode == .standard)
        #expect(engine.configuration.dns.allowQUICCompatibilityOptOut == false)
    }

    @Test("setUnifiedCooldownDelay applies immediately when unrestricted or raising, and queues asymmetrically when lowering")
    func unifiedCooldownDelayAsymmetricRules() throws {
        let t0 = Date(timeIntervalSince1970: 1_760_200_000)
        var engine = PolicyEngine()

        // 1. With no active restrictions, setting unified delay applies immediately (both lower & raise)
        let initialSet = try engine.submit(.setUnifiedCooldownDelay(1_800), at: t0)
        guard case .appliedImmediately = initialSet else {
            Issue.record("Expected immediate apply with no active restrictions")
            return
        }
        #expect(engine.cooldown.standardDelay == 1_800)
        #expect(engine.cooldown.criticalMinimumDelay == 1_800)

        // 2. Enable a restriction; raising >= both delays still applies immediately
        _ = try engine.submit(.setSafeSearchEnforced(true), at: t0.addingTimeInterval(1))
        let raiseOutcome = try engine.submit(.setUnifiedCooldownDelay(7_200), at: t0.addingTimeInterval(2))
        guard case .appliedImmediately = raiseOutcome else {
            Issue.record("Expected immediate apply when raising unified delay")
            return
        }
        #expect(engine.cooldown.standardDelay == 7_200)
        #expect(engine.cooldown.criticalMinimumDelay == 7_200)

        // 3. Lowering below criticalMinimumDelay while restricted queues at .critical
        let lowerCritical = try engine.submit(.setUnifiedCooldownDelay(1_200), at: t0.addingTimeInterval(3))
        guard case let .queuedPending(criticalChange) = lowerCritical else {
            Issue.record("Expected .critical queued change when lowering below criticalMinimumDelay")
            return
        }
        #expect(criticalChange.tier == .critical)
        #expect(criticalChange.mutation == .setUnifiedCooldownDelay(1_200))
        try engine.confirmPendingChange(id: criticalChange.id, at: criticalChange.readyAt)
        #expect(engine.cooldown.standardDelay == 1_200)
        #expect(engine.cooldown.criticalMinimumDelay == 1_200)

        // 4. Lowering only standardDelay (criticalMinimumDelay <= newDelay < standardDelay) queues at .standard
        let raiseStdOnly = try engine.submit(.setStandardDelay(3_600), at: criticalChange.readyAt.addingTimeInterval(5))
        guard case .appliedImmediately = raiseStdOnly else {
            Issue.record("Expected immediate standardDelay raise")
            return
        }
        #expect(engine.cooldown.standardDelay == 3_600)
        #expect(engine.cooldown.criticalMinimumDelay == 1_200)

        let lowerStdOnly = try engine.submit(.setUnifiedCooldownDelay(1_800), at: criticalChange.readyAt.addingTimeInterval(10))
        guard case let .queuedPending(stdChange) = lowerStdOnly else {
            Issue.record("Expected .standard queued change when lowering only standardDelay")
            return
        }
        #expect(stdChange.tier == .standard)
        try engine.confirmPendingChange(id: stdChange.id, at: stdChange.readyAt)
        #expect(engine.cooldown.standardDelay == 1_800)
        #expect(engine.cooldown.criticalMinimumDelay == 1_800)
    }

    @Test("BrowserDoHPolicyMode decodes legacy forceBrowserDoH JSON, enforces asymmetric cooldowns, and autoInstallVerifiedUpdates applies immediately")
    func browserDoHModeLegacyDecodeAndCooldowns() throws {
        // Legacy JSON with forceBrowserDoH: true -> .directProvider
        var encoded = try JSONSerialization.jsonObject(
            with: CoreGuardCodec.makeEncoder().encode(BrowserHardeningPolicy(forceBrowserDoH: true))
        ) as! [String: Any]
        encoded.removeValue(forKey: "browserDoHMode")
        encoded.removeValue(forKey: "forcedExtensionAddedAt")
        encoded["forceBrowserDoH"] = true
        let decodedDirect = try CoreGuardCodec.makeDecoder().decode(
            BrowserHardeningPolicy.self,
            from: JSONSerialization.data(withJSONObject: encoded)
        )
        #expect(decodedDirect.browserDoHMode == .directProvider)
        #expect(decodedDirect.forceBrowserDoH == true)

        // Legacy JSON with forceBrowserDoH: false -> .localProxy
        encoded["forceBrowserDoH"] = false
        let decodedProxy = try CoreGuardCodec.makeDecoder().decode(
            BrowserHardeningPolicy.self,
            from: JSONSerialization.data(withJSONObject: encoded)
        )
        #expect(decodedProxy.browserDoHMode == .localProxy)
        #expect(decodedProxy.forceBrowserDoH == false)

        // recommendedHardened defaults to .localProxy so YouTube Split-DNS works out of the box
        #expect(PolicyConfiguration.recommendedHardened.browserHardening.browserDoHMode == .localProxy)
        #expect(PolicyConfiguration.recommendedHardened.browserHardening.forceBrowserDoH == false)

        // Asymmetric cooldowns
        let t0 = Date(timeIntervalSince1970: 1_760_500_000)
        var engine = PolicyEngine(configuration: .recommendedHardened)

        // .localProxy -> .directProvider requires Standard cooldown
        let toDirect = try engine.submit(.setBrowserDoHMode(.directProvider), at: t0)
        guard case let .queuedPending(directChange) = toDirect else {
            Issue.record("Expected Standard cooldown for localProxy -> directProvider")
            return
        }
        #expect(directChange.tier == .standard)
        try engine.confirmPendingChange(id: directChange.id, at: directChange.readyAt)
        #expect(engine.configuration.browserHardening.browserDoHMode == .directProvider)

        // .directProvider -> .localProxy applies immediately (tightening)
        let backToProxy = try engine.submit(.setBrowserDoHMode(.localProxy), at: directChange.readyAt.addingTimeInterval(5))
        guard case .appliedImmediately = backToProxy else {
            Issue.record("Expected immediate apply for directProvider -> localProxy")
            return
        }
        #expect(engine.configuration.browserHardening.browserDoHMode == .localProxy)

        // .localProxy -> .unlocked requires Critical cooldown
        let toUnlocked = try engine.submit(.setBrowserDoHMode(.unlocked), at: directChange.readyAt.addingTimeInterval(10))
        guard case let .queuedPending(unlockChange) = toUnlocked else {
            Issue.record("Expected Critical cooldown for localProxy -> unlocked")
            return
        }
        #expect(unlockChange.tier == .critical)
        #expect(unlockChange.mutation.isDNSOrFirewallRelated == true)
        try engine.confirmPendingChange(id: unlockChange.id, at: unlockChange.readyAt)
        #expect(engine.configuration.browserHardening.browserDoHMode == .unlocked)
        #expect(engine.configuration.browserHardening.forceBrowserDoH == false)

        // autoInstallVerifiedUpdates toggles immediately both ways
        let onAuto = try engine.submit(.setAutoInstallVerifiedUpdates(true), at: unlockChange.readyAt.addingTimeInterval(5))
        guard case .appliedImmediately = onAuto else {
            Issue.record("Expected immediate apply for autoInstallVerifiedUpdates(true)")
            return
        }
        #expect(engine.configuration.shields.autoInstallVerifiedUpdates == true)
        let offAuto = try engine.submit(.setAutoInstallVerifiedUpdates(false), at: unlockChange.readyAt.addingTimeInterval(10))
        guard case .appliedImmediately = offAuto else {
            Issue.record("Expected immediate apply for autoInstallVerifiedUpdates(false)")
            return
        }
        #expect(engine.configuration.shields.autoInstallVerifiedUpdates == false)
    }

    @Test("DNSFilterEngine exempts YouTube Split-DNS override host in both unrestricted and moderate modes")
    func dnsFilterExemptsYouTubeOverrideInModerateMode() {
        var config = PolicyConfiguration.default
        config.dns.enforcementEnabled = true
        config.dns.provider = .adGuardFamily
        config.dns.blockQUICAndDoHBypassIPs = true
        config.browserHardening.youtubeMode = .moderate

        let engine = DNSFilterEngine(
            configuration: config,
            dynamicDoHBypassDomains: ["family.cloudflare-dns.com", "dns.google"]
        )
        #expect(!engine.blockedDomains.contains("family.cloudflare-dns.com"))
        #expect(engine.blockedDomains.contains("dns.google"))
        #expect(engine.evaluate(qname: "dns.google", qtype: DNSRecordType.a).kind == .blockSinkhole)
        #expect(engine.evaluate(qname: "www.youtube.com", qtype: DNSRecordType.a).kind == .rewriteSafeSearchCname)
        // Parent canary domain stays sinkholed for browsers while coreguardd connects by IP.
        #expect(engine.evaluate(qname: "family.cloudflare-dns.com", qtype: DNSRecordType.a).kind == .blockSinkhole)
    }
}
