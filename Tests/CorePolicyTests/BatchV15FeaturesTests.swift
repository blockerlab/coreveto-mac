import Foundation
import Testing
@testable import CorePolicy

@Suite("v1.5 Policy Features: Starter Profiles, TTL Rewrite, Bypass Domains & Habit Insights")
struct BatchV15FeaturesTests {
    @Test("All 4 Starter Profiles round-trip as portable JSON and apply cleanly when unlocked")
    func starterProfilesRoundTripAndImportCleanly() throws {
        let encoder = CoreGuardCodec.makePrettyEncoder()
        let decoder = CoreGuardCodec.makeDecoder()
        let now = Date(timeIntervalSince1970: 1_760_000_000)

        for preset in StarterProfileCatalog.allPresets {
            let payload = preset.makeBackupPayload(at: now)
            let data = try encoder.encode(payload)
            let decoded = try decoder.decode(CoreGuardBackupPayload.self, from: data)
            #expect(decoded.configuration == payload.configuration)
            #expect(decoded.cooldown == payload.cooldown)

            var engine = PolicyEngine(configuration: .default, cooldown: try CooldownSettings())
            let (applied, queued) = engine.importBackup(decoded, at: now)
            #expect(applied > 0)
            #expect(queued == 0)
            #expect(engine.configuration.dns.enforcementEnabled == true)
            #expect(engine.configuration.browserHardening.managedBrowsersEnabled == true)
        }
    }

    @Test("Switching from Strict Unbypassable down to Focus & Study obeys SEC-07 cooldown")
    func starterProfileDowngradeRespectsCooldown() throws {
        let now = Date(timeIntervalSince1970: 1_760_000_000)
        var engine = PolicyEngine(configuration: .default, cooldown: try CooldownSettings())
        _ = engine.importBackup(StarterProfilePreset.strictUnbypassable.makeBackupPayload(at: now), at: now)
        #expect(engine.configuration.shields.blockTerminalAndActivityMonitorWhenLocked == true)
        #expect(engine.configuration.browserHardening.allowSafari == false)
        #expect(engine.cooldown.criticalMinimumDelay == 1440 * 60)

        let preview = StarterProfileCatalog.previewDiff(
            preset: .focusAndStudy,
            against: engine.configuration,
            currentCooldown: engine.cooldown
        )
        #expect(preview.warningMessage?.contains("Active shields detected") == true)

        let (_, queued) = engine.importBackup(StarterProfilePreset.focusAndStudy.makeBackupPayload(at: now), at: now)
        #expect(queued > 0)
        #expect(engine.configuration.shields.blockTerminalAndActivityMonitorWhenLocked == true)
        #expect(engine.configuration.browserHardening.allowSafari == false)
    }

    @Test("DNSWireCodec.rewriteTransactionIDAndTTLs decrements TTLs, applies fixed stale TTL, and preserves EDNS0 OPT bytes")
    func dnsWireCodecTTLRewritingPreservesOPT() throws {
        func makeQuery(qname: String, qtype: UInt16, txID: UInt16) -> Data {
            var pkt = Data([
                UInt8((txID >> 8) & 0xFF), UInt8(txID & 0xFF),
                0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            ])
            for label in qname.split(separator: ".") {
                pkt.append(UInt8(label.utf8.count))
                pkt.append(contentsOf: label.utf8)
            }
            pkt.append(0)
            pkt.append(UInt8((qtype >> 8) & 0xFF))
            pkt.append(UInt8(qtype & 0xFF))
            pkt.append(contentsOf: [0x00, 0x01])
            return pkt
        }

        let query = try #require(DNSWireCodec.parseQuery(makeQuery(qname: "example.com", qtype: DNSRecordType.a, txID: 0x1234)))
        var response = DNSWireCodec.buildAddressResponse(for: query, ipv4s: ["93.184.216.34"], ipv6s: [], ttl: 120)
        // Append an EDNS0 OPT record (type 41, UDP payload 4096, TTL bytes encoding ext-rcode/version/DO bit)
        let optTTLBytes: [UInt8] = [0x00, 0x00, 0x80, 0x00]
        response[11] = 1 // arCount = 1
        response.append(contentsOf: [
            0x00,       // root name
            0x00, 0x29, // TYPE = OPT (41)
            0x10, 0x00, // CLASS = 4096
            optTTLBytes[0], optTTLBytes[1], optTTLBytes[2], optTTLBytes[3],
            0x00, 0x00, // RDLEN = 0
        ])

        let decremented = DNSWireCodec.rewriteTransactionIDAndTTLs(response, transactionID: 0xABCD, ttlDecrement: 45)
        #expect(decremented[0] == 0xAB && decremented[1] == 0xCD)
        #expect(DNSWireCodec.extractMinimumAnswerTTL(decremented) == 75)
        let decOptStart = decremented.count - 6
        #expect(Array(decremented[decOptStart..<(decOptStart + 4)]) == optTTLBytes)

        let clamped = DNSWireCodec.rewriteTransactionIDAndTTLs(response, transactionID: 0x2222, ttlDecrement: 999)
        #expect(DNSWireCodec.extractMinimumAnswerTTL(clamped) >= 1)
        // Verify raw A-record TTL wire bytes are 1 (extractMinimumAnswerTTL clamps floor to 15)
        let optOffset = clamped.count - 11
        let aTTLOffset = optOffset - 10
        #expect(clamped[aTTLOffset] == 0 && clamped[aTTLOffset + 1] == 0 && clamped[aTTLOffset + 2] == 0 && clamped[aTTLOffset + 3] == 1)

        let stale = DNSWireCodec.rewriteTransactionIDAndTTLs(response, transactionID: 0x3333, fixedTTL: 30)
        #expect(DNSWireCodec.extractMinimumAnswerTTL(stale) == 30)
        let staleOptStart = stale.count - 6
        #expect(Array(stale[staleOptStart..<(staleOptStart + 4)]) == optTTLBytes)
    }

    @Test("DNSFilterEngine merges dynamicDoHBypassDomains while sparing explicit allowedDomains and empty-addr customDoH")
    func dnsFilterEngineDynamicDoHBypassDomains() throws {
        var config = PolicyConfiguration.default
        config.dns.enforcementEnabled = true
        config.dns.provider = .cleanBrowsingFamily
        config.dns.blockQUICAndDoHBypassIPs = true
        config.dns.allowedDomains = ["allowed-vpn.example"]
        config.browserHardening.youtubeMode = .unrestricted

        let engine = DNSFilterEngine(
            configuration: config,
            dynamicDoHBypassDomains: ["sneaky-doh.example", "allowed-vpn.example", "doh.cleanbrowsing.org"]
        )
        #expect(engine.evaluate(qname: "sneaky-doh.example", qtype: DNSRecordType.a).kind == .blockSinkhole)
        #expect(engine.evaluate(qname: "allowed-vpn.example", qtype: DNSRecordType.a).kind == .forwardUpstream)

        var customConfig = PolicyConfiguration.default
        customConfig.dns.enforcementEnabled = true
        customConfig.dns.provider = .customDoH(displayName: "Bootstrap", serverURL: "https://my-doh.example/dns-query", serverAddresses: [])
        customConfig.dns.blockQUICAndDoHBypassIPs = true
        let customEngine = DNSFilterEngine(
            configuration: customConfig,
            dynamicDoHBypassDomains: ["my-doh.example", "other-doh.example"]
        )
        #expect(customEngine.evaluate(qname: "my-doh.example", qtype: DNSRecordType.a).kind == .forwardUpstream)
        #expect(customEngine.evaluate(qname: "other-doh.example", qtype: DNSRecordType.a).kind == .blockSinkhole)
    }

    @Test("HabitInsightsEngine coalesces 5-minute bursts, detects midnight-wrapping peak window, and counts cooldown saves")
    func habitInsightsCoalescingAndPeakWindow() throws {
        var cal = Calendar(identifier: .gregorian)
        cal.timeZone = try #require(TimeZone(secondsFromGMT: 0))

        func makeDate(day: Int, hour: Int, minute: Int, second: Int = 0) throws -> Date {
            try #require(cal.date(from: DateComponents(year: 2026, month: 12, day: day, hour: hour, minute: minute, second: second)))
        }

        // 40 rapid keyword events within 2 minutes -> 1 episode!
        var events: [BlockedEventRecord] = []
        let burstBase = try makeDate(day: 20, hour: 23, minute: 10)
        for i in 0..<40 {
            events.append(BlockedEventRecord(
                timestamp: burstBase.addingTimeInterval(Double(i * 2)),
                kind: .keywordMatch,
                target: "social-feed",
                reason: "Matched keyword"
            ))
        }
        // Another episode 6 minutes later (same hour 23)
        events.append(BlockedEventRecord(
            timestamp: try makeDate(day: 20, hour: 23, minute: 25),
            kind: .processTerminated,
            target: "GameLauncher",
            reason: "Blocked",
            displayName: "GameLauncher"
        ))
        // 3rd episode in hour 00 (next morning)
        events.append(BlockedEventRecord(
            timestamp: try makeDate(day: 21, hour: 0, minute: 20),
            kind: .processTerminated,
            target: "GameLauncher",
            reason: "Blocked",
            displayName: "GameLauncher"
        ))
        // 4th episode in hour 00 + 2 tamper attempts
        events.append(BlockedEventRecord(
            timestamp: try makeDate(day: 21, hour: 0, minute: 40),
            kind: .processTerminated,
            target: "GameLauncher",
            reason: "Blocked",
            displayName: "GameLauncher"
        ))
        events.append(BlockedEventRecord(
            timestamp: try makeDate(day: 21, hour: 12, minute: 0),
            kind: .tamperAttempt,
            target: "Terminal",
            reason: "Anti-tamper"
        ))
        events.append(BlockedEventRecord(
            timestamp: try makeDate(day: 21, hour: 15, minute: 0),
            kind: .tamperAttempt,
            target: "Activity Monitor",
            reason: "Anti-tamper"
        ))

        let audit: [AuditEntry] = [
            AuditEntry(timestamp: try makeDate(day: 20, hour: 22, minute: 0), kind: .cancelledPending, tier: .critical, summary: "Cancelled"),
            AuditEntry(timestamp: try makeDate(day: 20, hour: 22, minute: 30), kind: .expiredPending, tier: .standard, summary: "Expired"),
            AuditEntry(timestamp: try makeDate(day: 20, hour: 23, minute: 0), kind: .appliedImmediately, tier: nil, summary: "Applied"),
        ]

        let report = HabitInsightsEngine.analyze(
            blockedEvents: events,
            auditLog: audit,
            configuration: .default,
            calendar: cal
        )

        #expect(report.totalRawEvents == 45)
        #expect(report.totalEpisodes == 6)
        #expect(report.cooldownSavesCount == 2)
        #expect(report.tamperAttemptsCount == 2)
        #expect(report.heatmap.count == 168)

        let peak = try #require(report.peakWindow)
        #expect(peak.startHour == 23)
        #expect(peak.endHour == 1)
        #expect(peak.suggestedLockStartHour == 22)
        #expect(peak.suggestedLockStartMinute == 30)
        #expect(peak.suggestedLockEndHour == 1)

        #expect(report.suggestions.contains { $0.id == "peak-window-23" })
        #expect(report.suggestions.contains { $0.id == "raise-tamper-strict" })
        #expect(report.suggestions.contains { $0.id == "always-block-gamelauncher" })
    }
}
