import Foundation
import Testing
@testable import CorePolicy

@Suite("Mixed App Switches (Telegram, Reddit, Discord, ...)")
struct MixedServiceTests {
    private let baseTime = Date(timeIntervalSince1970: 1_700_000_000)

    @Test("Every service is OFF by default and legacy state JSON without the key still decodes")
    func offByDefaultAndLegacyDecoding() throws {
        #expect(PolicyConfiguration.default.webFilter.mixedServiceBlocks.isEmpty)
        #expect(PolicyConfiguration.recommendedHardened.webFilter.mixedServiceBlocks.isEmpty)
        for service in MixedService.allCases {
            #expect(PolicyConfiguration.recommendedHardened.webFilter.mixedServiceScope(for: service) == nil)
        }
        #expect(PolicyConfiguration.default.webFilter.mixedServiceBlockedDomains.isEmpty)
        #expect(PolicyConfiguration.default.webFilter.mixedServiceBlockedAppTokens.isEmpty)

        // Round-trip an old WebFilterPolicy that predates `mixedServiceBlocks`
        let encoded = try CoreGuardCodec.makeEncoder().encode(WebFilterPolicy())
        var object = try #require(JSONSerialization.jsonObject(with: encoded) as? [String: Any])
        object.removeValue(forKey: "mixedServiceBlocks")
        let legacyData = try JSONSerialization.data(withJSONObject: object)
        let decoded = try CoreGuardCodec.makeDecoder().decode(WebFilterPolicy.self, from: legacyData)
        #expect(decoded.mixedServiceBlocks.isEmpty)
    }

    @Test("Scope decides whether the app, the web version, or both are blocked")
    func scopeControlsAppAndWebCoverage() {
        var web = WebFilterPolicy()

        web.setMixedServiceScope(.appOnly, for: .telegram)
        #expect(web.mixedServiceBlockedAppTokens.contains("Telegram"))
        #expect(web.mixedServiceBlockedAppTokens.contains("org.telegram.desktop"))
        #expect(!web.mixedServiceBlockedDomains.contains("web.telegram.org"))
        #expect(web.hasActiveRestrictions)

        web.setMixedServiceScope(.webOnly, for: .telegram)
        #expect(web.mixedServiceBlockedAppTokens.isEmpty)
        #expect(web.mixedServiceBlockedDomains.contains("web.telegram.org"))
        #expect(web.mixedServiceBlockedDomains.contains("t.me"))
        #expect(web.effectiveBlockedDomains.contains("web.telegram.org"))
        #expect(web.mixedServiceHostDomains.contains("web.telegram.org"))

        web.setMixedServiceScope(.appAndWeb, for: .reddit)
        #expect(web.mixedServiceBlockedDomains.contains("reddit.com"))
        #expect(web.mixedServiceBlockedAppTokens.contains("com.reddit.Reddit"))

        // A sub-path allowlist exception keeps the parent host out of /etc/hosts so the browser policy handles it
        web.allowedWebPatterns = ["reddit.com/r/swift"]
        #expect(!web.mixedServiceHostDomains.contains("reddit.com"))
        #expect(web.mixedServiceBlockedDomains.contains("reddit.com"))

        web.setMixedServiceScope(nil, for: .telegram)
        web.setMixedServiceScope(nil, for: .reddit)
        #expect(web.mixedServiceBlocks.isEmpty)
        #expect(!web.hasActiveRestrictions)
    }

    @Test("Enabling or widening is immediate; disabling or narrowing waits out Standard Delay")
    func cooldownAsymmetry() throws {
        let cooldown = try CooldownSettings(standardDelay: 600, criticalMinimumDelay: 14_400)
        var engine = PolicyEngine(configuration: .default, cooldown: cooldown)

        // OFF -> App only: tightening, immediate
        guard case .appliedImmediately = try engine.submit(.setMixedServiceBlock(.discord, scope: .appOnly), at: baseTime) else {
            Issue.record("Expected immediate enable")
            return
        }
        #expect(engine.configuration.webFilter.mixedServiceScope(for: .discord) == .appOnly)

        // App only -> App + Web: widening, immediate
        guard case .appliedImmediately = try engine.submit(.setMixedServiceBlock(.discord, scope: .appAndWeb), at: baseTime) else {
            Issue.record("Expected immediate widening")
            return
        }
        #expect(engine.configuration.webFilter.mixedServiceScope(for: .discord) == .appAndWeb)

        // No-op when unchanged
        #expect(try engine.submit(.setMixedServiceBlock(.discord, scope: .appAndWeb), at: baseTime) == .noOp)
        #expect(try engine.submit(.setMixedServiceBlock(.telegram, scope: nil), at: baseTime) == .noOp)
        #expect(engine.pendingChanges.isEmpty)

        // App + Web -> Web only: narrowing, queued at the standard tier
        guard case let .queuedPending(narrow) = try engine.submit(.setMixedServiceBlock(.discord, scope: .webOnly), at: baseTime) else {
            Issue.record("Expected queued narrowing")
            return
        }
        #expect(narrow.tier == .standard)
        #expect(narrow.readyAt == baseTime.addingTimeInterval(600))
        #expect(engine.configuration.webFilter.mixedServiceScope(for: .discord) == .appAndWeb)

        // Confirm narrowing after delay -> Web only, then disabling is also queued at standard tier
        _ = try engine.confirmPendingChange(id: narrow.id, at: baseTime.addingTimeInterval(601))
        #expect(engine.configuration.webFilter.mixedServiceScope(for: .discord) == .webOnly)

        guard case let .queuedPending(disable) = try engine.submit(.setMixedServiceBlock(.discord, scope: nil), at: baseTime.addingTimeInterval(602)) else {
            Issue.record("Expected queued disable")
            return
        }
        #expect(disable.tier == .standard)
        #expect(engine.configuration.webFilter.mixedServiceScope(for: .discord) == .webOnly)

        // Confirming after the delay actually removes the switch
        _ = try engine.confirmPendingChange(id: disable.id, at: baseTime.addingTimeInterval(1_203))
        #expect(engine.configuration.webFilter.mixedServiceScope(for: .discord) == nil)
    }

    @Test("Service catalog is sane: every service has domains and app tokens, none are duplicated across services")
    func catalogSanity() {
        var seenDomains = Set<String>()
        for service in MixedService.allCases {
            #expect(!service.domains.isEmpty)
            #expect(!service.appTokens.isEmpty)
            #expect(!service.displayName.isEmpty)
            for domain in service.domains {
                #expect(domain == domain.lowercased())
                #expect(!domain.contains("/") && !domain.contains("*") && domain.contains("."))
                #expect(seenDomains.insert(domain).inserted, "Duplicate domain \(domain)")
            }
            for token in service.appTokens {
                #expect(token.count > 1, "Single-character app token would over-match")
            }
        }
    }

    @Test("Disabling scanTypedTextFields waits out cooldown; enabling applies immediately; legacy JSON defaults true")
    func scanTypedTextFieldsCooldownBehavior() throws {
        var engine = PolicyEngine(configuration: .default)
        #expect(engine.configuration.webFilter.scanTypedTextFields == true)

        // Turning off scanTypedTextFields is loosening -> queued
        guard case let .queuedPending(pending) = try engine.submit(.setScanTypedTextFields(false), at: baseTime) else {
            Issue.record("Expected disabling scanTypedTextFields to queue")
            return
        }
        #expect(pending.tier == .standard)
        #expect(engine.configuration.webFilter.scanTypedTextFields == true)

        _ = try engine.confirmPendingChange(id: pending.id, at: pending.readyAt.addingTimeInterval(1))
        #expect(engine.configuration.webFilter.scanTypedTextFields == false)

        // Turning back ON applies immediately
        _ = try engine.submit(.setScanTypedTextFields(true), at: pending.readyAt.addingTimeInterval(2))
        #expect(engine.configuration.webFilter.scanTypedTextFields == true)

        // Legacy JSON without scanTypedTextFields defaults to true
        let encoded = try CoreGuardCodec.makeEncoder().encode(WebFilterPolicy())
        var object = try #require(JSONSerialization.jsonObject(with: encoded) as? [String: Any])
        object.removeValue(forKey: "scanTypedTextFields")
        let decoded = try CoreGuardCodec.makeDecoder().decode(WebFilterPolicy.self, from: try JSONSerialization.data(withJSONObject: object))
        #expect(decoded.scanTypedTextFields == true)
    }
}
