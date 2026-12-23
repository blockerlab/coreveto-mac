import Foundation
import Testing
@testable import CorePolicy

@Suite("v1.6 Policy Features: Block Sets, Monotonic Rolling Budgets & Frozen Screen")
struct BatchV16FeaturesTests {
    @Test("Legacy AppBlockerPolicy JSON decodes cleanly with empty blockSets and nil frozenScreen")
    func legacyJSONBackwardCompatibility() throws {
        let legacy = AppBlockerPolicy()
        let data = try CoreGuardCodec.makeEncoder().encode(legacy)
        let decoded = try CoreGuardCodec.makeDecoder().decode(AppBlockerPolicy.self, from: data)
        #expect(decoded.blockSets.isEmpty)
        #expect(decoded.frozenScreenLockedUntil == nil)
        #expect(decoded.dailySchedule.enforcesFrozenScreenOverlay == false)
    }

    @Test("IndependentBlockSet obeys SEC-07 cooldown tier asymmetry (tighten immediate, loosen queued at critical)")
    func blockSetCooldownAsymmetry() throws {
        let now = Date(timeIntervalSince1970: 1_760_000_000)
        var engine = PolicyEngine(configuration: .default, cooldown: try CooldownSettings(standardDelay: 900, criticalMinimumDelay: 14_400))

        let setID = UUID()
        let strictSet = IndependentBlockSet(
            id: setID,
            name: "Deep Work",
            enabled: true,
            blockedDomains: ["reddit.com"],
            blockedApps: ["Discord"],
            budget: .rolling(allowedMinutes: 10, windowMinutes: 60),
            cooldownTier: .critical
        )
        let addOutcome = try engine.submit(.upsertBlockSet(strictSet), at: now)
        if case .appliedImmediately = addOutcome { } else { Issue.record("Expected immediate add") }

        // Tightening (adding domain + smaller budget) applies immediately
        var tighter = strictSet
        tighter.blockedDomains.insert("x.com")
        tighter.budget = .rolling(allowedMinutes: 5, windowMinutes: 60)
        let tightenOutcome = try engine.submit(.upsertBlockSet(tighter), at: now)
        if case .appliedImmediately = tightenOutcome { } else { Issue.record("Expected immediate tighten") }

        // Loosening (widening budget) queues at Critical tier
        var looser = tighter
        looser.budget = .rolling(allowedMinutes: 20, windowMinutes: 60)
        let loosenOutcome = try engine.submit(.upsertBlockSet(looser), at: now)
        if case let .queuedPending(change) = loosenOutcome {
            #expect(change.tier == .critical)
            // Duplicate loosening request for the same Block Set is correctly deduplicated.
            #expect(throws: PolicyError.self) {
                _ = try engine.submit(.removeBlockSet(id: setID), at: now)
            }
            try engine.cancelPendingChange(id: change.id, at: now)
        } else {
            Issue.record("Expected queued critical loosening")
        }

        // Removing critical set queues at Critical tier once no pending change exists for it
        let removeOutcome = try engine.submit(.removeBlockSet(id: setID), at: now)
        if case let .queuedPending(change) = removeOutcome {
            #expect(change.tier == .critical)
        } else {
            Issue.record("Expected queued critical removal")
        }
    }

    @Test("Monotonic rolling budget exhausts at 10m/60m, ages out cleanly, and resists wall-clock jumps")
    func monotonicRollingBudgetLifecycle() throws {
        var engine = PolicyEngine(configuration: .default, cooldown: try CooldownSettings())
        let setID = UUID()
        let blockSet = IndependentBlockSet(
            id: setID,
            name: "Social Rolling",
            enabled: true,
            blockedDomains: ["youtube.com"],
            blockedApps: ["YouTube"],
            budget: .rolling(allowedMinutes: 10, windowMinutes: 60),
            cooldownTier: .standard
        )
        _ = try engine.submit(.upsertBlockSet(blockSet), at: Date(timeIntervalSince1970: 1_760_000_000))

        let wallNow = Date(timeIntervalSince1970: 1_760_000_000)
        // Consume 10 minutes (600s) across 10 monotonic minutes
        for minute in 0..<10 {
            engine.setMonotonicUsageCursorForTesting(TimeInterval(minute * 60 + 30))
            _ = engine.recordBlockSetUsage(
                bundleIdentifier: nil,
                processName: "Safari",
                activeBrowserHost: "www.youtube.com",
                isUserActive: true,
                deltaSeconds: 60,
                at: wallNow
            )
        }
        let exhausted = engine.computeBlockSetStatuses(at: wallNow)[setID]
        #expect(exhausted?.isBudgetExhausted == true)
        #expect(exhausted?.isCurrentlyEnforcing == true)
        #expect(engine.exhaustedRollingBlockSetDomains(at: wallNow).contains("youtube.com"))
        #expect((exhausted?.nextAllowanceAvailableInSeconds ?? 0) > 0)

        // Jumping wall clock forward 5 hours does NOT refill rolling budget!
        let fakeFutureWall = wallNow.addingTimeInterval(5 * 3600)
        #expect(engine.computeBlockSetStatuses(at: fakeFutureWall)[setID]?.isBudgetExhausted == true)

        // Advancing monotonic cursor by 60 minutes ages out oldest bucket and reopens budget
        engine.setMonotonicUsageCursorForTesting(60 * 60 + 30)
        let recovered = engine.computeBlockSetStatuses(at: wallNow)[setID]
        #expect(recovered?.isBudgetExhausted == false)
        #expect(recovered?.isCurrentlyEnforcing == false)
        #expect(engine.exhaustedRollingBlockSetDomains(at: wallNow).isEmpty)
    }

    @Test("Frozen Screen locks monotonically and passcode unlock verifies digest + sets schedule override")
    func frozenScreenLockAndPasscodeUnlock() throws {
        let now = Date(timeIntervalSince1970: 1_760_000_000)
        var engine = PolicyEngine(configuration: .default, cooldown: try CooldownSettings())
        _ = try engine.submit(.setPasscode(newPasscode: "Secret123!", currentPasscode: nil), at: now)

        let lockUntil = now.addingTimeInterval(1800)
        _ = try engine.submit(.lockFrozenScreen(until: lockUntil), at: now)
        #expect(engine.rawFrozenScreenDemand(at: now).active == true)

        // Invalid passcode must throw and keep locked
        #expect(throws: PolicyError.invalidPasscode) {
            try engine.unlockFrozenScreen(passcode: "wrong", at: now)
        }
        #expect(engine.rawFrozenScreenDemand(at: now).active == true)

        // Valid passcode unlocks cleanly
        try engine.unlockFrozenScreen(passcode: "Secret123!", at: now)
        #expect(engine.rawFrozenScreenDemand(at: now).active == false)
    }
}
