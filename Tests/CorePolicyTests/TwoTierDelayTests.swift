import Foundation
import Testing
@testable import CorePolicy

@Suite("Two-Tier Minimum Delay Floor")
struct TwoTierDelayTests {
    private let baseTime = Date(timeIntervalSince1970: 1_700_000_000)

    @Test("Standard loosening uses standard delay while critical shields enforce critical minimum floor")
    func separatesStandardAndCriticalTiers() throws {
        let cooldown = try CooldownSettings(standardDelay: 600, criticalMinimumDelay: 14_400)
        var engine = PolicyEngine(configuration: .recommendedHardened, cooldown: cooldown)

        _ = try engine.submit(.addBlockedApps(["com.example.distraction"]), at: baseTime)

        let standardOutcome = try engine.submit(.removeBlockedApps(["com.example.distraction"]), at: baseTime)
        guard case let .queuedPending(standardChange) = standardOutcome else {
            Issue.record("Expected queuedPending for app unblock")
            return
        }
        #expect(standardChange.tier == .standard)
        #expect(standardChange.readyAt == baseTime.addingTimeInterval(600))

        let criticalOutcome = try engine.submit(.setPFPortBlock(false), at: baseTime)
        guard case let .queuedPending(criticalChange) = criticalOutcome else {
            Issue.record("Expected queuedPending for disabling PF port block")
            return
        }
        #expect(criticalChange.tier == .critical)
        #expect(criticalChange.readyAt == baseTime.addingTimeInterval(14_400))
    }

    @Test("Raising standard delay above critical floor automatically raises effective critical delay")
    func standardDelayRaisesEffectiveCriticalDelay() throws {
        let cooldown = try CooldownSettings(standardDelay: 600, criticalMinimumDelay: 14_400)
        var engine = PolicyEngine(configuration: .recommendedHardened, cooldown: cooldown)

        _ = try engine.submit(.setStandardDelay(43_200), at: baseTime) // 12h > 4h floor
        #expect(engine.cooldown.effectiveDelay(for: .standard) == 43_200)
        #expect(engine.cooldown.effectiveDelay(for: .critical) == 43_200)

        let outcome = try engine.submit(.setBlockUnmanagedBrowsers(false), at: baseTime)
        guard case let .queuedPending(change) = outcome else {
            Issue.record("Expected queuedPending")
            return
        }
        #expect(change.tier == .critical)
        #expect(change.readyAt == baseTime.addingTimeInterval(43_200))
    }

    @Test("Lowering standard or critical delay itself requires waiting out the current tier delay")
    func loweringCooldownDelaysRequiresCooldown() throws {
        let cooldown = try CooldownSettings(standardDelay: 3_600, criticalMinimumDelay: 28_800)
        var engine = PolicyEngine(configuration: .recommendedHardened, cooldown: cooldown)

        let lowerStd = try engine.submit(.setStandardDelay(600), at: baseTime)
        guard case let .queuedPending(stdChange) = lowerStd else {
            Issue.record("Expected queuedPending when lowering standardDelay")
            return
        }
        #expect(stdChange.tier == .standard)
        #expect(stdChange.readyAt == baseTime.addingTimeInterval(3_600))

        let lowerCrit = try engine.submit(.setCriticalMinimumDelay(1_800), at: baseTime)
        guard case let .queuedPending(critChange) = lowerCrit else {
            Issue.record("Expected queuedPending when lowering criticalMinimumDelay")
            return
        }
        #expect(critChange.tier == .critical)
        #expect(critChange.readyAt == baseTime.addingTimeInterval(28_800))

        // Active delays remain unchanged until confirmed
        #expect(engine.cooldown.standardDelay == 3_600)
        #expect(engine.cooldown.criticalMinimumDelay == 28_800)

        try engine.confirmPendingChange(id: stdChange.id, at: baseTime.addingTimeInterval(3_600))
        #expect(engine.cooldown.standardDelay == 600)

        try engine.confirmPendingChange(id: critChange.id, at: baseTime.addingTimeInterval(28_800))
        #expect(engine.cooldown.criticalMinimumDelay == 1_800)
    }

    @Test("Changing active DNS provider and allowing captive portal bypass require critical tier cooldown")
    func dnsProviderAndCaptivePortalRequireCriticalCooldown() throws {
        let cooldown = try CooldownSettings(standardDelay: 300, criticalMinimumDelay: 7_200)
        var engine = PolicyEngine(configuration: .recommendedHardened, cooldown: cooldown)

        let providerOutcome = try engine.submit(.setDNSProvider(.quad9), at: baseTime)
        guard case let .queuedPending(providerChange) = providerOutcome else {
            Issue.record("Expected queuedPending when swapping active DNS provider")
            return
        }
        #expect(providerChange.tier == .critical)
        #expect(providerChange.readyAt == baseTime.addingTimeInterval(7_200))

        let tightenCaptive = try engine.submit(.setCaptivePortalBypassAllowed(false), at: baseTime)
        guard case .appliedImmediately = tightenCaptive else {
            Issue.record("Expected tightening captive portal bypass OFF to apply immediately")
            return
        }

        let captiveOutcome = try engine.submit(.setCaptivePortalBypassAllowed(true), at: baseTime)
        guard case let .queuedPending(captiveChange) = captiveOutcome else {
            Issue.record("Expected queuedPending when allowing captive portal bypass")
            return
        }
        #expect(captiveChange.tier == .critical)
        #expect(captiveChange.readyAt == baseTime.addingTimeInterval(7_200))
    }

    @Test("Raising a delay supersedes any pending loosening request for that delay tier")
    func raisingDelaySupersedesPendingDecrease() throws {
        let cooldown = try CooldownSettings(standardDelay: 3_600, criticalMinimumDelay: 14_400)
        var engine = PolicyEngine(configuration: .recommendedHardened, cooldown: cooldown)

        guard case let .queuedPending(pendingDecrease) = try engine.submit(.setStandardDelay(300), at: baseTime) else {
            Issue.record("Expected queuedPending")
            return
        }

        _ = try engine.submit(.setStandardDelay(7_200), at: baseTime.addingTimeInterval(60))
        #expect(engine.cooldown.standardDelay == 7_200)
        #expect(engine.pendingChanges.isEmpty)
        #expect(throws: PolicyError.pendingChangeNotFound(pendingDecrease.id)) {
            _ = try engine.confirmPendingChange(id: pendingDecrease.id, at: baseTime.addingTimeInterval(3_600))
        }
    }
}
