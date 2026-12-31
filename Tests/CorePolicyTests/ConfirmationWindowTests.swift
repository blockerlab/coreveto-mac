import Foundation
import Testing
@testable import CorePolicy

@Suite("Pending Confirmation Lifecycle (Never Auto-Expires)")
struct ConfirmationWindowTests {
    private let baseTime = Date(timeIntervalSince1970: 1_700_000_000)

    @Test("Rejects confirmation before cooldown elapses")
    func rejectsEarlyConfirmation() throws {
        let cooldown = try CooldownSettings(standardDelay: 600, criticalMinimumDelay: 3_600)
        var engine = PolicyEngine(configuration: .recommendedHardened, cooldown: cooldown)

        let outcome = try engine.submit(.setSafeSearchEnforced(false), at: baseTime)
        guard case let .queuedPending(change) = outcome else {
            Issue.record("Expected queuedPending")
            return
        }

        let oneSecondEarly = baseTime.addingTimeInterval(599)
        #expect(engine.pendingStatus(for: change.id, at: oneSecondEarly) == .coolingDown(remaining: 1))
        #expect(throws: PolicyError.cooldownNotElapsed(remaining: 1)) {
            _ = try engine.confirmPendingChange(id: change.id, at: oneSecondEarly)
        }
        #expect(engine.configuration.webFilter.safeSearchEnforced == true)
    }

    @Test("Succeeds at exact cooldown end and stays ready indefinitely")
    func succeedsWithinConfirmationWindow() throws {
        let cooldown = try CooldownSettings(standardDelay: 600, criticalMinimumDelay: 3_600)
        var engine = PolicyEngine(configuration: .recommendedHardened, cooldown: cooldown)

        guard case let .queuedPending(change) = try engine.submit(.setSafeSearchEnforced(false), at: baseTime) else {
            Issue.record("Expected queuedPending")
            return
        }

        let readyBoundary = baseTime.addingTimeInterval(600 + 1_800)
        #expect(engine.pendingStatus(for: change.id, at: readyBoundary) == .readyToConfirm)

        let entry = try engine.confirmPendingChange(id: change.id, at: readyBoundary)
        #expect(entry.kind == .confirmedPending)
        #expect(engine.configuration.webFilter.safeSearchEnforced == false)
        #expect(engine.pendingChanges.isEmpty)
    }

    @Test("Never auto-expires or auto-applies even days after cooldown completes")
    func expiresPastConfirmationWindow() throws {
        let cooldown = try CooldownSettings(standardDelay: 600, criticalMinimumDelay: 3_600)
        var engine = PolicyEngine(configuration: .recommendedHardened, cooldown: cooldown)

        guard case let .queuedPending(change) = try engine.submit(.setSafeSearchEnforced(false), at: baseTime) else {
            Issue.record("Expected queuedPending")
            return
        }

        let daysLater = baseTime.addingTimeInterval(600 + 3 * 86_400)
        #expect(engine.pruneExpiredPendingChanges(at: daysLater).isEmpty)
        #expect(engine.pendingStatus(for: change.id, at: daysLater) == .readyToConfirm)
        #expect(engine.configuration.webFilter.safeSearchEnforced == true)
        let entry = try engine.confirmPendingChange(id: change.id, at: daysLater)
        #expect(entry.kind == .confirmedPending)
        #expect(engine.configuration.webFilter.safeSearchEnforced == false)
        #expect(engine.pendingChanges.isEmpty)
    }

    @Test("Requesting uninstall enforces critical tier delay and stays ready until confirmed")
    func uninstallLifecycle() throws {
        let cooldown = try CooldownSettings(standardDelay: 300, criticalMinimumDelay: 14_400)
        var engine = PolicyEngine(configuration: .recommendedHardened, cooldown: cooldown)

        guard case let .queuedPending(change) = try engine.submit(.requestUninstall, at: baseTime) else {
            Issue.record("Expected queuedPending for uninstall request")
            return
        }

        #expect(change.tier == .critical)
        #expect(change.readyAt == baseTime.addingTimeInterval(14_400))
        #expect(engine.isUninstallAuthorized == false)

        let confirmTime = baseTime.addingTimeInterval(14_400 + 60)
        let entry = try engine.confirmPendingChange(id: change.id, at: confirmTime)
        #expect(entry.kind == .uninstallAuthorized)
        #expect(engine.isUninstallAuthorized == true)
        #expect(engine.uninstallAuthorizedAt == confirmTime)
        #expect(try engine.submit(.requestUninstall, at: confirmTime) == .noOp)
    }
}
