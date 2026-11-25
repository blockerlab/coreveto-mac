import Foundation
import Testing
@testable import CorePolicy

@Suite("30-Minute Confirmation Window & Uninstall Lifecycle")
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

    @Test("Succeeds at exact cooldown end and up to exact 30-minute window boundary")
    func succeedsWithinConfirmationWindow() throws {
        let cooldown = try CooldownSettings(standardDelay: 600, criticalMinimumDelay: 3_600)
        var engine = PolicyEngine(configuration: .recommendedHardened, cooldown: cooldown)

        guard case let .queuedPending(change) = try engine.submit(.setSafeSearchEnforced(false), at: baseTime) else {
            Issue.record("Expected queuedPending")
            return
        }

        let upperBoundary = baseTime.addingTimeInterval(600 + 1_800)
        #expect(engine.pendingStatus(for: change.id, at: upperBoundary) == .readyToConfirm(expiresIn: 0))

        let entry = try engine.confirmPendingChange(id: change.id, at: upperBoundary)
        #expect(entry.kind == .confirmedPending)
        #expect(engine.configuration.webFilter.safeSearchEnforced == false)
        #expect(engine.pendingChanges.isEmpty)
    }

    @Test("Expires after 30-minute confirmation window and refuses confirmation")
    func expiresPastConfirmationWindow() throws {
        let cooldown = try CooldownSettings(standardDelay: 600, criticalMinimumDelay: 3_600)
        var engine = PolicyEngine(configuration: .recommendedHardened, cooldown: cooldown)

        guard case let .queuedPending(change) = try engine.submit(.setSafeSearchEnforced(false), at: baseTime) else {
            Issue.record("Expected queuedPending")
            return
        }

        let expiredTime = baseTime.addingTimeInterval(600 + 1_801)
        #expect(engine.pendingStatus(for: change.id, at: expiredTime) == .expired)
        #expect(throws: PolicyError.confirmationWindowExpired) {
            _ = try engine.confirmPendingChange(id: change.id, at: expiredTime)
        }
        #expect(engine.configuration.webFilter.safeSearchEnforced == true)
        #expect(engine.pendingChanges.isEmpty)
        #expect(engine.auditLog.last?.kind == .expiredPending)
    }

    @Test("Requesting uninstall enforces critical tier delay and 30-minute confirmation")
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
