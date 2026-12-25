import CorePolicy
import Foundation
import Testing
@testable import CoreGuardApp

@Suite("v1.6 App: Stale Instance Handoff & ViewModel Block Sets / Frozen Screen")
struct BatchV16AppTests {
    @Test("SingleInstanceGuard replaces stale existing GUI instance instead of killing newer launch")
    func staleInstanceDetection() {
        let oldLaunch = Date(timeIntervalSince1970: 1_760_000_000)
        let newerBuild = oldLaunch.addingTimeInterval(60)
        let olderBuild = oldLaunch.addingTimeInterval(-60)

        #expect(SingleInstanceGuard.shouldReplaceExistingInstance(
            existingCodeInvalidOnDisk: true,
            newExecutableMTime: olderBuild,
            existingLaunchDate: oldLaunch
        ) == true)

        #expect(SingleInstanceGuard.shouldReplaceExistingInstance(
            existingCodeInvalidOnDisk: false,
            newExecutableMTime: newerBuild,
            existingLaunchDate: oldLaunch
        ) == true)

        #expect(SingleInstanceGuard.shouldReplaceExistingInstance(
            existingCodeInvalidOnDisk: false,
            newExecutableMTime: olderBuild,
            existingLaunchDate: oldLaunch
        ) == false)
    }

    @Test("CoreGuardViewModel supports Block Sets and Frozen Screen lock/unlock in local sandbox")
    @MainActor
    func viewModelBlockSetAndFrozenScreenSandbox() async {
        let vm = CoreGuardViewModel(
            client: DaemonClient(socketPath: "/tmp/cg-v16-unused-\(UUID().uuidString.prefix(8)).sock"),
            startBackgroundSync: false
        )
        vm.skipOnboardingToLocalSandbox()

        await vm.submit(.setPasscode(newPasscode: "Unlock9999!", currentPasscode: nil))

        let set = IndependentBlockSet(
            name: "Focus Rolling",
            enabled: true,
            blockedDomains: ["x.com"],
            budget: .rolling(allowedMinutes: 10, windowMinutes: 60)
        )
        await vm.submit(.upsertBlockSet(set))
        #expect(vm.configuration.appBlocker.blockSets.count == 1)
        #expect(vm.blockSetStatuses[set.id]?.budgetSeconds == 600)

        await vm.submit(.lockFrozenScreen(until: Date().addingTimeInterval(300)))
        #expect(vm.frozenScreen.isActive == true)

        let badErr = await vm.unlockFrozenScreen(passcode: "wrong")
        #expect(badErr != nil)
        #expect(vm.frozenScreen.isActive == true)

        let okErr = await vm.unlockFrozenScreen(passcode: "Unlock9999!")
        #expect(okErr == nil)
        #expect(vm.frozenScreen.isActive == false)
    }

    @Test("ContentKeywordScanner.didNavigateAway accurately verifies real navigation vs silent omnibox no-op")
    func didNavigateAwayVerification() {
        #expect(ContentKeywordScanner.didNavigateAway(beforeURL: "https://example.com/bad", afterURL: "about:blank") == true)
        #expect(ContentKeywordScanner.didNavigateAway(beforeURL: "https://example.com/bad", afterURL: "https://example.com/bad") == false)
        #expect(ContentKeywordScanner.didNavigateAway(beforeURL: "https://example.com/bad", afterURL: "https://example.com/safe") == true)
        #expect(ContentKeywordScanner.didNavigateAway(beforeURL: "https://example.com/bad", afterURL: nil) == false)
        #expect(ContentKeywordScanner.didNavigateAway(beforeURL: nil, afterURL: "about:blank") == true)
        #expect(ContentKeywordScanner.didNavigateAway(beforeURL: nil, afterURL: "chrome://newtab") == true)
        #expect(ContentKeywordScanner.didNavigateAway(beforeURL: nil, afterURL: nil) == false)
    }
}
