import CorePolicy
import Foundation
import Testing
@testable import CoreGuardApp

@Suite("Batch M2: AppProcessTrustInspector Cryptographic UI Scanner Trust (SEC-11)")
struct BatchM2AppTrustTests {
    @Test("Rejects fake or missing binary paths and verifies canonical Apple system Finder binary")
    func verifiesAppleFinderAndRejectsFakePaths() throws {
        AppProcessTrustInspector.clearCache()

        // 1. Fake Spoofed Path in /tmp must never pass Apple or trusted checks.
        let fakePath = "/tmp/FakeSystemPreferences-\(UUID().uuidString).app/Contents/MacOS/System Settings"
        let fakeProfile = AppProcessTrustInspector.trustProfile(pid: 999_999, path: fakePath)
        #expect(fakeProfile.isValidSignature == false)
        #expect(fakeProfile.isApplePlatform == false)
        #expect(fakeProfile.isTrustedSigningAuthority == false)

        // 2. Canonical Apple Finder on macOS host must verify with anchor apple + com.apple.finder.
        let finderPath = "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder"
        guard FileManager.default.fileExists(atPath: finderPath) else {
            return
        }
        let finderProfile1 = AppProcessTrustInspector.trustProfile(pid: 1, path: finderPath)
        #expect(finderProfile1.isValidSignature == true)
        #expect(finderProfile1.isApplePlatform == true)
        #expect(finderProfile1.isTrustedSigningAuthority == true)
        #expect(finderProfile1.signingIdentifier == "com.apple.finder")

        // 3. Cached repeated lookup returns identical verified profile cleanly.
        let finderProfile2 = AppProcessTrustInspector.trustProfile(pid: 1, path: finderPath)
        #expect(finderProfile1 == finderProfile2)

        // 4. Verified Apple system executable helper enforces /System/ canonical prefix.
        #expect(AppProcessTrustInspector.isVerifiedAppleSystemExecutable(pid: 1, executablePath: finderPath) == true)
        #expect(AppProcessTrustInspector.isVerifiedAppleSystemExecutable(pid: 1, executablePath: fakePath) == false)
    }

    @Test("L2 vnode cache serves distinct PIDs for identical canonical binary and clearCache resets cleanly")
    func vnodeCacheAndClearWork() throws {
        AppProcessTrustInspector.clearCache()
        let finderPath = "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder"
        guard FileManager.default.fileExists(atPath: finderPath) else {
            return
        }
        let now = Date()
        let p1 = AppProcessTrustInspector.trustProfile(pid: 100_001, path: finderPath, now: now)
        let p2 = AppProcessTrustInspector.trustProfile(pid: 100_002, path: finderPath, now: now.addingTimeInterval(30))
        #expect(p1 == p2)
        #expect(p2.isApplePlatform == true)

        AppProcessTrustInspector.clearCache()
        let p3 = AppProcessTrustInspector.trustProfile(pid: 100_003, path: finderPath, now: now.addingTimeInterval(31))
        #expect(p3 == p1)
    }

    @Test("CoreGuardViewModel.applyStarterProfile applies cleanly in local sandbox")
    @MainActor
    func applyStarterProfileInSandbox() async throws {
        let vm = CoreGuardViewModel(
            client: DaemonClient(socketPath: "/tmp/cg-unused-\(UUID().uuidString.prefix(8)).sock"),
            startBackgroundSync: false
        )
        vm.skipOnboardingToLocalSandbox()
        await vm.applyStarterProfile(.focusAndStudy)
        #expect(vm.errorBannerMessage == nil)
        #expect(vm.configuration.dns.enforcementEnabled == true)
        #expect(vm.configuration.dns.provider == .cleanBrowsingFamily)
        #expect(vm.configuration.webFilter.enabledCategoryPacks.contains(.socialMedia))
        #expect(vm.configuration.webFilter.enabledCategoryPacks.contains(.gamingAndChat))
        #expect(vm.configuration.browserHardening.forceExtensions.contains("uBlock Origin"))
        #expect(vm.cooldown.standardDelay == 15 * 60)
        #expect(vm.cooldown.criticalMinimumDelay == 15 * 60)

        let json = try vm.exportStarterProfileJSON(.digitalMinimalist)
        let decoded = try CoreGuardCodec.makeDecoder().decode(CoreGuardBackupPayload.self, from: json)
        #expect(decoded.configuration.dns.provider == .adGuardFamily)
    }
}
