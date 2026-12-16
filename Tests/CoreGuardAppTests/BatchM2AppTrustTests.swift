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
}
