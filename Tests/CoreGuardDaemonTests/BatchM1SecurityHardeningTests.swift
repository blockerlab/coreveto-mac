import CorePolicy
import CryptoKit
import Darwin
import Foundation
import Testing
@testable import coreguardd

private final class M1MockProcessController: ProcessControlling, @unchecked Sendable {
    private let lock = NSLock()
    var processes: [RunningProcessInfo] = []
    var signals: [(signal: Int32, pid: pid_t, expectedStartSec: UInt64?, expectedStartUsec: UInt64?)] = []

    func listRunningProcesses() -> [RunningProcessInfo] {
        lock.withLock { processes }
    }

    @discardableResult
    func sendSignal(_ signal: Int32, to pid: pid_t) -> Bool {
        sendSignal(signal, to: pid, expectedStartSec: nil, expectedStartUsec: nil)
    }

    @discardableResult
    func sendSignal(
        _ signal: Int32,
        to pid: pid_t,
        expectedStartSec: UInt64?,
        expectedStartUsec: UInt64?
    ) -> Bool {
        lock.withLock {
            signals.append((signal, pid, expectedStartSec, expectedStartUsec))
        }
        return true
    }
}

@Suite("Batch M1: Daemon Security & Anti-Bypass Hardening")
struct BatchM1SecurityHardeningTests {
    private static func makeTempDir(prefix: String) throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("\(prefix)-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    @Test("AppBundleInspector separates valid Apple/DevID vs pinned local vs untrusted/ad-hoc in 4-state status")
    func fourStateSignatureStatusAndPinning() throws {
        let root = try Self.makeTempDir(prefix: "cg-m1-sig")
        defer { try? FileManager.default.removeItem(at: root) }

        let binURL = root.appendingPathComponent("adhoc-helper")
        try FileManager.default.copyItem(at: URL(fileURLWithPath: "/usr/bin/true"), to: binURL)
        let runner = ProcessCommandRunner()
        #expect((try runner.run(executable: "/usr/bin/codesign", arguments: ["--force", "--sign", "-", binURL.path])).exitCode == 0)

        let details = AppBundleInspector.inspectCodeSignatureDetails(at: binURL)
        #expect(details.isCryptographicallyIntact == true)
        #expect(details.isAdHocSignature == true)
        #expect(details.status == .unsignedOrUntrusted)
        #expect(details.isValid == false)
        #expect(details.trustOrigin == .untrusted)

        // Unsigned binary -> unsignedOrUntrusted & not intact
        let rawBin = root.appendingPathComponent("unsigned-tool")
        try Data("#!/bin/sh\necho hi\n".utf8).write(to: rawBin)
        let rawDetails = AppBundleInspector.inspectCodeSignatureDetails(at: rawBin)
        #expect(rawDetails.status == .unsignedOrUntrusted)
        #expect(rawDetails.isCryptographicallyIntact == false)

        // Non-existent path -> indeterminateIoError (never triggers false-positive kill)
        let missing = AppBundleInspector.inspectCodeSignatureDetails(at: root.appendingPathComponent("does-not-exist"))
        #expect(missing.status == .indeterminateIoError)

        // Real signed Apple system binary -> validTrusted + .applePlatform
        let appleDetails = AppBundleInspector.inspectCodeSignatureDetails(at: URL(fileURLWithPath: "/usr/bin/true"))
        #expect(appleDetails.status == .validTrusted)
        #expect(appleDetails.isValid == true)
        #expect(appleDetails.trustOrigin == .applePlatform)

        // /usr/local/ and CommandLineTools must NOT qualify as trusted OS system binary locations
        #expect(AppBundleInspector.isSystemLocation("/usr/local/bin/evil") == false)
        #expect(AppBundleInspector.isSystemLocation("/Library/Developer/CommandLineTools/usr/bin/git") == false)
        #expect(AppBundleInspector.isSystemLocation("/usr/bin/true") == true)
    }

    @Test("ProcessEnforcer removes fuzzy/tilde backdoors, requires .applePlatform for Safari, blocks /usr/local & tampered binaries, and uses ProcessInstanceKey")
    func processEnforcerAntiBypassAndPidReuse() {
        var config = PolicyConfiguration.recommendedHardened
        config.appBlocker.alwaysBlockedAppIdentifiers = ["com.example.blocked"]
        config.appBlocker.newAppGuardMode = .delayBeforeLaunch

        let controller = M1MockProcessController()
        let enforcer = ProcessEnforcer(controller: controller, gracePeriod: 0, tamperGracePeriod: 0)

        // 1. Fake tilde path claiming CoreGuardApp.app without trusted authority MUST NOT evade blocking
        let tildeSpoof = RunningProcessInfo(
            pid: 5001,
            startSec: 100,
            startUsec: 1,
            executablePath: "/Users/attacker/Applications/CoreGuardApp.app/Contents/MacOS/CoreGuardApp",
            bundleIdentifier: "com.example.blocked",
            signingIdentifier: "com.blockerlab.coreguard.app",
            hasValidCodeSignature: false,
            codeSignatureStatus: .unsignedOrUntrusted,
            trustOrigin: .untrusted
        )
        // 2. Spoof claiming com.apple.Safari without .applePlatform is treated as untrusted / blocked
        let fakeSafari = RunningProcessInfo(
            pid: 5002,
            startSec: 100,
            startUsec: 2,
            executablePath: "/Applications/FakeSafari.app/Contents/MacOS/Safari",
            bundleIdentifier: "com.apple.Safari",
            signingIdentifier: "com.apple.Safari",
            hasValidCodeSignature: true,
            codeSignatureStatus: .validTrusted,
            trustOrigin: .developerID(teamID: "EVILTEAM01")
        )
        // 3. Transient .indeterminateIoError must never trigger a kill
        let ioErrorProc = RunningProcessInfo(
            pid: 5003,
            startSec: 100,
            startUsec: 3,
            executablePath: "/Applications/Legit.app/Contents/MacOS/Legit",
            bundleIdentifier: "com.example.Legit",
            hasValidCodeSignature: false,
            codeSignatureStatus: .indeterminateIoError,
            trustOrigin: .untrusted
        )
        // 4. Quarantined standalone Mach-O binary in /usr/local/bin triggers New App Guard under Smart Protection,
        // while pre-existing non-quarantined CLI tools (e.g. Homebrew node) do NOT flood Smart Protection,
        // and non-quarantined standalone tools ARE blocked under Strict Lockdown.
        let standaloneQuarantined = RunningProcessInfo(
            pid: 5004,
            startSec: 100,
            startUsec: 4,
            executablePath: "/usr/local/bin/rogue-proxy",
            hasValidCodeSignature: true,
            codeSignatureStatus: .validTrusted,
            trustOrigin: .developerID(teamID: "ROGUE12345"),
            hasQuarantineXattr: true
        )
        let homebrewNode = RunningProcessInfo(
            pid: 5005,
            startSec: 100,
            startUsec: 5,
            executablePath: "/opt/homebrew/bin/node",
            hasValidCodeSignature: false,
            codeSignatureStatus: .unsignedOrUntrusted,
            trustOrigin: .untrusted,
            hasQuarantineXattr: false
        )

        controller.processes = [tildeSpoof, fakeSafari, ioErrorProc, standaloneQuarantined, homebrewNode]
        let outcome = enforcer.enforce(with: config, at: Date())
        let killed = Set(outcome.sentSIGTERM).union(outcome.sentSIGKILL)
        #expect(killed.contains(5001))
        #expect(killed.contains(5002))
        #expect(!killed.contains(5003))
        #expect(killed.contains(5004))
        #expect(!killed.contains(5005))

        // Under Strict Lockdown, unapproved non-quarantined standalone binaries ARE also blocked.
        var strictConfig = config
        strictConfig.appBlocker.newAppGuardMode = .lockCompletely
        strictConfig.appBlocker.protectionMode = .strictLockdown
        controller.processes = [homebrewNode]
        let strictOutcome = enforcer.enforce(with: strictConfig, at: Date())
        #expect(Set(strictOutcome.sentSIGTERM).union(strictOutcome.sentSIGKILL).contains(5005))

        // 5. PID reuse check: different startSec/startUsec must NOT inherit prior grace expiry
        let graceController = M1MockProcessController()
        let graceEnforcer = ProcessEnforcer(controller: graceController, gracePeriod: 3.0, tamperGracePeriod: 3.0)
        let t0 = Date(timeIntervalSince1970: 1_700_000_000)
        graceController.processes = [
            RunningProcessInfo(
                pid: 6001,
                startSec: 111,
                startUsec: 1,
                executablePath: "/Applications/Blocked.app/Contents/MacOS/Blocked",
                bundleIdentifier: "com.example.blocked",
                hasValidCodeSignature: true,
                codeSignatureStatus: .validTrusted,
                trustOrigin: .developerID(teamID: "TEAM000001")
            ),
        ]
        _ = graceEnforcer.enforce(with: config, at: t0)

        // New process reuses PID 6001 with startSec=222 at t0+4s -> starts fresh SIGTERM grace (NO immediate SIGKILL)
        graceController.processes = [
            RunningProcessInfo(
                pid: 6001,
                startSec: 222,
                startUsec: 9,
                executablePath: "/Applications/Blocked.app/Contents/MacOS/Blocked",
                bundleIdentifier: "com.example.blocked",
                hasValidCodeSignature: true,
                codeSignatureStatus: .validTrusted,
                trustOrigin: .developerID(teamID: "TEAM000001")
            ),
        ]
        let reuseOutcome = graceEnforcer.enforce(with: config, at: t0.addingTimeInterval(4.0))
        #expect(reuseOutcome.sentSIGTERM.contains(6001))
        #expect(reuseOutcome.sentSIGKILL.isEmpty)

        // Subsequent poll at t0+8s completes fresh 3s grace and passes startSec=222 to SIGKILL
        let finalOutcome = graceEnforcer.enforce(with: config, at: t0.addingTimeInterval(8.0))
        #expect(finalOutcome.sentSIGKILL.contains(6001))
        #expect(graceController.signals.last?.expectedStartSec == 222)
    }

    @Test("BrowserLaunchFlagGuard, DYLD injection check, and KERN_PROCARGS2 parser block bypass attempts while sparing verified child helpers")
    func browserLaunchFlagAndDyldGuard() {
        let config = PolicyConfiguration.recommendedHardened

        // Top-level Chromium launch with --proxy-server is blocked
        let proxyHit = BrowserLaunchFlagGuard.evaluate(
            executablePath: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            bundleIdentifier: "com.google.Chrome",
            signingIdentifier: "com.google.Chrome",
            args: ["/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", "--proxy-server=socks5://127.0.0.1:9050"],
            parentExecutablePath: "/sbin/launchd",
            config: config
        )
        #expect(proxyHit != nil)

        // Child helper with --type=renderer verified against same-browser parent is spared
        let rendererChild = BrowserLaunchFlagGuard.evaluate(
            executablePath: "/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/Helpers/Google Chrome Helper (Renderer).app/Contents/MacOS/Google Chrome Helper (Renderer)",
            bundleIdentifier: "com.google.Chrome.helper.renderer",
            signingIdentifier: "com.google.Chrome.helper.renderer",
            args: ["Helper", "--type=renderer", "--remote-debugging-port=9222"],
            parentExecutablePath: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            config: config
        )
        #expect(rendererChild == nil)

        // Non-browser shell launching Chrome claiming --type=renderer is still evaluated & blocked
        let spoofedRenderer = BrowserLaunchFlagGuard.evaluate(
            executablePath: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            bundleIdentifier: "com.google.Chrome",
            signingIdentifier: "com.google.Chrome",
            args: ["Chrome", "--type=renderer", "--remote-debugging-port=9222"],
            parentExecutablePath: "/bin/zsh",
            config: config
        )
        #expect(spoofedRenderer != nil)

        // DYLD_INSERT_LIBRARIES without hardened runtime flagged
        let dyldHit = ProcessArgsInspector.detectSuspiciousDyldEnv(
            env: ["DYLD_INSERT_LIBRARIES": "/tmp/hook.dylib"],
            dynamicCSFlags: ProcessArgsInspector.csValid
        )
        #expect(dyldHit?.contains("DYLD_INSERT_LIBRARIES") == true)

        // Non-high-risk CLI/test processes spare DYLD_LIBRARY_PATH / DYLD_FRAMEWORK_PATH & CS_DEBUGGED
        // (e.g. swiftpm-testing-helper / lldb), while DYLD_INSERT_LIBRARIES & cleared CS_VALID still block.
        #expect(
            ProcessArgsInspector.detectSuspiciousDyldEnv(
                env: ["DYLD_LIBRARY_PATH": "/tmp/lib", "DYLD_FRAMEWORK_PATH": "/tmp/fw"],
                dynamicCSFlags: ProcessArgsInspector.csValid | ProcessArgsInspector.csDebugged,
                isHighRiskTarget: false
            ) == nil
        )
        #expect(
            ProcessArgsInspector.detectSuspiciousDyldEnv(
                env: ["DYLD_INSERT_LIBRARIES": "/tmp/hook.dylib"],
                dynamicCSFlags: ProcessArgsInspector.csValid,
                isHighRiskTarget: false
            )?.contains("DYLD_INSERT_LIBRARIES") == true
        )
        #expect(
            ProcessArgsInspector.detectSuspiciousDyldEnv(
                env: [:],
                dynamicCSFlags: 0,
                isHighRiskTarget: false
            ) != nil
        )
        // Unsigned/ad-hoc non-high-risk CLI with cleared CS_VALID is not misclassified as Anti-Tamper,
        // while high-risk browsers/WebView apps and validly-signed apps with runtime-cleared CS_VALID still block.
        #expect(
            ProcessArgsInspector.detectSuspiciousDyldEnv(
                env: [:],
                dynamicCSFlags: 0,
                isHighRiskTarget: false,
                hadValidStaticSignature: false
            ) == nil
        )
        #expect(
            ProcessArgsInspector.detectSuspiciousDyldEnv(
                env: [:],
                dynamicCSFlags: 0,
                isHighRiskTarget: true,
                hadValidStaticSignature: false
            ) != nil
        )
        #expect(
            ProcessArgsInspector.detectSuspiciousDyldEnv(
                env: [:],
                dynamicCSFlags: 0,
                isHighRiskTarget: false,
                hadValidStaticSignature: true
            ) != nil
        )
        // High-risk targets (managed browsers / WebView apps) still block DYLD_LIBRARY_PATH & CS_DEBUGGED.
        #expect(
            ProcessArgsInspector.detectSuspiciousDyldEnv(
                env: ["DYLD_FRAMEWORK_PATH": "/tmp/fw"],
                dynamicCSFlags: ProcessArgsInspector.csValid,
                isHighRiskTarget: true
            )?.contains("DYLD_FRAMEWORK_PATH") == true
        )
        #expect(
            ProcessArgsInspector.detectSuspiciousDyldEnv(
                env: [:],
                dynamicCSFlags: ProcessArgsInspector.csValid | ProcessArgsInspector.csDebugged,
                isHighRiskTarget: true
            ) != nil
        )

        // ProcessEnforcer spares Apple CLT swiftpm-testing-helper even if suspiciousDyldReason is set,
        // while terminating a managed browser with suspiciousDyldReason.
        let cltHelper = RunningProcessInfo(
            pid: 5501,
            startSec: 150,
            startUsec: 1,
            executablePath: "/Library/Developer/CommandLineTools/usr/libexec/swift/pm/swiftpm-testing-helper",
            signingIdentifier: "com.apple.swiftpm-testing-helper",
            teamIdentifier: "59GAB85EFG",
            hasValidCodeSignature: true,
            hasTrustedSigningAuthority: true,
            codeSignatureStatus: .validTrusted,
            trustOrigin: .applePlatform,
            suspiciousDyldReason: "Blocked DYLD_FRAMEWORK_PATH environment injection"
        )
        let injectedBrowser = RunningProcessInfo(
            pid: 5502,
            startSec: 150,
            startUsec: 2,
            executablePath: "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
            bundleIdentifier: "com.microsoft.edgemac",
            signingIdentifier: "com.microsoft.edgemac",
            teamIdentifier: "UBF8T346G9",
            hasValidCodeSignature: true,
            hasTrustedSigningAuthority: true,
            codeSignatureStatus: .validTrusted,
            trustOrigin: .developerID(teamID: "UBF8T346G9"),
            suspiciousDyldReason: "Blocked DYLD_LIBRARY_PATH environment injection"
        )
        let dyldController = M1MockProcessController()
        let devWorkspaceTool = RunningProcessInfo(
            pid: 5503,
            startSec: 150,
            startUsec: 3,
            executablePath: "/Users/alice/Projects/myapp/build/tool",
            processName: "tool",
            hasValidCodeSignature: false,
            codeSignatureStatus: .unsignedOrUntrusted,
            trustOrigin: .untrusted,
            suspiciousDyldReason: "Blocked process with invalidated dynamic kernel code signature (CS_VALID cleared)",
            hardlinkCount: 1
        )
        dyldController.processes = [cltHelper, injectedBrowser, devWorkspaceTool]
        let dyldEnforcer = ProcessEnforcer(controller: dyldController, gracePeriod: 0, tamperGracePeriod: 0)
        var dyldConfig = PolicyConfiguration.recommendedHardened
        dyldConfig.shields.blockTerminalAndActivityMonitorWhenLocked = false
        dyldConfig.appBlocker.developerWorkspaces = [
            DeveloperWorkspaceEntry(folderPath: "/Users/alice/Projects/myapp"),
        ]
        let dyldOutcome = dyldEnforcer.enforce(with: dyldConfig, at: Date())
        let dyldKilled = Set(dyldOutcome.sentSIGTERM).union(dyldOutcome.sentSIGKILL)
        #expect(!dyldKilled.contains(5501))
        #expect(dyldKilled.contains(5502))
        #expect(!dyldKilled.contains(5503))

        // parseProcArgs2Buffer parses argc, skips exec_path + NUL padding, reads argv & env
        var raw = [UInt8]()
        raw += [2, 0, 0, 0] // argc = 2
        raw += Array("/usr/bin/demo\0\0\0".utf8)
        raw += Array("demo\0--flag=1\0KEY=VAL\0EMPTY\0".utf8)
        let parsed = ProcessArgsInspector.parseProcArgs2Buffer(raw)
        #expect(parsed?.args == ["demo", "--flag=1"])
        #expect(parsed?.env["KEY"] == "VAL")
    }

    @Test("SSHTunnelFlagGuard blocks proxy, port-forward, TUN, and sshuttle invocations while sparing normal SSH")
    func sshTunnelFlagGuard() {
        var config = PolicyConfiguration.default
        config.shields.blockSSHTunnelsWhenLocked = true

        // Blocked tunnel invocations
        #expect(SSHTunnelFlagGuard.evaluate(executablePath: "/usr/bin/ssh", args: ["ssh", "-D", "1080", "user@vps"], config: config) != nil)
        #expect(SSHTunnelFlagGuard.evaluate(executablePath: "/usr/bin/ssh", args: ["ssh", "-fND", "1080", "user@vps"], config: config) != nil)
        #expect(SSHTunnelFlagGuard.evaluate(executablePath: "/usr/bin/ssh", args: ["ssh", "-L", "8080:example.com:443", "user@vps"], config: config) != nil)
        #expect(SSHTunnelFlagGuard.evaluate(executablePath: "/usr/bin/ssh", args: ["ssh", "-R", "9090:localhost:22", "user@vps"], config: config) != nil)
        #expect(SSHTunnelFlagGuard.evaluate(executablePath: "/usr/bin/ssh", args: ["ssh", "-w", "0:0", "user@vps"], config: config) != nil)
        #expect(SSHTunnelFlagGuard.evaluate(executablePath: "/usr/bin/ssh", args: ["ssh", "-o", "DynamicForward=1080", "user@vps"], config: config) != nil)
        #expect(SSHTunnelFlagGuard.evaluate(executablePath: "/usr/bin/ssh", args: ["ssh", "-oLocalForward 8080:example.com:443", "user@vps"], config: config) != nil)
        #expect(SSHTunnelFlagGuard.evaluate(executablePath: "/usr/bin/ssh", args: ["ssh", "-o", "RemoteForward=9090:127.0.0.1:80", "user@vps"], config: config) != nil)
        #expect(SSHTunnelFlagGuard.evaluate(executablePath: "/usr/bin/ssh", args: ["ssh", "-o", "Tunnel=yes", "user@vps"], config: config) != nil)
        #expect(SSHTunnelFlagGuard.evaluate(executablePath: "/opt/homebrew/bin/autossh", args: ["autossh", "-M", "0", "-ND", "1080", "user@vps"], config: config) != nil)
        #expect(SSHTunnelFlagGuard.evaluate(executablePath: "/opt/homebrew/bin/sshuttle", args: ["sshuttle", "-r", "user@vps", "0/0"], config: config) != nil)
        #expect(SSHTunnelFlagGuard.evaluate(executablePath: "/opt/homebrew/bin/sshuttle", args: [], config: config) != nil)

        // Spared normal SSH invocations
        #expect(SSHTunnelFlagGuard.evaluate(executablePath: "/usr/bin/ssh", args: ["ssh", "user@vps"], config: config) == nil)
        #expect(SSHTunnelFlagGuard.evaluate(executablePath: "/usr/bin/ssh", args: ["ssh", "-p", "2222", "-i", "/Users/me/L_key", "user@vps"], config: config) == nil)
        #expect(SSHTunnelFlagGuard.evaluate(executablePath: "/usr/bin/ssh", args: ["ssh", "-p2222", "-i/Users/me/L_key", "user@vps"], config: config) == nil)
        #expect(SSHTunnelFlagGuard.evaluate(executablePath: "/usr/bin/ssh", args: ["ssh", "-J", "bastion", "host"], config: config) == nil)
        #expect(SSHTunnelFlagGuard.evaluate(executablePath: "/usr/bin/ssh", args: ["ssh", "-o", "ForwardAgent=yes", "user@vps", "ls", "-R"], config: config) == nil)
        #expect(SSHTunnelFlagGuard.evaluate(executablePath: "/usr/bin/ssh", args: ["ssh", "user@vps", "--", "-D", "1080"], config: config) == nil)
        #expect(SSHTunnelFlagGuard.evaluate(executablePath: "/usr/bin/ssh", args: ["ssh", "-o", "Tunnel=no", "user@vps"], config: config) == nil)
        #expect(SSHTunnelFlagGuard.evaluate(executablePath: "/usr/bin/ssh", args: ["ssh", "-o", "DynamicForward=none", "user@vps"], config: config) == nil)

        // Spared when disabled
        config.shields.blockSSHTunnelsWhenLocked = false
        #expect(SSHTunnelFlagGuard.evaluate(executablePath: "/usr/bin/ssh", args: ["ssh", "-D", "1080", "user@vps"], config: config) == nil)
        #expect(SSHTunnelFlagGuard.evaluate(executablePath: "/opt/homebrew/bin/sshuttle", args: [], config: config) == nil)
    }

    @Test("OnlineClockVerifier consensus & SNTP parser and PFAnchorManager <coreguard_sntp> rules")
    func onlineClockAndSntpPfRules() throws {
        let realNow = Date(timeIntervalSince1970: 1_750_000_000)
        let tamperedLocal = realNow.addingTimeInterval(-3_600)

        let eval = OnlineClockVerifier.evaluateSamples(
            [realNow, realNow.addingTimeInterval(2), realNow.addingTimeInterval(-3)],
            localWallNow: tamperedLocal,
            tolerance: 120
        )
        #expect(eval.verified == true)
        #expect(eval.clockTamperConfirmed == true)

        // Insufficient (<2) samples fail closed
        let singleEval = OnlineClockVerifier.evaluateSamples([realNow], localWallNow: tamperedLocal)
        #expect(singleEval.verified == false)

        // Build valid 48-byte RFC 4330 server response packet (LI=0, VN=4, Mode=4 => 0x24; Stratum=2)
        var packet = [UInt8](repeating: 0, count: 48)
        packet[0] = 0x24
        packet[1] = 2
        let ntpEpochDelta: UInt32 = 2_208_988_800
        let expectedUnix: UInt32 = 1_750_000_000
        let ntpSecs = expectedUnix &+ ntpEpochDelta
        packet[40] = UInt8((ntpSecs >> 24) & 0xFF)
        packet[41] = UInt8((ntpSecs >> 16) & 0xFF)
        packet[42] = UInt8((ntpSecs >> 8) & 0xFF)
        packet[43] = UInt8(ntpSecs & 0xFF)
        let sntpDate = OnlineClockVerifier.parseSntpResponsePacket(packet)
        #expect(sntpDate != nil)
        if let sntpDate {
            #expect(abs(sntpDate.timeIntervalSince1970 - Double(expectedUnix)) < 1.0)
        }

        // Kiss-o'-Death stratum 0 must be rejected
        var kodPacket = packet
        kodPacket[1] = 0
        #expect(OnlineClockVerifier.parseSntpResponsePacket(kodPacket) == nil)

        // PFAnchorManager includes pinned root-only SNTP fallback rules under blackout & allowlist-only
        let pf = PFAnchorManager()
        let blackoutRules = try pf.generateAnchorRules(
            dnsPolicy: PolicyConfiguration.recommendedHardened.dns,
            scheduleActiveBlackout: true
        )
        #expect(blackoutRules.contains("table <coreguard_sntp> persist"))
        #expect(blackoutRules.contains("pass out quick proto udp from any to <coreguard_sntp> port 123 user root"))

        var allowlistDNS = PolicyConfiguration.recommendedHardened.dns
        allowlistDNS.firewallMode = .allowlistOnly
        let allowlistRules = try pf.generateAnchorRules(
            dnsPolicy: allowlistDNS,
            scheduleActiveBlackout: false
        )
        #expect(allowlistRules.contains("table <coreguard_sntp> persist"))
        #expect(allowlistRules.contains("pass out quick proto udp from any to <coreguard_sntp> port 123 user root"))
    }

    @Test("SafeFileOps refuses symlinks across intermediate & leaf paths and enforces mode 0600")
    func safeFileOpsSymlinkRejection() throws {
        let root = try Self.makeTempDir(prefix: "cg-m1-safeio")
        defer { try? FileManager.default.removeItem(at: root) }

        let realDir = root.appendingPathComponent("real", isDirectory: true)
        try FileManager.default.createDirectory(at: realDir, withIntermediateDirectories: true)
        let linkDir = root.appendingPathComponent("symdir")
        try FileManager.default.createSymbolicLink(at: linkDir, withDestinationURL: realDir)

        #expect(throws: Error.self) {
            try SafeFileOps.writeFileAtomicNoFollow(
                data: Data("secret".utf8),
                to: linkDir.appendingPathComponent("secret.txt"),
                mode: 0o600
            )
        }

        let target = realDir.appendingPathComponent("secret.txt")
        try SafeFileOps.writeFileAtomicNoFollow(data: Data("secret".utf8), to: target, mode: 0o600)
        let attrs = try FileManager.default.attributesOfItem(atPath: target.path)
        let perms = (attrs[.posixPermissions] as? NSNumber)?.intValue
        #expect(perms == 0o600)
    }

    @Test("BrowserPolicyWriter refuses Firefox distribution symlink and ResourceProtectorManager refuses symlinked bundles")
    func symlinkRefusalsInBrowserWriterAndResourceProtector() async throws {
        let root = try Self.makeTempDir(prefix: "cg-m1-links")
        defer { try? FileManager.default.removeItem(at: root) }

        let env = EnforcementEnvironment.testing(rootURL: root)
        let attackerTarget = root.appendingPathComponent("attacker-dir", isDirectory: true)
        try FileManager.default.createDirectory(at: attackerTarget, withIntermediateDirectories: true)

        let ffDistDir = env.firefoxPoliciesURL.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: ffDistDir.deletingLastPathComponent(), withIntermediateDirectories: true)
        try FileManager.default.createSymbolicLink(at: ffDistDir, withDestinationURL: attackerTarget)

        let writer = BrowserPolicyWriter(notifyPreferencesDaemon: false)
        #expect(throws: Error.self) {
            try writer.sync(config: .recommendedHardened, in: env, writeFirefoxIfMissingBundle: true)
        }

        // ResourceProtectorManager rejects symlinked app bundle on both protect sync and teardown restore
        let realApp = root.appendingPathComponent("Real.app", isDirectory: true)
        try FileManager.default.createDirectory(at: realApp, withIntermediateDirectories: true)
        let linkApp = root.appendingPathComponent("SymLink.app")
        try FileManager.default.createSymbolicLink(at: linkApp, withDestinationURL: realApp)

        var cfg = PolicyConfiguration.recommendedHardened
        cfg.resourceProtection.protectedApps = [
            ProtectedAppEntry(
                bundleIdentifier: "com.example.SymLink",
                displayName: "SymLink",
                bundlePath: linkApp.path,
                protectBundleImmutable: true
            ),
        ]
        let protector = ResourceProtectorManager()
        _ = await protector.sync(config: cfg, uninstallAuthorized: false, trackedOwnerships: [:])
        let lockErrors = await protector.currentLockErrors()
        #expect(!lockErrors.isEmpty)

        let restored = await protector.teardownAll(
            trackedOwnerships: [linkApp.path: ProtectedResourceOwnership(uid: 501, gid: 20)]
        )
        #expect(restored.isEmpty)
    }

    @Test("DaemonLifecycleManager fails closed on corrupt state.json during locked upgrade")
    func lockedUpgradeFailClosedOnUnreadableState() throws {
        let root = try Self.makeTempDir(prefix: "cg-m1-upgrade")
        defer { try? FileManager.default.removeItem(at: root) }

        let env = InstallEnvironment.testing(rootURL: root)
        try FileManager.default.createDirectory(at: env.daemonBinaryURL.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data("#!/bin/sh\n".utf8).write(to: env.daemonBinaryURL)
        try FileManager.default.createDirectory(at: env.stateDirectoryURL, withIntermediateDirectories: true)
        try Data("{corrupt json".utf8).write(to: env.stateDirectoryURL.appendingPathComponent("state.json"))

        let incoming = root.appendingPathComponent("coreguardd-new")
        try Data("not-even-a-binary".utf8).write(to: incoming)

        let manager = DaemonLifecycleManager(environment: env)
        #expect(throws: EnforcementError.self) {
            try manager.install(from: incoming)
        }
    }

    @Test("DarwinSocketClientAuthorizer pins leaf cert when Team ID is absent and rejects TeamID-less/mismatched clients")
    func ipcAuthorizerLeafCertPinning() {
        #expect(DarwinSocketClientAuthorizer.isClientAuthorityAuthorized(
            daemonTeamID: nil,
            daemonLeafCertSHA256: nil,
            clientTeamID: nil,
            clientLeafCertSHA256: nil
        ) == false)

        #expect(DarwinSocketClientAuthorizer.isClientAuthorityAuthorized(
            daemonTeamID: nil,
            daemonLeafCertSHA256: "abc123",
            clientTeamID: nil,
            clientLeafCertSHA256: "ABC123"
        ) == true)
        #expect(DarwinSocketClientAuthorizer.isClientAuthorityAuthorized(
            daemonTeamID: nil,
            daemonLeafCertSHA256: "abc123",
            clientTeamID: nil,
            clientLeafCertSHA256: "different999"
        ) == false)
    }

    @Test("LocalMachineSigner accepts intact ad-hoc bundles and quotes interactive security commands without control chars")
    func localMachineSignerHardening() throws {
        let adHocIntact = AppBundleInspector.CodeSignatureDetails(
            isValid: false,
            isCryptographicallyIntact: true,
            status: .unsignedOrUntrusted,
            trustOrigin: .untrusted,
            signingIdentifier: "com.blockerlab.coreguard.app",
            teamIdentifier: nil,
            cdHashHex: "1234",
            leafCertificateSHA256Hex: nil,
            isAdHocSignature: true
        )
        #expect(LocalMachineSigner.shouldLocallySignBundle(signatureDetails: adHocIntact) == true)

        let alreadyPinned = AppBundleInspector.CodeSignatureDetails(
            isValid: true,
            isCryptographicallyIntact: true,
            status: .validTrusted,
            trustOrigin: .pinnedLocalMachineSigner(leafSHA256: "beef"),
            signingIdentifier: "com.blockerlab.coreguard.app",
            teamIdentifier: nil,
            cdHashHex: "1234",
            leafCertificateSHA256Hex: "beef",
            isAdHocSignature: false
        )
        #expect(LocalMachineSigner.shouldLocallySignBundle(signatureDetails: alreadyPinned) == false)

        let cmd = try LocalMachineSigner.formatInteractiveSecurityCommand(["unlock-keychain", "-p", "pa\"ss\\1", "/tmp/a.keychain-db"])
        #expect(cmd.contains("\\\""))
        #expect(cmd.contains("\\\\"))

        #expect(throws: EnforcementError.self) {
            _ = try LocalMachineSigner.formatInteractiveSecurityCommand(["unlock-keychain", "-p", "bad\nline"])
        }
    }

    @Test("Hardlinked Microsoft Edge, Apple /usr/bin & CLT tools are spared while Dev Workspace hardlinks & rogue CLT binaries are blocked")
    func hardlinkedEdgeAppleToolsAndStandaloneRegression() {
        var config = PolicyConfiguration.recommendedHardened
        config.browserHardening.allowedManagedBrowsers = [.edge, .chrome, .brave, .firefox]
        config.browserHardening.blockUnmanagedBrowsers = true
        config.browserHardening.autoDetectHeuristicBrowsers = true
        config.browserHardening.blockEmbeddedWebViewApps = true
        config.appBlocker.newAppGuardMode = .lockCompletely
        config.appBlocker.protectionMode = .strictLockdown
        config.appBlocker.approvedAppIdentifiers = ["com.microsoft.edgemac"]
        config.appBlocker.developerWorkspaces = [DeveloperWorkspaceEntry(folderPath: "/Users/dev/workspace")]

        // 1. Real macOS Microsoft Edge has st_nlink=21 on disk; it must remain allowed whenever Edge is enabled.
        let hardlinkedEdge = RunningProcessInfo(
            pid: 7001,
            startSec: 200,
            startUsec: 1,
            executablePath: "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
            bundleName: "Microsoft Edge",
            bundleIdentifier: "com.microsoft.edgemac",
            signingIdentifier: "com.microsoft.edgemac",
            teamIdentifier: "UBF8T346G9",
            hasValidCodeSignature: true,
            hasTrustedSigningAuthority: true,
            codeSignatureStatus: .validTrusted,
            trustOrigin: .developerID(teamID: "UBF8T346G9"),
            declaresHTTPHandler: true,
            hasEmbeddedWebEngine: true,
            hardlinkCount: 21,
            hasQuarantineXattr: false
        )

        // 2. Real Apple /usr/bin/git (st_nlink=78) and CommandLineTools Apple-signed git are spared even under Strict Lockdown.
        let appleUsrBinGit = RunningProcessInfo(
            pid: 7002,
            startSec: 200,
            startUsec: 2,
            executablePath: "/usr/bin/git",
            signingIdentifier: "com.apple.git",
            teamIdentifier: "59GAB85EFG",
            hasValidCodeSignature: true,
            hasTrustedSigningAuthority: true,
            codeSignatureStatus: .validTrusted,
            trustOrigin: .applePlatform,
            hardlinkCount: 78
        )
        let appleCltGit = RunningProcessInfo(
            pid: 7003,
            startSec: 200,
            startUsec: 3,
            executablePath: "/Library/Developer/CommandLineTools/usr/bin/git",
            signingIdentifier: "com.apple.git",
            teamIdentifier: "59GAB85EFG",
            hasValidCodeSignature: true,
            hasTrustedSigningAuthority: true,
            codeSignatureStatus: .validTrusted,
            trustOrigin: .applePlatform,
            hardlinkCount: 1
        )

        // 3. Unsigned or third-party binary dropped into CommandLineTools is STILL blocked.
        let rogueCltBinary = RunningProcessInfo(
            pid: 7004,
            startSec: 200,
            startUsec: 4,
            executablePath: "/Library/Developer/CommandLineTools/usr/bin/rogue",
            signingIdentifier: "com.evil.rogue",
            hasValidCodeSignature: false,
            hasTrustedSigningAuthority: false,
            codeSignatureStatus: .unsignedOrUntrusted,
            trustOrigin: .untrusted,
            hardlinkCount: 1
        )

        // 4. Hardlinked binary inside a Developer Workspace MUST still be blocked (prevents cross-folder hardlink escapes).
        let hardlinkedWorkspaceBinary = RunningProcessInfo(
            pid: 7005,
            startSec: 200,
            startUsec: 5,
            executablePath: "/Users/dev/workspace/tool",
            hasValidCodeSignature: false,
            hasTrustedSigningAuthority: false,
            codeSignatureStatus: .unsignedOrUntrusted,
            trustOrigin: .untrusted,
            hardlinkCount: 2
        )

        let controller = M1MockProcessController()
        controller.processes = [hardlinkedEdge, appleUsrBinGit, appleCltGit, rogueCltBinary, hardlinkedWorkspaceBinary]
        let enforcer = ProcessEnforcer(controller: controller, gracePeriod: 0, tamperGracePeriod: 0)
        let outcome = enforcer.enforce(with: config, at: Date())
        let killed = Set(outcome.sentSIGTERM).union(outcome.sentSIGKILL)

        #expect(!killed.contains(7001))
        #expect(!killed.contains(7002))
        #expect(!killed.contains(7003))
        #expect(killed.contains(7004))
        #expect(killed.contains(7005))

        // Rogue quarantined binary inside CommandLineTools is also blocked under Smart Protection (.delayBeforeLaunch).
        var smartConfig = config
        smartConfig.appBlocker.newAppGuardMode = .delayBeforeLaunch
        smartConfig.appBlocker.protectionMode = .smartProtection
        let rogueQuarantined = RunningProcessInfo(
            pid: 7006,
            startSec: 200,
            startUsec: 6,
            executablePath: "/Library/Developer/CommandLineTools/usr/bin/rogue",
            hasValidCodeSignature: false,
            codeSignatureStatus: .unsignedOrUntrusted,
            trustOrigin: .untrusted,
            hardlinkCount: 1,
            hasQuarantineXattr: true
        )
        controller.processes = [rogueQuarantined]
        let smartOutcome = enforcer.enforce(with: smartConfig, at: Date())
        #expect(Set(smartOutcome.sentSIGTERM).union(smartOutcome.sentSIGKILL).contains(7006))

        // 5. Hardlinked Edge passes SafeSelfUpdateEvaluator Channel 2 when approved.
        let updateChannel = SafeSelfUpdateEvaluator.matchChannel(for: hardlinkedEdge, parent: nil, config: config)
        #expect(updateChannel == .inPlaceTrustedBundleOrFolder)
    }
}
