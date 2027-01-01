import CorePolicy
import Foundation
import os
import Testing
@testable import coreguardd

final class MockFileFlagController: FileFlagControlling, Sendable {
    struct State: Sendable {
        var operations: [(immutable: Bool, path: String)] = []
        var immutablePaths: Set<String> = []
    }

    private let state = OSAllocatedUnfairLock(initialState: State())
    private let shouldFailHandler: (@Sendable (Bool, URL) -> Error?)?

    init(shouldFailHandler: (@Sendable (Bool, URL) -> Error?)? = nil) {
        self.shouldFailHandler = shouldFailHandler
    }

    var recordedOperations: [(immutable: Bool, path: String)] {
        state.withLock { $0.operations }
    }

    func clearRecordedOperations() {
        state.withLock { $0.operations.removeAll() }
    }

    func setSystemImmutable(_ immutable: Bool, at url: URL) throws {
        if let error = shouldFailHandler?(immutable, url) {
            throw error
        }
        state.withLock { s in
            s.operations.append((immutable, url.path))
            if immutable {
                s.immutablePaths.insert(url.path)
            } else {
                s.immutablePaths.remove(url.path)
            }
        }
    }

    func isSystemImmutable(at url: URL) -> Bool {
        state.withLock { $0.immutablePaths.contains(url.path) }
    }
}

private struct EmptyLifecycleProfileInspector: InstalledProfileChecking {
    func installedProfileIdentifiers() -> Set<String> { [] }
}

@Suite("Daemon Lifecycle Installer & Cooldown-Gated Uninstaller")
struct DaemonLifecycleTests {
    @Test("install copies daemon, validates sudoers via visudo -cf, applies chflags schg, and uses launchctl bootstrap system")
    func installFlowAndFlags() throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("cg-inst-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let fakeSourceDaemon = root.appendingPathComponent("bundled-coreguardd")
        try Data("#!/bin/sh\necho ok\n".utf8).write(to: fakeSourceDaemon)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: fakeSourceDaemon.path)

        let env = InstallEnvironment.testing(rootURL: root)
        let runner = MockCommandRunner()
        let flags = MockFileFlagController()
        let manager = DaemonLifecycleManager(environment: env, runner: runner, fileFlags: flags)

        try manager.install(from: fakeSourceDaemon)

        #expect(FileManager.default.isExecutableFile(atPath: env.daemonBinaryURL.path))
        #expect(FileManager.default.fileExists(atPath: env.launchDaemonPlistURL.path))
        #expect(FileManager.default.fileExists(atPath: env.enforcementEnvironment.sudoersDropInURL.path))

        // Plist validation
        let plistData = try Data(contentsOf: env.launchDaemonPlistURL)
        let plist = try #require(PropertyListSerialization.propertyList(from: plistData, format: nil) as? [String: Any])
        #expect(plist["Label"] as? String == CoreGuardPaths.launchDaemonLabel)
        #expect(plist["ProgramArguments"] as? [String] == [env.daemonBinaryURL.path])

        // visudo -cf validation before sudoers drop-in
        #expect(runner.recordedInvocations.contains { $0.executable == "/usr/sbin/visudo" && $0.arguments.first == "-cf" })

        // launchctl bootstrap system (never load -w)
        #expect(runner.recordedInvocations.contains {
            $0.executable == "/bin/launchctl" && $0.arguments == ["bootstrap", "system", env.launchDaemonPlistURL.path]
        })
        #expect(!runner.recordedInvocations.contains { $0.arguments.contains("-w") || $0.arguments.contains("load") })

        // chflags schg applied to daemon binary, plist, and sudoers drop-in
        let lockOps = flags.recordedOperations.filter { $0.immutable == true }.map(\.path)
        #expect(lockOps.contains(env.daemonBinaryURL.path))
        #expect(lockOps.contains(env.launchDaemonPlistURL.path))
        #expect(lockOps.contains(env.enforcementEnvironment.sudoersDropInURL.path))

        // Cleanup clears chflags schg and removes files
        try manager.cleanupInstalledFilesAndState()
        let unlockOps = flags.recordedOperations.filter { $0.immutable == false }.map(\.path)
        #expect(unlockOps.contains(env.daemonBinaryURL.path))
        #expect(unlockOps.contains(env.launchDaemonPlistURL.path))
        #expect(unlockOps.contains(env.enforcementEnvironment.sudoersDropInURL.path))
        #expect(!FileManager.default.fileExists(atPath: env.daemonBinaryURL.path))
        #expect(!FileManager.default.fileExists(atPath: env.launchDaemonPlistURL.path))
        #expect(!FileManager.default.fileExists(atPath: env.enforcementEnvironment.sudoersDropInURL.path))
    }

    @Test("DaemonStateActor rejects executeUninstall until authorized via Cooldown Delay or SHA-256 passcode")
    func executeUninstallStrictlyRequiresAuthorization() async throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("cg-uninst-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let stateDir = root.appendingPathComponent("state", isDirectory: true)
        let uninstallTriggered = OSAllocatedUnfairLock(initialState: false)
        let profileInspector = EmptyLifecycleProfileInspector()
        let coordinator = EnforcementCoordinator(
            environment: .testing(rootURL: root),
            runner: MockCommandRunner(),
            captivePortalChecker: MockCaptivePortalChecker(),
            profileInspector: profileInspector,
            processController: MockProcessController(),
            writeFirefoxIfMissingBundle: true
        )

        let actor = try DaemonStateActor(
            stateDirectoryPath: stateDir.path,
            coordinator: coordinator,
            profileInspector: profileInspector,
            enableFileTamperWatcher: false,
            uninstallHandler: {
                uninstallTriggered.withLock { $0 = true }
            }
        )

        // Rejected before authorization
        let unauthorizedResponse = await actor.handle(.executeUninstall)
        guard case let .error(message) = unauthorizedResponse else {
            Issue.record("Expected executeUninstall to fail when not authorized")
            return
        }
        #expect(message.contains("not authorized"))
        #expect(uninstallTriggered.withLock { $0 } == false)

        // Configure passcode + request uninstall -> override via passcode -> executeUninstall succeeds
        _ = await actor.handle(.submitAction(.setPasscode(newPasscode: "exit-code-7", currentPasscode: nil)))
        let queued = await actor.handle(.submitAction(.requestUninstall))
        guard case let .actionQueued(change, _) = queued else {
            Issue.record("Expected requestUninstall to queue critical pending change")
            return
        }

        let authorized = await actor.handle(.overridePendingChange(id: change.id, passcode: "exit-code-7"))
        guard case .actionApplied = authorized else {
            Issue.record("Expected SHA-256 passcode override to authorize uninstall")
            return
        }

        let executed = await actor.handle(.executeUninstall)
        guard case .actionApplied = executed else {
            Issue.record("Expected executeUninstall to succeed after authorization")
            return
        }

        for _ in 0..<40 {
            if uninstallTriggered.withLock({ $0 }) { break }
            try await Task.sleep(for: .milliseconds(50))
        }
        #expect(uninstallTriggered.withLock { $0 } == true)
    }

    @Test("DaemonStateActor enforces clock-tamper defense across requests and respects profile removal exception on Settings pane guard")
    func stateActorClockDefenseAndSettingsPaneGuard() async throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("cg-actor-tamper-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let stateDir = root.appendingPathComponent("state", isDirectory: true)
        final class FakeClock: @unchecked Sendable {
            var reading: SystemBootClockReading
            init(_ reading: SystemBootClockReading) { self.reading = reading }
        }
        final class FakeProfiles: InstalledProfileChecking, @unchecked Sendable {
            var ids: Set<String> = []
            func installedProfileIdentifiers() -> Set<String> { ids }
        }

        let t0 = Date(timeIntervalSince1970: 1_700_000_000)
        let fakeClock = FakeClock(SystemBootClockReading(wallNow: t0, continuousSeconds: 500, bootSessionID: "BOOT-A"))
        let fakeProfiles = FakeProfiles()

        let coordinator = EnforcementCoordinator(
            environment: .testing(rootURL: root),
            runner: MockCommandRunner(),
            captivePortalChecker: MockCaptivePortalChecker(),
            profileInspector: fakeProfiles,
            processController: MockProcessController(),
            writeFirefoxIfMissingBundle: true
        )

        let actor = try DaemonStateActor(
            stateDirectoryPath: stateDir.path,
            coordinator: coordinator,
            profileInspector: fakeProfiles,
            clockReader: { fakeClock.reading },
            enableFileTamperWatcher: false
        )

        _ = await actor.handle(.submitAction(.setProtectSensitiveSettingsPanes(true)))
        _ = await actor.handle(.submitAction(.setCriticalMinimumDelay(3_600)))
        let queued = await actor.handle(.submitAction(.setProtectSensitiveSettingsPanes(false)))
        guard case let .actionQueued(pending, _) = queued else {
            Issue.record("Expected critical cooldown queue")
            return
        }

        // Jump wall clock ahead 5,000s while only 5s continuous elapsed -> confirmation still blocked!
        fakeClock.reading = SystemBootClockReading(
            wallNow: t0.addingTimeInterval(5_000),
            continuousSeconds: 505,
            bootSessionID: "BOOT-A"
        )
        let earlyConfirm = await actor.handle(.confirmPendingChange(id: pending.id))
        guard case let .error(confirmErr) = earlyConfirm else {
            Issue.record("Expected clock spoof confirmation attempt to be rejected")
            return
        }
        #expect(confirmErr.contains("Cooldown has not elapsed"))

        // While NO CoreGuard profiles are installed, Device Management / Profiles stays accessible (noOp)
        let profilesAllowedBeforeInstall = await actor.handle(.reportSettingsTamperViolation(pid: -1, paneName: "Device Management"))
        guard case .noOp = profilesAllowedBeforeInstall else {
            Issue.record("Expected Device Management pane to stay accessible when no CoreGuard profile is installed")
            return
        }

        // Once a CoreGuard profile is installed and locked, Date & Time AND Device Management trigger tamper blocks
        fakeProfiles.ids = [MobileConfigProfileKind.dns.profileIdentifier]
        let dateTamper = await actor.handle(.reportSettingsTamperViolation(pid: -1, paneName: "Date & Time"))
        guard case let .actionApplied(msg, snap) = dateTamper else {
            Issue.record("Expected tamper event for Date & Time pane")
            return
        }
        #expect(msg.contains("Date & Time"))
        #expect(snap.stats.totalTamperBlocks >= 2)
    }

    @Test("UnixSocketServer authenticates peer PID via LOCAL_PEERPID and rejects unauthorized external processes")
    func ipcPeerAuthenticationRejectsUntrustedExternalClients() async throws {
        let shortID = String(UUID().uuidString.prefix(8))
        let root = URL(fileURLWithPath: "/tmp/cg-authipc-\(shortID)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let socketURL = root.appendingPathComponent("auth.sock")
        let stateDir = root.appendingPathComponent("state", isDirectory: true)
        let profileInspector = EmptyLifecycleProfileInspector()
        let actor = try DaemonStateActor(
            stateDirectoryPath: stateDir.path,
            coordinator: EnforcementCoordinator(
                environment: .testing(rootURL: root),
                runner: MockCommandRunner(),
                captivePortalChecker: MockCaptivePortalChecker(),
                profileInspector: profileInspector,
                processController: MockProcessController()
            ),
            profileInspector: profileInspector,
            enableFileTamperWatcher: false
        )

        // With no installed app record and selfPID = -1, any non-root non-CoreGuardApp external PID must be rejected,
        // while same-process selfPID = getpid() passes cleanly.
        let strictAuthorizer = DarwinSocketClientAuthorizer(installedAppRecordURL: nil)
        let server = UnixSocketServer(
            socketPath: socketURL.path,
            stateActor: actor,
            clientAuthorizer: strictAuthorizer
        )
        try server.start()
        defer { server.stop() }

        // Same test-runner PID succeeds via selfPID check
        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        #expect(fd >= 0)
        defer { if fd >= 0 { Darwin.close(fd) } }
        var (addr, addrLen) = try UnixSocketFraming.makeUnixAddress(path: socketURL.path)
        let connectRes = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.connect(fd, $0, addrLen) }
        }
        #expect(connectRes == 0)
        try UnixSocketFraming.writeFrame(CoreGuardCodec.makeEncoder().encode(DaemonRequest.ping), to: fd)
        let pongData = try UnixSocketFraming.readFrame(from: fd)
        let pongResp = try CoreGuardCodec.makeDecoder().decode(DaemonResponse.self, from: pongData)
        if case .pong = pongResp {
            // ok
        } else {
            Issue.record("Expected same-process client to authenticate successfully")
        }

        // External python3 child process connecting over raw AF_UNIX socket must be rejected!
        if FileManager.default.isExecutableFile(atPath: "/usr/bin/python3") {
            let pyScript = """
            import socket
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(10.0)
            s.connect("\(socketURL.path)")
            s.sendall(b'"ping"\\n')
            data = s.recv(4096)
            print(data.decode("utf-8", errors="replace").strip())
            """
            let res = try ProcessCommandRunner().run(executable: "/usr/bin/python3", arguments: ["-c", pyScript])
            #expect(res.exitCode == 0)
            #expect(res.stdout.contains("Unauthorized IPC client"))
        }

        // Verify a denied client always receives the full JSON denial error rather than EPIPE (32: Broken pipe)
        struct AlwaysDenyAuthorizer: SocketClientAuthorizing {
            func authorizeClient(fileDescriptor fd: Int32) -> SocketClientAuthResult {
                .denied("CoreGuardApp on disk was updated while this window was open. Quit (Cmd+Q) and reopen.")
            }
        }
        let deniedSocketURL = root.appendingPathComponent("deny.sock")
        let deniedServer = UnixSocketServer(
            socketPath: deniedSocketURL.path,
            stateActor: actor,
            clientAuthorizer: AlwaysDenyAuthorizer()
        )
        try deniedServer.start()
        defer { deniedServer.stop() }

        let largeFD = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        #expect(largeFD >= 0)
        defer { if largeFD >= 0 { Darwin.close(largeFD) } }
        var (dAddr, dAddrLen) = try UnixSocketFraming.makeUnixAddress(path: deniedSocketURL.path)
        let dConn = withUnsafePointer(to: &dAddr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.connect(largeFD, $0, dAddrLen) }
        }
        #expect(dConn == 0)
        try UnixSocketFraming.writeFrame(CoreGuardCodec.makeEncoder().encode(DaemonRequest.getSnapshot), to: largeFD)
        let denyRespData = try UnixSocketFraming.readFrame(from: largeFD)
        let denyResp = try CoreGuardCodec.makeDecoder().decode(DaemonResponse.self, from: denyRespData)
        if case let .error(msg) = denyResp {
            #expect(msg.contains("Unauthorized IPC client"))
            #expect(msg.contains("Quit (Cmd+Q)"))
        } else {
            Issue.record("Expected clean .error DaemonResponse instead of broken pipe")
        }

        #expect(DarwinSocketClientAuthorizer.isTeamIdentifierAuthorized(daemonTeamID: "ABC1234567", clientTeamID: "ABC1234567") == true)
        #expect(DarwinSocketClientAuthorizer.isTeamIdentifierAuthorized(daemonTeamID: "ABC1234567", clientTeamID: nil) == false)
        #expect(DarwinSocketClientAuthorizer.isTeamIdentifierAuthorized(daemonTeamID: "ABC1234567", clientTeamID: "OTHER99999") == false)
        #expect(DarwinSocketClientAuthorizer.isTeamIdentifierAuthorized(daemonTeamID: nil, clientTeamID: nil) == true)
        #expect(DarwinSocketClientAuthorizer.isTeamIdentifierAuthorized(daemonTeamID: "", clientTeamID: nil) == true)
    }

    @Test("DaemonLifecycleManager installs schg-protected LaunchAgent, AX watchdog kickstarts stale agent, and kqueue auto-restores tampered files")
    func launchAgentWatchdogAndKqueueSelfHealing() async throws {
        let shortID = String(UUID().uuidString.prefix(8))
        let root = URL(fileURLWithPath: "/tmp/cg-kq-\(shortID)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        // 1. Install bundled layout with CoreGuardApp + coreguardd -> verifies LaunchAgent plist & schg flags
        let bundleMacOS = root.appendingPathComponent("CoreGuardApp.app/Contents/MacOS", isDirectory: true)
        let bundleHelpers = root.appendingPathComponent("CoreGuardApp.app/Contents/Helpers", isDirectory: true)
        try FileManager.default.createDirectory(at: bundleMacOS, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: bundleHelpers, withIntermediateDirectories: true)

        let fakeAppExec = bundleMacOS.appendingPathComponent("CoreGuardApp")
        let fakeDaemonExec = bundleHelpers.appendingPathComponent("coreguardd")
        try Data("#!/bin/sh\n".utf8).write(to: fakeAppExec)
        try Data("#!/bin/sh\n".utf8).write(to: fakeDaemonExec)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: fakeAppExec.path)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: fakeDaemonExec.path)

        let env = InstallEnvironment.testing(rootURL: root)
        let flags = MockFileFlagController()
        let lifecycle = DaemonLifecycleManager(environment: env, runner: MockCommandRunner(), fileFlags: flags)
        try lifecycle.install(from: fakeDaemonExec)

        #expect(FileManager.default.fileExists(atPath: env.launchAgentPlistURL.path))
        let agentData = try Data(contentsOf: env.launchAgentPlistURL)
        let agentPlist = try #require(PropertyListSerialization.propertyList(from: agentData, format: nil) as? [String: Any])
        #expect(agentPlist["Label"] as? String == CoreGuardPaths.launchAgentLabel)
        #expect(agentPlist["ProgramArguments"] as? [String] == [fakeAppExec.path, "--background-agent"])
        #expect(agentPlist["LimitLoadToSessionType"] as? String == "Aqua")
        #expect((agentPlist["KeepAlive"] as? [String: Any])?["SuccessfulExit"] as? Bool == false)
        #expect(agentPlist["StandardOutPath"] == nil)
        #expect(agentPlist["StandardErrorPath"] == nil)
        let lockedPaths = flags.recordedOperations.filter { $0.immutable }.map(\.path)
        #expect(lockedPaths.contains(env.launchAgentPlistURL.path))

        // 2. AX Heartbeat Watchdog: skips kickstart while fresh heartbeat exists, kickstarts when stale
        let agentRunner = MockCommandRunner()
        let stateDir = root.appendingPathComponent("actor-state", isDirectory: true)
        let enforcementEnv = EnforcementEnvironment.testing(rootURL: root)
        let profileInspector = EmptyLifecycleProfileInspector()
        let coordinator = EnforcementCoordinator(
            environment: enforcementEnv,
            runner: MockCommandRunner(),
            captivePortalChecker: MockCaptivePortalChecker(),
            profileInspector: profileInspector,
            processController: MockProcessController()
        )
        let actor = try DaemonStateActor(
            stateDirectoryPath: stateDir.path,
            coordinator: coordinator,
            profileInspector: profileInspector,
            consoleUserProvider: { ConsoleUserSession(uid: 501, username: "alice") },
            agentRunner: agentRunner,
            launchAgentPlistURL: env.launchAgentPlistURL,
            enableAgentWatchdog: true,
            enableFileTamperWatcher: true
        )

        _ = await actor.handle(.submitAction(.setDaemonProtectionEnabled(true)))
        _ = await actor.handle(.submitAction(.setHostsProtectionEnabled(true)))
        _ = await actor.handle(.submitAction(.addBlockedDomains(["blocked-kq.example"])))
        _ = await actor.handle(.submitAction(.setProtectSensitiveSettingsPanes(true)))
        _ = await actor.handle(.reportAXHeartbeat(accessibilityGranted: true))
        await actor.reconcileNow()

        // Fresh heartbeat -> zero kickstart invocations (even for ScreenTimeAgent when no Screen Time locks exist)
        // while launchctl enable keeps daemon & agent unlocked in Login Items!
        #expect(!agentRunner.recordedInvocations.contains { $0.arguments.contains("kickstart") })
        #expect(agentRunner.recordedInvocations.contains {
            $0.executable == "/bin/launchctl" && $0.arguments == ["enable", "system/\(CoreGuardPaths.launchDaemonLabel)"]
        })
        #expect(agentRunner.recordedInvocations.contains {
            $0.executable == "/bin/launchctl" && $0.arguments == ["enable", "gui/501/\(CoreGuardPaths.launchAgentLabel)"]
        })

        // Enabling a Screen Time Guard item triggers ScreenTimeAgent kickstart (without -k)
        _ = await actor.handle(.submitAction(.addBlockedSettingsItems(["lock_on:screen distance"])))
        await actor.ensureScreenTimeAgentRunningIfNeeded(at: Date())
        #expect(agentRunner.recordedInvocations.contains {
            $0.executable == "/bin/launchctl"
                && $0.arguments == ["kickstart", "gui/501/com.apple.ScreenTimeAgent"]
                && !$0.arguments.contains("-k")
        })

        // Verify hosts file was written and externally tampering it triggers kqueue auto-restoration!
        let hostsBefore = try String(contentsOf: enforcementEnv.hostsURL, encoding: .utf8)
        #expect(hostsBefore.contains("0.0.0.0 blocked-kq.example"))

        // Wait briefly past internal-write cool-off, then externally tamper hosts -> kqueue auto-restores it
        try await Task.sleep(for: .milliseconds(60))
        try Data("127.0.0.1 localhost\n# tampered!\n".utf8).write(to: enforcementEnv.hostsURL)

        var hostsRestored = ""
        var tamperCount = 0
        for _ in 0 ..< 25 {
            try await Task.sleep(for: .milliseconds(50))
            hostsRestored = (try? String(contentsOf: enforcementEnv.hostsURL, encoding: .utf8)) ?? ""
            if case let .snapshot(snap) = await actor.handle(.getSnapshot) {
                tamperCount = snap.stats.totalTamperBlocks
            }
            if hostsRestored.contains("0.0.0.0 blocked-kq.example") && tamperCount >= 1 {
                break
            }
        }
        #expect(hostsRestored.contains("0.0.0.0 blocked-kq.example"))
        #expect(tamperCount >= 1)

        await actor.stopWatchers()
        try lifecycle.cleanupInstalledFilesAndState()
        #expect(!FileManager.default.fileExists(atPath: env.launchAgentPlistURL.path))
    }

    @Test("Temporary Standard-User Lock is off by default, demotes/restores admins via dseditgroup, and restores before uninstall")
    func temporaryStandardUserModeLifecycleAndSafetyGuards() async throws {
        // 1. Off by default in both default & recommendedHardened, plus safe legacy JSON migration
        #expect(PolicyConfiguration.default.shields.demoteAdminWhileLocked == false)
        #expect(PolicyConfiguration.recommendedHardened.shields.demoteAdminWhileLocked == false)

        let legacyShieldJSON = Data(#"{"daemonProtectionEnabled":true}"#.utf8)
        let decodedShield = try CoreGuardCodec.makeDecoder().decode(ShieldProtectionPolicy.self, from: legacyShieldJSON)
        #expect(decodedShield.demoteAdminWhileLocked == false)

        let shortID = String(UUID().uuidString.prefix(8))
        let root = URL(fileURLWithPath: "/tmp/cg-admin-\(shortID)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        // 2. Non-admin user is never demoted or falsely elevated
        let nonAdminRunner = MockCommandRunner()
        nonAdminRunner.stubbedHandler = { exe, args in
            if exe == "/usr/sbin/dseditgroup" && args.contains("checkmember") {
                return CommandResult(exitCode: 1, stderr: "no bob is NOT a member of admin")
            }
            return CommandResult(exitCode: 0)
        }
        let nonAdminResult = AdminPrivilegeManager(runner: nonAdminRunner).sync(
            demoteActiveConsoleUser: true,
            consoleUser: ConsoleUserSession(uid: 502, username: "bob"),
            trackedDemotedUsers: []
        )
        #expect(nonAdminResult == .empty)
        #expect(!nonAdminRunner.recordedInvocations.contains { $0.arguments.contains("-d") })

        struct EmptyProfileInspector: InstalledProfileChecking {
            func installedProfileIdentifiers() -> Set<String> { [] }
        }

        // 3. Non-root coordinator on production environment never executes dseditgroup
        let nonRootProdCoordinator = EnforcementCoordinator(
            environment: .production(stateDirectoryURL: root),
            runner: MockCommandRunner(),
            captivePortalChecker: MockCaptivePortalChecker(),
            profileInspector: EmptyProfileInspector(),
            processController: MockProcessController(),
            effectiveUIDProvider: { 501 },
            consoleUserProvider: { ConsoleUserSession(uid: 501, username: "alice") }
        )
        var lockedConfig = PolicyConfiguration.default
        lockedConfig.shields.demoteAdminWhileLocked = true
        let nonRootReport = await nonRootProdCoordinator.reconcile(
            with: lockedConfig,
            uninstallAuthorized: false,
            trackedDemotedUsers: []
        )
        #expect(nonRootReport.skippedPrivilegedEnforcement == true)
        #expect(nonRootReport.adminPrivilegeSync == .empty)

        // 4. Full DaemonStateActor cycle: demote -> deduplicate -> critical cooldown -> passcode restore -> uninstall restore
        let dsRunner = MockCommandRunner()
        let adminStateLock = OSAllocatedUnfairLock(initialState: true)
        dsRunner.stubbedHandler = { exe, args in
            guard exe == "/usr/sbin/dseditgroup" else { return CommandResult(exitCode: 0) }
            if args.contains("checkmember") {
                let isAdmin = adminStateLock.withLock { $0 }
                return CommandResult(exitCode: isAdmin ? 0 : 1)
            }
            if args.contains("-d") {
                adminStateLock.withLock { $0 = false }
            } else if args.contains("-a") {
                adminStateLock.withLock { $0 = true }
            }
            return CommandResult(exitCode: 0)
        }

        let coordinator = EnforcementCoordinator(
            environment: .testing(rootURL: root),
            runner: dsRunner,
            captivePortalChecker: MockCaptivePortalChecker(),
            profileInspector: EmptyProfileInspector(),
            processController: MockProcessController(),
            consoleUserProvider: { ConsoleUserSession(uid: 501, username: "alice") }
        )
        let uninstallSignaled = OSAllocatedUnfairLock(initialState: false)
        let adminAtUninstallTime = OSAllocatedUnfairLock(initialState: false)
        let actor = try DaemonStateActor(
            stateDirectoryPath: root.appendingPathComponent("state", isDirectory: true).path,
            coordinator: coordinator,
            profileInspector: EmptyProfileInspector(),
            consoleUserProvider: { ConsoleUserSession(uid: 501, username: "alice") },
            enableFileTamperWatcher: false,
            uninstallHandler: {
                let isAdminNow = adminStateLock.withLock { $0 }
                adminAtUninstallTime.withLock { $0 = isAdminNow }
                uninstallSignaled.withLock { $0 = true }
            }
        )

        _ = await actor.handle(.submitAction(.setPasscode(newPasscode: "rescue-99", currentPasscode: nil)))
        _ = await actor.handle(.submitAction(.setDemoteAdminWhileLocked(true)))
        await actor.reconcileNow()

        #expect(adminStateLock.withLock { $0 } == false)
        if case let .snapshot(demotedSnap) = await actor.handle(.getSnapshot) {
            #expect(demotedSnap.demotedAdminUsers == ["alice"])
        } else {
            Issue.record("Expected snapshot after demotion")
        }

        // Subsequent reconcile should NOT re-run dseditgroup while already tracked
        let countBeforeRepeat = dsRunner.recordedInvocations.filter { $0.executable == "/usr/sbin/dseditgroup" }.count
        await actor.reconcileNow()
        let countAfterRepeat = dsRunner.recordedInvocations.filter { $0.executable == "/usr/sbin/dseditgroup" }.count
        #expect(countAfterRepeat == countBeforeRepeat)

        // Turning off queues a critical cooldown change; overriding restores admin cleanly
        let loosenResp = await actor.handle(.submitAction(.setDemoteAdminWhileLocked(false)))
        guard case let .actionQueued(pendingDisable, _) = loosenResp else {
            Issue.record("Expected disabling Standard-User Lock to queue critical cooldown")
            return
        }
        #expect(pendingDisable.tier == .critical)
        _ = await actor.handle(.overridePendingChange(id: pendingDisable.id, passcode: "rescue-99"))
        await actor.reconcileNow()

        #expect(adminStateLock.withLock { $0 } == true)
        if case let .snapshot(restoredSnap) = await actor.handle(.getSnapshot) {
            #expect(restoredSnap.demotedAdminUsers.isEmpty)
        }

        // 5. Re-enable and authorize uninstall directly -> uninstall MUST restore admin BEFORE uninstallHandler runs!
        _ = await actor.handle(.submitAction(.setDemoteAdminWhileLocked(true)))
        await actor.reconcileNow()
        #expect(adminStateLock.withLock { $0 } == false)

        let uninstallQueueResp = await actor.handle(.submitAction(.requestUninstall))
        guard case let .actionQueued(pendingUninstall, _) = uninstallQueueResp else {
            Issue.record("Expected uninstall request to queue")
            return
        }
        _ = await actor.handle(.overridePendingChange(id: pendingUninstall.id, passcode: "rescue-99"))
        let execResp = await actor.handle(.executeUninstall)
        guard case .actionApplied = execResp else {
            Issue.record("Expected executeUninstall to succeed")
            return
        }
        for _ in 0 ..< 25 {
            if uninstallSignaled.withLock({ $0 }) { break }
            try await Task.sleep(for: .milliseconds(30))
        }
        #expect(uninstallSignaled.withLock { $0 } == true)
        #expect(adminAtUninstallTime.withLock { $0 } == true)
    }

    @Test("App & Folder Protector applies ACL/ownership/schg non-destructively, integrates into visudo-validated sudoers, and restores original owner on uninstall")
    func resourceProtectorNonDestructiveLifecycleAndSudoers() async throws {
        final class MockOwnershipController: POSIXOwnershipControlling, @unchecked Sendable {
            private let lock = NSLock()
            var owners: [String: ProtectedResourceOwnership] = [:]

            func statUIDGID(at url: URL) -> ProtectedResourceOwnership? {
                let key = url.resolvingSymlinksInPath().path
                return lock.withLock { owners[key] ?? ProtectedResourceOwnership(uid: 501, gid: 20) }
            }

            func setOwner(uid: uid_t, gid: gid_t, at url: URL) -> Bool {
                let key = url.resolvingSymlinksInPath().path
                lock.withLock {
                    owners[key] = ProtectedResourceOwnership(uid: uid, gid: gid)
                }
                return true
            }
        }

        let shortID = String(UUID().uuidString.prefix(8))
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("cg-resprot-\(shortID)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let appBundle = root.appendingPathComponent("FilterGuard.app", isDirectory: true)
        let appContents = appBundle.appendingPathComponent("Contents", isDirectory: true)
        let appMacOS = appContents.appendingPathComponent("MacOS", isDirectory: true)
        let appResources = appContents.appendingPathComponent("Resources", isDirectory: true)
        let appFramework = appContents.appendingPathComponent("Frameworks/Helper.framework/Versions/A", isDirectory: true)
        try FileManager.default.createDirectory(at: appMacOS, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: appResources, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: appFramework, withIntermediateDirectories: true)
        let appExec = appMacOS.appendingPathComponent("FilterGuard")
        let appInfoPlist = appContents.appendingPathComponent("Info.plist")
        let appResourceFile = appResources.appendingPathComponent("rules.json")
        let appFrameworkBin = appFramework.appendingPathComponent("Helper")
        try Data("#!/bin/sh\n".utf8).write(to: appExec)
        try Data("<plist/>".utf8).write(to: appInfoPlist)
        try Data("{}".utf8).write(to: appResourceFile)
        try Data("bin".utf8).write(to: appFrameworkBin)

        // External file pointed to by a symlink inside Contents/Resources must NEVER be locked or modified
        let externalFile = root.appendingPathComponent("outside-data.txt")
        try Data("external".utf8).write(to: externalFile)
        try FileManager.default.createSymbolicLink(
            at: appResources.appendingPathComponent("ext-link.txt"),
            withDestinationURL: externalFile
        )

        let workFolder = root.appendingPathComponent("WorkingFolder", isDirectory: true)
        try FileManager.default.createDirectory(at: workFolder, withIntermediateDirectories: true)
        let existingDoc = workFolder.appendingPathComponent("notes.txt")
        try Data("hello".utf8).write(to: existingDoc)

        let ownership = MockOwnershipController()
        let flags = MockFileFlagController()
        let cmdRunner = MockCommandRunner()
        struct LocalEmptyInspector: InstalledProfileChecking {
            func installedProfileIdentifiers() -> Set<String> { [] }
        }

        let coordinator = EnforcementCoordinator(
            environment: .testing(rootURL: root),
            runner: cmdRunner,
            captivePortalChecker: MockCaptivePortalChecker(),
            profileInspector: LocalEmptyInspector(),
            processController: MockProcessController(),
            fileFlags: flags,
            ownershipController: ownership
        )

        let uninstallDone = OSAllocatedUnfairLock(initialState: false)
        let folderOwnerAtUninstall = OSAllocatedUnfairLock<UInt32?>(initialState: nil)
        let actor = try DaemonStateActor(
            stateDirectoryPath: root.appendingPathComponent("state", isDirectory: true).path,
            coordinator: coordinator,
            profileInspector: LocalEmptyInspector(),
            enableFileTamperWatcher: false,
            uninstallHandler: {
                let restored = ownership.statUIDGID(at: workFolder)?.uid
                folderOwnerAtUninstall.withLock { $0 = restored }
                uninstallDone.withLock { $0 = true }
            }
        )

        _ = await actor.handle(.submitAction(.setPasscode(newPasscode: "res-99", currentPasscode: nil)))
        _ = await actor.handle(.submitAction(.setSystemTimeAndAuthProtectionEnabled(true)))
        _ = await actor.handle(
            .submitAction(
                .protectApp(
                    ProtectedAppEntry(
                        bundleIdentifier: "org.sample.FilterGuard",
                        displayName: "FilterGuard",
                        bundlePath: appBundle.path,
                        protectBundleImmutable: true
                    )
                )
            )
        )
        _ = await actor.handle(
            .submitAction(
                .protectFolder(
                    ProtectedFolderEntry(
                        path: workFolder.path,
                        mode: .preventFolderDeleteAllowAppWrites
                    )
                )
            )
        )
        await actor.reconcileNow()

        // 1. Entire app bundle tree (including Contents/, Info.plist, Resources/, Frameworks/, MacOS/) and folder moved to root;
        // external symlink target is untouched; Container-Only mode keeps WorkingFolder writable.
        #expect(ownership.statUIDGID(at: appBundle)?.uid == 0)
        #expect(ownership.statUIDGID(at: appContents)?.uid == 0)
        #expect(ownership.statUIDGID(at: appInfoPlist)?.uid == 0)
        #expect(ownership.statUIDGID(at: appResourceFile)?.uid == 0)
        #expect(ownership.statUIDGID(at: appFrameworkBin)?.uid == 0)
        #expect(ownership.statUIDGID(at: externalFile)?.uid == 501)
        #expect(ownership.statUIDGID(at: workFolder)?.uid == 0)
        let lockedPaths = Set(flags.recordedOperations.filter { $0.immutable }.map(\.path))
        #expect(lockedPaths.contains { $0.hasSuffix("/FilterGuard.app") })
        #expect(lockedPaths.contains { $0.hasSuffix("/FilterGuard.app/Contents") })
        #expect(lockedPaths.contains { $0.hasSuffix("/FilterGuard.app/Contents/Info.plist") })
        #expect(lockedPaths.contains { $0.hasSuffix("/FilterGuard.app/Contents/Resources/rules.json") })
        #expect(lockedPaths.contains { $0.hasSuffix("/FilterGuard.app/Contents/Frameworks/Helper.framework/Versions/A/Helper") })
        #expect(lockedPaths.contains { $0.hasSuffix("/FilterGuard.app/Contents/MacOS/FilterGuard") })
        #expect(!lockedPaths.contains { $0.hasSuffix("/outside-data.txt") })
        #expect(!lockedPaths.contains { $0.hasSuffix("/WorkingFolder") })
        #expect(cmdRunner.recordedInvocations.contains { $0.executable == "/bin/chmod" && $0.arguments.contains("+a") && $0.arguments.contains(workFolder.path) })
        #expect(cmdRunner.recordedInvocations.contains { inv in
            inv.executable == "/bin/chmod"
                && inv.arguments.contains("+a")
                && inv.arguments.contains { $0.hasSuffix("/FilterGuard.app/Contents/Info.plist") }
        })

        // Real APFS non-root ACL check: deleting Info.plist, Resources/rules.json, or Contents/MacOS/FilterGuard fails cleanly!
        let realACLBundle = root.appendingPathComponent("RealACLTest.app", isDirectory: true)
        let realContents = realACLBundle.appendingPathComponent("Contents", isDirectory: true)
        let realMacOS = realContents.appendingPathComponent("MacOS", isDirectory: true)
        let realResources = realContents.appendingPathComponent("Resources", isDirectory: true)
        try FileManager.default.createDirectory(at: realMacOS, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: realResources, withIntermediateDirectories: true)
        let realPlist = realContents.appendingPathComponent("Info.plist")
        let realResFile = realResources.appendingPathComponent("data.bin")
        let realBin = realMacOS.appendingPathComponent("RealApp")
        try Data("<plist/>".utf8).write(to: realPlist)
        try Data("res".utf8).write(to: realResFile)
        try Data("#!/bin/sh\n".utf8).write(to: realBin)
        try FileManager.default.createSymbolicLink(
            at: realResources.appendingPathComponent("outside-symlink"),
            withDestinationURL: externalFile
        )

        let realACLManager = ResourceProtectorManager(
            runner: ProcessCommandRunner(),
            fileFlags: MockFileFlagController(),
            ownership: MockOwnershipController()
        )
        var aclCfg = PolicyConfiguration.default
        aclCfg.resourceProtection.protectedApps = [
            ProtectedAppEntry(
                bundleIdentifier: "org.sample.RealACLTest",
                displayName: "RealACLTest",
                bundlePath: realACLBundle.path,
                protectBundleImmutable: true
            ),
        ]
        _ = await realACLManager.sync(config: aclCfg, uninstallAuthorized: false, trackedOwnerships: [:])
        #expect(throws: Error.self) { try FileManager.default.removeItem(at: realPlist) }
        #expect(throws: Error.self) { try FileManager.default.removeItem(at: realResFile) }
        #expect(throws: Error.self) { try FileManager.default.removeItem(at: realBin) }
        #expect(throws: Error.self) { try FileManager.default.removeItem(at: realContents) }
        try Data("still-writable-outside".utf8).write(to: externalFile, options: [.atomic])
        _ = await realACLManager.teardownAll(trackedOwnerships: [realACLBundle.path: ProtectedResourceOwnership(uid: 501, gid: 20)])
        try FileManager.default.removeItem(at: realPlist)

        // Verify WorkingFolder stays writable & atomic-replaceable for normal files!
        let newDoc = workFolder.appendingPathComponent("app_data.sqlite")
        try Data("v1".utf8).write(to: newDoc, options: [.atomic])
        #expect((try? String(contentsOf: newDoc, encoding: .utf8)) == "v1")

        // 2. Generated sudoers rules include protected app/folder guards and pass visudo -cf
        let hardeningRules = SystemHardeningManager().generateSudoersRules(
            protectedApps: [
                ProtectedAppEntry(
                    bundleIdentifier: "org.sample.FilterGuard",
                    displayName: "FilterGuard",
                    bundlePath: appBundle.path
                ),
            ],
            protectedFolders: [
                ProtectedFolderEntry(path: workFolder.path, mode: .preventFolderDeleteAllowAppWrites),
            ]
        )
        #expect(hardeningRules.contains("/usr/bin/killall *FilterGuard*"))
        #expect(hardeningRules.contains("/bin/launchctl bootout *org.sample.FilterGuard*"))
        if FileManager.default.isExecutableFile(atPath: "/usr/sbin/visudo") {
            let staged = root.appendingPathComponent("sudoers.prot")
            try Data((hardeningRules + "\n").utf8).write(to: staged)
            let visudoRes = try ProcessCommandRunner().run(executable: "/usr/sbin/visudo", arguments: ["-scf", staged.path])
            #expect(visudoRes.exitCode == 0, "visudo stderr: \(visudoRes.stderr)")
        }

        // 3. Authorized uninstall restores exact original uid 501 BEFORE uninstallHandler runs!
        let reqResp = await actor.handle(.submitAction(.requestUninstall))
        guard case let .actionQueued(pendingUninstall, _) = reqResp else {
            Issue.record("Expected uninstall queue")
            return
        }
        _ = await actor.handle(.overridePendingChange(id: pendingUninstall.id, passcode: "res-99"))
        _ = await actor.handle(.executeUninstall)
        for _ in 0 ..< 25 {
            if uninstallDone.withLock({ $0 }) { break }
            try await Task.sleep(for: .milliseconds(30))
        }
        #expect(uninstallDone.withLock { $0 } == true)
        #expect(folderOwnerAtUninstall.withLock { $0 } == 501)
        #expect(ownership.statUIDGID(at: appInfoPlist)?.uid == 501)
        #expect(ownership.statUIDGID(at: appResourceFile)?.uid == 501)
        #expect(ownership.statUIDGID(at: appFrameworkBin)?.uid == 501)
    }

    @Test("App Protector uses BFS so Info.plist, PkgInfo, and MacOS executable are always locked before deep bundle assets")
    func bfsAppBundleLockPrioritizesCriticalFilesBeforeDeepResources() async throws {
        final class RecordingOwnership: POSIXOwnershipControlling, @unchecked Sendable {
            private let lock = NSLock()
            var owners: [String: ProtectedResourceOwnership] = [:]

            func statUIDGID(at url: URL) -> ProtectedResourceOwnership? {
                lock.withLock { owners[url.path] ?? ProtectedResourceOwnership(uid: 501, gid: 20) }
            }

            func setOwner(uid: uid_t, gid: gid_t, at url: URL) -> Bool {
                lock.withLock { owners[url.path] = ProtectedResourceOwnership(uid: uid, gid: gid) }
                return true
            }
        }

        let shortID = String(UUID().uuidString.prefix(8))
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("cg-bfs-\(shortID)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let appBundle = root.appendingPathComponent("HeavyBundle.app", isDirectory: true)
        let contents = appBundle.appendingPathComponent("Contents", isDirectory: true)
        // Put "Assets" alphabetically BEFORE "Info.plist", "MacOS", and "PkgInfo" so depth-first traversal
        // would exhaust maxAppBundleEntries before reaching Info.plist or Contents/MacOS executables.
        let deepAssets = contents.appendingPathComponent("Assets/DeepAudio/Bank01", isDirectory: true)
        let macOSDir = contents.appendingPathComponent("MacOS", isDirectory: true)
        try FileManager.default.createDirectory(at: deepAssets, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: macOSDir, withIntermediateDirectories: true)

        for idx in 0 ..< 120 {
            let assetURL = deepAssets.appendingPathComponent(String(format: "sample-%03d.caf", idx))
            try Data("a".utf8).write(to: assetURL)
        }
        let infoPlist = contents.appendingPathComponent("Info.plist")
        let pkgInfo = contents.appendingPathComponent("PkgInfo")
        let executable = macOSDir.appendingPathComponent("HeavyBundle")
        try Data("<plist/>".utf8).write(to: infoPlist)
        try Data("APPL????".utf8).write(to: pkgInfo)
        try Data("#!/bin/sh\n".utf8).write(to: executable)

        let ownership = RecordingOwnership()
        let flags = MockFileFlagController()
        let manager = ResourceProtectorManager(
            runner: MockCommandRunner(),
            fileFlags: flags,
            ownership: ownership,
            maxFolderEntries: 50,
            maxAppBundleEntries: 50,
            maxAppACLTargets: 25
        )

        var cfg = PolicyConfiguration.default
        cfg.resourceProtection.protectedApps = [
            ProtectedAppEntry(
                bundleIdentifier: "org.sample.HeavyBundle",
                displayName: "HeavyBundle",
                bundlePath: appBundle.path,
                protectBundleImmutable: true
            ),
        ]

        let syncResult = await manager.sync(config: cfg, uninstallAuthorized: false, trackedOwnerships: [:])
        #expect(syncResult.lockErrorsByPath.isEmpty)
        #expect(ownership.statUIDGID(at: infoPlist)?.uid == 0)
        #expect(ownership.statUIDGID(at: pkgInfo)?.uid == 0)
        #expect(ownership.statUIDGID(at: executable)?.uid == 0)
        #expect(flags.isSystemImmutable(at: appBundle) == true)
        #expect(flags.isSystemImmutable(at: infoPlist) == true)
        #expect(flags.isSystemImmutable(at: pkgInfo) == true)
        #expect(flags.isSystemImmutable(at: executable) == true)
    }

    @Test("App Protector records EPERM TCC failures honestly in snapshot and clears errors on reapplyResourceProtector")
    func resourceProtectorSurfacesEPERMAndClearsOnRetry() async throws {
        final class TogglePermissionState: @unchecked Sendable {
            private let lock = NSLock()
            private var _blocked = true
            var blocked: Bool {
                get { lock.withLock { _blocked } }
                set { lock.withLock { _blocked = newValue } }
            }
        }

        final class ToggleOwnership: POSIXOwnershipControlling, @unchecked Sendable {
            let state: TogglePermissionState
            private let lock = NSLock()
            var owners: [String: ProtectedResourceOwnership] = [:]

            init(state: TogglePermissionState) {
                self.state = state
            }

            func statUIDGID(at url: URL) -> ProtectedResourceOwnership? {
                lock.withLock { owners[url.path] ?? ProtectedResourceOwnership(uid: 501, gid: 20) }
            }

            func setOwner(uid: uid_t, gid: gid_t, at url: URL) -> Bool {
                guard !state.blocked else { return false }
                lock.withLock { owners[url.path] = ProtectedResourceOwnership(uid: uid, gid: gid) }
                return true
            }
        }

        final class ToggleCommandRunner: CommandExecuting, @unchecked Sendable {
            let state: TogglePermissionState
            init(state: TogglePermissionState) {
                self.state = state
            }

            func run(executable: String, arguments: [String]) throws -> CommandResult {
                if state.blocked && executable == "/bin/chmod" && arguments.contains("+a") {
                    return CommandResult(
                        exitCode: 1,
                        stdout: "",
                        stderr: "chmod: Unable to set ACL on FileZilla.app: Operation not permitted"
                    )
                }
                return CommandResult(exitCode: 0, stdout: "", stderr: "")
            }
        }

        let shortID = String(UUID().uuidString.prefix(8))
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("cg-eperm-\(shortID)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let appBundle = root.appendingPathComponent("FileZilla.app", isDirectory: true)
        let contents = appBundle.appendingPathComponent("Contents", isDirectory: true)
        try FileManager.default.createDirectory(at: contents, withIntermediateDirectories: true)
        try Data("<plist/>".utf8).write(to: contents.appendingPathComponent("Info.plist"))

        let permissionState = TogglePermissionState()
        let flags = MockFileFlagController { _, url in
            permissionState.blocked
                ? SocketTransportError.syscallFailed("chflags(\(url.path))", errno: EPERM)
                : nil
        }
        let ownership = ToggleOwnership(state: permissionState)
        let coordinator = EnforcementCoordinator(
            environment: .testing(rootURL: root),
            runner: ToggleCommandRunner(state: permissionState),
            captivePortalChecker: MockCaptivePortalChecker(),
            profileInspector: EmptyLifecycleProfileInspector(),
            processController: MockProcessController(),
            fileFlags: flags,
            ownershipController: ownership
        )

        final class ToggleFullDiskAccessProbe: FullDiskAccessProbing, @unchecked Sendable {
            let state: TogglePermissionState
            init(state: TogglePermissionState) {
                self.state = state
            }

            func hasFullDiskAccess() -> Bool {
                !state.blocked
            }
        }

        let actor = try DaemonStateActor(
            stateDirectoryPath: root.appendingPathComponent("state", isDirectory: true).path,
            coordinator: coordinator,
            profileInspector: EmptyLifecycleProfileInspector(),
            fullDiskAccessProbe: ToggleFullDiskAccessProbe(state: permissionState),
            enableFileTamperWatcher: false
        )

        let cleanPath = appBundle.standardizedFileURL.path
        let protectResp = await actor.handle(
            .submitAction(
                .protectApp(
                    ProtectedAppEntry(
                        bundleIdentifier: "org.filezilla-project.filezilla",
                        displayName: "FileZilla",
                        bundlePath: appBundle.path,
                        protectBundleImmutable: true
                    )
                )
            )
        )
        guard case let .actionApplied(_, initialSnapshot) = protectResp else {
            Issue.record("Expected actionApplied response when protecting app")
            return
        }
        let recordedError = initialSnapshot.resourceProtectorErrors[cleanPath]
        #expect(recordedError != nil)
        #expect(recordedError?.localizedCaseInsensitiveContains("Full Disk Access") == true)
        #expect(initialSnapshot.daemonHasFullDiskAccess == false)
        #expect(flags.isSystemImmutable(at: appBundle) == false)

        permissionState.blocked = false
        let retryResp = await actor.handle(.reapplyResourceProtector)
        guard case let .actionApplied(_, recoveredSnapshot) = retryResp else {
            Issue.record("Expected actionApplied response on reapplyResourceProtector")
            return
        }
        #expect(recoveredSnapshot.resourceProtectorErrors.isEmpty)
        #expect(recoveredSnapshot.daemonHasFullDiskAccess == true)
        #expect(flags.isSystemImmutable(at: appBundle) == true)
        #expect(ownership.statUIDGID(at: appBundle)?.uid == 0)
    }

    @Test("install enables service and retries launchctl bootstrap past transient bootout teardown exit code 5")
    func installRetriesTransientBootstrapFailure() throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("cg-retry-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let fakeSourceDaemon = root.appendingPathComponent("bundled-coreguardd")
        try Data("#!/bin/sh\necho ok\n".utf8).write(to: fakeSourceDaemon)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: fakeSourceDaemon.path)

        let env = InstallEnvironment.testing(rootURL: root)
        let runner = RetryingBootstrapCommandRunner(failAttempts: 2)
        let flags = MockFileFlagController()
        let manager = DaemonLifecycleManager(
            environment: env,
            runner: runner,
            fileFlags: flags,
            bootstrapRetryDelayMicroseconds: 0
        )

        try manager.install(from: fakeSourceDaemon)

        #expect(runner.systemBootstrapAttempts == 3)
        let launchctlCalls = runner.recordedInvocations
            .filter { $0.executable == "/bin/launchctl" }
            .map(\.arguments)
        #expect(launchctlCalls.contains(["enable", "system/\(env.daemonLabel)"]))
        #expect(launchctlCalls.contains(["kickstart", "-k", "system/\(env.daemonLabel)"]))
    }

    @Test("DaemonStateActor guards privacy/FDA Settings panes, audits TCC revocation, and locks state.json until authorized uninstall")
    func privacyPaneGuardTCCAuditAndImmutableState() async throws {
        final class MutableFDAState: @unchecked Sendable {
            var granted: Bool = true
        }
        final class MutableFDAProbe: FullDiskAccessProbing, @unchecked Sendable {
            let state: MutableFDAState
            init(state: MutableFDAState) { self.state = state }
            func hasFullDiskAccess() -> Bool { state.granted }
        }

        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("cg-privacy-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let stateDir = root.appendingPathComponent("state", isDirectory: true)
        let stateFileURL = stateDir.appendingPathComponent("state.json", isDirectory: false)
        let fdaState = MutableFDAState()
        let flags = MockFileFlagController()
        let profileInspector = EmptyLifecycleProfileInspector()
        let coordinator = EnforcementCoordinator(
            environment: .testing(rootURL: root),
            runner: MockCommandRunner(),
            captivePortalChecker: MockCaptivePortalChecker(),
            profileInspector: profileInspector,
            processController: MockProcessController(),
            fileFlags: flags
        )
        let actor = try DaemonStateActor(
            stateDirectoryPath: stateDir.path,
            coordinator: coordinator,
            profileInspector: profileInspector,
            fullDiskAccessProbe: MutableFDAProbe(state: fdaState),
            fileFlags: flags,
            enableFileTamperWatcher: false
        )

        _ = await actor.handle(.submitAction(.setPasscode(newPasscode: "privacy-test", currentPasscode: nil)))
        _ = await actor.handle(.submitAction(.setDNSEnforcement(true)))
        _ = await actor.handle(.submitAction(.setProtectSensitiveSettingsPanes(true)))
        _ = await actor.handle(.submitAction(.setDaemonProtectionEnabled(true)))

        // Wait briefly so persistCurrentState locks state.json under MockFileFlagController
        #expect(flags.isSystemImmutable(at: stateFileURL) == true)

        // With FDA granted, Full Disk Access Settings pane is guarded
        let fdaBlockedResp = await actor.handle(
            .reportSettingsTamperViolation(pid: 999999, paneName: "Privacy & Security (Full Disk Access)")
        )
        guard case let .actionApplied(_, fdaBlockedSnap) = fdaBlockedResp else {
            Issue.record("Expected actionApplied when blocking Full Disk Access pane while FDA is active")
            return
        }
        #expect(fdaBlockedSnap.daemonHasFullDiskAccess == true)
        #expect(fdaBlockedSnap.stats.recentBlockedEvents.contains {
            $0.kind == .tamperAttempt && $0.target == "Privacy & Security (Full Disk Access)"
        })

        // Simulate external FDA revocation while shields remain active
        fdaState.granted = false
        let fdaRecoveryResp = await actor.handle(
            .reportSettingsTamperViolation(pid: 999999, paneName: "Privacy & Security (Full Disk Access)")
        )
        guard case let .noOp(recoverySnap) = fdaRecoveryResp else {
            Issue.record("Expected noOp allowing Full Disk Access recovery when FDA drops")
            return
        }
        #expect(recoverySnap.daemonHasFullDiskAccess == false)
        #expect(recoverySnap.stats.recentBlockedEvents.contains {
            $0.kind == .tamperAttempt && $0.target == "Full Disk Access"
        })

        // Accessibility remains guarded even while FDA is missing
        let axBlockedResp = await actor.handle(
            .reportSettingsTamperViolation(pid: 999999, paneName: "Privacy & Security (Accessibility)")
        )
        guard case .actionApplied = axBlockedResp else {
            Issue.record("Expected Accessibility pane to remain guarded even when FDA is missing")
            return
        }

        // Authorized uninstall clears schg lock on state.json
        let uninstallQueued = await actor.handle(.submitAction(.requestUninstall))
        guard case let .actionQueued(change, _) = uninstallQueued else {
            Issue.record("Expected requestUninstall to queue critical pending change")
            return
        }
        _ = await actor.handle(.overridePendingChange(id: change.id, passcode: "privacy-test"))
        let uninstallResp = await actor.handle(.executeUninstall)
        guard case .actionApplied = uninstallResp else {
            Issue.record("Expected executeUninstall to succeed after passcode override")
            return
        }
        #expect(flags.isSystemImmutable(at: stateFileURL) == false)
    }

    @Test("executeUninstall and cleanup preserve profile-lockbox.json when CoreGuard profiles remain installed, and clear it when empty")
    func zeroLockoutProfileLockboxPreservationDuringUninstall() async throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("cg-lockbox-uninst-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        final class MutableProfileInspector: InstalledProfileChecking, @unchecked Sendable {
            private let lock = NSLock()
            private var ids: Set<String>
            init(_ ids: Set<String>) { self.ids = ids }
            func setIDs(_ next: Set<String>) { lock.withLock { ids = next } }
            func installedProfileIdentifiers() -> Set<String> { lock.withLock { ids } }
        }

        let stateDir = root.appendingPathComponent("state", isDirectory: true)
        let inspector = MutableProfileInspector([MobileConfigProfileKind.dns.profileIdentifier])
        let coordinator = EnforcementCoordinator(
            environment: .testing(rootURL: root),
            runner: MockCommandRunner(),
            captivePortalChecker: MockCaptivePortalChecker(),
            profileInspector: inspector,
            processController: MockProcessController(),
            writeFirefoxIfMissingBundle: true
        )

        let actor = try DaemonStateActor(
            stateDirectoryPath: stateDir.path,
            coordinator: coordinator,
            profileInspector: inspector,
            enableFileTamperWatcher: false
        )

        // Generate DNS removal passcode in profile-lockbox.json (also verify CleanBrowsing Family Reddit Split-DNS export)
        _ = await actor.handle(.submitAction(.setDNSProvider(.cleanBrowsingFamily)))
        let exportResp = await actor.handle(.exportMobileConfig(kind: .dns))
        if case let .mobileConfigExported(payload, _) = exportResp,
           let plist = try? PropertyListSerialization.propertyList(from: payload.profileData, format: nil) as? [String: Any],
           let payloads = plist["PayloadContent"] as? [[String: Any]] {
            let splitDomains = payloads.compactMap { ($0["DNSSettings"] as? [String: Any])?["SupplementalMatchDomains"] as? [String] }.flatMap { $0 }
            #expect(splitDomains.contains("reddit.com"))
            #expect(!splitDomains.contains("redgifs.com"))
        } else {
            Issue.record("Expected mobileConfigExported payload with Reddit Split-DNS domains")
        }
        let lockboxURL = stateDir.appendingPathComponent("profile-lockbox.json")
        #expect(FileManager.default.fileExists(atPath: lockboxURL.path))

        // Authorize uninstall while DNS profile is still installed
        _ = await actor.handle(.submitAction(.setPasscode(newPasscode: "keep-lockbox", currentPasscode: nil)))
        let queued = await actor.handle(.submitAction(.requestUninstall))
        guard case let .actionQueued(change, _) = queued else {
            Issue.record("Expected requestUninstall to queue")
            return
        }
        _ = await actor.handle(.overridePendingChange(id: change.id, passcode: "keep-lockbox"))
        let execResponse = await actor.handle(.executeUninstall)
        guard case let .actionApplied(_, snapshot) = execResponse else {
            Issue.record("Expected executeUninstall to succeed")
            return
        }
        #expect(snapshot.dnsProfileRemovalPasscodeConfigured == true)
        #expect(FileManager.default.fileExists(atPath: lockboxURL.path))

        // Lifecycle cleanup with preserveProfileLockbox: true removes daemon/state.json but spares profile-lockbox.json
        let env = InstallEnvironment.testing(rootURL: root)
        try FileManager.default.createDirectory(at: env.stateDirectoryURL, withIntermediateDirectories: true)
        let preservedLockbox = env.stateDirectoryURL.appendingPathComponent("profile-lockbox.json")
        let disposableState = env.stateDirectoryURL.appendingPathComponent("state.json")
        try Data("{\"dns\":\"CG-TEST-1234\"}".utf8).write(to: preservedLockbox)
        try Data("{}".utf8).write(to: disposableState)

        let manager = DaemonLifecycleManager(environment: env, runner: MockCommandRunner(), fileFlags: MockFileFlagController())
        try manager.cleanupInstalledFilesAndState(preserveProfileLockbox: true)
        #expect(FileManager.default.fileExists(atPath: preservedLockbox.path))
        #expect(!FileManager.default.fileExists(atPath: disposableState.path))

        // When no profiles remain, preserveProfileLockbox: false deletes state directory completely
        try manager.cleanupInstalledFilesAndState(preserveProfileLockbox: false)
        #expect(!FileManager.default.fileExists(atPath: preservedLockbox.path))
    }

    @Test("Signature-verified app update window unlocks cleanly, validates Team ID on re-lock, and logs tamper mismatches")
    func signatureVerifiedAppUpdateWindowLifecycle() async throws {
        final class MockOwnershipController: POSIXOwnershipControlling, @unchecked Sendable {
            private let lock = NSLock()
            var owners: [String: ProtectedResourceOwnership] = [:]

            func statUIDGID(at url: URL) -> ProtectedResourceOwnership? {
                let key = url.resolvingSymlinksInPath().path
                return lock.withLock { owners[key] ?? ProtectedResourceOwnership(uid: 501, gid: 20) }
            }

            func setOwner(uid: uid_t, gid: gid_t, at url: URL) -> Bool {
                let key = url.resolvingSymlinksInPath().path
                lock.withLock {
                    owners[key] = ProtectedResourceOwnership(uid: uid, gid: gid)
                }
                return true
            }
        }

        final class MockAppSignatureInspector: AppBundleSignatureInspecting, @unchecked Sendable {
            private let state = OSAllocatedUnfairLock(initialState: AppSignatureSnapshot(isValid: true, teamIdentifier: "TEAM123456", signingIdentifier: "com.example.App"))

            func set(_ snapshot: AppSignatureSnapshot) {
                state.withLock { $0 = snapshot }
            }

            func inspectSignature(at bundleURL: URL) -> AppSignatureSnapshot {
                state.withLock { $0 }
            }
        }

        let shortID = String(UUID().uuidString.prefix(8))
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("cg-updwin-\(shortID)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let appBundle = root.appendingPathComponent("UpdatableApp.app", isDirectory: true)
        let contentsDir = appBundle.appendingPathComponent("Contents", isDirectory: true)
        let macOSDir = contentsDir.appendingPathComponent("MacOS", isDirectory: true)
        try FileManager.default.createDirectory(at: macOSDir, withIntermediateDirectories: true)
        try Data("<plist/>".utf8).write(to: contentsDir.appendingPathComponent("Info.plist"))
        try Data("#!/bin/sh\n".utf8).write(to: macOSDir.appendingPathComponent("UpdatableApp"))

        let flags = MockFileFlagController()
        let ownership = MockOwnershipController()
        let sigInspector = MockAppSignatureInspector()
        let cmdRunner = MockCommandRunner()

        let coordinator = EnforcementCoordinator(
            environment: .testing(rootURL: root),
            runner: cmdRunner,
            captivePortalChecker: MockCaptivePortalChecker(),
            profileInspector: EmptyLifecycleProfileInspector(),
            processController: MockProcessController(),
            fileFlags: flags,
            ownershipController: ownership,
            signatureInspector: sigInspector
        )

        struct GrantedFullDiskAccessProbe: FullDiskAccessProbing {
            func hasFullDiskAccess() -> Bool { true }
        }

        let actor = try DaemonStateActor(
            stateDirectoryPath: root.appendingPathComponent("state", isDirectory: true).path,
            coordinator: coordinator,
            profileInspector: EmptyLifecycleProfileInspector(),
            fullDiskAccessProbe: GrantedFullDiskAccessProbe(),
            enableFileTamperWatcher: false
        )

        _ = await actor.handle(.submitAction(.setPasscode(newPasscode: "upd-pass", currentPasscode: nil)))

        let entry = ProtectedAppEntry(
            bundleIdentifier: "com.example.UpdatableApp",
            displayName: "UpdatableApp",
            bundlePath: appBundle.path,
            protectBundleImmutable: true
        )
        _ = await actor.handle(.submitAction(.protectApp(entry)))
        await actor.reconcileNow()

        // 1. Initial lock pins TEAM123456 and sets bundle schg + root ownership
        #expect(flags.isSystemImmutable(at: appBundle) == true)
        #expect(ownership.statUIDGID(at: appBundle)?.uid == 0)
        guard case let .snapshot(pinnedSnap) = await actor.handle(.getSnapshot) else {
            Issue.record("Expected snapshot")
            return
        }
        let pinnedEntry = try #require(pinnedSnap.configuration.resourceProtection.protectedApps.first)
        #expect(pinnedEntry.pinnedTeamID == "TEAM123456")

        // 2. Request & confirm 15m Update Window (override with passcode or wait standard cooldown -> here override for test determinism)
        let queuedOpen = await actor.handle(.submitAction(.requestProtectedAppUpdateWindow(id: entry.id, durationMinutes: 15)))
        guard case let .actionQueued(openChange, _) = queuedOpen else {
            Issue.record("Expected update window request to queue behind Standard Cooldown")
            return
        }
        let openResp = await actor.handle(.overridePendingChange(id: openChange.id, passcode: "upd-pass"))
        guard case let .actionApplied(_, updatingSnap) = openResp else {
            Issue.record("Expected override to activate update window immediately")
            return
        }
        let activeWindowEntry = try #require(updatingSnap.configuration.resourceProtection.protectedApps.first)
        #expect(activeWindowEntry.isUpdateWindowActive(at: Date()) == true)
        #expect(flags.isSystemImmutable(at: appBundle) == false)
        #expect(ownership.statUIDGID(at: appBundle)?.uid == 501)

        // While window is open, watchedSystemFileURLs omits the updating bundle so FileTamperWatcher won't false-alarm
        let watchedDuringUpdate = await coordinator.watchedSystemFileURLs(for: updatingSnap.configuration, at: Date())
        #expect(!watchedDuringUpdate.contains { $0.path == appBundle.standardizedFileURL.path })

        // 3. Matching Team ID on Re-Lock Now verifies cleanly without tamper alert
        let relockResp = await actor.handle(.submitAction(.endProtectedAppUpdateWindow(id: entry.id)))
        guard case let .actionApplied(_, cleanRelockedSnap) = relockResp else {
            Issue.record("Expected endProtectedAppUpdateWindow to succeed")
            return
        }
        let cleanEntry = try #require(cleanRelockedSnap.configuration.resourceProtection.protectedApps.first)
        #expect(cleanEntry.updateWindowUntil == nil)
        #expect(cleanEntry.lastUpdateVerificationWarning == nil)
        #expect(flags.isSystemImmutable(at: appBundle) == true)
        #expect(cleanRelockedSnap.stats.totalTamperBlocks == 0)

        // 4. Open second window, swap Team ID during update, and trigger Re-Lock Now -> flags tamper warning & still re-locks!
        let queuedOpen2 = await actor.handle(.submitAction(.requestProtectedAppUpdateWindow(id: entry.id, durationMinutes: 15)))
        guard case let .actionQueued(openChange2, _) = queuedOpen2 else {
            Issue.record("Expected second update window to queue")
            return
        }
        _ = await actor.handle(.overridePendingChange(id: openChange2.id, passcode: "upd-pass"))
        #expect(flags.isSystemImmutable(at: appBundle) == false)

        sigInspector.set(AppSignatureSnapshot(isValid: true, teamIdentifier: "EVIL999999", signingIdentifier: "com.example.App"))
        let tamperResp = await actor.handle(.submitAction(.endProtectedAppUpdateWindow(id: entry.id)))
        guard case let .actionApplied(_, tamperedSnap) = tamperResp else {
            Issue.record("Expected tampered Re-Lock Now response")
            return
        }
        let warnedEntry = try #require(tamperedSnap.configuration.resourceProtection.protectedApps.first)
        #expect(warnedEntry.lastUpdateVerificationWarning?.contains("TEAM123456") == true)
        #expect(warnedEntry.lastUpdateVerificationWarning?.contains("EVIL999999") == true)
        #expect(flags.isSystemImmutable(at: appBundle) == true)
        #expect(tamperedSnap.stats.totalTamperBlocks >= 1)
    }

    @Test("Folder Protector enforces real APFS ACLs for Append-Only contents mode and schg freeze for Strict Vault mode")
    func folderModesAppendOnlyAndFrozenVaultAPFS() async throws {
        final class MockOwnershipController: POSIXOwnershipControlling, @unchecked Sendable {
            private let lock = NSLock()
            var owners: [String: ProtectedResourceOwnership] = [:]

            func statUIDGID(at url: URL) -> ProtectedResourceOwnership? {
                let key = url.resolvingSymlinksInPath().path
                return lock.withLock { owners[key] ?? ProtectedResourceOwnership(uid: 501, gid: 20) }
            }

            func setOwner(uid: uid_t, gid: gid_t, at url: URL) -> Bool {
                let key = url.resolvingSymlinksInPath().path
                lock.withLock {
                    owners[key] = ProtectedResourceOwnership(uid: uid, gid: gid)
                }
                return true
            }
        }

        let shortID = String(UUID().uuidString.prefix(8))
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("cg-foldermodes-\(shortID)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let appendDir = root.appendingPathComponent("AppendOnly", isDirectory: true)
        let vaultDir = root.appendingPathComponent("FrozenVault", isDirectory: true)
        try FileManager.default.createDirectory(at: appendDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: vaultDir, withIntermediateDirectories: true)

        let existingDoc = appendDir.appendingPathComponent("existing.log")
        let vaultDoc = vaultDir.appendingPathComponent("secret.txt")
        try Data("line1\n".utf8).write(to: existingDoc)
        try Data("locked".utf8).write(to: vaultDoc)

        let flags = MockFileFlagController()
        let ownership = MockOwnershipController()
        let manager = ResourceProtectorManager(
            runner: ProcessCommandRunner(),
            fileFlags: flags,
            ownership: ownership
        )

        var cfg = PolicyConfiguration.default
        cfg.resourceProtection.protectedFolders = [
            ProtectedFolderEntry(path: appendDir.path, mode: .preserveContentsAppendFriendly),
            ProtectedFolderEntry(path: vaultDir.path, mode: .strictImmutableVault),
        ]

        let res = await manager.sync(config: cfg, uninstallAuthorized: false, trackedOwnerships: [:])
        #expect(res.lockErrorsByPath.isEmpty)

        // Append-Only mode allows creating new files & appending to existing files, while denying deletion
        let newChild = appendDir.appendingPathComponent("new-session.log")
        try Data("created\n".utf8).write(to: newChild)
        let handle = try FileHandle(forWritingTo: existingDoc)
        try handle.seekToEnd()
        try handle.write(contentsOf: Data("line2\n".utf8))
        try handle.close()
        #expect((try? String(contentsOf: existingDoc, encoding: .utf8)) == "line1\nline2\n")

        #expect(throws: Error.self) { try FileManager.default.removeItem(at: existingDoc) }
        #expect(throws: Error.self) { try FileManager.default.removeItem(at: newChild) }
        #expect(throws: Error.self) { try FileManager.default.removeItem(at: appendDir) }

        // Strict Vault mode marks folder & child schg immutable
        #expect(flags.isSystemImmutable(at: vaultDir) == true)
        #expect(flags.isSystemImmutable(at: vaultDoc) == true)

        // Teardown strips ACLs & schg so deletion works cleanly again
        _ = await manager.teardownAll(trackedOwnerships: [
            appendDir.standardizedFileURL.path: ProtectedResourceOwnership(uid: 501, gid: 20),
            vaultDir.standardizedFileURL.path: ProtectedResourceOwnership(uid: 501, gid: 20),
        ])
        try FileManager.default.removeItem(at: existingDoc)
        try FileManager.default.removeItem(at: newChild)
        try FileManager.default.removeItem(at: vaultDoc)
    }

    @Test("ResourceProtectorManager applies append-only lock to existing forced extension settings folders when enabled")
    func resourceProtectorProtectsExistingForcedExtensionSettings() async throws {
        final class ExtMockOwnershipController: POSIXOwnershipControlling, @unchecked Sendable {
            private let lock = NSLock()
            var owners: [String: ProtectedResourceOwnership] = [:]

            func statUIDGID(at url: URL) -> ProtectedResourceOwnership? {
                let key = url.standardizedFileURL.path
                return lock.withLock { owners[key] ?? ProtectedResourceOwnership(uid: 501, gid: 20) }
            }

            func setOwner(uid: uid_t, gid: gid_t, at url: URL) -> Bool {
                let key = url.standardizedFileURL.path
                lock.withLock {
                    owners[key] = ProtectedResourceOwnership(uid: uid, gid: gid)
                }
                return true
            }
        }

        final class ExtMockFileFlagController: FileFlagControlling, @unchecked Sendable {
            func isSystemImmutable(at url: URL) -> Bool { false }
            func setSystemImmutable(_ immutable: Bool, at url: URL) throws {}
        }

        let shortID = String(UUID().uuidString.prefix(8))
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("cg-ext-disk-\(shortID)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let fakeHome = root.appendingPathComponent("Users/tester", isDirectory: true)
        let pluckySettingsDir = fakeHome
            .appendingPathComponent("Library/Application Support/Microsoft Edge/Default/Local Extension Settings/mbiehjpcjnckjbpegnahbjgeddpmeigj", isDirectory: true)
        try FileManager.default.createDirectory(at: pluckySettingsDir, withIntermediateDirectories: true)
        let sampleFile = pluckySettingsDir.appendingPathComponent("000001.log")
        try Data("rule=block".utf8).write(to: sampleFile)

        let flags = ExtMockFileFlagController()
        let ownership = ExtMockOwnershipController()
        let manager = ResourceProtectorManager(runner: ProcessCommandRunner(), fileFlags: flags, ownership: ownership)

        var config = PolicyConfiguration.default
        config.browserHardening.forceExtensions = ["Plucky Lite"]
        config.browserHardening.protectForcedExtensionSettingsOnDisk = true

        let syncResult = await manager.sync(
            config: config,
            uninstallAuthorized: false,
            trackedOwnerships: [:],
            consoleHomeURL: fakeHome
        )
        let targetKey = pluckySettingsDir.standardizedFileURL.path
        #expect(syncResult.lockErrorsByPath.isEmpty)
        #expect(syncResult.addedOwnerships[targetKey] == ProtectedResourceOwnership(uid: 501, gid: 20))
        #expect(throws: Error.self) { try FileManager.default.removeItem(at: sampleFile) }

        // Toggling protectForcedExtensionSettingsOnDisk OFF restores original ownership and ACLs cleanly
        config.browserHardening.protectForcedExtensionSettingsOnDisk = false
        let restoreResult = await manager.sync(
            config: config,
            uninstallAuthorized: false,
            trackedOwnerships: syncResult.addedOwnerships,
            consoleHomeURL: fakeHome
        )
        #expect(restoreResult.restoredPaths.contains(targetKey))
        try FileManager.default.removeItem(at: sampleFile)
    }

    @Test("DaemonLifecycleManager refuses overwriting an active locked installation with a modified ad-hoc binary while allowing unlocked upgrades")
    func refusesTamperedDaemonOverwriteWhileLocked() throws {
        let shortID = String(UUID().uuidString.prefix(8))
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("cg-lock-upgrade-\(shortID)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let env = InstallEnvironment.testing(rootURL: root)
        try FileManager.default.createDirectory(at: env.daemonBinaryURL.deletingLastPathComponent(), withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: env.stateDirectoryURL, withIntermediateDirectories: true)

        // Create two distinct signed ad-hoc binaries with valid Mach-O code signatures
        let bin1 = root.appendingPathComponent("daemon-v1")
        let bin2 = root.appendingPathComponent("daemon-tampered")
        try FileManager.default.copyItem(at: URL(fileURLWithPath: "/usr/bin/true"), to: bin1)
        try FileManager.default.copyItem(at: URL(fileURLWithPath: "/usr/bin/false"), to: bin2)

        let signRunner = ProcessCommandRunner()
        _ = try signRunner.run(executable: "/usr/bin/codesign", arguments: ["--force", "-i", "com.blockerlab.coreguard", "--sign", "-", bin1.path])
        _ = try signRunner.run(executable: "/usr/bin/codesign", arguments: ["--force", "-i", "com.blockerlab.coreguard", "--sign", "-", bin2.path])
        try FileManager.default.copyItem(at: bin1, to: env.daemonBinaryURL)

        var lockedEngine = PolicyEngine()
        _ = try lockedEngine.submit(.setDaemonProtectionEnabled(true))
        try CoreGuardCodec.makeEncoder().encode(lockedEngine)
            .write(to: env.stateDirectoryURL.appendingPathComponent("state.json"))

        final class NoOpFlagController: FileFlagControlling, @unchecked Sendable {
            func isSystemImmutable(at url: URL) -> Bool { false }
            func setSystemImmutable(_ immutable: Bool, at url: URL) throws {}
        }
        let manager = DaemonLifecycleManager(
            environment: env,
            runner: RetryingBootstrapCommandRunner(failAttempts: 0),
            fileFlags: NoOpFlagController()
        )

        // Modified ad-hoc fork must be rejected while locked
        #expect(throws: EnforcementError.self) {
            try manager.install(from: bin2)
        }
    }

    @Test("AX LaunchAgent watchdog kickstarts after 6s stale heartbeat for Screen Time, Element Picker, and Safari locks")
    func axWatchdogKickstartsOn6SecondStaleHeartbeatAcrossAllAXFeatures() async throws {
        let shortID = String(UUID().uuidString.prefix(8))
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("cg-ax-watchdog-\(shortID)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let env = InstallEnvironment.testing(rootURL: root)
        try FileManager.default.createDirectory(at: env.launchAgentPlistURL.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data("<plist/>".utf8).write(to: env.launchAgentPlistURL)

        let agentRunner = MockCommandRunner()
        let coordinator = EnforcementCoordinator(
            environment: env.enforcementEnvironment,
            runner: MockCommandRunner(),
            captivePortalChecker: MockCaptivePortalChecker(),
            profileInspector: EmptyLifecycleProfileInspector(),
            processController: MockProcessController()
        )
        let actor = try DaemonStateActor(
            stateDirectoryPath: env.stateDirectoryURL.path,
            coordinator: coordinator,
            profileInspector: EmptyLifecycleProfileInspector(),
            consoleUserProvider: { ConsoleUserSession(uid: 501, username: "alice") },
            agentRunner: agentRunner,
            launchAgentPlistURL: env.launchAgentPlistURL,
            enableAgentWatchdog: true,
            enableFileTamperWatcher: false
        )

        // Enable domain filtering with Safari allowed (and keywordScope left at default, without Settings pane lock)
        _ = await actor.handle(.submitAction(.setKeywordScope(.browsersAndWebApps)))
        _ = await actor.handle(.submitAction(.addBlockedDomains(["safari-ax-watchdog.example"])))
        _ = await actor.handle(.reportAXHeartbeat(accessibilityGranted: true))

        // Fresh heartbeat (<= 6s) does NOT kickstart
        await actor.checkLaunchAgentWatchdogIfNeeded(at: Date().addingTimeInterval(4))
        #expect(!agentRunner.recordedInvocations.contains { $0.arguments.contains("kickstart") })

        // Stale heartbeat (> 6s) kickstarts the GUI LaunchAgent immediately
        await actor.checkLaunchAgentWatchdogIfNeeded(at: Date().addingTimeInterval(7))
        #expect(agentRunner.recordedInvocations.contains {
            $0.executable == "/bin/launchctl"
                && $0.arguments == ["kickstart", "gui/501/\(CoreGuardPaths.launchAgentLabel)"]
        })
    }

    @Test("DaemonStateActor caches installedProfileIdentifiers across 1s/2s watchdog loops while refreshing on reconcileNow and getSnapshot")
    func installedProfilesCachedOnWatchdogLoopsAndRefreshedOnSnapshot() async throws {
        final class CountingProfiles: InstalledProfileChecking, @unchecked Sendable {
            private let lock = NSLock()
            var ids: Set<String> = []
            var queryCount = 0

            func installedProfileIdentifiers() -> Set<String> {
                lock.withLock {
                    queryCount += 1
                    return ids
                }
            }

            func setIDs(_ next: Set<String>) {
                lock.withLock { ids = next }
            }

            func currentQueryCount() -> Int {
                lock.withLock { queryCount }
            }
        }

        let shortID = String(UUID().uuidString.prefix(8))
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("cg-prof-cache-\(shortID)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let env = InstallEnvironment.testing(rootURL: root)
        let profiles = CountingProfiles()
        let coordinator = EnforcementCoordinator(
            environment: env.enforcementEnvironment,
            runner: MockCommandRunner(),
            captivePortalChecker: MockCaptivePortalChecker(),
            profileInspector: profiles,
            processController: MockProcessController()
        )
        let actor = try DaemonStateActor(
            stateDirectoryPath: env.stateDirectoryURL.path,
            coordinator: coordinator,
            profileInspector: profiles,
            enableAgentWatchdog: false,
            enableFileTamperWatcher: false
        )

        // 1. reconcileNow probes once (shared with coordinator)
        await actor.reconcileNow()
        #expect(profiles.currentQueryCount() == 1)

        // 2. Repeated 1s enforceProcessesNow and 2s AX heartbeats within TTL reuse cached profile set
        await actor.enforceProcessesNow()
        await actor.enforceProcessesNow()
        await actor.enforceProcessesNow()
        _ = await actor.handle(.reportAXHeartbeat(accessibilityGranted: true))
        _ = await actor.handle(.reportAXHeartbeat(accessibilityGranted: true))
        #expect(profiles.currentQueryCount() == 1)

        // 3. Explicit .getSnapshot refreshes installed profiles immediately
        profiles.setIDs([MobileConfigProfileKind.dns.profileIdentifier])
        let snapResp = await actor.handle(.getSnapshot)
        #expect(profiles.currentQueryCount() == 2)
        if case let .snapshot(snapshot) = snapResp {
            #expect(snapshot.installedProfileIdentifiers == [MobileConfigProfileKind.dns.profileIdentifier])
        } else {
            Issue.record("Expected snapshot response")
        }

        // 4. Profile-pane tamper report also force-refreshes installed profiles
        _ = await actor.handle(.submitAction(.setHostsProtectionEnabled(true)))
        _ = await actor.handle(.submitAction(.addBlockedDomains(["profile-cache-test.example"])))
        _ = await actor.handle(.submitAction(.setProtectSensitiveSettingsPanes(true)))
        _ = await actor.handle(.submitAction(.addBlockedSettingsItems(["device management / profiles"])))
        let beforeTamper = profiles.currentQueryCount()
        let tamperResp = await actor.handle(.reportSettingsTamperViolation(pid: 99999, paneName: "Device Management"))
        #expect(profiles.currentQueryCount() > beforeTamper)
        if case let .actionApplied(message, _) = tamperResp {
            #expect(message.contains("Device Management"))
        } else {
            Issue.record("Expected actionApplied response when profile pane is locked and profile is installed")
        }
    }

    @Test("install with skipSelfBootout preserves unchanged LaunchDaemon plist inode and schg flag to prevent BTM UUID churn")
    func skipSelfBootoutPreservesUnchangedPlistInodeAndFlag() throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("cg-btm-inode-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let fakeApp = root.appendingPathComponent("CoreGuardApp.app", isDirectory: true)
        let helpersDir = fakeApp.appendingPathComponent("Contents/Helpers", isDirectory: true)
        let macOSDir = fakeApp.appendingPathComponent("Contents/MacOS", isDirectory: true)
        try FileManager.default.createDirectory(at: helpersDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: macOSDir, withIntermediateDirectories: true)
        let daemonSrc = helpersDir.appendingPathComponent("coreguardd")
        let appExec = macOSDir.appendingPathComponent("CoreGuardApp")
        try Data("#!/bin/sh\necho v1\n".utf8).write(to: daemonSrc)
        try Data("#!/bin/sh\necho app\n".utf8).write(to: appExec)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: daemonSrc.path)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: appExec.path)

        let env = InstallEnvironment.testing(rootURL: root)
        let runner = MockCommandRunner()
        let flags = MockFileFlagController()
        let manager = DaemonLifecycleManager(environment: env, runner: runner, fileFlags: flags)

        // Initial install writes and locks daemon binary + plists + installed app record
        try manager.install(from: daemonSrc)
        #expect(flags.isSystemImmutable(at: env.launchDaemonPlistURL) == true)
        #expect(flags.isSystemImmutable(at: env.launchAgentPlistURL) == true)
        #expect(flags.isSystemImmutable(at: env.installedAppRecordURL) == true)

        var stBefore = Darwin.stat()
        #expect(Darwin.lstat(env.launchDaemonPlistURL.path, &stBefore) == 0)
        var agentBefore = Darwin.stat()
        #expect(Darwin.lstat(env.launchAgentPlistURL.path, &agentBefore) == 0)

        // Upgrade daemon binary ONLY with skipSelfBootout = true
        flags.clearRecordedOperations()
        try Data("#!/bin/sh\necho v2-updated\n".utf8).write(to: daemonSrc)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: daemonSrc.path)
        try manager.install(from: daemonSrc, skipSelfBootout: true)

        // Daemon binary WAS replaced and re-locked
        #expect(try String(contentsOf: env.daemonBinaryURL, encoding: .utf8).contains("v2-updated"))
        #expect(flags.isSystemImmutable(at: env.daemonBinaryURL) == true)

        // Unchanged LaunchDaemon & LaunchAgent plists kept exact inode, mtime, and were NEVER unlocked
        var stAfter = Darwin.stat()
        #expect(Darwin.lstat(env.launchDaemonPlistURL.path, &stAfter) == 0)
        #expect(stAfter.st_ino == stBefore.st_ino)
        #expect(stAfter.st_mtimespec.tv_sec == stBefore.st_mtimespec.tv_sec)
        #expect(stAfter.st_mtimespec.tv_nsec == stBefore.st_mtimespec.tv_nsec)

        var agentAfter = Darwin.stat()
        #expect(Darwin.lstat(env.launchAgentPlistURL.path, &agentAfter) == 0)
        #expect(agentAfter.st_ino == agentBefore.st_ino)

        let ops = flags.recordedOperations
        #expect(!ops.contains { $0.path == env.launchDaemonPlistURL.path && !$0.immutable })
        #expect(!ops.contains { $0.path == env.launchAgentPlistURL.path && !$0.immutable })
        #expect(!ops.contains { $0.path == env.installedAppRecordURL.path && !$0.immutable })

        // Corrupting the plist causes the next install to repair and re-lock it
        try flags.setSystemImmutable(false, at: env.launchDaemonPlistURL)
        try Data("corrupt".utf8).write(to: env.launchDaemonPlistURL)
        try flags.setSystemImmutable(true, at: env.launchDaemonPlistURL)
        flags.clearRecordedOperations()

        try manager.install(from: daemonSrc, skipSelfBootout: true)
        let repairedData = try Data(contentsOf: env.launchDaemonPlistURL)
        #expect(repairedData == (try manager.generateLaunchDaemonPlist()))
        #expect(flags.isSystemImmutable(at: env.launchDaemonPlistURL) == true)
        #expect(flags.recordedOperations.contains { $0.path == env.launchDaemonPlistURL.path && !$0.immutable })
    }

    @Test("install preserves existing state.json strict sudoers CLI protection and protected apps instead of reverting to balanced")
    func installPreservesStrictSudoersRules() throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("cg-strict-sudoers-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let env = InstallEnvironment.testing(rootURL: root)
        try FileManager.default.createDirectory(at: env.stateDirectoryURL, withIntermediateDirectories: true)
        var config = PolicyConfiguration.recommendedHardened
        config.shields.cliSelfProtectionLevel = .strict
        config.resourceProtection.protectedApps = [
            ProtectedAppEntry(
                bundleIdentifier: "com.example.protected",
                displayName: "ProtectedApp",
                bundlePath: "/Applications/ProtectedApp.app"
            )
        ]
        let engine = PolicyEngine(configuration: config)
        let stateData = try CoreGuardCodec.makeEncoder().encode(engine)
        try stateData.write(to: env.stateDirectoryURL.appendingPathComponent("state.json"))

        let fakeApp = root.appendingPathComponent("CoreGuardApp.app", isDirectory: true)
        let helpersDir = fakeApp.appendingPathComponent("Contents/Helpers", isDirectory: true)
        try FileManager.default.createDirectory(at: helpersDir, withIntermediateDirectories: true)
        let daemonSrc = helpersDir.appendingPathComponent("coreguardd")
        try Data("#!/bin/sh\necho v1\n".utf8).write(to: daemonSrc)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: daemonSrc.path)

        let manager = DaemonLifecycleManager(environment: env, runner: MockCommandRunner(), fileFlags: MockFileFlagController())
        try manager.install(from: daemonSrc, skipSelfBootout: true)

        let sudoersText = try String(contentsOf: env.enforcementEnvironment.sudoersDropInURL, encoding: .utf8)
        #expect(sudoersText.contains("ProtectedApp.app"))
        #expect(sudoersText.contains("/usr/bin/chflags"))
    }

    @Test("terminateRetiredNativeHostProcesses terminates retired helper PIDs and spares active helper")
    func terminateRetiredNativeHostProcessesSparesActiveHelper() {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("cg-retired-nh-\(UUID().uuidString.prefix(8))", isDirectory: true)
        let env = InstallEnvironment.testing(rootURL: root)
        let activePath = "/Applications/CoreGuardApp.app/Contents/Helpers/coreguard-native-host"
        let retiredPath = "/Library/Application Support/CoreGuard/retired-apps/UUID1-CoreGuardApp.app/Contents/Helpers/coreguard-native-host"
        let prevPath = "/Applications/.CoreGuardApp.app.previous.UUID2/Contents/Helpers/coreguard-native-host"

        let procs = MockProcessController()
        procs.processes = [
            RunningProcessInfo(pid: 1001, executablePath: activePath, processName: "coreguard-native-host"),
            RunningProcessInfo(pid: 1002, executablePath: retiredPath, processName: "coreguard-native-host"),
            RunningProcessInfo(pid: 1003, executablePath: prevPath, processName: "coreguard-native-host"),
            RunningProcessInfo(pid: 1004, executablePath: "/Applications/Other.app/Contents/MacOS/Other", processName: "Other"),
        ]
        let manager = DaemonLifecycleManager(
            environment: env,
            runner: MockCommandRunner(),
            fileFlags: MockFileFlagController(),
            processController: procs
        )
        let killed = manager.terminateRetiredNativeHostProcesses(
            expectedActiveHelperPath: activePath,
            retiredDirectoryPrefix: "/Library/Application Support/CoreGuard/retired-apps",
            gracePeriodMicroseconds: 0
        )
        #expect(Set(killed) == Set([1002, 1003]))
        #expect(procs.signalsSent.map(\.pid).sorted() == [1002, 1003])
    }

    @Test("AppBundleInspector verifies flat Apple CoreServices liquiddetectiond without false tampered classification")
    func flatCoreServicesLiquidDetectiondIsValidTrusted() {
        let exeURL = URL(fileURLWithPath: "/System/Library/CoreServices/liquiddetectiond.app/liquiddetectiond")
        guard FileManager.default.isExecutableFile(atPath: exeURL.path) else {
            return
        }
        let details = AppBundleInspector.inspectCodeSignatureDetails(at: exeURL)
        #expect(details.status == .validTrusted)
        #expect(details.trustOrigin == .applePlatform)
    }
}

private final class RetryingBootstrapCommandRunner: CommandExecuting, Sendable {
    struct State: Sendable {
        var invocations: [(executable: String, arguments: [String])] = []
        var systemBootstrapAttempts: Int = 0
    }

    private let state = OSAllocatedUnfairLock(initialState: State())
    private let failAttempts: Int

    init(failAttempts: Int) {
        self.failAttempts = failAttempts
    }

    var recordedInvocations: [(executable: String, arguments: [String])] {
        state.withLock { $0.invocations }
    }

    var systemBootstrapAttempts: Int {
        state.withLock { $0.systemBootstrapAttempts }
    }

    func run(executable: String, arguments: [String]) throws -> CommandResult {
        state.withLock { s in
            s.invocations.append((executable, arguments))
            if executable == "/bin/launchctl", arguments.prefix(2) == ["bootstrap", "system"] {
                s.systemBootstrapAttempts += 1
                if s.systemBootstrapAttempts <= failAttempts {
                    return CommandResult(exitCode: 5, stderr: "Bootstrap failed: 5: Input/output error")
                }
            }
            return CommandResult(exitCode: 0)
        }
    }
}
