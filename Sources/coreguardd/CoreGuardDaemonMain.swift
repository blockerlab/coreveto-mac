import CorePolicy
import Darwin
import Foundation
import OSLog
import os

private struct DaemonLaunchOptions {
    enum Mode {
        case daemon
        case version
        case install(sourcePath: String?)
        case upgrade(bundlePath: String, signaturePath: String?)
    }

    let mode: Mode
    let socketPath: String
    let stateDirectoryPath: String

    static func parse(arguments: [String], environment: [String: String]) -> DaemonLaunchOptions {
        var socketPath = environment["COREGUARD_SOCKET"] ?? CoreGuardPaths.socketPath
        var stateDir = environment["COREGUARD_STATE_DIR"] ?? CoreGuardPaths.stateDirectoryPath
        var isVersion = false
        var isInstall = false
        var sourcePath: String?
        var upgradeBundlePath: String?
        var upgradeSignaturePath: String?

        var index = 1
        while index < arguments.count {
            let arg = arguments[index]
            if arg == "--version" || arg == "-v" {
                isVersion = true
                index += 1
            } else if arg == "--install" {
                isInstall = true
                index += 1
            } else if arg == "--source", index + 1 < arguments.count {
                sourcePath = arguments[index + 1]
                index += 2
            } else if arg == "--upgrade-from-bundle", index + 1 < arguments.count {
                upgradeBundlePath = arguments[index + 1]
                index += 2
            } else if arg == "--signature", index + 1 < arguments.count {
                upgradeSignaturePath = arguments[index + 1]
                index += 2
            } else if arg == "--socket", index + 1 < arguments.count {
                socketPath = arguments[index + 1]
                index += 2
            } else if arg == "--state-dir", index + 1 < arguments.count {
                stateDir = arguments[index + 1]
                index += 2
            } else {
                index += 1
            }
        }

        let mode: Mode
        if isVersion {
            mode = .version
        } else if let upgradeBundlePath {
            mode = .upgrade(bundlePath: upgradeBundlePath, signaturePath: upgradeSignaturePath)
        } else if isInstall {
            mode = .install(sourcePath: sourcePath)
        } else {
            mode = .daemon
        }

        return DaemonLaunchOptions(
            mode: mode,
            socketPath: socketPath,
            stateDirectoryPath: stateDir
        )
    }
}

private final class ShutdownSignalCoordinator: @unchecked Sendable {
    private let lock = OSAllocatedUnfairLock(initialState: false)
    private let continuation: CheckedContinuation<Void, Never>
    private var sources: [any DispatchSourceSignal] = []

    init(continuation: CheckedContinuation<Void, Never>) {
        self.continuation = continuation
    }

    func register(sources: [any DispatchSourceSignal]) {
        self.sources = sources
    }

    func trigger() {
        let shouldResume = lock.withLock { state -> Bool in
            guard !state else { return false }
            state = true
            return true
        }
        guard shouldResume else { return }
        for source in sources {
            source.cancel()
        }
        sources.removeAll()
        continuation.resume()
    }
}

@main
struct CoreGuardDaemonMain {
    private static let logger = Logger(subsystem: "com.blockerlab.coreguard", category: "main")

    static func main() async {
        Darwin.signal(SIGPIPE, SIG_IGN)

        let options = DaemonLaunchOptions.parse(
            arguments: CommandLine.arguments,
            environment: ProcessInfo.processInfo.environment
        )

        if case .version = options.mode {
            print(CoreGuardPaths.daemonVersion)
            Foundation.exit(EXIT_SUCCESS)
        }

        if case let .install(sourcePath) = options.mode {
            do {
                let resolvedSource = sourcePath ?? CommandLine.arguments[0]
                let manager = DaemonLifecycleManager(environment: .production)
                try manager.install(from: URL(fileURLWithPath: resolvedSource))
                logger.notice("Installed CoreGuard LaunchDaemon, sudoers rule, and chflags schg protection.")
                print("CoreVeto OS Protection installed.")
                Foundation.exit(EXIT_SUCCESS)
            } catch {
                logger.fault("Installation failed: \(error.localizedDescription, privacy: .public)")
                fputs("coreguardd install error: \(error.localizedDescription)\n", stderr)
                Foundation.exit(EXIT_FAILURE)
            }
        }

        if case let .upgrade(bundlePath, signaturePath) = options.mode {
            do {
                let bundleURL = URL(fileURLWithPath: bundlePath, isDirectory: true)
                let resolvedSigURL = signaturePath.map { URL(fileURLWithPath: $0, isDirectory: false) }
                    ?? bundleURL.deletingLastPathComponent().appendingPathComponent("ReleaseSignature.json", isDirectory: false)
                let manager = DaemonLifecycleManager(environment: .production)
                let manifest = try manager.upgradeFromVerifiedBundle(
                    stagedAppBundleURL: bundleURL,
                    signatureFileURL: resolvedSigURL
                )
                logger.notice("Upgraded CoreGuard cleanly to verified v\(manifest.version, privacy: .public).")
                print("CoreVeto upgraded to v\(manifest.version).")
                Foundation.exit(EXIT_SUCCESS)
            } catch {
                logger.fault("Verified upgrade failed: \(error.localizedDescription, privacy: .public)")
                fputs("coreguardd upgrade error: \(error.localizedDescription)\n", stderr)
                Foundation.exit(EXIT_FAILURE)
            }
        }

        do {
            let shutdownBox = OSAllocatedUnfairLock<ShutdownSignalCoordinator?>(initialState: nil)
            let isProductionPaths = options.stateDirectoryPath == CoreGuardPaths.stateDirectoryPath
            let updateManager = AppUpdateManager()

            let restartDaemonClosure: @Sendable () -> Void = {
                guard isProductionPaths && Darwin.geteuid() == 0 else { return }
                // Delay daemon restart slightly so UnixSocketServer finishes flushing the IPC response.
                Task.detached {
                    try? await Task.sleep(for: .milliseconds(850))
                    let proc = Process()
                    proc.executableURL = URL(fileURLWithPath: "/bin/launchctl")
                    proc.arguments = ["kickstart", "-k", "system/\(CoreGuardPaths.launchDaemonLabel)"]
                    try? proc.run()
                }
            }

            let stateActor = try DaemonStateActor(
                stateDirectoryPath: options.stateDirectoryPath,
                updateManager: updateManager,
                updateInstallHandler: { abortIfTCCResetRequired in
                    let manager = DaemonLifecycleManager(environment: .production)
                    let manifest = try await updateManager.downloadAndInstallVerifiedUpdate(
                        lifecycle: manager,
                        abortIfTCCResetRequired: abortIfTCCResetRequired
                    )
                    if isProductionPaths && Darwin.geteuid() == 0 {
                        DaemonLifecycleManager.writeIntentionalRestartMarker(
                            in: URL(fileURLWithPath: options.stateDirectoryPath, isDirectory: true),
                            at: Date()
                        )
                    }
                    restartDaemonClosure()
                    return manifest
                },
                uninstallHandler: {
                    logger.notice("Authorized uninstall executing self-cleanup and removal.")
                    if isProductionPaths && Darwin.geteuid() == 0 {
                        let installedProfiles = SystemProfileInspector().installedProfileIdentifiers()
                        let hasRemainingProfiles = MobileConfigProfileKind.allCases.contains {
                            installedProfiles.contains($0.profileIdentifier)
                        }
                        let manager = DaemonLifecycleManager(environment: .production)
                        try? manager.cleanupInstalledFilesAndState(preserveProfileLockbox: hasRemainingProfiles)
                        // Spawn bootout detached so launchd unregisters the job cleanly as we exit.
                        let proc = Process()
                        proc.executableURL = URL(fileURLWithPath: "/bin/launchctl")
                        proc.arguments = ["bootout", "system/\(CoreGuardPaths.launchDaemonLabel)"]
                        try? proc.run()
                    }
                    shutdownBox.withLock { $0 }?.trigger()
                },
                restartDaemonHandler: restartDaemonClosure
            )
            let server = UnixSocketServer(socketPath: options.socketPath, stateActor: stateActor)
            try server.start()

            logger.notice("coreguardd \(DaemonStateActor.version, privacy: .public) started (uid=\(getuid()))")

            // Bind IPC socket before running potentially multi-second network syncs / PF / protector startup
            // reconciliation so CoreGuardApp installer handshakes never time out waiting for `/var/run/coreguard.sock`.
            let initialReconcileTask = Task {
                await stateActor.reconcileNow()
            }

            let reconciliationTask = Task {
                while !Task.isCancelled {
                    try? await Task.sleep(for: .seconds(15))
                    await stateActor.reconcileNow()
                }
            }

            let processWatchdogTask = Task {
                while !Task.isCancelled {
                    try? await Task.sleep(for: .seconds(1))
                    await stateActor.enforceProcessesNow()
                }
            }

            let periodicUpdateTask = Task {
                try? await Task.sleep(for: .seconds(45))
                while !Task.isCancelled {
                    await stateActor.runPeriodicAppUpdateCheckIfDue()
                    try? await Task.sleep(for: .seconds(30 * 60))
                }
            }

            await waitForShutdownSignal(registeringIn: shutdownBox)
            initialReconcileTask.cancel()
            reconciliationTask.cancel()
            processWatchdogTask.cancel()
            periodicUpdateTask.cancel()
            await stateActor.stopWatchers()
            server.stop()
            logger.notice("coreguardd shut down cleanly.")
        } catch {
            logger.fault("coreguardd fatal error: \(error.localizedDescription, privacy: .public)")
            fputs("coreguardd error: \(error.localizedDescription)\n", stderr)
            Foundation.exit(EXIT_FAILURE)
        }
    }

    private static func waitForShutdownSignal(
        registeringIn shutdownBox: OSAllocatedUnfairLock<ShutdownSignalCoordinator?>
    ) async {
        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            let queue = DispatchQueue(label: "com.blockerlab.coreguard.signals")
            let coordinator = ShutdownSignalCoordinator(continuation: continuation)

            Darwin.signal(SIGINT, SIG_IGN)
            Darwin.signal(SIGTERM, SIG_IGN)

            let sigint = DispatchSource.makeSignalSource(signal: SIGINT, queue: queue)
            let sigterm = DispatchSource.makeSignalSource(signal: SIGTERM, queue: queue)
            coordinator.register(sources: [sigint, sigterm])
            shutdownBox.withLock { $0 = coordinator }

            let handler: @Sendable () -> Void = {
                coordinator.trigger()
            }

            sigint.setEventHandler(handler: handler)
            sigterm.setEventHandler(handler: handler)
            sigint.resume()
            sigterm.resume()
        }
    }
}
