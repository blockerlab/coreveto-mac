import CorePolicy
import Darwin
import Foundation

public protocol HardwareBootStatusChecking: Sendable {
    func inspect(at now: Date) -> HardwareBootStatus
}

/// Read-only inspector for macOS MDM enrollment, Supervision, Bootstrap Token escrow,
/// FileVault Volume Ownership, and Intel EFI Firmware Password status.
public struct MDMBootStatusInspector: HardwareBootStatusChecking {
    private let runner: any CommandExecuting
    private let architectureOverride: MacHardwareArchitecture?
    private let osVersionOverride: (major: Int, minor: Int, patch: Int)?

    public init(
        runner: any CommandExecuting = ProcessCommandRunner(),
        architectureOverride: MacHardwareArchitecture? = nil,
        osVersionOverride: (major: Int, minor: Int, patch: Int)? = nil
    ) {
        self.runner = runner
        self.architectureOverride = architectureOverride
        self.osVersionOverride = osVersionOverride
    }

    public func inspect(at now: Date = Date()) -> HardwareBootStatus {
        let arch = architectureOverride ?? Self.detectArchitecture()
        let osVer: (major: Int, minor: Int, patch: Int) = osVersionOverride ?? {
            let v = ProcessInfo.processInfo.operatingSystemVersion
            return (v.majorVersion, v.minorVersion, v.patchVersion)
        }()
        let versionString = "\(osVer.major).\(osVer.minor).\(osVer.patch)"
        let supportsRecoveryLock = arch == .appleSilicon
            && (osVer.major >= 12 || (osVer.major == 11 && osVer.minor >= 5))

        let enrollmentStdout = (try? runner.run(executable: "/usr/bin/profiles", arguments: ["status", "-type", "enrollment"]))?.stdout ?? ""
        let enrollment = Self.parseEnrollmentStatus(enrollmentStdout)

        let bootstrapStdout = (try? runner.run(executable: "/usr/bin/profiles", arguments: ["status", "-type", "bootstraptoken"]))?.stdout ?? ""
        let bootstrap = Self.parseBootstrapTokenStatus(bootstrapStdout)

        let fdeStdout = (try? runner.run(executable: "/usr/bin/fdesetup", arguments: ["list", "-extended"]))?.stdout ?? ""
        let hasVolumeOwner = Self.parseFileVaultVolumeOwners(fdeStdout)

        let intelFirmwareEnabled: Bool?
        if arch == .intel {
            let fwStdout = (try? runner.run(executable: "/usr/sbin/firmwarepasswd", arguments: ["-check"]))?.stdout ?? ""
            intelFirmwareEnabled = Self.parseIntelFirmwarePasswordCheck(fwStdout)
        } else {
            intelFirmwareEnabled = nil
        }

        return HardwareBootStatus(
            architecture: arch,
            macOSVersion: versionString,
            isAppleSiliconRecoveryLockSupported: supportsRecoveryLock,
            isMDMEnrolled: enrollment.enrolled,
            isUserApprovedMDM: enrollment.userApproved,
            isSupervised: enrollment.supervised,
            mdmServerURL: enrollment.serverURL,
            bootstrapTokenSupported: bootstrap.supported,
            bootstrapTokenEscrowed: bootstrap.escrowed,
            hasFileVaultVolumeOwner: hasVolumeOwner,
            intelFirmwarePasswordEnabled: intelFirmwareEnabled,
            checkedAt: now
        )
    }

    public static func detectArchitecture() -> MacHardwareArchitecture {
        var sysinfo = utsname()
        guard uname(&sysinfo) == 0 else { return .unknown }
        let machine = withUnsafePointer(to: &sysinfo.machine) {
            $0.withMemoryRebound(to: CChar.self, capacity: Int(_SYS_NAMELEN)) {
                String(cString: $0)
            }
        }.lowercased()
        if machine.contains("arm64") {
            return .appleSilicon
        }
        if machine.contains("x86_64") {
            return .intel
        }
        return .unknown
    }

    /// Parses `/usr/bin/profiles status -type enrollment`.
    /// On macOS 11+, User-Approved MDM profile enrollment automatically sets `Supervised = YES`.
    public static func parseEnrollmentStatus(
        _ stdout: String
    ) -> (enrolled: Bool, userApproved: Bool, supervised: Bool, serverURL: String?) {
        var enrolled = false
        var userApproved = false
        var supervised = false
        var serverURL: String? = nil

        for rawLine in stdout.split(whereSeparator: \.isNewline) {
            let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            let lower = line.lowercased()

            if lower.hasPrefix("enrolled via dep:") {
                if lower.contains("yes") {
                    supervised = true
                    enrolled = true
                }
            } else if lower.hasPrefix("mdm enrollment:") {
                if lower.contains("yes") {
                    enrolled = true
                    if lower.contains("user approved") {
                        userApproved = true
                        supervised = true
                    }
                }
            } else if lower.hasPrefix("mdm server:") {
                let value = line.dropFirst("mdm server:".count).trimmingCharacters(in: .whitespacesAndNewlines)
                if !value.isEmpty {
                    serverURL = value
                }
            } else if lower.contains("supervised:") && lower.contains("yes") {
                supervised = true
            }
        }

        return (enrolled, userApproved, supervised, serverURL)
    }

    /// Parses `/usr/bin/profiles status -type bootstraptoken`.
    public static func parseBootstrapTokenStatus(
        _ stdout: String
    ) -> (supported: Bool, escrowed: Bool) {
        var supported = false
        var escrowed = false
        for rawLine in stdout.split(whereSeparator: \.isNewline) {
            let lower = rawLine.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if lower.contains("supported on server:") && lower.contains("yes") {
                supported = true
            }
            if lower.contains("escrowed to server:") && lower.contains("yes") {
                escrowed = true
            }
        }
        return (supported, escrowed)
    }

    /// Parses `/usr/bin/fdesetup list -extended` to verify a FileVault Volume Owner exists.
    public static func parseFileVaultVolumeOwners(_ stdout: String) -> Bool {
        let lower = stdout.lowercased()
        if lower.contains("volume owner") || lower.contains("personal recovery key") {
            return true
        }
        for rawLine in stdout.split(whereSeparator: \.isNewline) {
            let trimmed = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.isEmpty
                || trimmed.lowercased().hasPrefix("escrow")
                || trimmed.lowercased().hasPrefix("filevault")
                || trimmed.lowercased().hasPrefix("uuid")
                || trimmed.hasPrefix("---")
            {
                continue
            }
            let parts = trimmed.split(separator: ",")
            if parts.count >= 2 {
                return true
            }
        }
        return false
    }

    /// Parses `/usr/sbin/firmwarepasswd -check` (Intel Macs only).
    public static func parseIntelFirmwarePasswordCheck(_ stdout: String) -> Bool? {
        for rawLine in stdout.split(whereSeparator: \.isNewline) {
            let lower = rawLine.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if lower.hasPrefix("password enabled:") {
                if lower.contains("yes") { return true }
                if lower.contains("no") { return false }
            }
        }
        return nil
    }
}
