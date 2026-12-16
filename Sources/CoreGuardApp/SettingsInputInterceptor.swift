import AppKit
import CoreGraphics
import CorePolicy
import Foundation
import OSLog

/// Synchronous pre-click and pre-keystroke `CGEventTap` guard that intercepts protected System Settings
/// (and custom Element Picker) controls at 0ms before macOS processes the input event.
@MainActor
public final class SettingsInputInterceptor {
    private static let logger = Logger(subsystem: "com.blockerlab.coreguard", category: "input-interceptor")

    public struct GuardState: Equatable, Sendable {
        public var isEnabled: Bool
        public var blockedSettingsItems: Set<String>
        public var hasCustomNonSettingsRules: Bool

        public init(
            isEnabled: Bool,
            blockedSettingsItems: Set<String>,
            hasCustomNonSettingsRules: Bool
        ) {
            self.isEnabled = isEnabled
            self.blockedSettingsItems = blockedSettingsItems
            self.hasCustomNonSettingsRules = hasCustomNonSettingsRules
        }

        public static let disabled = GuardState(
            isEnabled: false,
            blockedSettingsItems: [],
            hasCustomNonSettingsRules: false
        )

        public static func shouldInspectFrontmostApp(
            bundleIdentifier: String?,
            state: GuardState
        ) -> Bool {
            guard state.isEnabled else { return false }
            let lower = bundleIdentifier?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() ?? ""
            if lower == "com.blockerlab.coreguard" || lower == "com.blockerlab.coreguard.app" {
                return false
            }
            if lower == "com.apple.systempreferences" {
                return true
            }
            return state.hasCustomNonSettingsRules
        }

        public static func shouldInspectFrontmostApp(
            app: NSRunningApplication?,
            state: GuardState
        ) -> Bool {
            guard state.isEnabled else { return false }
            if let app, AppProcessTrustInspector.isVerifiedSelfOrCompanionApp(app) {
                return false
            }
            if let app,
               AppProcessTrustInspector.isVerifiedAppleSystemApp(
                   app,
                   expectedSigningIdentifier: "com.apple.systempreferences"
               )
            {
                return true
            }
            return state.hasCustomNonSettingsRules
        }
    }

    private final class TapStorage: @unchecked Sendable {
        private let lock = NSLock()
        private var machPort: CFMachPort?
        private var runLoopSource: CFRunLoopSource?

        var hasActiveTap: Bool {
            lock.withLock { machPort != nil }
        }

        func snapshotMachPort() -> CFMachPort? {
            lock.withLock { machPort }
        }

        func install(machPort: CFMachPort, runLoopSource: CFRunLoopSource) {
            invalidate()
            lock.withLock {
                self.machPort = machPort
                self.runLoopSource = runLoopSource
            }
        }

        func invalidate() {
            let (port, source) = lock.withLock { () -> (CFMachPort?, CFRunLoopSource?) in
                let p = machPort
                let s = runLoopSource
                machPort = nil
                runLoopSource = nil
                return (p, s)
            }
            if let source {
                CFRunLoopRemoveSource(CFRunLoopGetMain(), source, .commonModes)
            }
            if let port {
                CGEvent.tapEnable(tap: port, enable: false)
                CFMachPortInvalidate(port)
            }
        }
    }

    private var state: GuardState = .disabled
    private var swallowedCurrentMousePress: Bool = false
    private let storage = TapStorage()

    public var isTapActive: Bool {
        storage.hasActiveTap && (storage.snapshotMachPort().map { CGEvent.tapIsEnabled(tap: $0) } ?? false)
    }

    public init() {}

    deinit {
        storage.invalidate()
    }

    public func updateState(_ newState: GuardState) {
        state = newState
        if !newState.isEnabled {
            swallowedCurrentMousePress = false
            storage.invalidate()
        }
    }

    private struct SendableEventBox: @unchecked Sendable {
        let type: CGEventType
        let event: CGEvent
    }

    public func startIfNeeded() {
        guard state.isEnabled, ContentKeywordScanner.isAccessibilityGranted() else {
            swallowedCurrentMousePress = false
            storage.invalidate()
            return
        }
        if let port = storage.snapshotMachPort() {
            if !CGEvent.tapIsEnabled(tap: port) {
                CGEvent.tapEnable(tap: port, enable: true)
            }
            return
        }

        let mask: CGEventMask = (CGEventMask(1) << CGEventType.leftMouseDown.rawValue)
            | (CGEventMask(1) << CGEventType.leftMouseUp.rawValue)
            | (CGEventMask(1) << CGEventType.leftMouseDragged.rawValue)
            | (CGEventMask(1) << CGEventType.rightMouseDown.rawValue)
            | (CGEventMask(1) << CGEventType.keyDown.rawValue)

        let selfPtr = Unmanaged.passUnretained(self).toOpaque()
        guard let port = CGEvent.tapCreate(
            tap: .cgSessionEventTap,
            place: .headInsertEventTap,
            options: .defaultTap,
            eventsOfInterest: mask,
            callback: { _, type, event, refcon in
                guard let refcon else {
                    return Unmanaged.passUnretained(event)
                }
                let interceptor = Unmanaged<SettingsInputInterceptor>.fromOpaque(refcon).takeUnretainedValue()
                let box = SendableEventBox(type: type, event: event)
                let shouldPass = MainActor.assumeIsolated {
                    interceptor.shouldPassTapEvent(type: box.type, event: box.event)
                }
                return shouldPass ? Unmanaged.passUnretained(event) : nil
            },
            userInfo: selfPtr
        ) else {
            Self.logger.error("Failed to create CGEventTap for System Settings input protection.")
            return
        }

        guard let source = CFMachPortCreateRunLoopSource(kCFAllocatorDefault, port, 0) else {
            CFMachPortInvalidate(port)
            return
        }
        CFRunLoopAddSource(CFRunLoopGetMain(), source, .commonModes)
        CGEvent.tapEnable(tap: port, enable: true)
        storage.install(machPort: port, runLoopSource: source)
    }

    public func stop() {
        swallowedCurrentMousePress = false
        storage.invalidate()
    }

    fileprivate func shouldPassTapEvent(type: CGEventType, event: CGEvent) -> Bool {
        if type == .tapDisabledByTimeout || type == .tapDisabledByUserInput {
            Self.logger.warning("CGEventTap disabled (\(type == .tapDisabledByTimeout ? "timeout" : "userInput", privacy: .public)); re-enabling.")
            swallowedCurrentMousePress = false
            if state.isEnabled, let port = storage.snapshotMachPort() {
                CGEvent.tapEnable(tap: port, enable: true)
            }
            return true
        }

        if type == .leftMouseDragged {
            return !swallowedCurrentMousePress
        }
        if type == .leftMouseUp {
            if swallowedCurrentMousePress {
                swallowedCurrentMousePress = false
                return false
            }
            return true
        }

        let frontApp = NSWorkspace.shared.frontmostApplication
        let isMouseEvent = (type == .leftMouseDown || type == .rightMouseDown)
        let mouseTargetIsSystemSettings = isMouseEvent && state.isEnabled && ContentKeywordScanner.isQuartzLocationInsideSystemSettings(event.location)
        let shouldInspect = mouseTargetIsSystemSettings
            || GuardState.shouldInspectFrontmostApp(app: frontApp, state: state)
        guard shouldInspect else {
            swallowedCurrentMousePress = false
            return true
        }

        let isVerifiedSystemSettingsFrontmost = frontApp.map {
            AppProcessTrustInspector.isVerifiedAppleSystemApp(
                $0,
                expectedSigningIdentifier: "com.apple.systempreferences"
            )
        } ?? false
        let isSystemSettings = mouseTargetIsSystemSettings || isVerifiedSystemSettingsFrontmost

        switch type {
        case .leftMouseDown, .rightMouseDown:
            let decision = ContentKeywordScanner.evaluateInputEventBlock(
                atQuartzLocation: event.location,
                keyCode: nil,
                isSystemSettings: isSystemSettings,
                blockedSettingsItems: state.blockedSettingsItems
            )
            if decision.shouldBlock {
                if type == .leftMouseDown {
                    swallowedCurrentMousePress = true
                }
                return false
            }
            if type == .leftMouseDown {
                swallowedCurrentMousePress = false
            }
            return true

        case .keyDown:
            let keyCode = event.getIntegerValueField(.keyboardEventKeycode)
            guard ContentKeywordScanner.isInterceptedKeyCode(keyCode) else {
                return true
            }
            let decision = ContentKeywordScanner.evaluateInputEventBlock(
                atQuartzLocation: nil,
                keyCode: keyCode,
                isSystemSettings: isSystemSettings,
                blockedSettingsItems: state.blockedSettingsItems
            )
            return !decision.shouldBlock

        default:
            return true
        }
    }
}
