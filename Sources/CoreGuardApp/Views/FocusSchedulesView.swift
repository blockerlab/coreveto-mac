import CorePolicy
import SwiftUI

struct FocusSchedulesView: View {
    @Bindable var viewModel: CoreGuardViewModel
    @State private var newAppIdentifier: String = ""
    @State private var discoveredApps: [InstalledApplicationInfo] = []
    @State private var appSearchText: String = ""

    @State private var scheduleEnabled: Bool = false
    @State private var startHour: Int = 22
    @State private var startMinute: Int = 0
    @State private var endHour: Int = 6
    @State private var endMinute: Int = 30
    @State private var scheduleFocusApps: Bool = true
    @State private var scheduleInternetBlackout: Bool = false
    @State private var scheduleWeekdays: Set<Int> = Set(1 ... 7)
    @State private var scheduleScreenLock: Bool = false
    @State private var allowanceEnabled: Bool = false
    @State private var allowanceBudgetMinutes: Double = 15
    @State private var newAllowanceTarget: String = ""

    private static let weekdayLabels: [(day: Int, label: String)] = [
        (1, "Sun"), (2, "Mon"), (3, "Tue"), (4, "Wed"), (5, "Thu"), (6, "Fri"), (7, "Sat"),
    ]

    private static let lockPresets: [(label: String, seconds: TimeInterval)] = [
        ("+30m", 30 * 60),
        ("+1h", 3600),
        ("+4h", 4 * 3600),
        ("+12h", 12 * 3600),
        ("+24h", 24 * 3600),
    ]

    private var filteredDiscoveredApps: [InstalledApplicationInfo] {
        let query = appSearchText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !query.isEmpty else { return discoveredApps }
        return discoveredApps.filter {
            $0.name.localizedCaseInsensitiveContains(query)
                || $0.bundleIdentifier.localizedCaseInsensitiveContains(query)
        }
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                Text("Focus Mode & Recurring Schedules")
                    .font(.title2.bold())

                GroupBox {
                    VStack(alignment: .leading, spacing: 6) {
                        PolicyToggleRow(
                            title: "Enable Focus Mode Enforcement",
                            isOn: Binding(
                                get: { viewModel.configuration.appBlocker.focusModeEnabled },
                                set: { value in Task { await viewModel.submit(.setFocusModeEnabled(value)) } }
                            ),
                            help: PolicyHelpContent(
                                title: "Focus Mode Enforcement",
                                summary: "Closes all apps listed under Focus-Mode Applications below as well as Focus-scoped apps from Category Packs and Mixed Platforms.",
                                howToUse: "Add distraction apps below, then turn Focus Mode ON (or start a Timed Commitment Lock or Daily Schedule).",
                                cooldownNote: "Turning Focus Mode ON is immediate; turning it OFF waits out Standard Delay."
                            )
                        )
                        Text("Focus-Mode apps block only while Focus Mode, Timed Commitment Lock, or a Focus Schedule is active. Use App Blocker for 24/7 permanent app blocks.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    .padding(.vertical, 4)
                }

                GroupBox {
                    VStack(alignment: .leading, spacing: 10) {
                        PolicySectionHeader(
                            "Timed Commitment Lock",
                            systemImage: "lock.badge.clock.fill",
                            help: PolicyHelpContent(
                                title: "Timed Commitment Lock",
                                summary: "Locks Focus Mode ON and prevents confirming ANY pending loosening requests until the lock timer reaches zero.",
                                howToUse: "Click a preset duration (+30m to +24h) before a study/work block. Tapping again extends the existing lock.",
                                cooldownNote: "Can only be shortened early using your Emergency Override Passcode (if set)."
                            )
                        )
                        if let lockedUntil = viewModel.configuration.appBlocker.lockedUntil, viewModel.now < lockedUntil {
                            HStack(spacing: 8) {
                                Image(systemName: "lock.fill")
                                    .foregroundStyle(.red)
                                Text("Commitment Lock active — remaining: \(CoreGuardFormatters.formatCountdown(lockedUntil.timeIntervalSince(viewModel.now))) (until \(lockedUntil.formatted(date: .abbreviated, time: .shortened)))")
                                    .font(.subheadline.weight(.semibold))
                                    .foregroundStyle(.red)
                                    .monospacedDigit()
                            }
                        } else {
                            Text("Lock Focus Mode and prevent any pending loosening changes from being confirmed until the timer expires.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }

                        HStack(spacing: 8) {
                            ForEach(Self.lockPresets, id: \.label) { preset in
                                Button("Lock \(preset.label)") {
                                    let base = max(viewModel.now, viewModel.configuration.appBlocker.lockedUntil ?? viewModel.now)
                                    let target = base.addingTimeInterval(preset.seconds)
                                    Task { await viewModel.submit(.lockFocusSession(until: target)) }
                                }
                                .buttonStyle(.borderedProminent)
                                .controlSize(.small)
                            }
                        }
                    }
                    .padding(.vertical, 4)
                }

                GroupBox {
                    VStack(alignment: .leading, spacing: 10) {
                        PolicySectionHeader(
                            "Focus-Mode Applications (\(viewModel.configuration.appBlocker.blockedAppIdentifiers.count))",
                            systemImage: "nosign.app",
                            help: PolicyHelpContent(
                                title: "Focus-Mode Applications",
                                summary: "List of bundle IDs or app names terminated while Focus Mode, Timed Commitment Lock, or a Focus Schedule Window is active.",
                                howToUse: "Enter a bundle ID like `com.tinyspeck.slackmacgap` or pick from Installed Applications below.",
                                cooldownNote: "Blocking is immediate; unblocking waits out Standard Delay."
                            )
                        )
                        if !isFocusEnforcementCurrentlyActive && !viewModel.configuration.appBlocker.blockedAppIdentifiers.isEmpty {
                            HStack(spacing: 8) {
                                Image(systemName: "exclamationmark.triangle.fill")
                                    .foregroundStyle(.orange)
                                Text("Focus Mode is OFF — these Focus apps stay open until Focus Mode, Timed Lock, or a Schedule runs.")
                                    .font(.caption)
                                    .foregroundStyle(.orange)
                                Spacer()
                                Button("Turn Focus Mode On") {
                                    Task { await viewModel.submit(.setFocusModeEnabled(true)) }
                                }
                                .buttonStyle(.borderedProminent)
                                .tint(.orange)
                                .controlSize(.small)
                            }
                        }

                        HStack {
                            TextField("Bundle ID or app name for Focus sessions", text: $newAppIdentifier)
                                .textFieldStyle(.roundedBorder)
                                .onSubmit(addCustomApp)
                            Button("Block During Focus", action: addCustomApp)
                                .buttonStyle(.borderedProminent)
                                .disabled(newAppIdentifier.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                        }

                        if viewModel.configuration.appBlocker.blockedAppIdentifiers.isEmpty {
                            Text("No applications currently in Focus Mode list.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        } else {
                            ForEach(viewModel.configuration.appBlocker.blockedAppIdentifiers.sorted(), id: \.self) { app in
                                HStack {
                                    Text(app)
                                        .font(.body.monospaced())
                                    Spacer()
                                    Button("Unblock", role: .destructive) {
                                        Task { await viewModel.submit(.removeBlockedApps([app])) }
                                    }
                                    .buttonStyle(.borderless)
                                }
                            }
                        }

                        Divider()

                        Text("Add from Installed Applications")
                            .font(.subheadline.weight(.semibold))
                        HStack {
                            TextField("Search installed Applications...", text: $appSearchText)
                                .textFieldStyle(.roundedBorder)
                            Button("Rescan") {
                                loadInstalledApps()
                            }
                            .buttonStyle(.bordered)
                        }

                        if filteredDiscoveredApps.isEmpty {
                            Text("No matching applications discovered.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        } else {
                            ForEach(filteredDiscoveredApps.prefix(12)) { app in
                                let focusBlocked = viewModel.configuration.appBlocker.blockedAppIdentifiers.contains(app.bundleIdentifier)
                                let isProtectedApp = viewModel.configuration.isProtectedFromBlocking(app.bundleIdentifier)
                                HStack {
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(app.name)
                                            .font(.subheadline.weight(.medium))
                                        Text(app.bundleIdentifier)
                                            .font(.caption.monospaced())
                                            .foregroundStyle(.secondary)
                                    }
                                    Spacer()
                                    if isProtectedApp {
                                        Text("Protected")
                                            .font(.caption.weight(.semibold))
                                            .foregroundStyle(.green)
                                            .padding(.horizontal, 6)
                                            .padding(.vertical, 2)
                                            .background(.green.opacity(0.14), in: Capsule())
                                    } else {
                                        Button(focusBlocked ? "Added to Focus" : "Block During Focus") {
                                            Task { await viewModel.submit(.addBlockedApps([app.bundleIdentifier])) }
                                        }
                                        .buttonStyle(.bordered)
                                        .controlSize(.small)
                                        .disabled(focusBlocked)
                                    }
                                }
                            }
                        }
                    }
                    .padding(.vertical, 4)
                }

                GroupBox {
                    VStack(alignment: .leading, spacing: 10) {
                        PolicySectionHeader(
                            "Recurring Daily Schedule & Scheduled Internet Blackout",
                            systemImage: "moon.stars.fill",
                            help: PolicyHelpContent(
                                title: "Recurring Daily Schedule",
                                summary: "Automatically activates Focus app/pack blocks, optional full Internet Blackout, and optional Sleep Curfew during a daily time window (supports overnight schedules like 22:00 -> 06:30).",
                                howToUse: "Toggle 'Enable Daily Schedule Window', pick Start and End times, choose what gets enforced during the window, and click 'Save Daily Schedule'.",
                                cooldownNote: "Narrowing or disabling an active schedule waits out Standard Delay."
                            )
                        )
                        HStack {
                            Toggle("Enable Daily Schedule Window", isOn: $scheduleEnabled)
                            PolicyHelpButton(
                                content: PolicyHelpContent(
                                    title: "Enable Daily Schedule Window",
                                    summary: "Enables automatic daily enforcement between your chosen Start and End times.",
                                    howToUse: "Check this box, configure Start/End hours and enforcement options, then click 'Save Daily Schedule'.",
                                    cooldownNote: "Disabling an active schedule waits out Standard Delay."
                                )
                            )
                            Spacer()
                            if viewModel.configuration.appBlocker.dailySchedule.isActive(at: viewModel.now) {
                                Text("Window Currently Active")
                                    .font(.caption2.weight(.semibold))
                                    .padding(.horizontal, 8)
                                    .padding(.vertical, 2)
                                    .background(Color.green.opacity(0.15))
                                    .foregroundStyle(.green)
                                    .clipShape(Capsule())
                            }
                        }

                        HStack(spacing: 12) {
                            Text("Start:")
                            Stepper(value: $startHour, in: 0 ... 23) {
                                Text(String(format: "%02d", startHour)).monospacedDigit()
                            }
                            Text(":")
                            Stepper(value: $startMinute, in: 0 ... 55, step: 5) {
                                Text(String(format: "%02d", startMinute)).monospacedDigit()
                            }

                            Spacer().frame(width: 16)

                            Text("End:")
                            Stepper(value: $endHour, in: 0 ... 23) {
                                Text(String(format: "%02d", endHour)).monospacedDigit()
                            }
                            Text(":")
                            Stepper(value: $endMinute, in: 0 ... 55, step: 5) {
                                Text(String(format: "%02d", endMinute)).monospacedDigit()
                            }
                        }

                        HStack(spacing: 6) {
                            Text("Days:")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            ForEach(Self.weekdayLabels, id: \.day) { item in
                                let active = scheduleWeekdays.contains(item.day)
                                Button(item.label) {
                                    if active && scheduleWeekdays.count > 1 {
                                        scheduleWeekdays.remove(item.day)
                                    } else {
                                        scheduleWeekdays.insert(item.day)
                                    }
                                }
                                .buttonStyle(.borderedProminent)
                                .tint(active ? .accentColor : .secondary.opacity(0.35))
                                .controlSize(.small)
                            }
                        }

                        PolicyToggleRow(
                            title: "Enforce Blocked Apps & Category Packs During Window",
                            isOn: $scheduleFocusApps,
                            help: PolicyHelpContent(
                                title: "Scheduled Focus Apps & Packs",
                                summary: "Automatically turns on Blocked Apps + Category Pack app blocking whenever the current time is inside your daily schedule.",
                                howToUse: "Leave ON to treat the window as an automatic daily Focus Mode."
                            )
                        )
                        PolicyToggleRow(
                            title: "Enforce Internet Blackout (Block Port 80/443) During Window",
                            isOn: $scheduleInternetBlackout,
                            help: PolicyHelpContent(
                                title: "Scheduled Internet Blackout",
                                summary: "Blocks outbound web ports 80 and 443 across your Mac during your daily curfew window.",
                                howToUse: "Turn ON for strict sleep/study curfews where no web traffic should run."
                            )
                        )
                        PolicyToggleRow(
                            title: "Enforce Night Screen-Lock / Display Sleep Curfew",
                            isOn: $scheduleScreenLock,
                            help: PolicyHelpContent(
                                title: "Screen-Lock / Display Sleep Curfew",
                                summary: "Automatically puts the display to sleep / triggers the macOS Lock Screen during the active schedule window so offline usage stops at bedtime too.",
                                howToUse: "Best paired with late-night sleep hours (e.g., 23:00–06:00).",
                                cooldownNote: "Disabling an active Screen-Lock curfew waits out Standard Delay."
                            )
                        )

                        HStack {
                            Spacer()
                            Button("Save Daily Schedule") {
                                let window = DailyScheduleWindow(
                                    enabled: scheduleEnabled,
                                    startHour: startHour,
                                    startMinute: startMinute,
                                    endHour: endHour,
                                    endMinute: endMinute,
                                    activeWeekdays: scheduleWeekdays,
                                    enforcesInternetBlackout: scheduleInternetBlackout,
                                    enforcesFocusAppsAndWeb: scheduleFocusApps,
                                    enforcesScreenLock: scheduleScreenLock
                                )
                                Task { await viewModel.submit(.setDailySchedule(window)) }
                            }
                            .buttonStyle(.borderedProminent)
                        }
                    }
                    .padding(.vertical, 4)
                }

                GroupBox {
                    VStack(alignment: .leading, spacing: 10) {
                        PolicySectionHeader(
                            "Daily Break Allowances (Server-Tracked Budget)",
                            systemImage: "cup.and.saucer.fill",
                            help: PolicyHelpContent(
                                title: "Daily Break Allowances",
                                summary: "Lets you budget a fixed daily number of minutes for explicitly chosen distracting apps without weakening permanent blocks. Quotas reset daily and cannot be used during a Timed Commitment Lock.",
                                howToUse: "1) Enable and pick a daily budget (e.g. 15m/day).\n2) Add eligible apps below and save (waits Cooldown).\n3) Click 'Take 5m Break' when you want controlled downtime; the app re-locks automatically when the timer expires.",
                                cooldownNote: "Expanding budget or eligible apps waits out Standard Delay; shrinking or disabling is immediate."
                            )
                        )

                        PolicyToggleRow(
                            title: "Enable Daily Allowance Budget",
                            isOn: $allowanceEnabled,
                            help: PolicyHelpContent(
                                title: "Enable Daily Allowance",
                                summary: "Permits scheduled timed breaks up to your daily minute limit for eligible apps.",
                                howToUse: "Leave OFF for strict zero-break blocking."
                            )
                        )

                        HStack {
                            Text("Daily Budget:")
                            Slider(value: $allowanceBudgetMinutes, in: 0 ... 120, step: 5)
                            Text("\(Int(allowanceBudgetMinutes))m/day")
                                .monospacedDigit()
                                .fontWeight(.semibold)
                        }

                        HStack {
                            TextField("Eligible app name or bundle ID (e.g. Discord)", text: $newAllowanceTarget)
                                .textFieldStyle(.roundedBorder)
                            Button("Add Eligible") {
                                let trimmed = newAllowanceTarget.trimmingCharacters(in: .whitespacesAndNewlines)
                                guard !trimmed.isEmpty else { return }
                                newAllowanceTarget = ""
                                var targets = viewModel.configuration.appBlocker.dailyAllowance.eligibleAppIdentifiers
                                targets.insert(trimmed)
                                let next = DailyAllowanceConfig(
                                    enabled: allowanceEnabled,
                                    dailyBudgetMinutes: Int(allowanceBudgetMinutes),
                                    eligibleAppIdentifiers: targets
                                )
                                Task { await viewModel.submit(.setDailyAllowance(next)) }
                            }
                            .buttonStyle(.bordered)
                            .disabled(newAllowanceTarget.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)

                            Button("Save Budget") {
                                let next = DailyAllowanceConfig(
                                    enabled: allowanceEnabled,
                                    dailyBudgetMinutes: Int(allowanceBudgetMinutes),
                                    eligibleAppIdentifiers: viewModel.configuration.appBlocker.dailyAllowance.eligibleAppIdentifiers
                                )
                                Task { await viewModel.submit(.setDailyAllowance(next)) }
                            }
                            .buttonStyle(.borderedProminent)
                        }

                        ForEach(viewModel.configuration.appBlocker.dailyAllowance.eligibleAppIdentifiers.sorted(), id: \.self) { item in
                            HStack {
                                Text(item)
                                    .font(.caption.monospaced())
                                Spacer()
                                Button("Remove Immediately", role: .destructive) {
                                    var targets = viewModel.configuration.appBlocker.dailyAllowance.eligibleAppIdentifiers
                                    targets.remove(item)
                                    let next = DailyAllowanceConfig(
                                        enabled: allowanceEnabled,
                                        dailyBudgetMinutes: Int(allowanceBudgetMinutes),
                                        eligibleAppIdentifiers: targets
                                    )
                                    Task { await viewModel.submit(.setDailyAllowance(next)) }
                                }
                                .buttonStyle(.borderless)
                            }
                        }

                        if viewModel.configuration.appBlocker.dailyAllowance.enabled {
                            Divider()
                            let remainingSecs = viewModel.remainingDailyAllowanceSeconds(at: viewModel.now)
                            let activeLease = viewModel.configuration.appBlocker.activeAllowanceLease
                            HStack(spacing: 10) {
                                if let until = activeLease.activeUntil, viewModel.now < until {
                                    Label(
                                        "Break Active — re-locks in \(CoreGuardFormatters.formatCountdown(until.timeIntervalSince(viewModel.now)))",
                                        systemImage: "timer"
                                    )
                                    .foregroundStyle(.green)
                                    .font(.subheadline.weight(.semibold))
                                    Spacer()
                                    Button("End Break Now", role: .destructive) {
                                        Task { await viewModel.submit(.endAllowanceBreakEarly) }
                                    }
                                    .buttonStyle(.bordered)
                                } else {
                                    Text("Remaining today: \(remainingSecs / 60)m")
                                        .font(.subheadline)
                                        .foregroundStyle(.secondary)
                                    Spacer()
                                    Button("Take 5m Break") {
                                        Task { await viewModel.submit(.startAllowanceBreak(minutes: 5)) }
                                    }
                                    .buttonStyle(.borderedProminent)
                                    .disabled(remainingSecs < 60 || viewModel.configuration.appBlocker.isLocked(at: viewModel.now))
                                }
                            }
                        }
                    }
                    .padding(.vertical, 4)
                }
            }
            .padding()
        }
        .onAppear {
            syncScheduleState()
            if discoveredApps.isEmpty {
                loadInstalledApps()
            }
        }
        .onChange(of: viewModel.configuration.appBlocker.dailySchedule) { _, _ in
            syncScheduleState()
        }
    }

    private func syncScheduleState() {
        let sched = viewModel.configuration.appBlocker.dailySchedule
        scheduleEnabled = sched.enabled
        startHour = sched.startHour
        startMinute = sched.startMinute
        endHour = sched.endHour
        endMinute = sched.endMinute
        scheduleWeekdays = sched.activeWeekdays
        scheduleFocusApps = sched.enforcesFocusAppsAndWeb
        scheduleInternetBlackout = sched.enforcesInternetBlackout
        scheduleScreenLock = sched.enforcesScreenLock

        let allowance = viewModel.configuration.appBlocker.dailyAllowance
        allowanceEnabled = allowance.enabled
        allowanceBudgetMinutes = Double(allowance.dailyBudgetMinutes)
    }

    private var isFocusEnforcementCurrentlyActive: Bool {
        let ab = viewModel.configuration.appBlocker
        return ab.focusModeEnabled
            || ab.isLocked(at: viewModel.now)
            || (ab.dailySchedule.isActive(at: viewModel.now) && ab.dailySchedule.enforcesFocusAppsAndWeb)
    }

    private func addCustomApp() {
        let app = newAppIdentifier.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !app.isEmpty else { return }
        newAppIdentifier = ""
        Task { await viewModel.submit(.addBlockedApps([app])) }
    }

    private func loadInstalledApps() {
        Task.detached(priority: .utility) {
            let apps = CoreGuardViewModel.scanInstalledApplications()
            await MainActor.run {
                discoveredApps = apps
            }
        }
    }
}
