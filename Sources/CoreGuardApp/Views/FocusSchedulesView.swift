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
    @State private var scheduleFrozenOverlay: Bool = false
    @State private var allowanceEnabled: Bool = false
    @State private var allowanceBudgetMinutes: Double = 15
    @State private var newAllowanceTarget: String = ""
    @State private var showBlockSetEditor: Bool = false
    @State private var editingBlockSet: IndependentBlockSet? = nil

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

                blockSetsSection
                frozenScreenSection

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
                        PolicyToggleRow(
                            title: "Show Multi-Monitor Frozen Screen Overlay during Schedule",
                            isOn: $scheduleFrozenOverlay,
                            help: PolicyHelpContent(
                                title: "Frozen Screen Overlay",
                                summary: "Displays a full-screen lock across every connected monitor during this schedule, with Sleep/Restart buttons and Emergency Passcode unlock (gated by the 90s boot-health safety window).",
                                howToUse: "Use for Bedtime or Deep Work locks. Overrides display sleep so you can see the countdown and power buttons.",
                                cooldownNote: "Disabling an active Frozen Screen schedule waits out Standard Delay."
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
                                    enforcesScreenLock: scheduleScreenLock,
                                    enforcesFrozenScreenOverlay: scheduleFrozenOverlay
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
                                var next = viewModel.configuration.appBlocker.dailyAllowance
                                next.eligibleAppIdentifiers.insert(trimmed)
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
                                    var next = viewModel.configuration.appBlocker.dailyAllowance
                                    next.eligibleAppIdentifiers.remove(item)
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
        .onChange(of: viewModel.configuration.appBlocker.dailyAllowance) { _, _ in
            syncScheduleState()
        }
        .sheet(isPresented: $showBlockSetEditor) {
            BlockSetEditorSheet(
                initial: editingBlockSet,
                onSave: { set in
                    Task { await viewModel.submit(.upsertBlockSet(set)) }
                }
            )
        }
    }

    @ViewBuilder
    private var blockSetsSection: some View {
        let sets = viewModel.configuration.appBlocker.blockSets
        GroupBox {
            VStack(alignment: .leading, spacing: 10) {
                HStack {
                    PolicySectionHeader(
                        "Independent Block Sets & Rolling Budgets (\(sets.count))",
                        systemImage: "square.stack.3d.up.fill",
                        help: PolicyHelpContent(
                            title: "Block Sets & Rolling Budgets",
                            summary: "Create separate groups of websites/apps with their own schedule, cooldown tier, and rolling allowance (e.g. '10 min per hour'). Usage only counts while active and frontmost using monotonic clocks.",
                            howToUse: "Click '+ New Block Set' to add Work, Social, or Late-Night shields. Loosening or removing a set respects its configured cooldown tier.",
                            cooldownNote: "Critical-tier sets require the Critical Shield cooldown floor to relax."
                        )
                    )
                    Spacer()
                    Button {
                        editingBlockSet = nil
                        showBlockSetEditor = true
                    } label: {
                        Label("New Block Set", systemImage: "plus")
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                }

                if sets.isEmpty {
                    Text("No independent Block Sets yet. Add one for rolling allowances like '10m / hour' on distracting sites or apps.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .padding(.vertical, 4)
                } else {
                    ForEach(sets) { set in
                        let status = viewModel.blockSetStatuses[set.id]
                        VStack(alignment: .leading, spacing: 6) {
                            HStack(spacing: 8) {
                                Toggle(isOn: Binding(
                                    get: { set.enabled },
                                    set: { value in
                                        var updated = set
                                        updated.enabled = value
                                        Task { await viewModel.submit(.upsertBlockSet(updated)) }
                                    }
                                )) {
                                    Text(set.name)
                                        .font(.subheadline.weight(.semibold))
                                }
                                .toggleStyle(.switch)
                                .controlSize(.small)

                                Text(set.cooldownTier == .critical ? "Critical" : "Standard")
                                    .font(.caption2.weight(.semibold))
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 2)
                                    .background((set.cooldownTier == .critical ? Color.red : Color.blue).opacity(0.14), in: Capsule())
                                    .foregroundStyle(set.cooldownTier == .critical ? .red : .blue)

                                Text(set.budget.displaySummary)
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)

                                Spacer()

                                Button("Edit") {
                                    editingBlockSet = set
                                    showBlockSetEditor = true
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.small)

                                Button(role: .destructive) {
                                    Task { await viewModel.submit(.removeBlockSet(id: set.id)) }
                                } label: {
                                    Image(systemName: "trash")
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                            }

                            HStack(spacing: 12) {
                                let schedLabel = (set.schedule?.enabled == true) ? set.schedule!.formattedRange : "24/7"
                                Text("Schedule: \(schedLabel)")
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                                Text("Targets: \(set.blockedDomains.count) domain(s), \(set.blockedApps.count) app(s), \(set.categoryPacks.count) pack(s)")
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }

                            if let status, let budgetSec = status.budgetSeconds, budgetSec > 0 {
                                let used = min(budgetSec, status.usedSecondsInWindow)
                                VStack(alignment: .leading, spacing: 2) {
                                    ProgressView(value: Double(used), total: Double(budgetSec))
                                        .tint(status.isBudgetExhausted ? .red : .accentColor)
                                    HStack {
                                        Text("\(status.usedSecondsInWindow / 60)m \(status.usedSecondsInWindow % 60)s / \(budgetSec / 60)m used")
                                            .font(.caption2.monospacedDigit())
                                            .foregroundStyle(status.isBudgetExhausted ? .red : .secondary)
                                        Spacer()
                                        if status.isBudgetExhausted, let nextIn = status.nextAllowanceAvailableInSeconds, nextIn > 0 {
                                            Text("Next slot in \(CoreGuardFormatters.formatCountdown(TimeInterval(nextIn)))")
                                                .font(.caption2.monospacedDigit())
                                                .foregroundStyle(.orange)
                                        }
                                    }
                                }
                            }
                        }
                        .padding(8)
                        .background(Color.secondary.opacity(0.06))
                        .clipShape(RoundedRectangle(cornerRadius: 8))
                    }
                }
            }
            .padding(.vertical, 4)
        }
    }

    @ViewBuilder
    private var frozenScreenSection: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 10) {
                PolicySectionHeader(
                    "Frozen Screen Lock (Bedtime / Deep Work)",
                    systemImage: "moon.stars.fill",
                    help: PolicyHelpContent(
                        title: "Multi-Monitor Frozen Screen Lock",
                        summary: "Covers every connected display with a calm lock screen showing your countdown, Sleep/Restart buttons, and optional Emergency Passcode unlock.",
                        howToUse: "Start a quick timed lock below, or enable the Frozen Screen toggle inside your Recurring Daily Schedule. Protected by a 90s boot-health grace window.",
                        cooldownNote: "Can only be ended early using your Emergency Override Passcode (if set)."
                    )
                )

                if viewModel.frozenScreen.isActive {
                    Label(viewModel.frozenScreen.reasonText ?? "Frozen Screen active", systemImage: "lock.fill")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.blue)
                } else if let grace = viewModel.frozenScreen.bootGraceRemainingSeconds, grace > 0 {
                    Label("Boot safety grace active (\(Int(ceil(grace)))s remaining before overlay engages).", systemImage: "shield.checkmark")
                        .font(.caption)
                        .foregroundStyle(.orange)
                } else {
                    Text("Start a calm full-screen lock across all monitors for Deep Work or bedtime.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }

                HStack(spacing: 8) {
                    ForEach([("+15m", 15 * 60.0), ("+30m", 30 * 60.0), ("+1h", 3600.0), ("+2h", 7200.0)], id: \.0) { label, secs in
                        Button("Freeze \(label)") {
                            let base = max(viewModel.now, viewModel.configuration.appBlocker.frozenScreenLockedUntil ?? viewModel.now)
                            Task { await viewModel.submit(.lockFrozenScreen(until: base.addingTimeInterval(secs))) }
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }
                }
            }
            .padding(.vertical, 4)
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
        scheduleFrozenOverlay = sched.enforcesFrozenScreenOverlay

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

private struct BlockSetEditorSheet: View {
    let initial: IndependentBlockSet?
    let onSave: (IndependentBlockSet) -> Void
    @Environment(\.dismiss) private var dismiss

    @State private var name: String = ""
    @State private var enabled: Bool = true
    @State private var domainsText: String = ""
    @State private var appsText: String = ""
    @State private var selectedPacks: Set<BlocklistCategoryPack> = []
    @State private var budgetMode: String = "rolling"
    @State private var allowedMinutes: Int = 10
    @State private var windowMinutes: Int = 60
    @State private var dailyMinutes: Int = 30
    @State private var cooldownTier: DelayTier = .standard
    @State private var hasSchedule: Bool = false
    @State private var startHour: Int = 9
    @State private var endHour: Int = 17

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(initial == nil ? "New Block Set" : "Edit Block Set")
                .font(.title3.bold())

            Form {
                TextField("Name (e.g. Workday Social)", text: $name)
                Toggle("Enabled", isOn: $enabled)
                Picker("Cooldown Tier", selection: $cooldownTier) {
                    Text("Standard Delay").tag(DelayTier.standard)
                    Text("Critical Shield Floor").tag(DelayTier.critical)
                }

                Picker("Budget Mode", selection: $budgetMode) {
                    Text("Rolling (X min per Y min)").tag("rolling")
                    Text("Daily (X min / day)").tag("daily")
                    Text("Always Block").tag("always")
                }
                if budgetMode == "rolling" {
                    Stepper("Allow \(allowedMinutes) min", value: $allowedMinutes, in: 1...max(1, windowMinutes - 1))
                    Stepper("Per every \(windowMinutes) min", value: $windowMinutes, in: max(2, allowedMinutes + 1)...1440, step: 15)
                } else if budgetMode == "daily" {
                    Stepper("Allow \(dailyMinutes) min / day", value: $dailyMinutes, in: 1...240, step: 5)
                }

                Toggle("Limit to Daily Schedule Window", isOn: $hasSchedule)
                if hasSchedule {
                    HStack {
                        Stepper("Start \(String(format: "%02d:00", startHour))", value: $startHour, in: 0...23)
                        Stepper("End \(String(format: "%02d:00", endHour))", value: $endHour, in: 0...23)
                    }
                }

                TextField("Domains (comma separated)", text: $domainsText)
                TextField("Apps / Bundle IDs (comma separated)", text: $appsText)
            }
            .formStyle(.grouped)

            HStack {
                Spacer()
                Button("Cancel") { dismiss() }
                Button("Save") {
                    let domains = Set(domainsText.split(whereSeparator: { $0 == "," || $0 == "\n" || $0 == " " }).map(String.init))
                    let apps = Set(appsText.split(whereSeparator: { $0 == "," || $0 == "\n" }).map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty })
                    let budget: BlockSetBudget = switch budgetMode {
                    case "rolling": .rolling(allowedMinutes: allowedMinutes, windowMinutes: windowMinutes)
                    case "daily": .daily(minutes: dailyMinutes)
                    default: .alwaysBlock
                    }
                    let sched: DailyScheduleWindow? = hasSchedule
                        ? DailyScheduleWindow(enabled: true, startHour: startHour, startMinute: 0, endHour: endHour, endMinute: 0, enforcesFocusAppsAndWeb: true)
                        : nil
                    let saved = IndependentBlockSet(
                        id: initial?.id ?? UUID(),
                        name: name.isEmpty ? "Block Set" : name,
                        enabled: enabled,
                        blockedDomains: domains,
                        blockedApps: apps,
                        categoryPacks: selectedPacks,
                        schedule: sched,
                        budget: budget,
                        cooldownTier: cooldownTier
                    )
                    onSave(saved)
                    dismiss()
                }
                .buttonStyle(.borderedProminent)
            }
        }
        .padding(18)
        .frame(width: 480, height: 470)
        .onAppear {
            guard let initial else { return }
            name = initial.name
            enabled = initial.enabled
            domainsText = initial.blockedDomains.sorted().joined(separator: ", ")
            appsText = initial.blockedApps.sorted().joined(separator: ", ")
            selectedPacks = initial.categoryPacks
            cooldownTier = initial.cooldownTier
            switch initial.budget {
            case .alwaysBlock:
                budgetMode = "always"
            case let .daily(minutes):
                budgetMode = "daily"
                dailyMinutes = minutes
            case let .rolling(allowed, window):
                budgetMode = "rolling"
                allowedMinutes = allowed
                windowMinutes = window
            }
            if let s = initial.schedule, s.enabled {
                hasSchedule = true
                startHour = s.startHour
                endHour = s.endHour
            }
        }
    }
}
