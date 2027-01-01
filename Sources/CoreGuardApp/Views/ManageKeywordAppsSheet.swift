import AppKit
import CorePolicy
import SwiftUI
import UniformTypeIdentifiers

/// Unified sheet replacing "Quick-Add Safe Apps" and rigid inline Apple exemption blocks.
/// Supports drag-and-drop for `.app` bundles and standalone Mach-O binaries, Mode 1 scanned-app visibility,
/// Mode 2 per-app Verified Offline Apple App checkboxes, and embedded web-engine warnings.
struct ManageKeywordAppsSheet: View {
    @Bindable var viewModel: CoreGuardViewModel
    @Environment(\.dismiss) private var dismiss

    @State private var searchText: String = ""
    @State private var appleSearchText: String = ""
    @State private var installedApps: [InstalledApplicationInfo] = []
    @State private var isDropTargeted: Bool = false
    @State private var dropError: String?
    @State private var pendingWebEngineExempt: (label: String, bundleID: String)?
    @State private var addTargetMode: AddActionMode = .exempt

    enum AddActionMode: String, CaseIterable, Identifiable {
        case scan = "Scan"
        case exempt = "Exempt"
        var id: String { rawValue }
    }

    var body: some View {
        let wf = viewModel.configuration.webFilter
        let isMode1 = wf.keywordScope == .browsersAndWebApps

        VStack(alignment: .leading, spacing: 14) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text(isMode1 ? "Manage Scanned & Exempt Apps" : "Manage Exempt Apps")
                        .font(.title3.weight(.semibold))
                    Text(isMode1
                         ? "Browsers, embedded web-engine / WKWebView apps, and social/chat apps are scanned automatically."
                         : "All foreground app windows are scanned except the verified exemptions below.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button("Done") { dismiss() }
                    .keyboardShortcut(.cancelAction)
            }

            // Drag & drop zone for .app bundles & standalone binaries
            HStack(spacing: 12) {
                Image(systemName: isDropTargeted ? "plus.app.fill" : "arrow.down.doc")
                    .font(.title3)
                    .foregroundStyle(isDropTargeted ? Color.accentColor : .secondary)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Drag & drop an `.app` bundle or executable binary here")
                        .font(.caption.weight(.medium))
                    Text(addTargetMode == .scan
                         ? "Adds it to extra scanned apps immediately."
                         : "Exempts it (pinned by bundle ID or canonical path + signature; browsers blocked).")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                if isMode1 {
                    Picker("Action", selection: $addTargetMode) {
                        ForEach(AddActionMode.allCases) { m in
                            Text(m.rawValue).tag(m)
                        }
                    }
                    .pickerStyle(.segmented)
                    .frame(width: 140)
                }
                Button("Browse…") {
                    browseAppOrBinary()
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }
            .padding(10)
            .background(
                (isDropTargeted ? Color.accentColor.opacity(0.08) : Color.secondary.opacity(0.05)),
                in: RoundedRectangle(cornerRadius: 10)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 10)
                    .strokeBorder(
                        isDropTargeted ? Color.accentColor : Color.secondary.opacity(0.22),
                        style: StrokeStyle(lineWidth: isDropTargeted ? 2 : 1, dash: [5, 3])
                    )
            )
            .onDrop(of: [.fileURL], isTargeted: $isDropTargeted) { providers in
                handleDrop(providers: providers)
            }

            if let dropError {
                Label(dropError, systemImage: "exclamationmark.triangle.fill")
                    .font(.caption)
                    .foregroundStyle(.red)
            }

            TextField("Search installed apps or bundle IDs…", text: $searchText)
                .textFieldStyle(.roundedBorder)

            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    if isMode1 {
                        mode1ScannedAppsSection(wf: wf)
                    }

                    customExemptionsSection(wf: wf)

                    if !isMode1 {
                        appleVerifiedAppsSection(wf: wf)
                    } else {
                        DisclosureGroup("Verified Offline Apple Apps (\(WebFilterPolicy.autoTrustedSafeAppleAppCatalog.count - wf.excludedAutoTrustedAppleBundleIDs.count)/\(WebFilterPolicy.autoTrustedSafeAppleAppCatalog.count) exempt)") {
                            appleVerifiedAppsSection(wf: wf)
                                .padding(.top, 8)
                        }
                        .font(.caption.weight(.semibold))
                    }
                }
                .padding(.vertical, 2)
            }
        }
        .padding(18)
        .frame(width: 640, height: 580)
        .onAppear {
            if !isMode1 { addTargetMode = .exempt }
        }
        .task {
            installedApps = await Task.detached(priority: .userInitiated) {
                CoreGuardViewModel.scanInstalledApplications()
            }.value
        }
        .confirmationDialog(
            "Exempt Embedded Web-Engine App?",
            isPresented: Binding(
                get: { pendingWebEngineExempt != nil },
                set: { if !$0 { pendingWebEngineExempt = nil } }
            ),
            titleVisibility: .visible
        ) {
            if let pending = pendingWebEngineExempt {
                Button("Exempt '\(pending.label)' Anyway") {
                    pendingWebEngineExempt = nil
                    Task { await viewModel.submit(.addTrustedScannerApps([pending.bundleID])) }
                }
            }
            Button("Cancel", role: .cancel) { pendingWebEngineExempt = nil }
        } message: {
            Text("This app embeds a web engine (Electron, CEF, NW.js, QtWebEngine, or WKWebView) and can display arbitrary websites. Exempting it skips keyword scanning inside it and requires your cooldown delay.")
        }
    }

    @ViewBuilder
    private func mode1ScannedAppsSection(wf: WebFilterPolicy) -> some View {
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let autoScanned = installedApps.filter { app in
            let matchesAuto = app.isBrowserLike || app.hasEmbeddedWebEngine || app.usesWebKit || app.isSocialOrChatApp || app.isDevIDEWithEmbeddedBrowser
            guard matchesAuto else { return false }
            if q.isEmpty { return true }
            return app.name.lowercased().contains(q) || app.bundleIdentifier.lowercased().contains(q)
        }
        let extraIDs = wf.extraScannedAppIdentifiers.sorted().filter {
            q.isEmpty || $0.lowercased().contains(q)
        }

        VStack(alignment: .leading, spacing: 6) {
            Text("Currently Scanned in Browsers & In-App Web Apps (\(autoScanned.count + extraIDs.count))")
                .font(.caption.weight(.semibold))
                .foregroundStyle(.secondary)

            if !extraIDs.isEmpty {
                ForEach(extraIDs, id: \.self) { id in
                    HStack(spacing: 8) {
                        Image(systemName: "plus.circle.fill")
                            .foregroundStyle(.blue)
                            .font(.caption)
                        Text(id)
                            .font(.caption.weight(.medium))
                        Text("User Added")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                            .padding(.horizontal, 6).padding(.vertical, 1)
                            .background(Color.secondary.opacity(0.12), in: Capsule())
                        Spacer()
                        Button("Remove") {
                            Task { await viewModel.submit(.removeExtraScannedApps([id])) }
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.mini)
                    }
                    .padding(.horizontal, 10).padding(.vertical, 6)
                    .background(Color.secondary.opacity(0.04), in: RoundedRectangle(cornerRadius: 8))
                }
            }

            if autoScanned.isEmpty {
                Text("No matching auto-scanned apps found.")
                    .font(.caption)
                    .foregroundStyle(.tertiary)
                    .padding(.vertical, 4)
            } else {
                VStack(spacing: 0) {
                    ForEach(autoScanned.prefix(40)) { app in
                        let badgeText: String = {
                            if app.isBrowserLike { return "Browser" }
                            if app.isDevIDEWithEmbeddedBrowser { return "Embedded Browser Views" }
                            if app.hasEmbeddedWebEngine { return "Web Engine" }
                            if app.usesWebKit { return "WKWebView" }
                            return "Social / Chat"
                        }()
                        let isExempt = wf.trustedScannerAppBundleIdentifiers.contains(app.bundleIdentifier.lowercased())
                        HStack(spacing: 10) {
                            Image(nsImage: NSWorkspace.shared.icon(forFile: app.bundlePath))
                                .resizable()
                                .frame(width: 20, height: 20)
                            VStack(alignment: .leading, spacing: 1) {
                                Text(app.name)
                                    .font(.caption.weight(.medium))
                                Text(app.bundleIdentifier)
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                            }
                            Spacer()
                            Text(badgeText)
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                                .padding(.horizontal, 6).padding(.vertical, 2)
                                .background(Color.secondary.opacity(0.12), in: Capsule())
                            if isExempt {
                                Text("Exempt")
                                    .font(.caption2.weight(.semibold))
                                    .foregroundStyle(.orange)
                            } else if !app.isBrowserLike {
                                Button("Exempt") {
                                    requestExempt(bundleID: app.bundleIdentifier, label: app.name, bundleURL: URL(fileURLWithPath: app.bundlePath))
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.mini)
                            }
                        }
                        .padding(.horizontal, 10).padding(.vertical, 6)
                        if app.id != autoScanned.prefix(40).last?.id {
                            Divider()
                        }
                    }
                }
                .background(Color.secondary.opacity(0.04), in: RoundedRectangle(cornerRadius: 8))
            }
        }
    }

    @ViewBuilder
    private func customExemptionsSection(wf: WebFilterPolicy) -> some View {
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let exemptBundles = wf.trustedScannerAppBundleIdentifiers.sorted().filter {
            q.isEmpty || $0.lowercased().contains(q)
        }
        let exemptBinaries = wf.trustedScannerBinaryRules.sorted { $0.displayName < $1.displayName }.filter {
            q.isEmpty || $0.displayName.lowercased().contains(q) || $0.canonicalPath.lowercased().contains(q)
        }
        let searchCandidates: [InstalledApplicationInfo] = q.isEmpty ? [] : installedApps.filter { app in
            !app.isBrowserLike
                && !wf.trustedScannerAppBundleIdentifiers.contains(app.bundleIdentifier.lowercased())
                && (app.name.lowercased().contains(q) || app.bundleIdentifier.lowercased().contains(q))
        }.prefix(8).map { $0 }

        VStack(alignment: .leading, spacing: 6) {
            Text("Custom Exempt Apps & Verified Binaries (\(exemptBundles.count + exemptBinaries.count))")
                .font(.caption.weight(.semibold))
                .foregroundStyle(.secondary)

            if !searchCandidates.isEmpty {
                VStack(spacing: 0) {
                    ForEach(searchCandidates) { app in
                        HStack(spacing: 10) {
                            Image(nsImage: NSWorkspace.shared.icon(forFile: app.bundlePath))
                                .resizable().frame(width: 18, height: 18)
                            VStack(alignment: .leading, spacing: 1) {
                                Text(app.name).font(.caption.weight(.medium))
                                Text(app.bundleIdentifier).font(.caption2).foregroundStyle(.secondary)
                            }
                            Spacer()
                            if wf.keywordScope == .browsersAndWebApps {
                                Button("Scan") {
                                    Task { await viewModel.submit(.addExtraScannedApps([app.bundleIdentifier])) }
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.mini)
                            }
                            Button("Exempt") {
                                requestExempt(bundleID: app.bundleIdentifier, label: app.name, bundleURL: URL(fileURLWithPath: app.bundlePath))
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.mini)
                        }
                        .padding(.horizontal, 10).padding(.vertical, 6)
                        if app.id != searchCandidates.last?.id { Divider() }
                    }
                }
                .background(Color.accentColor.opacity(0.05), in: RoundedRectangle(cornerRadius: 8))
            }

            if exemptBundles.isEmpty && exemptBinaries.isEmpty {
                Text("No custom exempt apps or binaries.")
                    .font(.caption)
                    .foregroundStyle(.tertiary)
                    .padding(.vertical, 2)
            } else {
                VStack(spacing: 0) {
                    ForEach(exemptBundles, id: \.self) { bid in
                        HStack {
                            Image(systemName: "app.badge.checkmark").font(.caption).foregroundStyle(.green)
                            Text(bid).font(.caption)
                            Spacer()
                            Button("Remove") {
                                Task { await viewModel.submit(.removeTrustedScannerApps([bid])) }
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.mini)
                        }
                        .padding(.horizontal, 10).padding(.vertical, 6)
                        Divider()
                    }
                    ForEach(exemptBinaries) { rule in
                        HStack {
                            Image(systemName: "terminal").font(.caption).foregroundStyle(.green)
                            VStack(alignment: .leading, spacing: 1) {
                                Text(rule.displayName).font(.caption.weight(.medium))
                                Text(rule.canonicalPath).font(.caption2).foregroundStyle(.secondary).lineLimit(1)
                            }
                            Spacer()
                            Text(rule.signingIdentifier != nil ? "Signed" : "Path-pinned")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                            Button("Remove") {
                                Task { await viewModel.submit(.removeTrustedScannerBinaries([rule.canonicalPath])) }
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.mini)
                        }
                        .padding(.horizontal, 10).padding(.vertical, 6)
                        if rule.id != exemptBinaries.last?.id { Divider() }
                    }
                }
                .background(Color.secondary.opacity(0.04), in: RoundedRectangle(cornerRadius: 8))
            }
        }
    }

    @ViewBuilder
    private func appleVerifiedAppsSection(wf: WebFilterPolicy) -> some View {
        let q = appleSearchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let filteredCatalog = WebFilterPolicy.autoTrustedSafeAppleAppCatalog.filter {
            q.isEmpty || $0.displayName.lowercased().contains(q) || $0.bundleIdentifier.lowercased().contains(q)
        }
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Verified Offline Apple Apps")
                        .font(.caption.weight(.semibold))
                    Text("Checked apps are exempted only when Apple's code signature is verified. Uncheck any app to scan it immediately.")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Toggle(
                    isOn: Binding(
                        get: { wf.autoTrustSafeAppleApps },
                        set: { enabled in Task { await viewModel.submit(.setAutoTrustSafeAppleApps(enabled)) } }
                    )
                ) { EmptyView() }
                .toggleStyle(.switch)
                .tint(.green)
                .labelsHidden()
            }

            if wf.autoTrustSafeAppleApps {
                TextField("Filter Apple apps…", text: $appleSearchText)
                    .textFieldStyle(.roundedBorder)
                    .controlSize(.small)

                LazyVGrid(columns: [GridItem(.adaptive(minimum: 170), spacing: 6)], alignment: .leading, spacing: 6) {
                    ForEach(filteredCatalog) { entry in
                        let lower = entry.bundleIdentifier.lowercased()
                        let isExempt = !wf.excludedAutoTrustedAppleBundleIDs.contains { $0.lowercased() == lower }
                        Toggle(isOn: Binding(
                            get: { isExempt },
                            set: { keepExempt in
                                Task {
                                    await viewModel.submit(.setAutoTrustedAppleAppExcluded(bundleID: lower, excluded: !keepExempt))
                                }
                            }
                        )) {
                            Text(entry.displayName)
                                .font(.caption)
                                .lineLimit(1)
                        }
                        .toggleStyle(.checkbox)
                    }
                }
                .padding(8)
                .background(Color.secondary.opacity(0.04), in: RoundedRectangle(cornerRadius: 8))
            }
        }
    }

    private func browseAppOrBinary() {
        let panel = NSOpenPanel()
        panel.title = addTargetMode == .scan ? "Choose App or Binary to Scan" : "Choose App or Binary to Exempt"
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.treatsFilePackagesAsDirectories = false
        panel.allowsMultipleSelection = false
        if panel.runModal() == .OK, let url = panel.url {
            processSelectedURL(url)
        }
    }

    private func handleDrop(providers: [NSItemProvider]) -> Bool {
        guard let provider = providers.first(where: { $0.hasItemConformingToTypeIdentifier(UTType.fileURL.identifier) }) else {
            return false
        }
        provider.loadItem(forTypeIdentifier: UTType.fileURL.identifier, options: nil) { item, _ in
            let resolvedURL: URL?
            if let data = item as? Data {
                resolvedURL = URL(dataRepresentation: data, relativeTo: nil)
            } else if let url = item as? URL {
                resolvedURL = url
            } else {
                resolvedURL = nil
            }
            if let resolvedURL {
                DispatchQueue.main.async {
                    processSelectedURL(resolvedURL)
                }
            }
        }
        return true
    }

    private func processSelectedURL(_ url: URL) {
        dropError = nil
        let standardized = url.standardizedFileURL
        if standardized.pathExtension.lowercased() == "app" {
            guard let bundle = Bundle(url: standardized),
                  let bid = bundle.bundleIdentifier?.trimmingCharacters(in: .whitespacesAndNewlines),
                  !bid.isEmpty
            else {
                dropError = "Could not read a valid bundle identifier from '\(standardized.lastPathComponent)'."
                return
            }
            let displayName = (bundle.object(forInfoDictionaryKey: "CFBundleDisplayName") as? String)
                ?? (bundle.object(forInfoDictionaryKey: "CFBundleName") as? String)
                ?? standardized.deletingPathExtension().lastPathComponent
            if addTargetMode == .scan && viewModel.configuration.webFilter.keywordScope == .browsersAndWebApps {
                Task { await viewModel.submit(.addExtraScannedApps([bid.lowercased()])) }
                return
            }
            requestExempt(bundleID: bid, label: displayName, bundleURL: standardized)
            return
        }

        // Standalone executable binary: pin canonical path + signing identity/CDHash
        let sig = ContentKeywordScanner.inspectExecutableSignature(at: standardized)
        let name = standardized.lastPathComponent
        if addTargetMode == .scan && viewModel.configuration.webFilter.keywordScope == .browsersAndWebApps {
            Task { await viewModel.submit(.addExtraScannedApps([sig.canonicalPath])) }
            return
        }
        if WebFilterPolicy.isDisallowedScannerExemptionBundleIdentifier(name)
            || (sig.signingIdentifier.map { WebFilterPolicy.isDisallowedScannerExemptionBundleIdentifier($0) } ?? false)
        {
            dropError = "Browsers cannot be exempted from keyword scanning."
            return
        }
        let rule = WebFilterPolicy.TrustedScannerBinaryRule(
            canonicalPath: sig.canonicalPath,
            displayName: name,
            signingIdentifier: sig.signingIdentifier,
            cdHash: sig.cdHash
        )
        if rule.isUnsafeUnsignedTempPath {
            dropError = "Unsigned binaries inside /tmp cannot be exempted."
            return
        }
        Task { await viewModel.submit(.addTrustedScannerBinaries([rule])) }
    }

    private static func bundleDeclaresHTTPHandler(at bundleURL: URL) -> Bool {
        guard let urlTypes = Bundle(url: bundleURL)?.object(forInfoDictionaryKey: "CFBundleURLTypes") as? [[String: Any]] else {
            return false
        }
        for entry in urlTypes {
            if let schemes = entry["CFBundleURLSchemes"] as? [String],
               schemes.contains(where: { $0.lowercased() == "http" || $0.lowercased() == "https" })
            {
                return true
            }
        }
        return false
    }

    private func requestExempt(bundleID: String, label: String, bundleURL: URL) {
        let lower = bundleID.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if WebFilterPolicy.isDisallowedScannerExemptionBundleIdentifier(lower)
            || Self.bundleDeclaresHTTPHandler(at: bundleURL)
        {
            dropError = "Browsers cannot be exempted from keyword scanning."
            return
        }
        let hasWebEngine = ContentKeywordScanner.hasEmbeddedWebEngineFramework(bundleURL: bundleURL)
            || ContentKeywordScanner.hasLinkedWebKitFramework(bundleURL: bundleURL)
        if hasWebEngine {
            pendingWebEngineExempt = (label: label, bundleID: lower)
            return
        }
        Task { await viewModel.submit(.addTrustedScannerApps([lower])) }
    }
}
