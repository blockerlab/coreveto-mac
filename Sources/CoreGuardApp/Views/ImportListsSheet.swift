import AppKit
import CorePolicy
import SwiftUI
import UniformTypeIdentifiers

/// Unified modal for importing local blocklists/rules (`.txt` / `.json` / paste)
/// and subscribing to online HTTPS blocklists with safe cosmetic-filter parsing and live preview counts.
struct ImportListsSheet: View {
    @Bindable var viewModel: CoreGuardViewModel
    @Environment(\.dismiss) private var dismiss

    enum SourceMode: String, CaseIterable, Identifiable {
        case fileOrPaste = "Local File / Paste"
        case urlSubscription = "Online URL"
        var id: String { rawValue }
    }

    enum ImportRuleMode: String, CaseIterable, Identifiable {
        case autoDetect = "Auto-Detect"
        case cascadeBlock = "Cascade Block (Recommended)"
        case directOnly = "Direct-Only"
        case keywords = "Keywords"
        case allowUnblock = "Unblock / Allow"
        var id: String { rawValue }
    }

    struct ParsedImportPreview {
        var portablePayload: PortableWebRulesPayload?
        var cascadeDomains: [String] = []
        var directDomains: [String] = []
        var allowPatterns: [String] = []
        var keywords: [String] = []
        var cosmeticRules: [BrowserMediaRule] = []
        var skippedWildcardCosmeticCount: Int = 0
        var invalidCount: Int = 0
        var errorMessage: String?

        var cosmeticHostCount: Int {
            Set(cosmeticRules.map(\.hostPattern)).count
        }
        var cosmeticSelectorCount: Int {
            cosmeticRules.reduce(0) { $0 + $1.cssSelectors.count }
        }
        var totalActionableItems: Int {
            if portablePayload != nil { return 1 }
            return cascadeDomains.count + directDomains.count + allowPatterns.count + keywords.count + cosmeticSelectorCount
        }
        var summaryText: String {
            if let payload = portablePayload {
                let total = payload.blockedSites.count
                    + (payload.cascadeBlockedSites?.count ?? 0)
                    + payload.allowedSites.count
                    + payload.blockedKeywords.count
                return "CoreVeto JSON bundle · \(total) rules (domains, cascade, allowed & keywords)"
            }
            var parts: [String] = []
            if !cascadeDomains.isEmpty { parts.append("\(cascadeDomains.count) cascade domains") }
            if !directDomains.isEmpty { parts.append("\(directDomains.count) direct domains") }
            if !allowPatterns.isEmpty { parts.append("\(allowPatterns.count) unblock/allow rules") }
            if !keywords.isEmpty { parts.append("\(keywords.count) keywords") }
            if cosmeticSelectorCount > 0 { parts.append("\(cosmeticSelectorCount) cosmetic rules (\(cosmeticHostCount) hosts)") }
            if skippedWildcardCosmeticCount > 0 { parts.append("\(skippedWildcardCosmeticCount) wildcard skipped") }
            if invalidCount > 0 { parts.append("\(invalidCount) invalid skipped") }
            return parts.isEmpty ? "No valid entries detected yet." : parts.joined(separator: " · ")
        }
    }

    @State private var sourceMode: SourceMode = .fileOrPaste
    @State private var ruleMode: ImportRuleMode = .autoDetect
    @State private var rawInputText: String = ""
    @State private var loadedFileName: String?
    @State private var allowUnblockExemptsKeywords: Bool = false
    @State private var isDropTargeted: Bool = false
    @State private var isImporting: Bool = false
    @State private var statusMessage: String?

    @State private var subName: String = ""
    @State private var subURL: String = ""
    @State private var subKind: CustomBlocklistKind = .domains
    @State private var subError: String?

    private var preview: ParsedImportPreview {
        Self.parse(rawText: rawInputText, mode: ruleMode)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Import Lists & Rules")
                        .font(.title3.weight(.semibold))
                    Text("Import local `.txt` / `.json` files, paste rules (including `host##.selector`), or subscribe to an HTTPS list.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button("Done") { dismiss() }
                    .keyboardShortcut(.cancelAction)
            }

            Picker("Source", selection: $sourceMode) {
                ForEach(SourceMode.allCases) { mode in
                    Text(mode.rawValue).tag(mode)
                }
            }
            .pickerStyle(.segmented)
            .labelsHidden()

            if sourceMode == .fileOrPaste {
                fileOrPasteView
            } else {
                urlSubscriptionView
            }
        }
        .padding(18)
        .frame(width: 600, height: 520)
    }

    private var fileOrPasteView: some View {
        let p = preview
        return VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 10) {
                Text("Rule Type")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                Picker("Rule Type", selection: $ruleMode) {
                    ForEach(ImportRuleMode.allCases) { mode in
                        Text(mode.rawValue).tag(mode)
                    }
                }
                .labelsHidden()
                .frame(maxWidth: 250)

                Spacer()

                Button("Choose `.txt` / `.json`…") {
                    chooseFile()
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }

            if ruleMode == .allowUnblock {
                Toggle("Full Allow (skip keyword, Smart Shield & visual scanning)", isOn: $allowUnblockExemptsKeywords)
                    .font(.caption)
            }

            ZStack {
                TextEditor(text: $rawInputText)
                    .font(.system(.caption, design: .monospaced))
                    .padding(6)
                    .background(Color.secondary.opacity(0.05), in: RoundedRectangle(cornerRadius: 8))
                    .overlay(
                        RoundedRectangle(cornerRadius: 8)
                            .strokeBorder(
                                isDropTargeted ? Color.accentColor : Color.secondary.opacity(0.22),
                                style: StrokeStyle(lineWidth: isDropTargeted ? 2 : 1, dash: isDropTargeted ? [6, 3] : [])
                            )
                    )

                if rawInputText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                    VStack(spacing: 6) {
                        Image(systemName: "doc.badge.plus")
                            .font(.title2)
                            .foregroundStyle(.secondary)
                        Text("Drop a `.txt` or `.json` file here, or paste entries (one per line)")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Text("Supports domains, `0.0.0.0 host`, `||host^`, `host##.selector`, keywords & CoreVeto JSON")
                            .font(.caption2)
                            .foregroundStyle(.tertiary)
                    }
                    .allowsHitTesting(false)
                }
            }
            .onDrop(of: [.fileURL], isTargeted: $isDropTargeted) { providers in
                handleDrop(providers: providers)
            }

            if let loadedFileName {
                HStack(spacing: 6) {
                    Image(systemName: "doc.text")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                    Text("Loaded: \(loadedFileName)")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                    Spacer()
                    Button("Clear") {
                        self.loadedFileName = nil
                        rawInputText = ""
                        statusMessage = nil
                    }
                    .buttonStyle(.borderless)
                    .font(.caption2)
                }
            }

            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 6) {
                    Image(systemName: p.errorMessage != nil ? "exclamationmark.triangle.fill" : (p.totalActionableItems > 0 ? "checkmark.circle.fill" : "info.circle"))
                        .foregroundStyle(p.errorMessage != nil ? .red : (p.totalActionableItems > 0 ? .green : .secondary))
                        .font(.caption)
                    Text(p.errorMessage ?? p.summaryText)
                        .font(.caption)
                        .foregroundStyle(p.errorMessage != nil ? .red : .secondary)
                        .lineLimit(2)
                }
                if let statusMessage {
                    Text(statusMessage)
                        .font(.caption2)
                        .foregroundStyle(.green)
                }
            }
            .padding(8)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Color.secondary.opacity(0.05), in: RoundedRectangle(cornerRadius: 8))

            HStack {
                Text("Adding blocks is instant; adding Unblock/Allow entries respects cooldown if active.")
                    .font(.caption2)
                    .foregroundStyle(.tertiary)
                Spacer()
                Button(isImporting ? "Importing…" : "Import") {
                    Task { await performImport(preview: p) }
                }
                .buttonStyle(.borderedProminent)
                .disabled(isImporting || p.totalActionableItems == 0 || p.errorMessage != nil)
            }
        }
    }

    private var urlSubscriptionView: some View {
        let rl = viewModel.configuration.remoteLists
        return VStack(alignment: .leading, spacing: 12) {
            Text("Subscribe to any public HTTPS hosts, domain, or IP/CIDR blocklist. Once enabled, disabling or removing a subscription respects your Asymmetric Cooldown Delay.")
                .font(.caption)
                .foregroundStyle(.secondary)

            VStack(alignment: .leading, spacing: 8) {
                TextField("List name (e.g. Custom Blocklist)", text: $subName)
                    .textFieldStyle(.roundedBorder)
                TextField("Public HTTPS list URL (hosts, domains, or IP/CIDR)", text: $subURL)
                    .textFieldStyle(.roundedBorder)
                HStack {
                    Picker("Format", selection: $subKind) {
                        ForEach(CustomBlocklistKind.allCases, id: \.self) { kind in
                            Text(kind.displayName).tag(kind)
                        }
                    }
                    .frame(maxWidth: 220)
                    Spacer()
                    Button("Add Subscription") {
                        addSubscription()
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(
                        subName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                        || subURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                    )
                }
            }
            .padding(12)
            .background(Color.secondary.opacity(0.05), in: RoundedRectangle(cornerRadius: 10))

            if let subError {
                Label(subError, systemImage: "exclamationmark.triangle.fill")
                    .font(.caption)
                    .foregroundStyle(.red)
            }
            if let statusMessage {
                Label(statusMessage, systemImage: "checkmark.circle.fill")
                    .font(.caption)
                    .foregroundStyle(.green)
            }

            if !rl.customSubscriptions.isEmpty {
                Text("Active Subscriptions (\(rl.customSubscriptions.count))")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                ScrollView {
                    VStack(spacing: 0) {
                        ForEach(rl.customSubscriptions) { sub in
                            let count = viewModel.remoteListsStatus.entryCountsByCustomID[sub.id] ?? 0
                            HStack(spacing: 8) {
                                VStack(alignment: .leading, spacing: 1) {
                                    Text(sub.name)
                                        .font(.caption.weight(.medium))
                                    Text(URL(string: sub.url)?.host ?? sub.url)
                                        .font(.caption2)
                                        .foregroundStyle(.secondary)
                                }
                                Spacer()
                                if count > 0 {
                                    Text("\(count.formatted()) entries")
                                        .font(.caption2)
                                        .foregroundStyle(.green)
                                }
                                Text(sub.enabled ? "On" : "Off")
                                    .font(.caption2.weight(.semibold))
                                    .foregroundStyle(sub.enabled ? .green : .secondary)
                            }
                            .padding(.horizontal, 10)
                            .padding(.vertical, 7)
                            if sub.id != rl.customSubscriptions.last?.id {
                                Divider()
                            }
                        }
                    }
                    .background(Color.secondary.opacity(0.04), in: RoundedRectangle(cornerRadius: 8))
                }
                Text("Manage, disable, or remove subscriptions inside Browse & Block Services → CoreVeto Lists.")
                    .font(.caption2)
                    .foregroundStyle(.tertiary)
            }

            Spacer()
        }
    }

    private func chooseFile() {
        let panel = NSOpenPanel()
        panel.title = "Import Blocklist or CoreVeto Rules"
        panel.allowedContentTypes = [.plainText, .json]
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        if panel.runModal() == .OK, let url = panel.url {
            loadFile(from: url)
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
                    loadFile(from: resolvedURL)
                }
            }
        }
        return true
    }

    private func loadFile(from url: URL) {
        let ext = url.pathExtension.lowercased()
        guard ext == "txt" || ext == "json" || ext == "list" || ext == "rules" || ext.isEmpty else {
            statusMessage = nil
            rawInputText = ""
            loadedFileName = "Unsupported file type (.\(ext)). Use .txt or .json."
            return
        }
        guard let data = try? Data(contentsOf: url), data.count <= 8 * 1024 * 1024,
              let text = String(data: data, encoding: .utf8)
        else {
            loadedFileName = "Could not read UTF-8 file (max 8 MB)."
            return
        }
        loadedFileName = url.lastPathComponent
        rawInputText = text
        statusMessage = nil
    }

    private func addSubscription() {
        do {
            let validatedURL = try RemoteBlocklistsPolicy.validateCustomSubscriptionURL(subURL)
            let trimmedName = subName.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmedName.isEmpty else {
                subError = "Enter a short name for this subscription."
                return
            }
            subError = nil
            let sub = CustomBlocklistSubscription(
                name: String(trimmedName.prefix(80)),
                url: validatedURL,
                kind: subKind,
                enabled: true
            )
            subName = ""
            subURL = ""
            statusMessage = "Added subscription '\(sub.name)'."
            Task { await viewModel.submit(.addCustomBlocklistSubscription(sub)) }
        } catch {
            subError = error.localizedDescription
        }
    }

    private func performImport(preview: ParsedImportPreview) async {
        isImporting = true
        defer { isImporting = false }

        if let data = rawInputText.data(using: .utf8), preview.portablePayload != nil {
            await viewModel.importBackupData(data)
            statusMessage = "Imported CoreVeto JSON rules."
            return
        }

        if !preview.cascadeDomains.isEmpty {
            await viewModel.submit(.addCascadeBlockedSites(preview.cascadeDomains))
        }
        if !preview.directDomains.isEmpty {
            await viewModel.submit(.addBlockedDomains(preview.directDomains))
        }
        if !preview.keywords.isEmpty {
            await viewModel.submit(.addBlockedKeywords(preview.keywords))
        }
        if !preview.allowPatterns.isEmpty {
            if !allowUnblockExemptsKeywords {
                for pat in preview.allowPatterns {
                    await viewModel.submit(.setAllowedPatternKeywordScan(pattern: pat, scanKeywords: true))
                }
            }
            await viewModel.submit(.addAllowedWebPatterns(preview.allowPatterns))
            if allowUnblockExemptsKeywords {
                for pat in preview.allowPatterns {
                    await viewModel.submit(.setAllowedPatternKeywordScan(pattern: pat, scanKeywords: false))
                }
            }
        }
        for rule in preview.cosmeticRules {
            await viewModel.submit(.upsertBrowserMediaRule(rule))
        }
        statusMessage = "Imported: \(preview.summaryText)"
    }

    /// Parses raw `.txt` / `.json` / pasted lines safely (rejecting wildcard `##` or `*##` cosmetic filters).
    static func parse(rawText: String, mode: ImportRuleMode) -> ParsedImportPreview {
        var preview = ParsedImportPreview()
        let trimmed = rawText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return preview }

        if let data = trimmed.data(using: .utf8),
           (trimmed.hasPrefix("{") || trimmed.hasPrefix("["))
        {
            if PortableWebRulesPayload.isPortableWebRulesJSON(data) {
                do {
                    preview.portablePayload = try PortableWebRulesPayload.decode(data)
                    return preview
                } catch {
                    preview.errorMessage = "Invalid CoreVeto JSON: \(error.localizedDescription)"
                    return preview
                }
            } else {
                preview.errorMessage = "Unrecognized JSON format. Expected CoreVeto portable web rules (format: \"coreveto-web-rules\")."
                return preview
            }
        }

        var cosmeticLines: [String] = []
        var nonCosmeticLines: [String] = []
        for rawLine in trimmed.components(separatedBy: .newlines) {
            let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !line.isEmpty else { continue }
            if line.hasPrefix("# ") || line.hasPrefix("!") || line.hasPrefix("//") {
                continue
            }
            if line.hasPrefix("#"), !line.hasPrefix("##") {
                continue
            }
            if line.contains("#@#") || line.contains("#?#") {
                preview.invalidCount += 1
                continue
            }
            if line.contains("##") {
                let parts = line.components(separatedBy: "##")
                guard parts.count == 2 else {
                    preview.invalidCount += 1
                    continue
                }
                let hostPart = parts[0].trimmingCharacters(in: .whitespacesAndNewlines)
                let selectorPart = parts[1].trimmingCharacters(in: .whitespacesAndNewlines)
                if hostPart.isEmpty || hostPart == "*" || selectorPart.isEmpty {
                    preview.skippedWildcardCosmeticCount += 1
                    continue
                }
                cosmeticLines.append(line)
            } else {
                nonCosmeticLines.append(line)
            }
        }

        if !cosmeticLines.isEmpty {
            let parsedCosmetic = BrowserMediaRule.parseCosmeticFilters(cosmeticLines.joined(separator: "\n"))
            preview.cosmeticRules = parsedCosmetic.filter { rule in
                let h = rule.hostPattern.trimmingCharacters(in: .whitespacesAndNewlines)
                return !h.isEmpty && h != "*" && !rule.cssSelectors.isEmpty
            }
        }

        let cleanText = nonCosmeticLines.joined(separator: "\n")
        if !cleanText.isEmpty {
            switch mode {
            case .autoDetect:
                var domains: [String] = []
                var kws: [String] = []
                for line in nonCosmeticLines {
                    if let parsedDomain = parseSingleDomain(line) {
                        domains.append(parsedDomain)
                    } else if line.count >= 3 && !line.contains("://") && !line.contains("=") {
                        kws.append(line.lowercased())
                    } else {
                        preview.invalidCount += 1
                    }
                }
                preview.cascadeDomains = Array(NSOrderedSet(array: domains).compactMap { $0 as? String })
                preview.keywords = Array(NSOrderedSet(array: kws).compactMap { $0 as? String })

            case .cascadeBlock:
                let parsed = RemoteBlocklistParser.parseCustomDomainEntries(from: Data(cleanText.utf8), maxEntries: 5000)
                preview.cascadeDomains = Array(parsed).sorted()
                preview.invalidCount += max(0, nonCosmeticLines.count - parsed.count)

            case .directOnly:
                let parsed = RemoteBlocklistParser.parseCustomDomainEntries(from: Data(cleanText.utf8), maxEntries: 5000)
                preview.directDomains = Array(parsed).sorted()
                preview.invalidCount += max(0, nonCosmeticLines.count - parsed.count)

            case .keywords:
                var kws: [String] = []
                for line in nonCosmeticLines {
                    let kw = line.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                    if kw.count >= 3 { kws.append(kw) } else { preview.invalidCount += 1 }
                }
                preview.keywords = Array(NSOrderedSet(array: kws).compactMap { $0 as? String })

            case .allowUnblock:
                var allows: [String] = []
                for line in nonCosmeticLines {
                    let norm = KeywordMatcher.normalizeWebPattern(line)
                    if !norm.isEmpty && norm != "*" { allows.append(norm) } else { preview.invalidCount += 1 }
                }
                preview.allowPatterns = Array(NSOrderedSet(array: allows).compactMap { $0 as? String })
            }
        }

        return preview
    }

    private static func parseSingleDomain(_ line: String) -> String? {
        let parsed = RemoteBlocklistParser.parseCustomDomainEntries(from: Data(line.utf8), maxEntries: 1)
        if let first = parsed.first { return first }
        let norm = KeywordMatcher.normalizeWebPattern(line)
        if !norm.isEmpty && norm.contains(".") && !norm.contains(" ") && !norm.hasPrefix("*") {
            return norm
        }
        return nil
    }
}
