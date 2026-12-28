import Foundation

/// Store source inferred when parsing a browser extension entry or web store URL.
public enum ExtensionStoreKind: String, Equatable, Sendable {
    case chromeWebStore = "Chrome Web Store"
    case edgeAddons = "Microsoft Edge Add-ons"
    case firefoxAddons = "Firefox Add-ons"
    case builtInPreset = "Built-In Preset"
    case custom = "Custom"
}

/// Result of parsing a user-provided extension name, store URL, or extension identifier.
public struct ParsedBrowserExtension: Equatable, Sendable {
    public let normalizedRule: String
    public let extensionID: String?
    public let updateURL: String?
    public let store: ExtensionStoreKind
    public let friendlyName: String?

    public init(
        normalizedRule: String,
        extensionID: String?,
        updateURL: String?,
        store: ExtensionStoreKind,
        friendlyName: String?
    ) {
        self.normalizedRule = normalizedRule
        self.extensionID = extensionID
        self.updateURL = updateURL
        self.store = store
        self.friendlyName = friendlyName
    }
}

/// Parses Chrome Web Store URLs, Microsoft Edge Add-ons URLs, Firefox Gecko IDs,
/// `id;update_url` pairs, and built-in extension names into normalized policy rules.
public enum BrowserExtensionParser {
    public static let chromeUpdateURL = "https://clients2.google.com/service/update2/crx"
    public static let edgeUpdateURL = "https://edge.microsoft.com/extensionwebstorebase/v1/crx"
    public static let coreVetoChromeExtensionID = "iaklhmkmdacfefcfnndhpjegcanbjnag"
    public static let coreVetoEdgeExtensionID = "ojggippnioiklpoieenpbgkndnnmobel"
    public static let coreVetoFirefoxExtensionID = "coreveto@blockerlab.com"

    private static let builtInPresets: [String: String] = [
        "coreveto": "CoreVeto",
        "coreveto companion": "CoreVeto",
        "ublock origin": "uBlock Origin",
        "ublock origin lite": "uBlock Origin Lite",
        "plucky lite": "Plucky Lite",
        "plucky": "Plucky Lite",
        "adguard adblocker": "AdGuard AdBlocker",
        "adguard": "AdGuard AdBlocker",
        "blocksite": "BlockSite",
        "blocksi": "Blocksi AI Web Filter",
        "blocksi ai web filter": "Blocksi AI Web Filter",
    ]

    private static let builtInChromiumExtensionIDs: [String: Set<String>] = [
        "coreveto": [coreVetoChromeExtensionID, coreVetoEdgeExtensionID],
        "coreveto companion": [coreVetoChromeExtensionID, coreVetoEdgeExtensionID],
        "ublock origin": [
            "cjpalhdlnbpafiamejdnhcphjbkeiagm",
            "odfafepnkmbhccpbejgmiehpchacaeak",
        ],
        "ublock origin lite": [
            "ddkjiahejlhfcafbddmgiahcphecmpfh",
            "cimighlppcgcoapaliogpjjdehbnofhn",
        ],
        "plucky lite": [
            "mbiehjpcjnckjbpegnahbjgeddpmeigj",
            "chnpoommpdaincgmgkdgmgllfppffncf",
        ],
        "plucky": [
            "mbiehjpcjnckjbpegnahbjgeddpmeigj",
            "chnpoommpdaincgmgkdgmgllfppffncf",
        ],
        "adguard adblocker": [
            "bgnkhhnnamicmpeenaelnjfhikgbkllg",
            "pdffkfellgipmhklpdmokmckkkfcopbh",
        ],
        "adguard": [
            "bgnkhhnnamicmpeenaelnjfhikgbkllg",
            "pdffkfellgipmhklpdmokmckkkfcopbh",
        ],
        "blocksite": ["eiimnmioipafcokbfikbljfdeojpcgbh"],
        "blocksi": ["celjchjgliegnlalhjegfcaacphgdkij"],
        "blocksi ai web filter": ["celjchjgliegnlalhjegfcaacphgdkij"],
    ]

    /// Maps known Chromium 32-char extension IDs (from either Chrome Web Store or Edge Add-ons)
    /// back to their canonical multi-browser preset name.
    private static let chromiumIDToCanonicalPreset: [String: String] = [
        coreVetoChromeExtensionID: "CoreVeto",
        coreVetoEdgeExtensionID: "CoreVeto",
        "cjpalhdlnbpafiamejdnhcphjbkeiagm": "uBlock Origin",
        "odfafepnkmbhccpbejgmiehpchacaeak": "uBlock Origin",
        "ddkjiahejlhfcafbddmgiahcphecmpfh": "uBlock Origin Lite",
        "cimighlppcgcoapaliogpjjdehbnofhn": "uBlock Origin Lite",
        "mbiehjpcjnckjbpegnahbjgeddpmeigj": "Plucky Lite",
        "chnpoommpdaincgmgkdgmgllfppffncf": "Plucky Lite",
        "bgnkhhnnamicmpeenaelnjfhikgbkllg": "AdGuard AdBlocker",
        "pdffkfellgipmhklpdmokmckkkfcopbh": "AdGuard AdBlocker",
        "eiimnmioipafcokbfikbljfdeojpcgbh": "BlockSite",
        "celjchjgliegnlalhjegfcaacphgdkij": "Blocksi AI Web Filter",
    ]

    public static let builtInFirefoxExtensionIDs: [String: String] = [
        "coreveto": coreVetoFirefoxExtensionID,
        "coreveto companion": coreVetoFirefoxExtensionID,
        "ublock origin": "uBlock0@raymondhill.net",
        // uBlock Origin Lite was withdrawn from Mozilla AMO; Firefox runs full uBlock Origin.
        "ublock origin lite": "uBlock0@raymondhill.net",
        "adguard adblocker": "adguardadblocker@adguard.com",
        "adguard": "adguardadblocker@adguard.com",
    ]

    /// Returns the canonical multi-browser preset name if the given 32-char Chromium ID matches a built-in preset.
    public static func canonicalPresetName(forExtensionID id: String) -> String? {
        let lower = id.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return chromiumIDToCanonicalPreset[lower]
    }

    public static let firefoxLatestXPIDownloadBase = "https://addons.mozilla.org/firefox/downloads/latest"

    private static let firefoxAMOSlugToCanonicalPreset: [String: String] = [
        "ublock-origin": "uBlock Origin",
        "adguard-adblocker": "AdGuard AdBlocker",
        "coreveto": "CoreVeto",
        "coreveto-companion": "CoreVeto",
    ]

    public static func isValidFirefoxAMOSlug(_ candidate: String) -> Bool {
        let lower = candidate.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !lower.isEmpty, lower.count <= 128 else { return false }
        guard let first = lower.unicodeScalars.first,
              (first.value >= 97 && first.value <= 122) || (first.value >= 48 && first.value <= 57)
        else { return false }
        return lower.unicodeScalars.allSatisfy { s in
            (s.value >= 97 && s.value <= 122)
                || (s.value >= 48 && s.value <= 57)
                || s == "-" || s == "_" || s == "."
        }
    }

    public static func firefoxAMOInstallURL(forSlug slug: String) -> String {
        "\(firefoxLatestXPIDownloadBase)/\(slug.lowercased())/latest.xpi"
    }

    /// Extracts `<slug>` if `rawRule` is a `firefox-amo:<slug>` token.
    public static func firefoxAMOSlug(from rawRule: String) -> String? {
        let trimmed = rawRule.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.lowercased().hasPrefix("firefox-amo:") else { return nil }
        let slug = String(trimmed.dropFirst("firefox-amo:".count)).trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return isValidFirefoxAMOSlug(slug) ? slug : nil
    }

    /// Returns a clean, human-readable label for a stored forced extension rule.
    public static func displayLabel(for rawRule: String) -> String {
        let trimmed = rawRule.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return rawRule }
        if let preset = builtInPresets[trimmed.lowercased()] {
            return preset
        }
        if let slug = firefoxAMOSlug(from: trimmed) {
            return slug.replacingOccurrences(of: "-", with: " ").capitalized + " (Firefox)"
        }
        guard let parsed = parse(trimmed) else { return trimmed }
        if parsed.store == .builtInPreset, let name = parsed.friendlyName {
            return name
        }
        if let id = parsed.extensionID {
            let short = id.count > 14 ? "\(id.prefix(8))…\(id.suffix(4))" : id
            switch parsed.store {
            case .builtInPreset:
                return parsed.friendlyName ?? short
            case .chromeWebStore:
                return parsed.friendlyName.map { "\($0) (Chrome Store)" } ?? "Chrome Store · \(short)"
            case .edgeAddons:
                return parsed.friendlyName.map { "\($0) (Edge Add-on)" } ?? "Edge Add-on · \(short)"
            case .firefoxAddons:
                if let name = parsed.friendlyName {
                    return "\(name) (Firefox)"
                }
                return trimmed
            case .custom:
                return isValidChromiumExtensionID(id) ? "Chromium ID · \(short)" : trimmed
            }
        }
        return trimmed
    }

    public static func knownFirefoxExtensionID(for raw: String) -> String? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        if let mapped = builtInFirefoxExtensionIDs[trimmed.lowercased()] {
            return mapped
        }
        if trimmed.contains("@"), !trimmed.contains("://"), !trimmed.contains(" ") {
            return trimmed
        }
        return nil
    }

    /// Returns all known 32-character Chromium/Edge extension IDs associated with a preset or rule string.
    public static func knownExtensionIDs(for raw: String) -> Set<String> {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return [] }
        if let presetIDs = builtInChromiumExtensionIDs[trimmed.lowercased()] {
            return presetIDs
        }
        if let parsed = parse(trimmed),
           let id = parsed.extensionID,
           isValidChromiumExtensionID(id)
        {
            return [id]
        }
        return []
    }

    public static func isValidChromiumExtensionID(_ candidate: String) -> Bool {
        guard candidate.count == 32 else { return false }
        return candidate.unicodeScalars.allSatisfy { scalar in
            scalar.value >= 97 && scalar.value <= 112 // lowercase ASCII 'a'...'p'
        }
    }

    public static func parse(_ rawInput: String) -> ParsedBrowserExtension? {
        let trimmed = rawInput.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }

        if let canonicalPreset = builtInPresets[trimmed.lowercased()] {
            return ParsedBrowserExtension(
                normalizedRule: canonicalPreset,
                extensionID: nil,
                updateURL: nil,
                store: .builtInPreset,
                friendlyName: canonicalPreset
            )
        }

        if let slug = firefoxAMOSlug(from: trimmed) {
            if let canonical = firefoxAMOSlugToCanonicalPreset[slug] {
                return ParsedBrowserExtension(
                    normalizedRule: canonical,
                    extensionID: builtInFirefoxExtensionIDs[canonical.lowercased()],
                    updateURL: nil,
                    store: .builtInPreset,
                    friendlyName: canonical
                )
            }
            return ParsedBrowserExtension(
                normalizedRule: "firefox-amo:\(slug)",
                extensionID: slug,
                updateURL: firefoxAMOInstallURL(forSlug: slug),
                store: .firefoxAddons,
                friendlyName: slug.replacingOccurrences(of: "-", with: " ").capitalized
            )
        }

        if let semicolonIdx = trimmed.firstIndex(of: ";") {
            let left = trimmed[..<semicolonIdx].trimmingCharacters(in: .whitespacesAndNewlines)
            let leftLower = left.lowercased()
            let right = trimmed[trimmed.index(after: semicolonIdx)...].trimmingCharacters(in: .whitespacesAndNewlines)
            if isValidChromiumExtensionID(leftLower), !right.isEmpty {
                if let canonical = canonicalPresetName(forExtensionID: leftLower) {
                    return ParsedBrowserExtension(
                        normalizedRule: canonical,
                        extensionID: leftLower,
                        updateURL: nil,
                        store: .builtInPreset,
                        friendlyName: canonical
                    )
                }
                let lowerURL = right.lowercased()
                let store: ExtensionStoreKind
                if lowerURL.contains("edge.microsoft.com") {
                    store = .edgeAddons
                } else if lowerURL.contains("clients2.google.com") {
                    store = .chromeWebStore
                } else {
                    store = .custom
                }
                return ParsedBrowserExtension(
                    normalizedRule: "\(leftLower);\(right)",
                    extensionID: leftLower,
                    updateURL: right,
                    store: store,
                    friendlyName: nil
                )
            }
            // Support `<gecko-id>;<https-xpi-url>` for strict Firefox force_installed entries.
            if left.contains("@"), !left.contains("://"), !left.contains(" "),
               right.lowercased().hasPrefix("https://")
            {
                return ParsedBrowserExtension(
                    normalizedRule: "\(left);\(right)",
                    extensionID: left,
                    updateURL: right,
                    store: .firefoxAddons,
                    friendlyName: nil
                )
            }
        }

        if let url = URL(string: trimmed), let host = url.host?.lowercased() {
            let segments = url.pathComponents.filter { $0 != "/" && !$0.isEmpty }
            if host == "chromewebstore.google.com" || host == "chrome.google.com" {
                if let match = extractStoreMatch(from: segments, ignoredSlugs: ["detail", "webstore", "category", "extensions"]) {
                    if let canonical = canonicalPresetName(forExtensionID: match.id) {
                        return ParsedBrowserExtension(
                            normalizedRule: canonical,
                            extensionID: match.id,
                            updateURL: nil,
                            store: .builtInPreset,
                            friendlyName: canonical
                        )
                    }
                    return ParsedBrowserExtension(
                        normalizedRule: "\(match.id);\(chromeUpdateURL)",
                        extensionID: match.id,
                        updateURL: chromeUpdateURL,
                        store: .chromeWebStore,
                        friendlyName: match.friendlyName
                    )
                }
            } else if host == "microsoftedge.microsoft.com" {
                if let match = extractStoreMatch(from: segments, ignoredSlugs: ["detail", "addons", "category"]) {
                    if let canonical = canonicalPresetName(forExtensionID: match.id) {
                        return ParsedBrowserExtension(
                            normalizedRule: canonical,
                            extensionID: match.id,
                            updateURL: nil,
                            store: .builtInPreset,
                            friendlyName: canonical
                        )
                    }
                    return ParsedBrowserExtension(
                        normalizedRule: "\(match.id);\(edgeUpdateURL)",
                        extensionID: match.id,
                        updateURL: edgeUpdateURL,
                        store: .edgeAddons,
                        friendlyName: match.friendlyName
                    )
                }
            } else if host == "addons.mozilla.org" {
                // Extract `<slug>` from `/.../firefox/addon/<slug>/...`
                if let addonIdx = segments.firstIndex(where: { $0.lowercased() == "addon" }),
                   addonIdx + 1 < segments.count
                {
                    let slug = segments[addonIdx + 1].lowercased()
                    if isValidFirefoxAMOSlug(slug) {
                        if let canonical = firefoxAMOSlugToCanonicalPreset[slug] {
                            return ParsedBrowserExtension(
                                normalizedRule: canonical,
                                extensionID: builtInFirefoxExtensionIDs[canonical.lowercased()],
                                updateURL: nil,
                                store: .builtInPreset,
                                friendlyName: canonical
                            )
                        }
                        return ParsedBrowserExtension(
                            normalizedRule: "firefox-amo:\(slug)",
                            extensionID: slug,
                            updateURL: firefoxAMOInstallURL(forSlug: slug),
                            store: .firefoxAddons,
                            friendlyName: slug.replacingOccurrences(of: "-", with: " ").capitalized
                        )
                    }
                }
            }
        }

        let lower = trimmed.lowercased()
        if isValidChromiumExtensionID(lower) {
            if let canonical = canonicalPresetName(forExtensionID: lower) {
                return ParsedBrowserExtension(
                    normalizedRule: canonical,
                    extensionID: lower,
                    updateURL: nil,
                    store: .builtInPreset,
                    friendlyName: canonical
                )
            }
            return ParsedBrowserExtension(
                normalizedRule: lower,
                extensionID: lower,
                updateURL: nil,
                store: .custom,
                friendlyName: nil
            )
        }

        if trimmed.contains("@"),
           !trimmed.contains("://"),
           trimmed.rangeOfCharacter(from: .whitespacesAndNewlines) == nil
        {
            return ParsedBrowserExtension(
                normalizedRule: trimmed,
                extensionID: trimmed,
                updateURL: nil,
                store: .firefoxAddons,
                friendlyName: nil
            )
        }

        return ParsedBrowserExtension(
            normalizedRule: trimmed,
            extensionID: nil,
            updateURL: nil,
            store: .custom,
            friendlyName: nil
        )
    }

    private static func extractStoreMatch(
        from segments: [String],
        ignoredSlugs: Set<String>
    ) -> (id: String, friendlyName: String?)? {
        guard let idx = segments.lastIndex(where: { isValidChromiumExtensionID($0.lowercased()) }) else {
            return nil
        }
        let id = segments[idx].lowercased()
        var friendlyName: String? = nil
        if idx > 0 {
            let rawSlug = segments[idx - 1]
            let decoded = rawSlug.removingPercentEncoding ?? rawSlug
            if !decoded.isEmpty, !ignoredSlugs.contains(decoded.lowercased()) {
                let words = decoded
                    .replacingOccurrences(of: "-", with: " ")
                    .trimmingCharacters(in: .whitespacesAndNewlines)
                if !words.isEmpty {
                    friendlyName = words.capitalized
                }
            }
        }
        return (id: id, friendlyName: friendlyName)
    }
}
