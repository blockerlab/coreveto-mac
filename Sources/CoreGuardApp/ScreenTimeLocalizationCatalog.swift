import CorePolicy
import Foundation

/// Loads macOS Screen Time localization labels from the running OS at runtime so
/// rule matching adapts automatically across macOS 12–26+ releases and system languages.
public struct ScreenTimeLocalizationCatalog: Sendable {
    public static let shared = ScreenTimeLocalizationCatalog()

    private let targetTerms: [String: [String]]
    private let valueTerms: [String: [String]]

    private static let tablePaths: [String] = [
        "/System/Library/ExtensionKit/Extensions/ScreenTimePreferencesExtension.appex/Contents/Resources/Localizable.loctable",
        "/System/Library/ExtensionKit/Extensions/ScreenTimePreferencesExtension.appex/Contents/Resources/Usage.loctable",
        "/System/Library/ExtensionKit/Extensions/ScreenTimePreferencesExtension.appex/Contents/Resources/AppLimits.loctable",
        "/System/Library/PrivateFrameworks/ScreenTimeSettingsUI.framework/Versions/A/Resources/Restrictions.loctable",
        "/System/Library/PrivateFrameworks/ScreenTimeSettingsUI.framework/Versions/A/Resources/Localizable.loctable",
        "/System/Library/PrivateFrameworks/ScreenTimeUI.framework/Versions/A/Resources/Localizable.loctable",
    ]

    private static let legacyStringsDirectories: [String] = [
        "/System/Library/PreferencePanes/ScreenTime.prefPane/Contents/Resources",
        "/System/Library/ExtensionKit/Extensions/ScreenTimePreferencesExtension.appex/Contents/Resources",
        "/System/Library/PrivateFrameworks/ScreenTimeSettingsUI.framework/Versions/A/Resources",
    ]

    private static let targetKeyMapping: [String: [String]] = [
        "app & website activity": [
            "DisableAppAndWebsiteActivityTitle",
            "AXOptionsButtonTurnOffTitle",
            "AXOptionsButtonTurnOnTitle",
            "AXOptionsStatusOffTitle",
            "AXOptionsStatusOnTitle",
        ],
        "content & privacy": [
            "Content & Privacy",
            "ContentPrivacyTitle",
            "AXContentAndPrivacyButtonTurnOffTitle",
            "AXContentAndPrivacyButtonTurnOnTitle",
            "AXContentAndPrivacyStatusOffTitle",
            "AXContentAndPrivacyStatusOnTitle",
        ],
        "web content": [
            "WebContentSpecifierName",
        ],
        "store, web, siri & game center content": [
            "AADC_ContentRestrictionsTitle",
            "ContentRestrictionsTitle",
            "ContentRestrictionsTitle_GreyMatterAlternate",
            "StoreRestrictionsTitle",
            "AppRestrictionsTitle",
            "AADC_AppRestrictionsTitle",
            "IntelligenceSiriRestrictionsTitle",
        ],
        "preference restrictions": [
            "PreferenceRestrictionsTitle",
        ],
        "downtime": [
            "Downtime",
            "AXDowntimeButtonTurnOffTitle",
            "AXDowntimeButtonTurnOnTitle",
            "AXDowntimeStatusOffTitle",
            "AXDowntimeStatusOnTitle",
            "AXScheduledDowntimeButtonTurnOffTitle",
            "AXScheduledDowntimeButtonTurnOnTitle",
        ],
        "app limits": [
            "App Limits",
            "AXAppLimitsButtonTurnOffTitle",
            "AXAppLimitsButtonTurnOnTitle",
            "AXAppLimitsStatusOffTitle",
            "AXAppLimitsStatusOnTitle",
        ],
        "communication limits": [
            "Communication Limits",
        ],
    ]

    private static let valueKeyMapping: [String: [String]] = [
        "limit adult websites": ["LimitAdultWebsitesSpecifierName"],
        "allowed websites": ["AllowedWebsitesSpecifierName"],
        "unrestricted": ["UnrestrictedAccessSpecifierName"],
    ]

    public init() {
        let localeCandidates = Self.preferredLocaleIdentifiers()
        var mergedKeyValues: [String: [String]] = [:]

        for path in Self.tablePaths {
            Self.loadLoctable(atPath: path, localeCandidates: localeCandidates, into: &mergedKeyValues)
        }
        for dir in Self.legacyStringsDirectories {
            Self.loadLegacyStrings(inResourcesDir: dir, localeCandidates: localeCandidates, into: &mergedKeyValues)
        }

        var builtTargets: [String: [String]] = [:]
        for (target, keys) in Self.targetKeyMapping {
            builtTargets[target] = Self.collectNormalizedStrings(forKeys: keys, from: mergedKeyValues)
        }

        var builtValues: [String: [String]] = [:]
        for (value, keys) in Self.valueKeyMapping {
            builtValues[value] = Self.collectNormalizedStrings(forKeys: keys, from: mergedKeyValues)
        }

        self.targetTerms = builtTargets
        self.valueTerms = builtValues
    }

    public static func normalizedTerms(forTarget rawTarget: String) -> [String] {
        let target = ShieldProtectionPolicy.normalizeSettingsTarget(rawTarget)
        guard !target.isEmpty else { return [] }

        var result: [String] = []
        var seen = Set<String>()
        for candidate in ShieldProtectionPolicy.settingsRuleMatchTerms(forTarget: target)
            + (shared.targetTerms[target] ?? [])
        {
            let norm = ShieldProtectionPolicy.normalizeMatchText(candidate)
            if !norm.isEmpty, seen.insert(norm).inserted {
                result.append(norm)
            }
        }
        return result
    }

    public static func normalizedValueTerms(forValue rawValue: String) -> [String] {
        let normValue = ShieldProtectionPolicy.normalizeMatchText(rawValue)
        guard !normValue.isEmpty else { return [] }

        var result: [String] = []
        var seen = Set<String>()
        let canonical = canonicalValueKey(forNormalized: normValue)
        for candidate in ShieldProtectionPolicy.settingsValueMatchTerms(forValue: normValue)
            + (shared.valueTerms[canonical] ?? [])
        {
            let norm = ShieldProtectionPolicy.normalizeMatchText(candidate)
            if !norm.isEmpty, seen.insert(norm).inserted {
                result.append(norm)
            }
        }
        return result
    }

    public static func valueAliasesDictionary() -> [String: [String]] {
        shared.valueTerms
    }

    private static func canonicalValueKey(forNormalized normValue: String) -> String {
        switch normValue {
        case "limit adult websites", "limit adult content":
            return "limit adult websites"
        case "allowed websites", "allowed websites only":
            return "allowed websites"
        case "unrestricted", "unrestricted access":
            return "unrestricted"
        default:
            return normValue
        }
    }

    private static func preferredLocaleIdentifiers() -> [String] {
        var result: [String] = []
        var seen = Set<String>()
        let rawList = Locale.preferredLanguages + ["en"]
        for tag in rawList {
            let trimmed = tag.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { continue }
            let underscore = trimmed.replacingOccurrences(of: "-", with: "_")
            let base = trimmed.split(whereSeparator: { $0 == "-" || $0 == "_" }).first.map(String.init)
            for candidate in [trimmed, underscore, base].compactMap({ $0 }) {
                if seen.insert(candidate).inserted {
                    result.append(candidate)
                }
            }
        }
        return result
    }

    private static func loadLoctable(
        atPath path: String,
        localeCandidates: [String],
        into storage: inout [String: [String]]
    ) {
        guard FileManager.default.isReadableFile(atPath: path),
              let data = try? Data(contentsOf: URL(fileURLWithPath: path)),
              let root = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil) as? [String: Any]
        else {
            return
        }

        for locale in localeCandidates {
            guard let table = root[locale] as? [String: Any] else { continue }
            for (key, value) in table {
                guard let str = value as? String,
                      !str.isEmpty,
                      !str.contains("%@"),
                      !str.contains("%lu")
                else {
                    continue
                }
                storage[key, default: []].append(str)
            }
        }
    }

    private static func loadLegacyStrings(
        inResourcesDir dir: String,
        localeCandidates: [String],
        into storage: inout [String: [String]]
    ) {
        for locale in localeCandidates {
            let path = URL(fileURLWithPath: dir)
                .appendingPathComponent("\(locale).lproj")
                .appendingPathComponent("Localizable.strings")
                .path
            guard FileManager.default.isReadableFile(atPath: path),
                  let data = try? Data(contentsOf: URL(fileURLWithPath: path)),
                  let table = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil) as? [String: Any]
            else {
                continue
            }
            for (key, value) in table {
                guard let str = value as? String,
                      !str.isEmpty,
                      !str.contains("%@"),
                      !str.contains("%lu")
                else {
                    continue
                }
                storage[key, default: []].append(str)
            }
        }
    }

    private static func collectNormalizedStrings(
        forKeys keys: [String],
        from mergedKeyValues: [String: [String]]
    ) -> [String] {
        var result: [String] = []
        var seen = Set<String>()
        for key in keys {
            for value in mergedKeyValues[key] ?? [] {
                let norm = ShieldProtectionPolicy.normalizeMatchText(value)
                if !norm.isEmpty, seen.insert(norm).inserted {
                    result.append(norm)
                }
            }
        }
        return result
    }
}
