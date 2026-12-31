import CorePolicy
import Foundation
import Testing

@Suite("Portable Web Rules JSON v1 & Remote Mirror Fallback")
struct PortableWebRulesTests {
    static let goldenJSON = """
    {
      "format": "coreveto-web-rules",
      "schemaVersion": 1,
      "exportedAt": "2026-12-26T22:00:00Z",
      "sourcePlatform": "windows",
      "blockedSites": ["example.com", "reddit.com/r/shorts"],
      "allowedSites": ["reddit.com/r/swift", "wikipedia.org"],
      "blockedKeywords": ["badword"],
      "ignoredKeywords": ["harmlessword"],
      "allowlistExemptsKeywords": true,
      "safeSearch": true,
      "youtubeMode": "moderate",
      "dnsPreset": "cloudflare_family",
      "customDohUrl": null,
      "categoryPacks": {
        "adult": true,
        "proxies": true,
        "aiNsfw": false,
        "anonViewers": true,
        "socialMedia": true,
        "videoStreaming": false,
        "gamingAndChat": false
      }
    }
    """

    @Test func goldenDecodeApplyAndRoundTripPreservesNonWebFields() throws {
        let data = Data(Self.goldenJSON.utf8)
        #expect(PortableWebRulesPayload.isPortableWebRulesJSON(data))

        let decoded = try PortableWebRulesPayload.decode(data)
        #expect(decoded.format == "coreveto-web-rules")
        #expect(decoded.schemaVersion == 1)
        #expect(decoded.youtubeMode == "moderate")
        #expect(decoded.dnsPreset == "cloudflare_family")

        var base = PolicyConfiguration()
        base.appBlocker.blockedAppIdentifiers = ["com.example.App"]
        base.accountability.commitmentNote = "Keep my personal reminder"

        let merged = decoded.applying(onto: base)
        #expect(merged.appBlocker.blockedAppIdentifiers == ["com.example.App"])
        #expect(merged.accountability.commitmentNote == "Keep my personal reminder")
        #expect(merged.webFilter.blockedDomains == Set(["example.com", "reddit.com/r/shorts"]))
        #expect(merged.webFilter.allowedWebPatterns == Set(["reddit.com/r/swift", "wikipedia.org"]))
        #expect(merged.webFilter.blockedKeywords == Set(["badword"]))
        #expect(merged.webFilter.ignoredKeywords == Set(["harmlessword"]))
        #expect(merged.webFilter.safeSearchEnforced)
        #expect(merged.browserHardening.youtubeMode == .moderate)
        #expect(merged.dns.enforcementEnabled)
        #expect(merged.dns.provider == .cloudflareFamily)
        #expect(merged.webFilter.enabledCategoryPacks.contains(.socialMedia))
        #expect(merged.remoteLists.enabled)
        #expect(merged.remoteLists.syncAdultFeeds)
        #expect(!merged.remoteLists.syncAINSFWFeeds)

        let reExported = PortableWebRulesPayload.export(from: merged)
        let encoded = try reExported.encodedPrettyData()
        let roundTripped = try PortableWebRulesPayload.decode(encoded)
        #expect(roundTripped.blockedSites == ["example.com", "reddit.com/r/shorts"])
        #expect(roundTripped.dnsPreset == "cloudflare_family")
        #expect(roundTripped.youtubeMode == "moderate")
        #expect(roundTripped.sourcePlatform == "macos")
    }

    @Test func rejectsInvalidFormatSchemaAndInsecureCustomDoH() {
        let wrongFmt = Data(#"{"format":"other","schemaVersion":1}"#.utf8)
        #expect(!PortableWebRulesPayload.isPortableWebRulesJSON(wrongFmt))
        #expect(throws: (any Error).self) {
            _ = try PortableWebRulesPayload.decode(wrongFmt)
        }

        let wrongSchema = Data(#"{"format":"coreveto-web-rules","schemaVersion":99}"#.utf8)
        #expect(throws: (any Error).self) {
            _ = try PortableWebRulesPayload.decode(wrongSchema)
        }

        let httpDoh = Data(#"{"format":"coreveto-web-rules","schemaVersion":1,"dnsPreset":"custom_doh","customDohUrl":"http://insecure.example/dns-query"}"#.utf8)
        #expect(throws: (any Error).self) {
            _ = try PortableWebRulesPayload.decode(httpDoh)
        }
    }

    @Test func remoteBlocklistCandidatesIncludeGitHubFallbackForDefaultBaseOnly() {
        let defaultCandidates = RemoteBlocklistFeed.adultDomains.candidateURLs(baseURL: RemoteBlocklistFeed.defaultBaseURL)
        #expect(defaultCandidates.count == 2)
        #expect(defaultCandidates[0].host == "gitlab.com")
        #expect(defaultCandidates[1].host == "raw.githubusercontent.com")
        #expect(defaultCandidates[1].path == "/blockerlab/coredpc/main/lists/adult_domains.txt")

        let customCandidates = RemoteBlocklistFeed.adultDomains.candidateURLs(baseURL: "https://mirror.example/lists")
        #expect(customCandidates.count == 1)
        #expect(customCandidates[0].host == "mirror.example")
    }

    @Test func roundTripsContextBrainFieldsAndDefaultsGracefullyOnLegacyV1() throws {
        var config = PolicyConfiguration.default
        config.webFilter.contextBrainEnabled = false
        config.webFilter.brainStrictTopics = ["nsfw cosplay", "erotic audio"]
        config.webFilter.brainAllowedContextNotes = ["radiology study"]

        let exported = PortableWebRulesPayload.export(from: config)
        let data = try exported.encodedPrettyData()
        let decoded = try PortableWebRulesPayload.decode(data)
        #expect(decoded.contextBrainEnabled == false)
        #expect(decoded.brainStrictTopics == ["erotic audio", "nsfw cosplay"])
        #expect(decoded.brainAllowedContextNotes == ["radiology study"])

        let merged = decoded.applying(onto: PolicyConfiguration.default)
        #expect(merged.webFilter.contextBrainEnabled == false)
        #expect(merged.webFilter.brainStrictTopics == Set(["erotic audio", "nsfw cosplay"]))
        #expect(merged.webFilter.brainAllowedContextNotes == Set(["radiology study"]))

        let legacyJSON = Data(#"{"format":"coreveto-web-rules","schemaVersion":1,"exportedAt":"2026-12-30T00:00:00Z"}"#.utf8)
        let legacyDecoded = try PortableWebRulesPayload.decode(legacyJSON)
        #expect(legacyDecoded.contextBrainEnabled == nil)
        var baseline = PolicyConfiguration.default
        baseline.webFilter.contextBrainEnabled = true
        baseline.webFilter.brainStrictTopics = ["keep-me"]
        let legacyMerged = legacyDecoded.applying(onto: baseline)
        #expect(legacyMerged.webFilter.contextBrainEnabled == true)
        #expect(legacyMerged.webFilter.brainStrictTopics == ["keep-me"])
    }
}
