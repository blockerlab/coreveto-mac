import Foundation
import Testing
@testable import CorePolicy

@Suite("Phase 2 Companion Extension — coreveto:// Deep-Link Parser & Security Validation")
struct ExtensionDeepLinkParserTests {
    @Test("Parses valid cosmetic, media, and block-site URLs with www normalization")
    func validDeepLinks() throws {
        let cosmeticURL = try #require(
            URL(string: "coreveto://add-rule?kind=cosmetic&host=www.youtube.com&selector=%23related")
        )
        #expect(
            ExtensionDeepLinkParser.parse(cosmeticURL)
                == .cosmeticRule(host: "youtube.com", selector: "#related")
        )

        let trendURL = try #require(
            URL(string: "coreveto://add-rule?kind=cosmetic&host=x.com&selector=%5Bdata-testid%3D%22trend%22%5D")
        )
        #expect(
            ExtensionDeepLinkParser.parse(trendURL)
                == .cosmeticRule(host: "x.com", selector: "[data-testid=\"trend\"]")
        )

        for (raw, expected) in [
            ("blockMedia", BrowserMediaAction.blockMedia),
            ("blockImagesOnly", BrowserMediaAction.blockImagesOnly),
            ("blockVideoAndAudio", BrowserMediaAction.blockVideoAndAudio),
        ] {
            let url = try #require(
                URL(string: "coreveto://add-rule?kind=media&host=reddit.com&action=\(raw)")
            )
            #expect(ExtensionDeepLinkParser.parse(url) == .mediaRule(host: "reddit.com", action: expected))
        }

        let blockSiteURL = try #require(
            URL(string: "coreveto://add-rule?kind=block-site&host=www.example.org")
        )
        #expect(ExtensionDeepLinkParser.parse(blockSiteURL) == .blockSite(host: "example.org"))
    }

    @Test("Rejects loosening actions, wrong scheme/host, wildcard hosts, and CSS injection")
    func rejectsUnsafeDeepLinks() throws {
        let invalidStrings = [
            "https://add-rule?kind=block-site&host=example.com",
            "coreveto://remove-rule?kind=block-site&host=example.com",
            "coreveto://add-rule?kind=media&host=reddit.com&action=allowMedia",
            "coreveto://add-rule?kind=media&host=reddit.com&action=blotSelectors",
            "coreveto://add-rule?kind=cosmetic&host=*&selector=.promo",
            "coreveto://add-rule?kind=cosmetic&host=example.com&selector=body",
            "coreveto://add-rule?kind=cosmetic&host=example.com&selector=html",
            "coreveto://add-rule?kind=cosmetic&host=example.com&selector=*",
            "coreveto://add-rule?kind=cosmetic&host=example.com&selector=:root",
            "coreveto://add-rule?kind=cosmetic&host=example.com&selector=div%7Bdisplay:none%7D",
            "coreveto://add-rule?kind=cosmetic&host=example.com&selector=div;color:red",
            "coreveto://add-rule?kind=cosmetic&host=example.com&selector=",
            "coreveto://add-rule?kind=block-site&host=localhost",
        ]
        for raw in invalidStrings {
            let url = try #require(URL(string: raw), "Failed to construct URL for \(raw)")
            #expect(ExtensionDeepLinkParser.parse(url) == nil, "Expected rejection for \(raw)")
        }
    }

    @Test("mergedCosmeticRule appends deduplicated selectors onto existing permanent rule")
    func mergesCosmeticSelectorsCleanly() {
        let existingID = UUID()
        let existing = BrowserMediaRule(
            id: existingID,
            hostPattern: "youtube.com",
            action: .blotSelectors,
            cssSelectors: ["#related"],
            expiresAt: nil,
            enabled: true
        )

        let merged = ExtensionDeepLinkParser.mergedCosmeticRule(
            host: "www.youtube.com",
            selector: "ytd-reel-shelf-renderer",
            existingRules: [existing]
        )
        #expect(merged.id == existingID)
        #expect(merged.hostPattern == "youtube.com")
        #expect(merged.cssSelectors == ["#related", "ytd-reel-shelf-renderer"])

        let deduped = ExtensionDeepLinkParser.mergedCosmeticRule(
            host: "youtube.com",
            selector: "#related",
            existingRules: [merged]
        )
        #expect(deduped.cssSelectors == ["#related", "ytd-reel-shelf-renderer"])

        let fresh = ExtensionDeepLinkParser.mergedCosmeticRule(
            host: "reddit.com",
            selector: ".promotedlink",
            existingRules: [merged]
        )
        #expect(fresh.id != existingID)
        #expect(fresh.hostPattern == "reddit.com")
        #expect(fresh.cssSelectors == [".promotedlink"])
    }

    @Test("Parses cooldown-gated coreveto://request-allow URLs and rejects invalid targets")
    func requestAllowDeepLinks() throws {
        let allowSite = try #require(URL(string: "coreveto://request-allow?kind=site&host=www.reddit.com"))
        let parsedSite = ExtensionDeepLinkParser.parse(allowSite)
        #expect(parsedSite == .requestAllowSite(host: "reddit.com"))
        #expect(parsedSite?.isLooseningRequest == true)

        let allowMedia = try #require(URL(string: "coreveto://request-allow?kind=media&host=github.com"))
        let parsedMedia = ExtensionDeepLinkParser.parse(allowMedia)
        #expect(parsedMedia == .requestAllowMedia(host: "github.com"))
        #expect(parsedMedia?.isLooseningRequest == true)

        let invalid = try #require(URL(string: "coreveto://request-allow?kind=site&host=*"))
        #expect(ExtensionDeepLinkParser.parse(invalid) == nil)
    }
}
