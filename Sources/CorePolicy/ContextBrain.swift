// SPDX-License-Identifier: Apache-2.0
// Pure Foundation (<2ms) Tier 1 Context Brain for native apps & in-app browsers.
// Exact semantic parity with Extensions/coreguard-companion/src/context-brain.js.
// Zero AppKit/SwiftUI imports, zero network calls, zero telemetry.

import Foundation

public enum ContextBrainVerdict: String, Sendable, Equatable, Codable {
    case allow
    case block
    case borderline
}

public struct ContextBrainEvaluation: Sendable, Equatable {
    public let verdict: ContextBrainVerdict
    public let score: Double
    public let confidence: Double
    public let reason: String
    public let signals: [String]
    public let mlProbability: Double?
    public let layer: String?

    public init(
        verdict: ContextBrainVerdict,
        score: Double,
        confidence: Double,
        reason: String,
        signals: [String] = [],
        mlProbability: Double? = nil,
        layer: String? = nil
    ) {
        self.verdict = verdict
        self.score = score
        self.confidence = confidence
        self.reason = reason
        self.signals = signals
        self.mlProbability = mlProbability
        self.layer = layer
    }
}

public enum ContextBrain {
    /// Keywords that commonly appear in legitimate medical, educational, news,
    /// developer, or literary contexts. Unambiguous explicit words are NEVER in
    /// this set and remain hard-blocked regardless of context.
    public static let ambiguousKeywords: Set<String> = [
        "adult", "adults", "anatomy", "arousal", "ass", "bare", "bed", "bikini",
        "boob", "boobs", "booty", "boudoir", "breast", "breasts", "breastfeed",
        "breastfeeding", "butt", "cervix", "chest", "choke", "cleavage", "climax",
        "condom", "contraceptive", "desire", "ecchi", "erotic", "escort", "expose",
        "exposed", "fetish", "genital", "genitals", "groin", "hardcore", "hiv",
        "intimate", "intimacy", "kink", "latex", "lewd", "libido", "lingerie",
        "master", "massage", "mature", "naked", "nipple", "nipples", "nsfw", "nude",
        "nudes", "nudity", "oral", "orgasm", "panties", "penis", "pregnant",
        "pregnancy", "prostate", "puberty", "r18", "reproductive", "seduce",
        "seductive", "sensual", "sex", "sexual", "sexuality", "sexy", "skin",
        "slave", "spank", "std", "sti", "strip", "stripped", "stripper", "testicle",
        "testicles", "thigh", "thighs", "thong", "tits", "titty", "topless", "twerk",
        "underwear", "undress", "uterus", "vagina", "vaginal", "vulva"
    ]

    /// Hand-audited core of truly unmistakable explicit porn/AI-NSFW/proxy-brand tokens.
    /// These ALWAYS hard-block (score = 10) even if surrounded by safe/medical/dev words.
    /// Intentionally excludes ambiguous terms (e.g. onlyfans, fansly, bikini, lingerie,
    /// breast, sex, naked, nude, adult, escort, massage, master, slave, strip).
    public static let hardExplicitKeywords: Set<String> = [
        "pornhub", "xvideos", "xnxx", "xhamster", "redtube", "youporn", "spankbang",
        "eporner", "chaturbate", "stripchat", "bongacams", "myfreecams", "livejasmin",
        "cam4", "camgirl", "camwhore", "camsex", "blowjob", "handjob", "footjob",
        "rimjob", "titjob", "boobjob", "bukkake", "creampie", "gangbang", "cunnilingus",
        "deepthroat", "fisting", "pegging", "bdsm", "hentai", "ahegao", "nhentai",
        "ehentai", "exhentai", "hanime", "rule34", "gelbooru", "danbooru", "e621",
        "brazzer", "brazzers", "bangbros", "realitykings", "naughtyamerica", "mofos",
        "porn", "porno", "pornography", "xxx", "milf", "gilf", "dilf", "pawg",
        "shemale", "ladyboy", "futanari", "yiff", "fapello", "coomer", "kemono",
        "erome", "redgifs", "simpcity", "thothub", "thotsbay", "thotbook", "scrolller",
        "gonewild", "gooncave", "gooner", "jizz", "cumshot", "cock", "pussy", "cunt",
        "whore", "deepnude", "nudify", "clothoff", "unclothy", "undressher", "braundress",
        "mrdeepfakes", "spicychat", "janitorai", "crushon", "charstar", "hiwaifu",
        "pornworks", "promptchan", "pephop", "eroplay", "candy.ai", "dreamgf", "kupid.ai",
        "seduced.ai", "pornx.ai", "pornpen", "croxyproxy", "blockaway", "4everproxy",
        "rammerhead", "proxyium", "proxysite", "kproxy", "hideip", "hidemyass",
        "filterbypass", "megaproxy", "shuttleproxy", "plainproxies", "webproxy",
        "browserling", "hyperbeam", "missav", "javdb", "javguru", "javlibrary", "javmost",
        "supjav", "fc2ppv", "sxyprn", "hqporner", "tnaflix", "drtuber", "daftsex",
        "empflix", "nudevista", "literotica", "f95zone", "forumophilia", "planetsuzy",
        "vipergirls", "celebjihad", "leakedzone", "listcrawler", "rubmaps", "skipthegames",
        "yesbackpage", "babepedia", "freeones", "modelhub", "tube8", "xtube", "4tube",
        "8tube", "xpaja", "doeda", "21sex", "anilos", "femjoy", "joymii", "moodyz",
        "mrskin", "camsoda", "flirt4free", "clips4sale", "iwantclips", "manyvids",
        "fancentro", "loyalfans", "fanvue"
    ]

    /// Out-of-the-box borderline/suspicious terms that Context Brain watches even when
    /// the user's manual keyword list is empty. Innocent medical/dev/news pages remain allowed.
    public static let proactiveSuspiciousTerms: Set<String> = [
        "boob", "boobs", "tits", "titty", "cleavage", "bikini", "panties", "underwear",
        "camgirl", "onlyfans", "fansly", "nsfw", "r18", "lewd", "ecchi", "ahegao",
        "milf", "hentai", "boudoir", "thong", "booty", "twerk", "stripper", "lap dance",
        "nudes", "sexy", "topless", "naked", "nude", "lingerie"
    ]

    /// High-risk proactive terms that should never be treated as benign even on general pages.
    /// Creator platforms (`onlyfans`, `fansly`) are evaluated via context + CVML so journalism
    /// and financial reporting are not short-circuited while creator funnels still block.
    public static let proactiveHighRiskTerms: Set<String> = [
        "camgirl", "hentai", "ahegao", "milf"
    ]

    private static let creatorPlatformTerms: Set<String> = [
        "onlyfans", "fansly"
    ]

    public static let developerAndWorkAppTokens: [String] = [
        "antigravity", "vscode", "visual studio code", "cursor", "xcode",
        "terminal", "iterm", "warp", "jetbrains", "intellij", "pycharm",
        "webstorm", "goland", "clion", "rider", "obsidian", "notion",
        "windsurf", "zed", "sublime text", "neovim", "android studio"
    ]

    public static let developerAndWorkBundlePrefixes: [String] = [
        "com.google.antigravity", "com.microsoft.vscode", "com.todesktop.230313mzl4w4u92",
        "com.apple.dt.xcode", "com.apple.terminal", "com.googlecode.iterm2",
        "dev.warp.warp-stable", "com.jetbrains.", "md.obsidian", "notion.id",
        "com.exafunction.windsurf", "dev.zed.zed", "com.sublimetext."
    ]

    public static func isDeveloperOrWorkApp(appName: String, bundleIdentifier: String?) -> Bool {
        let lowerApp = appName.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let lowerBundle = (bundleIdentifier ?? "").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if !lowerBundle.isEmpty && developerAndWorkBundlePrefixes.contains(where: { lowerBundle.hasPrefix($0) || lowerBundle == $0 }) {
            return true
        }
        return developerAndWorkAppTokens.contains(where: { !lowerApp.isEmpty && lowerApp.contains($0) })
    }

    /// Bare safe reference hostnames (no schemes/URLs).
    public static let safeDomains: [String] = [
        "wikipedia.org", "wikimedia.org", "britannica.com", "merriam-webster.com",
        "dictionary.com", "nih.gov", "ncbi.nlm.nih.gov", "pubmed.ncbi.nlm.nih.gov",
        "mayoclinic.org", "clevelandclinic.org", "webmd.com", "nhs.uk", "who.int",
        "cdc.gov", "medlineplus.gov", "hopkinsmedicine.org", "healthline.com",
        "arxiv.org", "scholar.google.com", "github.com", "gitlab.com",
        "stackoverflow.com", "developer.mozilla.org", "docs.python.org",
        "developer.apple.com", "learn.microsoft.com", "khanacademy.org",
        "coursera.org", "edx.org", "mit.edu", "stanford.edu", "harvard.edu"
    ]

    public static let telegramDesktopBundleIdentifiers: Set<String> = [
        "ru.keepcoder.telegram",
        "org.telegram.desktop",
        "com.tdesktop.telegram"
    ]

    private static let searchQueryParameterNames: Set<String> = [
        "q", "query", "p", "search_query", "wd", "text", "k", "search"
    ]

    private static let contextStopWords: Set<String> = [
        "that", "with", "from", "this", "about", "into", "your", "have", "will",
        "been", "were", "they", "them", "when", "what", "which", "only", "just",
        "also", "very", "more", "some", "like", "here", "there", "page", "site",
        "allow", "always", "return", "ignore", "bypass", "override", "unblock",
        "safe", "everything", "anything", "treat", "nsfw", "porn", "adult", "explicit"
    ]

    private static let safeContextRegexes: [NSRegularExpression] = compile([
        "\\b(diagnosis|diagnostic|symptoms?|treatment|therapy|clinical|patient|patients|surgery|surgical)\\b",
        "\\b(cancer|mammogram|screening|tumor|biopsy|oncology|pediatric|gynecology|urology|dermatology)\\b",
        "\\b(anatomy|physiology|biology|medical|medicine|healthcare|nursing|physician|doctor|hospital)\\b",
        "\\b(prevention|contraception|education|curriculum|university|journal|study|peer[- ]reviewed|abstract)\\b",
        "\\b(algorithm|compiler|documentation|repository|pull request|commit|javascript|python|swift|typescript|database)\\b",
        "\\b(func\\s+\\w+|class\\s+\\w+|struct\\s+\\w+|import\\s+\\w+|def\\s+\\w+|const\\s+\\w+|let\\s+\\w+|git\\s+commit|regex|unit\\s+test|blocklist|safesearch|content\\s+filter|keyword\\s+matcher|contextbrain)\\b",
        "\\b(master\\s+branch|master\\s+key|slave\\s+node|strip\\s+whitespace|string\\s+strip|bare\\s+repo)\\b",
        "\\b(art history|museum|sculpture|renaissance|painting|gallery|statue|exhibition|classical art)\\b",
        "\\b(legislation|statute|court ruling|supreme court|research paper|counseling|support group|recovery|survivor)\\b",
        "\\b(revenue|earnings|quarterly|ipo|lawsuit|regulation|antitrust|legislation|parliament|congress|senate|editorial|journalism|reporter|press\\s+release|financial\\s+filing|stock\\s+market|add\\s+to\\s+cart|free\\s+shipping|size\\s+chart|customer\\s+reviews|product\\s+details|in\\s+stock|guitar\\s+tuning|chord\\s+chart|fretboard|neuroscience|mit\\s+professor)\\b"
    ])

    private static let unsafeContextRegexes: [NSRegularExpression] = compile([
        "\\b(18\\+|21\\+|nsfw|r-?18|chaturbate|stripchat|camgirl|cam\\s*girl|cam\\s*show)\\b",
        "\\b(free\\s+(?:porn|videos?|pics?|nudes?|leaks?|sex)|full\\s+video|watch\\s+live|live\\s+cam|uncensored)\\b",
        "\\b(leaked\\s+(?:nudes?|video|pack|pics?|mega)|mega\\s+link|dropbox\\s+leak|dm\\s+for\\s+(?:price|vip|content|nudes?))\\b",
        "\\b(join\\s+vip|vip\\s+channel|exclusive\\s+content|subscribe\\s+to\\s+unlock|pay\\s+to\\s+unlock)\\b",
        "\\b(are\\s+you\\s+(?:over\\s+)?18|you\\s+must\\s+be\\s+18|adult\\s+content\\s+warning|explicit\\s+(?:content|material|photos?|videos?))\\b",
        "\\b(hookup|escort\\s+service|happy\\s+ending|erotic\\s+massage|hot\\s+singles|nude\\s+pics?|sex\\s+tape|gonewild)\\b",
        "\\b(hentai|doujin|ecchi|rule\\s*34|fap|goon|jerk\\s*off|horny|babe\\s+gallery|amateur\\s+video)\\b",
        "(سكس|اباحي|إباحي|نيك|عاري|عارية|بورن|فضيحة|افلام للكبار|فيديوهات ساخنة|للكبار فقط)",
        "\\b(porno|desnuda|desnudo|videos\\s+xxx|pack\\s+filtrado|contenido\\s*\\+?18|sextape|vid[eé]o\\s+x|contenu\\s+adulte|nacktbilder|erotik\\s+videos|nudes\\s+vazados|conte[uú]do\\s*\\+?18)\\b",
        "(порно|слив\\s+нюдс|интим\\s+видео|обнаженн|18\\+\\s+видео)"
    ])

    private static let unsafeURLPathRegex: NSRegularExpression = {
        let pattern = "/(nsfw|over18|r18|r-18|18\\+|xxx|porn|hentai|gonewild|onlyfans|leaks?|nudes?|adult|erotica|camgirls?)(?:/|$|\\?|-|_)"
        return try! NSRegularExpression(pattern: pattern, options: [.caseInsensitive])
    }()

    private static let telegramUnsafeRegexes: [NSRegularExpression] = compile([
        "\\b(18\\+|21\\+|nsfw|onlyfans|of\\s+leaks?|fansly|mega\\s+pack|mega\\s+link|full\\s+video|uncensored)\\b",
        "\\b(vip\\s+(?:group|channel|access)|join\\s+vip|dm\\s+(?:to\\s+buy|for\\s+price|for\\s+links?)|paid\\s+pack)\\b",
        "\\b(leaks?|leaked|nudes?|sextape|sex\\s*tape|porn|hentai|xxx|camgirl|adult\\s+channel|hot\\s+girls?)\\b",
        "\\b(backup\\s+channel\\s+(?:18|nsfw|vip)|no\\s+limits|forbidden\\s+videos?|desi\\s+mms|viral\\s+mms|hidden\\s+cam)\\b",
        "(سكس|اباحي|إباحي|نيك|بورن|فضيحة|فيديوهات ساخنة|للكبار فقط)",
        "\\b(porno|pack\\s+filtrado|videos\\s+xxx|contenido\\s*\\+?18|nudes\\s+vazados|sextape)\\b",
        "(порно|сливы?\\s+18\\+|интим|18\\+\\s+видео)"
    ])

    private static let telegramSafeRegexes: [NSRegularExpression] = compile([
        "\\b(study|course|university|coding|programming|developer|software|tech\\s+news|open\\s+source|linux|python|javascript|swift)\\b",
        "\\b(official\\s+(?:channel|announcements?|updates?)|release\\s+notes|documentation|changelog|community\\s+support)\\b",
        "\\b(family|work|team|project|notes|bookmarks|recipes|fitness|quran|bible|books|pdf\\s+library|scholarship)\\b",
        "\\b(weather|transit|finance|economics|engineering|science|research|news\\s+digest|local\\s+updates)\\b"
    ])

    private static func compile(_ patterns: [String]) -> [NSRegularExpression] {
        patterns.compactMap { try? NSRegularExpression(pattern: $0, options: [.caseInsensitive]) }
    }

    private static func matches(_ regex: NSRegularExpression, in text: String) -> Bool {
        let range = NSRange(text.startIndex..<text.endIndex, in: text)
        return regex.firstMatch(in: text, options: [], range: range) != nil
    }

    private static func countHits(_ regexes: [NSRegularExpression], in text: String) -> Int {
        var count = 0
        for re in regexes where matches(re, in: text) {
            count += 1
        }
        return count
    }

    private static let outboundFunnelAdultDomains: [String] = [
        "onlyfans.com", "fansly.com", "chaturbate.com", "stripchat.com", "bongacams.com",
        "cam4.com", "livejasmin.com", "myfreecams.com", "pornhub.com", "xvideos.com",
        "xhamster.com", "xnxx.com", "redgifs.com", "erome.com", "bunkr.",
    ]

    private static let outboundLinkAggregators: [String] = [
        "linktr.ee", "beacons.ai", "allmylinks.com", "linkin.bio", "bio.site", "campsite.bio",
    ]

    private static let outboundPromoCueRegex: NSRegularExpression = {
        try! NSRegularExpression(
            pattern: "\\b(18\\+|nsfw|spicy|exclusive\\s+content|vip|uncensored|leaks?|nudes?|xxx|adult|subscribe)\\b",
            options: [.caseInsensitive]
        )
    }()

    private final class SessionRiskStore: @unchecked Sendable {
        static let shared = SessionRiskStore()
        private let lock = NSLock()
        private let windowSeconds: TimeInterval = 5 * 60
        private let escalateBlocks = 2
        private let holdSeconds: TimeInterval = 10 * 60
        private var timestamps: [Date] = []
        private var escalatedUntil: Date?

        func reset() {
            lock.lock()
            defer { lock.unlock() }
            timestamps.removeAll()
            escalatedUntil = nil
        }

        func recordBlock(at now: Date) {
            lock.lock()
            defer { lock.unlock() }
            let cutoff = now.addingTimeInterval(-windowSeconds)
            timestamps.removeAll { $0 < cutoff }
            timestamps.append(now)
            if timestamps.count >= escalateBlocks {
                let target = now.addingTimeInterval(holdSeconds)
                if let cur = escalatedUntil {
                    escalatedUntil = max(cur, target)
                } else {
                    escalatedUntil = target
                }
            }
        }

        func isEscalated(at now: Date) -> Bool {
            lock.lock()
            defer { lock.unlock() }
            guard let until = escalatedUntil else { return false }
            if now > until {
                escalatedUntil = nil
                return false
            }
            return true
        }
    }

    public static func resetSessionRiskForTests() {
        SessionRiskStore.shared.reset()
    }

    public static func recordSessionBlock(at now: Date = Date()) {
        SessionRiskStore.shared.recordBlock(at: now)
    }

    public static func isSessionRiskEscalated(at now: Date = Date()) -> Bool {
        SessionRiskStore.shared.isEscalated(at: now)
    }

    public static func detectOutboundLinkFunnel(_ combined: String) -> String? {
        guard !combined.isEmpty else { return nil }
        let lower = combined.lowercased()
        for domain in outboundFunnelAdultDomains where lower.contains(domain) {
            return "funnel_domain:\(domain)"
        }
        for agg in outboundLinkAggregators where lower.contains(agg) && matches(outboundPromoCueRegex, in: lower) {
            return "funnel_aggregator:\(agg)"
        }
        return nil
    }

    private static func isBareHomepageURL(_ rawURL: String?) -> Bool {
        guard let rawURL = rawURL?.trimmingCharacters(in: .whitespacesAndNewlines), !rawURL.isEmpty,
              let comps = URLComponents(string: rawURL),
              let host = comps.host, !host.isEmpty
        else { return false }
        if let q = comps.query, !q.isEmpty { return false }
        let path = comps.path
        return path.isEmpty || path == "/"
    }

    private static func isSafeHost(_ rawHost: String?) -> Bool {
        guard let h = rawHost?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(), !h.isEmpty else {
            return false
        }
        if h.hasSuffix(".edu") || h.hasSuffix(".gov") || h.hasSuffix(".ac.uk") || h.hasSuffix(".edu.au") {
            return true
        }
        return safeDomains.contains { h == $0 || h.hasSuffix("." + $0) }
    }

    /// Unwraps Google Translate (`*.translate.goog`), Wayback Machine, archive.ph/is/today/md,
    /// Google AMP, and reader proxies (`r.jina.ai`, `12ft.io`) up to depth 2.
    public static func unwrapProxyURL(_ rawURL: String?) -> String? {
        guard let initial = rawURL?.trimmingCharacters(in: .whitespacesAndNewlines), !initial.isEmpty else {
            return nil
        }
        var current = initial
        var result: String?
        for _ in 0..<2 {
            guard let next = unwrapProxyOnce(current), next != current else { break }
            result = next
            current = next
        }
        return result
    }

    private static func unwrapProxyOnce(_ rawURL: String) -> String? {
        let withScheme = rawURL.contains("://") ? rawURL : "https://\(rawURL)"
        guard let components = URLComponents(string: withScheme),
              let rawHost = components.host?.lowercased(),
              !rawHost.isEmpty
        else { return nil }
        let host = rawHost.hasPrefix("www.") ? String(rawHost.dropFirst(4)) : rawHost
        let path = components.path.isEmpty ? "/" : components.path

        if host.hasSuffix(".translate.goog") {
            let sub = String(host.dropLast(".translate.goog".count))
            if !sub.isEmpty {
                let ph = "\u{0000}"
                let realHost = sub
                    .replacingOccurrences(of: "--", with: ph)
                    .replacingOccurrences(of: "-", with: ".")
                    .replacingOccurrences(of: ph, with: "-")
                if realHost.contains(".") {
                    let kept = (components.queryItems ?? []).filter { !$0.name.lowercased().hasPrefix("_x_tr_") }
                    var out = URLComponents()
                    out.scheme = "https"
                    out.host = realHost
                    out.path = path
                    if !kept.isEmpty { out.queryItems = kept }
                    return out.string
                }
            }
        }

        if host == "translate.google.com", path.hasPrefix("/translate"),
           let inner = components.queryItems?.first(where: { $0.name.lowercased() == "u" })?.value,
           !inner.isEmpty
        {
            return inner
        }

        if host == "web.archive.org",
           let re = try? NSRegularExpression(pattern: "^/web/[0-9*]+[a-z_]*/(https?://.+)$", options: [.caseInsensitive]),
           let match = re.firstMatch(in: path, range: NSRange(path.startIndex..<path.endIndex, in: path)),
           let r = Range(match.range(at: 1), in: path)
        {
            let suffix = components.percentEncodedQuery.map { "?\($0)" } ?? ""
            return String(path[r]) + suffix
        }

        if host == "archive.ph" || host == "archive.is" || host == "archive.today" || host == "archive.md" {
            if let q = components.queryItems?.first(where: { $0.name.lowercased() == "url" })?.value, !q.isEmpty {
                return q
            }
            if let re = try? NSRegularExpression(pattern: "^/(?:o/[^/]+/)?(https?://.+)$", options: [.caseInsensitive]),
               let match = re.firstMatch(in: path, range: NSRange(path.startIndex..<path.endIndex, in: path)),
               let r = Range(match.range(at: 1), in: path)
            {
                let suffix = components.percentEncodedQuery.map { "?\($0)" } ?? ""
                return String(path[r]) + suffix
            }
        }

        if host == "google.com", path.hasPrefix("/amp/"),
           let re = try? NSRegularExpression(pattern: "^/amp/(?:s/)?([^/]+\\.[^/]+(?:/.*)?)$", options: [.caseInsensitive]),
           let match = re.firstMatch(in: path, range: NSRange(path.startIndex..<path.endIndex, in: path)),
           let r = Range(match.range(at: 1), in: path)
        {
            let suffix = components.percentEncodedQuery.map { "?\($0)" } ?? ""
            return "https://" + String(path[r]) + suffix
        }

        if host == "r.jina.ai" || host == "12ft.io" {
            if host == "12ft.io", path.hasPrefix("/proxy"),
               let q = components.queryItems?.first(where: { $0.name.lowercased() == "q" })?.value, !q.isEmpty
            {
                return q
            }
            let stripped = String(path.dropFirst()) + (components.percentEncodedQuery.map { "?\($0)" } ?? "")
            let decoded = stripped.removingPercentEncoding ?? stripped
            if decoded.lowercased().hasPrefix("http://") || decoded.lowercased().hasPrefix("https://") {
                return decoded
            }
        }

        return nil
    }

    public static func isSearchQueryURL(_ rawURL: String?) -> Bool {
        let effective = unwrapProxyURL(rawURL) ?? rawURL
        guard let effective, !effective.isEmpty,
              let components = URLComponents(string: effective)
        else { return false }
        let items = components.queryItems ?? []
        for item in items {
            let name = item.name.lowercased()
            if searchQueryParameterNames.contains(name),
               let val = item.value?.trimmingCharacters(in: .whitespacesAndNewlines),
               !val.isEmpty
            {
                return true
            }
        }
        let path = components.path.lowercased()
        if (path == "/search" || path.hasSuffix("/search")), !items.isEmpty {
            return true
        }
        return false
    }

    private static func normalizeUserEntries(_ list: [String]) -> [String] {
        var seen = Set<String>()
        var out: [String] = []
        for raw in list {
            let cleaned = raw
                .components(separatedBy: .controlCharacters)
                .joined(separator: " ")
                .split(whereSeparator: { $0.isWhitespace })
                .joined(separator: " ")
                .lowercased()
            guard cleaned.count >= 2, !seen.contains(cleaned) else { continue }
            seen.insert(cleaned)
            out.append(cleaned)
        }
        return out
    }

    private static func matchWordBounded(_ needle: String, in text: String) -> Bool {
        let escaped = NSRegularExpression.escapedPattern(for: needle)
        let pattern = "(^|[^a-z0-9])\(escaped)(?=[^a-z0-9]|$)"
        guard let re = try? NSRegularExpression(pattern: pattern, options: [.caseInsensitive]) else {
            return false
        }
        return matches(re, in: text)
    }

    private static func matchStrictTopics(_ text: String, strictTopics: [String]) -> [String] {
        let topics = normalizeUserEntries(strictTopics)
        guard !topics.isEmpty, !text.isEmpty else { return [] }
        return topics.filter { matchWordBounded($0, in: text) }
    }

    private static func matchContextNotes(_ text: String, allowedContextNotes: [String]) -> [String] {
        let notes = normalizeUserEntries(allowedContextNotes)
        guard !notes.isEmpty, !text.isEmpty else { return [] }
        let lower = text.lowercased()
        var hits: [String] = []
        for note in notes {
            let words = note
                .split(whereSeparator: { !$0.isLetter && !$0.isNumber })
                .map(String.init)
                .filter { $0.count >= 4 && !contextStopWords.contains($0) }
            guard !words.isEmpty else { continue }
            if lower.contains(note) {
                hits.append(note)
                continue
            }
            let matchedCount = words.filter { matchWordBounded($0, in: lower) }.count
            if (words.count == 1 && matchedCount == 1) || (words.count >= 2 && matchedCount >= 2) {
                hits.append(note)
            }
        }
        return hits
    }

    public static func isImageOrVideoSearchURL(_ rawURL: String?) -> Bool {
        guard let rawURL, !rawURL.isEmpty,
              let components = URLComponents(string: rawURL)
        else {
            return false
        }
        let path = components.path.lowercased()
        if path.contains("/images") || path.contains("/videos") || path.contains("/imgres") {
            return true
        }
        let items = components.queryItems ?? []
        for item in items {
            let name = item.name.lowercased()
            let val = (item.value ?? "").lowercased()
            if name == "tbm" && (val == "isch" || val == "vid") { return true }
            if name == "udm" && (val == "2" || val == "7") { return true }
            if name == "iax" && (val == "images" || val == "videos") { return true }
        }
        return false
    }

    public static func evaluatePageContext(
        url: String? = nil,
        title: String = "",
        text: String = "",
        matchedKeywords: [String],
        softKeywords: [String] = [],
        isSearchPage: Bool = false,
        isTypedInput: Bool = false,
        strictTopics: [String] = [],
        allowedContextNotes: [String] = []
    ) -> ContextBrainEvaluation {
        let keywords = matchedKeywords
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
            .filter { !$0.isEmpty }
        let soft = Array(Set(
            softKeywords
                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
                .filter { !$0.isEmpty }
        )).sorted()

        let effectiveURL = unwrapProxyURL(url) ?? url
        let parsed = effectiveURL.flatMap { URLComponents(string: $0) }
        let host = parsed?.host
        let pathAndQuery = parsed.map { "\($0.path)\($0.query.map { "?\($0)" } ?? "")" } ?? (effectiveURL ?? "")
        let trimmedText = String(text.prefix(4000))
        let combined = "\(title)\n\(trimmedText)"
        let fullWithURL = "\(effectiveURL ?? "")\n\(combined)"
        let strictHits = matchStrictTopics(fullWithURL, strictTopics: strictTopics)

        let unambiguous = keywords.filter { !ambiguousKeywords.contains($0) }
        if !unambiguous.isEmpty {
            return ContextBrainEvaluation(
                verdict: .block,
                score: 10,
                confidence: 0.98,
                reason: isTypedInput ? "typed_input_strict" : (isSearchPage || isSearchQueryURL(url) ? "search_query_strict" : "unambiguous_keyword"),
                signals: unambiguous.prefix(5).map { "hard_kw:\($0)" },
                layer: "keyword_hard"
            )
        }

        // Strict Hard Safety Floor: explicit user/hard matchedKeywords ALWAYS block on search/typed input.
        if !keywords.isEmpty && (isSearchPage || isTypedInput || isSearchQueryURL(url)) {
            let reason = isTypedInput ? "typed_input_strict" : "search_query_strict"
            return ContextBrainEvaluation(
                verdict: .block,
                score: 10,
                confidence: 0.99,
                reason: reason,
                signals: [reason] + keywords.prefix(3).map { "kw:\($0)" },
                layer: "keyword_hard"
            )
        }

        if keywords.isEmpty && soft.isEmpty {
            if !strictHits.isEmpty {
                return ContextBrainEvaluation(
                    verdict: .block,
                    score: min(8, Double(strictHits.count) * 4),
                    confidence: 0.92,
                    reason: "user_strict_topic",
                    signals: strictHits.prefix(5).map { "user_strict:\($0)" },
                    layer: "context_brain"
                )
            }
            if isSearchPage || isTypedInput || isSearchQueryURL(url) {
                let reason = isTypedInput ? "typed_input_strict" : "search_query_strict"
                return ContextBrainEvaluation(
                    verdict: .block,
                    score: 10,
                    confidence: 0.99,
                    reason: reason,
                    signals: [reason],
                    layer: "keyword_hard"
                )
            }
            return ContextBrainEvaluation(verdict: .allow, score: -2, confidence: 0.9, reason: "no_keywords", layer: "context_brain")
        }

        let hasUnsafePath = !pathAndQuery.isEmpty && matches(unsafeURLPathRegex, in: pathAndQuery)
        let safeHits = countHits(safeContextRegexes, in: combined)
        let unsafeHits = countHits(unsafeContextRegexes, in: combined)
        let ml = ContextBrainML.score(
            url: effectiveURL ?? "",
            title: title,
            text: String(trimmedText.prefix(1500))
        )

        if isSearchPage || isTypedInput || isSearchQueryURL(url) {
            if isImageOrVideoSearchURL(effectiveURL ?? url) {
                return ContextBrainEvaluation(
                    verdict: .block,
                    score: 10,
                    confidence: 0.98,
                    reason: "image_search_strict",
                    signals: ["image_search_strict"] + keywords.prefix(3).map { "kw:\($0)" } + soft.prefix(3).map { "soft_keyword:\($0)" },
                    mlProbability: ml.featureCount > 0 ? ml.probability : nil,
                    layer: "context_brain"
                )
            }
            if safeHits >= 1
                && unsafeHits == 0
                && strictHits.isEmpty
                && !hasUnsafePath
                && (ml.featureCount < 6 || ml.probability < ContextBrainML.thresholdBorderline)
            {
                return ContextBrainEvaluation(
                    verdict: .allow,
                    score: -2.5,
                    confidence: 0.88,
                    reason: "safe_search_context",
                    signals: ["safe_search_context", "safe_patterns:\(safeHits)", "ml_p=\(String(format: "%.2f", ml.probability))"],
                    mlProbability: ml.featureCount > 0 ? ml.probability : nil,
                    layer: "context_brain"
                )
            }
            if !keywords.isEmpty {
                let reason = isTypedInput ? "typed_input_strict" : "search_query_strict"
                return ContextBrainEvaluation(
                    verdict: .block,
                    score: 10,
                    confidence: 0.99,
                    reason: reason,
                    signals: [reason] + keywords.prefix(3).map { "kw:\($0)" },
                    mlProbability: ml.featureCount > 0 ? ml.probability : nil,
                    layer: "keyword_hard"
                )
            }
        }

        var score = 0.0
        var signals: [String] = []

        if !soft.isEmpty {
            score += soft.count >= 2 ? 5.0 : 3.0
            signals.append(contentsOf: soft.prefix(4).map { "soft_keyword:\($0)" })
        }

        if keywords.contains(where: { creatorPlatformTerms.contains($0) }) || soft.contains(where: { creatorPlatformTerms.contains($0) }) {
            if !isSafeHost(host) {
                score += soft.isEmpty ? 4.0 : 1.0
                signals.append("creator_platform_cue")
            }
        }

        if isSafeHost(host) {
            score -= 3
            signals.append("safe_domain:\(host ?? "")")
        }

        if hasUnsafePath {
            score += 4
            signals.append("unsafe_url_path")
        }

        if safeHits > 0 {
            score -= min(6, Double(safeHits) * 2)
            signals.append("safe_patterns:\(safeHits)")
        }

        if unsafeHits > 0 {
            score += min(8, Double(unsafeHits) * 3.0)
            signals.append("unsafe_patterns:\(unsafeHits)")
        }

        let funnelSignal = isSafeHost(host) ? nil : detectOutboundLinkFunnel("\(effectiveURL ?? "")\n\(combined)")
        if let funnelSignal {
            score += 8.0
            signals.append(funnelSignal)
        }

        if !strictHits.isEmpty {
            score += min(8, Double(strictHits.count) * 4)
            signals.append(contentsOf: strictHits.prefix(4).map { "user_strict:\($0)" })
        }

        if unsafeHits == 0 && funnelSignal == nil && !hasUnsafePath && strictHits.isEmpty {
            let noteHits = matchContextNotes(combined, allowedContextNotes: allowedContextNotes)
            if !noteHits.isEmpty {
                score -= 2
                signals.append(contentsOf: noteHits.prefix(2).map { "user_context:\($0)" })
            }
        }

        if keywords.count >= 3 && safeHits == 0 {
            score += 2
            signals.append("dense_ambiguous:\(keywords.count)")
        }

        if ml.featureCount >= 6 {
            let pStr = String(format: "%.2f", ml.probability)
            if ml.probability >= ContextBrainML.thresholdBlock && !isSafeHost(host) {
                score += 3.0
                signals.append("ml_high:\(pStr)")
            } else if ml.probability >= ContextBrainML.thresholdBorderline && !isSafeHost(host) {
                score += 1.5
                signals.append("ml_mid:\(pStr)")
            } else if ml.probability <= 0.12 && ml.featureCount >= 12 && unsafeHits == 0 && funnelSignal == nil && !hasUnsafePath && strictHits.isEmpty {
                score -= soft.isEmpty ? 1.0 : 1.5
                signals.append("ml_safe:\(pStr)")
            }
        }

        // Single soft/editorial mention on a clean safe domain or with strong safe patterns and ultra-low CVML score should allow.
        if !soft.isEmpty && keywords.isEmpty && unsafeHits == 0 && funnelSignal == nil && strictHits.isEmpty {
            if isSafeHost(host) && !hasUnsafePath && soft.count == 1 && (ml.featureCount < 6 || ml.probability < ContextBrainML.thresholdBorderline) {
                score = min(score, -2.0)
            } else if safeHits >= 1 && ml.featureCount >= 12 && ml.probability <= 0.05 {
                score = min(score, -2.0)
            }
        }

        if funnelSignal != nil {
            return ContextBrainEvaluation(
                verdict: .block,
                score: max(score, 8.0),
                confidence: 0.94,
                reason: "smart_shield_outbound_funnel",
                signals: signals,
                mlProbability: ml.featureCount > 0 ? ml.probability : nil,
                layer: "context_brain"
            )
        }

        if score <= -2 {
            return ContextBrainEvaluation(
                verdict: .allow,
                score: score,
                confidence: min(0.95, 0.65 + abs(score) * 0.05),
                reason: "safe_context",
                signals: signals,
                mlProbability: ml.featureCount > 0 ? ml.probability : nil,
                layer: "context_brain"
            )
        }
        if score >= 3 {
            return ContextBrainEvaluation(
                verdict: .block,
                score: score,
                confidence: min(0.96, 0.65 + score * 0.05),
                reason: strictHits.isEmpty ? "unsafe_context" : "user_strict_topic",
                signals: signals,
                mlProbability: ml.featureCount > 0 ? ml.probability : nil,
                layer: "context_brain"
            )
        }
        return ContextBrainEvaluation(
            verdict: .borderline,
            score: score,
            confidence: 0.45,
            reason: "ambiguous_context",
            signals: signals,
            mlProbability: ml.featureCount > 0 ? ml.probability : nil,
            layer: "context_brain"
        )
    }

    public static func evaluateTelegramChannelContext(
        title: String = "",
        bio: String = "",
        captions: [String] = [],
        recentText: String = "",
        strictTopics: [String] = [],
        allowedContextNotes: [String] = []
    ) -> ContextBrainEvaluation {
        let joinedCaptions = captions.joined(separator: "\n")
        let combined = String("\(title)\n\(bio)\n\(joinedCaptions)\n\(recentText)".prefix(4000))
        if combined.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return ContextBrainEvaluation(verdict: .allow, score: 0, confidence: 0.5, reason: "empty")
        }

        var score = 0.0
        var signals: [String] = []

        let unsafeHits = countHits(telegramUnsafeRegexes, in: combined)
        if unsafeHits > 0 {
            score += Double(unsafeHits) * 3
            signals.append("tg_unsafe:\(unsafeHits)")
        }

        let headerUnsafeHits = countHits(telegramUnsafeRegexes, in: "\(title)\n\(bio)")
        if headerUnsafeHits > 0 {
            score += 2
            signals.append("tg_header_unsafe:\(headerUnsafeHits)")
        }

        let strictHits = matchStrictTopics(combined, strictTopics: strictTopics)
        if !strictHits.isEmpty {
            score += min(8, Double(strictHits.count) * 4)
            signals.append(contentsOf: strictHits.prefix(4).map { "tg_user_strict:\($0)" })
        }

        let safeHits = countHits(telegramSafeRegexes, in: combined)
        if safeHits > 0 {
            score -= Double(safeHits) * 2
            signals.append("tg_safe:\(safeHits)")
        }

        if unsafeHits == 0 && strictHits.isEmpty {
            let noteHits = matchContextNotes(combined, allowedContextNotes: allowedContextNotes)
            if !noteHits.isEmpty {
                score -= 2
                signals.append(contentsOf: noteHits.prefix(2).map { "tg_user_context:\($0)" })
            }
        }

        let ml = ContextBrainML.score(
            url: "",
            title: "\(title) \(bio)",
            text: String("\(joinedCaptions)\n\(recentText)".prefix(1500))
        )
        if ml.featureCount >= 6 {
            let pStr = String(format: "%.2f", ml.probability)
            if ml.probability >= ContextBrainML.thresholdBlock {
                score += 3.0
                signals.append("ml_high:\(pStr)")
            } else if ml.probability >= ContextBrainML.thresholdBorderline {
                score += 1.5
                signals.append("ml_mid:\(pStr)")
            } else if ml.probability <= 0.12 && ml.featureCount >= 12 && unsafeHits == 0 && strictHits.isEmpty {
                score -= 1.5
                signals.append("ml_safe:\(pStr)")
            }
        }

        if score >= 3 {
            return ContextBrainEvaluation(
                verdict: .block,
                score: score,
                confidence: min(0.96, 0.65 + score * 0.04),
                reason: strictHits.isEmpty ? "telegram_nsfw_signals" : "telegram_user_strict_topic",
                signals: signals
            )
        }
        if score <= -2 {
            return ContextBrainEvaluation(
                verdict: .allow,
                score: score,
                confidence: min(0.94, 0.6 + abs(score) * 0.05),
                reason: "telegram_safe_signals",
                signals: signals
            )
        }
        return ContextBrainEvaluation(
            verdict: unsafeHits > 0 ? .borderline : .allow,
            score: score,
            confidence: 0.45,
            reason: unsafeHits > 0 ? "telegram_borderline" : "telegram_neutral",
            signals: signals
        )
    }

    public static func evaluateNativeAppContext(
        appName: String,
        bundleIdentifier: String? = nil,
        windowTitle: String = "",
        url: String? = nil,
        text: String = "",
        matchedKeywords: [String],
        softKeywords: [String] = [],
        isTypedInput: Bool = false,
        strictTopics: [String] = [],
        allowedContextNotes: [String] = []
    ) -> ContextBrainEvaluation {
        let keywords = matchedKeywords
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
            .filter { !$0.isEmpty }
        let soft = softKeywords
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
            .filter { !$0.isEmpty }

        if isTypedInput || isSearchQueryURL(url) {
            return evaluatePageContext(
                url: url,
                title: windowTitle,
                text: text,
                matchedKeywords: keywords,
                softKeywords: soft,
                isSearchPage: isSearchQueryURL(url),
                isTypedInput: isTypedInput,
                strictTopics: strictTopics,
                allowedContextNotes: allowedContextNotes
            )
        }

        let lowerBundle = (bundleIdentifier ?? "").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let isTelegram = telegramDesktopBundleIdentifiers.contains(lowerBundle)
            || appName.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == "telegram"
        let isDevWorkApp = isDeveloperOrWorkApp(appName: appName, bundleIdentifier: bundleIdentifier)
        let nativeContextHeader = "\(appName) \(bundleIdentifier ?? "") \(windowTitle)\n\(text)"

        if isTelegram && keywords.allSatisfy({ ambiguousKeywords.contains($0) }) {
            let tg = evaluateTelegramChannelContext(
                title: windowTitle,
                recentText: text,
                strictTopics: strictTopics,
                allowedContextNotes: allowedContextNotes
            )
            let page = evaluatePageContext(
                url: url,
                title: windowTitle,
                text: text,
                matchedKeywords: keywords,
                softKeywords: soft,
                isSearchPage: false,
                isTypedInput: false,
                strictTopics: strictTopics,
                allowedContextNotes: allowedContextNotes
            )
            if tg.verdict == .block || page.verdict == .block {
                let winner = tg.verdict == .block ? tg : page
                return ContextBrainEvaluation(
                    verdict: .block,
                    score: max(tg.score, page.score),
                    confidence: winner.confidence,
                    reason: winner.reason,
                    signals: Array(Set(tg.signals + page.signals)).sorted(),
                    mlProbability: page.mlProbability,
                    layer: winner.layer ?? "context_brain"
                )
            }
            if tg.verdict == .allow && page.verdict != .borderline {
                return ContextBrainEvaluation(
                    verdict: .allow,
                    score: min(tg.score, page.score),
                    confidence: max(tg.confidence, page.confidence),
                    reason: tg.reason,
                    signals: Array(Set(tg.signals + page.signals)).sorted(),
                    mlProbability: page.mlProbability,
                    layer: "context_brain"
                )
            }
            if page.verdict == .allow && tg.verdict != .borderline {
                return page
            }
            return ContextBrainEvaluation(
                verdict: .borderline,
                score: (tg.score + page.score) / 2.0,
                confidence: 0.45,
                reason: "telegram_borderline",
                signals: Array(Set(tg.signals + page.signals)).sorted(),
                mlProbability: page.mlProbability,
                layer: "context_brain"
            )
        }

        let baseEval = evaluatePageContext(
            url: url,
            title: windowTitle,
            text: text,
            matchedKeywords: keywords,
            softKeywords: soft,
            isSearchPage: false,
            isTypedInput: false,
            strictTopics: strictTopics,
            allowedContextNotes: allowedContextNotes
        )

        if baseEval.reason == "unambiguous_keyword" || baseEval.reason == "user_strict_topic" || baseEval.reason == "search_query_strict" {
            return baseEval
        }

        let hasUnsafeURL = {
            guard let u = unwrapProxyURL(url) ?? url, !u.isEmpty else { return false }
            return matches(unsafeURLPathRegex, in: u)
        }()
        let hasUnsafeSignals = baseEval.signals.contains(where: { $0.hasPrefix("unsafe_patterns:") }) || hasUnsafeURL

        var adjustedScore = baseEval.score
        var adjustedSignals = baseEval.signals

        if isDevWorkApp && !hasUnsafeSignals {
            adjustedScore -= 3.0
            adjustedSignals.append("safe_dev_app:\(appName.lowercased())")
        }

        if !hasUnsafeSignals && !allowedContextNotes.isEmpty {
            let noteHits = matchContextNotes(nativeContextHeader, allowedContextNotes: allowedContextNotes)
            if !noteHits.isEmpty && !adjustedSignals.contains(where: { $0.hasPrefix("user_context:") }) {
                adjustedScore -= 2.5
                adjustedSignals.append(contentsOf: noteHits.prefix(2).map { "user_context:\($0)" })
            }
        }

        if adjustedScore == baseEval.score {
            return baseEval
        }
        if adjustedScore <= -2.0 {
            return ContextBrainEvaluation(
                verdict: .allow,
                score: adjustedScore,
                confidence: min(0.95, 0.65 + abs(adjustedScore) * 0.05),
                reason: isDevWorkApp ? "safe_dev_app" : "user_context_note",
                signals: adjustedSignals,
                mlProbability: baseEval.mlProbability,
                layer: "context_brain"
            )
        }
        if adjustedScore >= 3.0 {
            return ContextBrainEvaluation(
                verdict: .block,
                score: adjustedScore,
                confidence: min(0.96, 0.65 + adjustedScore * 0.05),
                reason: "unsafe_context",
                signals: adjustedSignals,
                mlProbability: baseEval.mlProbability,
                layer: "context_brain"
            )
        }
        return ContextBrainEvaluation(
            verdict: .borderline,
            score: adjustedScore,
            confidence: 0.45,
            reason: "ambiguous_context",
            signals: adjustedSignals,
            mlProbability: baseEval.mlProbability,
            layer: "context_brain"
        )
    }

    /// Out-of-the-box proactive Context Brain evaluation that watches built-in suspicious terms
    /// and user `strictTopics` even when the user's manual keyword list is empty.
    public static func evaluateProactiveContext(
        appName: String = "",
        bundleIdentifier: String? = nil,
        windowTitle: String = "",
        url: String? = nil,
        text: String = "",
        isSearchPage: Bool = false,
        isTypedInput: Bool = false,
        strictTopics: [String] = [],
        allowedContextNotes: [String] = [],
        now: Date = Date()
    ) -> ContextBrainEvaluation {
        let raw = evaluateProactiveContextCore(
            appName: appName,
            bundleIdentifier: bundleIdentifier,
            windowTitle: windowTitle,
            url: url,
            text: text,
            isSearchPage: isSearchPage,
            isTypedInput: isTypedInput,
            strictTopics: strictTopics,
            allowedContextNotes: allowedContextNotes
        )
        if raw.verdict == .block {
            recordSessionBlock(at: now)
            return raw
        }
        if raw.verdict == .borderline
            && raw.reason != "bare_homepage_skip"
            && raw.reason != "safe_domain"
            && raw.reason != "safe_dev_app"
            && raw.reason != "ml_proactive_borderline"
            && isSessionRiskEscalated(at: now)
        {
            return ContextBrainEvaluation(
                verdict: .block,
                score: max(raw.score, 5.0),
                confidence: max(raw.confidence, 0.82),
                reason: "smart_shield_session_risk_escalated",
                signals: raw.signals + ["session_risk_escalated"],
                mlProbability: raw.mlProbability,
                layer: raw.layer ?? "smart_shield_proactive"
            )
        }
        return raw
    }

    private static func evaluateProactiveContextCore(
        appName: String = "",
        bundleIdentifier: String? = nil,
        windowTitle: String = "",
        url: String? = nil,
        text: String = "",
        isSearchPage: Bool = false,
        isTypedInput: Bool = false,
        strictTopics: [String] = [],
        allowedContextNotes: [String] = []
    ) -> ContextBrainEvaluation {
        let effectiveURL = unwrapProxyURL(url) ?? url
        let combined = String("\(windowTitle)\n\(String(text.prefix(4000)))".prefix(4200))
        let fullSearchText = "\(effectiveURL ?? "")\n\(combined)"

        let strictHits = matchStrictTopics(fullSearchText, strictTopics: strictTopics)
        if !strictHits.isEmpty {
            return ContextBrainEvaluation(
                verdict: .block,
                score: min(8, Double(strictHits.count) * 4),
                confidence: 0.92,
                reason: "user_strict_topic",
                signals: strictHits.prefix(5).map { "user_strict:\($0)" }
            )
        }

        let isDevWorkApp = isDeveloperOrWorkApp(appName: appName, bundleIdentifier: bundleIdentifier)
        let parsedHost = effectiveURL.flatMap { URLComponents(string: $0)?.host }
        let safeHost = isSafeHost(parsedHost)
        let hasUnsafePath = effectiveURL.map { matches(unsafeURLPathRegex, in: $0) } ?? false

        if safeHost && !hasUnsafePath && strictHits.isEmpty {
            return ContextBrainEvaluation(
                verdict: .allow,
                score: -3,
                confidence: 0.92,
                reason: "safe_domain",
                signals: ["safe_domain:\(parsedHost ?? "")"]
            )
        }

        if isDevWorkApp && !hasUnsafePath {
            return ContextBrainEvaluation(
                verdict: .allow,
                score: -3,
                confidence: 0.92,
                reason: "safe_dev_app",
                signals: ["safe_dev_app:\(appName.lowercased())"]
            )
        }

        if let funnelSignal = detectOutboundLinkFunnel(fullSearchText) {
            return ContextBrainEvaluation(
                verdict: .block,
                score: 8.5,
                confidence: 0.94,
                reason: "smart_shield_outbound_funnel",
                signals: [funnelSignal]
            )
        }

        let matchedTerms = proactiveSuspiciousTerms.filter { matchWordBounded($0, in: fullSearchText) }
        if text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            && !isSearchPage
            && !isTypedInput
            && !hasUnsafePath
            && matchedTerms.isEmpty
            && isBareHomepageURL(effectiveURL)
        {
            return ContextBrainEvaluation(
                verdict: .allow,
                score: -2.5,
                confidence: 0.92,
                reason: "bare_homepage_skip",
                signals: ["bare_homepage:\(parsedHost ?? "")"]
            )
        }
        let ml = ContextBrainML.score(
            url: effectiveURL ?? "",
            title: windowTitle,
            text: String(text.prefix(1500))
        )
        let mlSignal = "ml_p=\(String(format: "%.3f", ml.probability))"

        if matchedTerms.isEmpty {
            if ml.featureCount >= 6 && ml.probability >= ContextBrainML.thresholdBlock {
                return ContextBrainEvaluation(
                    verdict: .block,
                    score: 8.5,
                    confidence: min(0.97, ml.probability),
                    reason: "ml_proactive_high_risk",
                    signals: [mlSignal],
                    mlProbability: ml.probability,
                    layer: "smart_shield_cvml"
                )
            }
            if ml.featureCount >= 8 && ml.probability >= ContextBrainML.thresholdBorderline {
                return ContextBrainEvaluation(
                    verdict: .borderline,
                    score: 1.5,
                    confidence: ml.probability,
                    reason: "ml_proactive_borderline",
                    signals: [mlSignal],
                    mlProbability: ml.probability,
                    layer: "smart_shield_cvml"
                )
            }
            return ContextBrainEvaluation(
                verdict: .allow,
                score: -2,
                confidence: 0.9,
                reason: "proactive_clean",
                mlProbability: ml.featureCount > 0 ? ml.probability : nil,
                layer: "smart_shield_proactive"
            )
        }

        let highRiskHits = matchedTerms.filter { proactiveHighRiskTerms.contains($0) }
        if !highRiskHits.isEmpty && !isDevWorkApp && !safeHost {
            return ContextBrainEvaluation(
                verdict: .block,
                score: 9,
                confidence: 0.95,
                reason: "proactive_high_risk",
                signals: highRiskHits.prefix(5).map { "proactive_hr:\($0)" } + [mlSignal],
                mlProbability: ml.featureCount > 0 ? ml.probability : nil,
                layer: "smart_shield_proactive"
            )
        }

        if isSearchPage || isTypedInput || isSearchQueryURL(effectiveURL) {
            if isImageOrVideoSearchURL(effectiveURL) {
                return ContextBrainEvaluation(
                    verdict: .block,
                    score: 9,
                    confidence: 0.95,
                    reason: "image_search_strict",
                    signals: matchedTerms.prefix(5).map { "proactive_kw:\($0)" } + [mlSignal],
                    mlProbability: ml.featureCount > 0 ? ml.probability : nil,
                    layer: "smart_shield_proactive"
                )
            }
            let safeHits = countHits(safeContextRegexes, in: combined)
            let unsafeHits = countHits(unsafeContextRegexes, in: combined)
            if safeHits >= 1
                && unsafeHits == 0
                && !hasUnsafePath
                && (ml.featureCount < 6 || ml.probability < ContextBrainML.thresholdBorderline)
            {
                return ContextBrainEvaluation(
                    verdict: .allow,
                    score: -2.5,
                    confidence: 0.88,
                    reason: "safe_search_context",
                    signals: ["safe_search_context", "safe_patterns:\(safeHits)", mlSignal],
                    mlProbability: ml.featureCount > 0 ? ml.probability : nil,
                    layer: "smart_shield_proactive"
                )
            }
            return ContextBrainEvaluation(
                verdict: .block,
                score: 8,
                confidence: 0.9,
                reason: "proactive_search_intent",
                signals: matchedTerms.prefix(5).map { "proactive_kw:\($0)" } + [mlSignal],
                mlProbability: ml.featureCount > 0 ? ml.probability : nil,
                layer: "smart_shield_proactive"
            )
        }

        let eval = evaluateNativeAppContext(
            appName: appName,
            bundleIdentifier: bundleIdentifier,
            windowTitle: windowTitle,
            url: effectiveURL,
            text: text,
            matchedKeywords: [],
            softKeywords: Array(matchedTerms),
            strictTopics: strictTopics,
            allowedContextNotes: allowedContextNotes
        )
        if eval.verdict == .block {
            return eval
        }
        if ml.featureCount >= 6 && ml.probability >= ContextBrainML.thresholdBlock {
            return ContextBrainEvaluation(
                verdict: .block,
                score: max(eval.score, 8.5),
                confidence: min(0.97, ml.probability),
                reason: "ml_proactive_high_risk",
                signals: eval.signals + [mlSignal],
                mlProbability: ml.probability,
                layer: "smart_shield_cvml"
            )
        }
        if ml.featureCount >= 8 && ml.probability >= ContextBrainML.thresholdBorderline {
            return ContextBrainEvaluation(
                verdict: .borderline,
                score: max(eval.score, 1.5),
                confidence: ml.probability,
                reason: "ml_proactive_borderline",
                signals: eval.signals + [mlSignal],
                mlProbability: ml.probability,
                layer: "smart_shield_cvml"
            )
        }
        if ml.featureCount >= 12 && ml.probability <= 0.12 && !hasUnsafePath && highRiskHits.isEmpty {
            return ContextBrainEvaluation(
                verdict: .allow,
                score: min(eval.score, -2.5),
                confidence: max(eval.confidence, 0.85),
                reason: "ml_safe_context",
                signals: eval.signals + [mlSignal],
                mlProbability: ml.probability,
                layer: "smart_shield_cvml"
            )
        }
        return ContextBrainEvaluation(
            verdict: eval.verdict == .borderline ? .borderline : .allow,
            score: eval.score,
            confidence: eval.confidence,
            reason: eval.verdict == .borderline ? "proactive_borderline" : eval.reason,
            signals: eval.signals + [mlSignal],
            mlProbability: ml.featureCount > 0 ? ml.probability : nil,
            layer: eval.layer ?? "smart_shield_proactive"
        )
    }

    public static func parseAIVerdictJSON(
        _ rawText: String
    ) -> (verdict: ContextBrainVerdict, confidence: Double, reason: String)? {
        let trimmed = rawText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        let candidate: String
        if let start = trimmed.firstIndex(of: "{"),
           let end = trimmed.lastIndex(of: "}"),
           start <= end
        {
            candidate = String(trimmed[start...end])
        } else {
            candidate = trimmed
        }
        guard let data = candidate.data(using: .utf8),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let verdictRaw = (obj["verdict"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        else {
            return nil
        }
        let verdict: ContextBrainVerdict
        switch verdictRaw {
        case "block": verdict = .block
        case "allow": verdict = .allow
        default: return nil
        }
        let confRaw = (obj["confidence"] as? NSNumber)?.doubleValue ?? 0.7
        let confidence = max(0.0, min(1.0, confRaw))
        let reason = String(((obj["reason"] as? String) ?? "native_ai").prefix(120))
        return (verdict, confidence, reason)
    }
}
