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

    public init(
        verdict: ContextBrainVerdict,
        score: Double,
        confidence: Double,
        reason: String,
        signals: [String] = []
    ) {
        self.verdict = verdict
        self.score = score
        self.confidence = confidence
        self.reason = reason
        self.signals = signals
    }
}

public enum ContextBrain {
    /// Keywords that commonly appear in legitimate medical, educational, news,
    /// developer, or literary contexts. Unambiguous explicit words are NEVER in
    /// this set and remain hard-blocked regardless of context.
    public static let ambiguousKeywords: Set<String> = [
        "adult", "adults", "anatomy", "arousal", "ass", "bare", "bed", "breast",
        "breasts", "breastfeed", "breastfeeding", "butt", "cervix", "chest", "choke",
        "climax", "condom", "contraceptive", "desire", "erotic", "escort", "expose",
        "exposed", "fetish", "genital", "genitals", "groin", "hardcore", "hiv",
        "intimate", "intimacy", "kink", "latex", "libido", "lingerie", "master",
        "massage", "mature", "naked", "nipple", "nipples", "nude", "nudity", "oral",
        "orgasm", "penis", "pregnant", "pregnancy", "prostate", "puberty",
        "reproductive", "seduce", "seductive", "sensual", "sex", "sexual",
        "sexuality", "sexy", "skin", "slave", "spank", "std", "sti", "strip",
        "stripped", "testicle", "testicles", "thigh", "thighs", "topless", "undress",
        "uterus", "vagina", "vaginal", "vulva"
    ]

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
        "\\b(master\\s+branch|master\\s+key|slave\\s+node|strip\\s+whitespace|string\\s+strip|bare\\s+repo)\\b",
        "\\b(art history|museum|sculpture|renaissance|painting|gallery|statue|exhibition|classical art)\\b",
        "\\b(legislation|statute|court ruling|supreme court|research paper|counseling|support group|recovery|survivor)\\b"
    ])

    private static let unsafeContextRegexes: [NSRegularExpression] = compile([
        "\\b(18\\+|21\\+|nsfw|r-?18|onlyfans|fansly|chaturbate|stripchat|camgirl|cam\\s*girl|cam\\s*show)\\b",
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

    public static func evaluatePageContext(
        url: String? = nil,
        title: String = "",
        text: String = "",
        matchedKeywords: [String],
        isSearchPage: Bool = false,
        isTypedInput: Bool = false,
        strictTopics: [String] = [],
        allowedContextNotes: [String] = []
    ) -> ContextBrainEvaluation {
        let keywords = matchedKeywords
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
            .filter { !$0.isEmpty }

        if isSearchPage || isTypedInput || isSearchQueryURL(url) {
            let reason = isTypedInput ? "typed_input_strict" : "search_query_strict"
            return ContextBrainEvaluation(
                verdict: .block,
                score: 10,
                confidence: 0.99,
                reason: reason,
                signals: [reason]
            )
        }

        let trimmedText = String(text.prefix(4000))
        let combined = "\(title)\n\(trimmedText)"
        let fullWithURL = "\(unwrapProxyURL(url) ?? url ?? "")\n\(combined)"
        let strictHits = matchStrictTopics(fullWithURL, strictTopics: strictTopics)

        if keywords.isEmpty {
            if !strictHits.isEmpty {
                return ContextBrainEvaluation(
                    verdict: .block,
                    score: min(8, Double(strictHits.count) * 4),
                    confidence: 0.92,
                    reason: "user_strict_topic",
                    signals: strictHits.prefix(5).map { "user_strict:\($0)" }
                )
            }
            return ContextBrainEvaluation(verdict: .allow, score: -2, confidence: 0.9, reason: "no_keywords")
        }

        let unambiguous = keywords.filter { !ambiguousKeywords.contains($0) }
        if !unambiguous.isEmpty {
            return ContextBrainEvaluation(
                verdict: .block,
                score: 10,
                confidence: 0.98,
                reason: "unambiguous_keyword",
                signals: unambiguous.prefix(5).map { "hard_kw:\($0)" }
            )
        }

        let effectiveURL = unwrapProxyURL(url) ?? url
        let parsed = effectiveURL.flatMap { URLComponents(string: $0) }
        let host = parsed?.host
        let pathAndQuery = parsed.map { "\($0.path)\($0.query.map { "?\($0)" } ?? "")" } ?? (effectiveURL ?? "")

        var score = 0.0
        var signals: [String] = []

        if isSafeHost(host) {
            score -= 3
            signals.append("safe_domain:\(host ?? "")")
        }

        let hasUnsafePath = !pathAndQuery.isEmpty && matches(unsafeURLPathRegex, in: pathAndQuery)
        if hasUnsafePath {
            score += 4
            signals.append("unsafe_url_path")
        }

        let safeHits = countHits(safeContextRegexes, in: combined)
        if safeHits > 0 {
            score -= min(6, Double(safeHits) * 2)
            signals.append("safe_patterns:\(safeHits)")
        }

        let unsafeHits = countHits(unsafeContextRegexes, in: combined)
        if unsafeHits > 0 {
            score += min(8, Double(unsafeHits) * 3.0)
            signals.append("unsafe_patterns:\(unsafeHits)")
        }

        if !strictHits.isEmpty {
            score += min(8, Double(strictHits.count) * 4)
            signals.append(contentsOf: strictHits.prefix(4).map { "user_strict:\($0)" })
        }

        if unsafeHits == 0 && !hasUnsafePath && strictHits.isEmpty {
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

        if score <= -2 {
            return ContextBrainEvaluation(
                verdict: .allow,
                score: score,
                confidence: min(0.95, 0.65 + abs(score) * 0.05),
                reason: "safe_context",
                signals: signals
            )
        }
        if score >= 3 {
            return ContextBrainEvaluation(
                verdict: .block,
                score: score,
                confidence: min(0.96, 0.65 + score * 0.05),
                reason: strictHits.isEmpty ? "unsafe_context" : "user_strict_topic",
                signals: signals
            )
        }
        return ContextBrainEvaluation(
            verdict: .borderline,
            score: score,
            confidence: 0.45,
            reason: "ambiguous_context",
            signals: signals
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
        isTypedInput: Bool = false,
        strictTopics: [String] = [],
        allowedContextNotes: [String] = []
    ) -> ContextBrainEvaluation {
        let keywords = matchedKeywords
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
            .filter { !$0.isEmpty }

        if isTypedInput || isSearchQueryURL(url) {
            return evaluatePageContext(
                url: url,
                title: windowTitle,
                text: text,
                matchedKeywords: keywords,
                isSearchPage: isSearchQueryURL(url),
                isTypedInput: isTypedInput,
                strictTopics: strictTopics,
                allowedContextNotes: allowedContextNotes
            )
        }

        let lowerBundle = (bundleIdentifier ?? "").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let isTelegram = telegramDesktopBundleIdentifiers.contains(lowerBundle)
            || appName.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == "telegram"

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
                    signals: Array(Set(tg.signals + page.signals)).sorted()
                )
            }
            if tg.verdict == .allow && page.verdict != .borderline {
                return ContextBrainEvaluation(
                    verdict: .allow,
                    score: min(tg.score, page.score),
                    confidence: max(tg.confidence, page.confidence),
                    reason: tg.reason,
                    signals: Array(Set(tg.signals + page.signals)).sorted()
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
                signals: Array(Set(tg.signals + page.signals)).sorted()
            )
        }

        return evaluatePageContext(
            url: url,
            title: windowTitle,
            text: text,
            matchedKeywords: keywords,
            isSearchPage: false,
            isTypedInput: false,
            strictTopics: strictTopics,
            allowedContextNotes: allowedContextNotes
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
