import Foundation

/// Pre-indexed word-boundary keyword matcher supporting 10,000+ keywords in O(words in text) time
/// while keeping identical word-boundary, CamelCase, ignored-phrase, and allowlist-exemption semantics.
public struct CompiledKeywordMatcher: Sendable {
    private struct IndexedKeyword: Sendable {
        let keyword: String
        let extraTokens: [String]
    }

    private struct MultiWordPhrase: Sendable {
        let id: Int
        let keyword: String
        let tokens: [String]
        let tokenScalars: [[Unicode.Scalar]]
        let allowReversed: Bool
    }

    private let keywordsByFirstToken: [String: [IndexedKeyword]]
    private let fallbackSymbolKeywords: [String]
    private let multiWordPhrasesByToken: [String: [MultiWordPhrase]]
    private let longSingleWordsByTranspositionSig: [String: [String]]
    private let ignoredKeywords: [String]
    private let normalizedAllowedPatterns: [String]
    private let allowlistExemptsKeywords: Bool
    public let contentFingerprint: UInt64

    public var isEmpty: Bool {
        keywordsByFirstToken.isEmpty && fallbackSymbolKeywords.isEmpty
    }

    public init(
        blockedKeywords: any Sequence<String>,
        ignoredKeywords: any Sequence<String> = [],
        allowedWebPatterns: any Sequence<String> = [],
        allowlistExemptsKeywords: Bool = true
    ) {
        var byFirst: [String: [IndexedKeyword]] = [:]
        var fallback: [String] = []
        var phrasesByToken: [String: [MultiWordPhrase]] = [:]
        var singleWordsBySig: [String: [String]] = [:]
        var uniqueBlocked = Set<String>()
        var nextPhraseID = 0

        for raw in blockedKeywords {
            let cleaned = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            guard !cleaned.isEmpty, uniqueBlocked.insert(cleaned).inserted else { continue }
            if let firstScalar = cleaned.unicodeScalars.first,
               KeywordMatcher.isWordScalar(firstScalar),
               let firstToken = KeywordMatcher.firstWordToken(in: cleaned)
            {
                let allTokens = KeywordMatcher.extractWordTokens(from: cleaned)
                let extraTokens = Array(allTokens.subtracting([firstToken]))
                byFirst[firstToken, default: []].append(
                    IndexedKeyword(keyword: cleaned, extraTokens: extraTokens)
                )
            } else {
                fallback.append(cleaned)
            }

            let orderedTokens = KeywordMatcher.extractOrderedWordTokens(from: cleaned)
            if (2 ... 4).contains(orderedTokens.count),
               orderedTokens.allSatisfy({ $0.count >= 3 }),
               let maxLen = orderedTokens.map(\.count).max(),
               maxLen >= 5
            {
                let totalChars = orderedTokens.reduce(0) { $0 + $1.count }
                if totalChars >= 9 {
                    let phrase = MultiWordPhrase(
                        id: nextPhraseID,
                        keyword: cleaned,
                        tokens: orderedTokens,
                        tokenScalars: orderedTokens.map { Array($0.unicodeScalars) },
                        allowReversed: orderedTokens.count == 2 && maxLen >= 6 && totalChars >= 10
                    )
                    nextPhraseID += 1
                    for tok in Set(orderedTokens) {
                        phrasesByToken[tok, default: []].append(phrase)
                    }
                }
            } else if orderedTokens.count == 1,
                      orderedTokens[0] == cleaned,
                      cleaned.count >= 7,
                      let sig = KeywordMatcher.transpositionSignature(for: cleaned)
            {
                singleWordsBySig[sig, default: []].append(cleaned)
            }
        }

        for (key, list) in byFirst where list.count > 1 {
            byFirst[key] = list.sorted { $0.keyword < $1.keyword }
        }
        self.keywordsByFirstToken = byFirst
        self.fallbackSymbolKeywords = fallback.sorted()
        self.multiWordPhrasesByToken = phrasesByToken
        self.longSingleWordsByTranspositionSig = singleWordsBySig

        var ignoredSeen = Set<String>()
        self.ignoredKeywords = ignoredKeywords.compactMap { raw in
            let cleaned = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            return (!cleaned.isEmpty && ignoredSeen.insert(cleaned).inserted) ? cleaned : nil
        }

        var allowedSeen = Set<String>()
        self.normalizedAllowedPatterns = allowedWebPatterns.compactMap { raw in
            let cleaned = KeywordMatcher.normalizeWebPattern(raw)
            return (!cleaned.isEmpty && allowedSeen.insert(cleaned).inserted) ? cleaned : nil
        }
        self.allowlistExemptsKeywords = allowlistExemptsKeywords

        var hash: UInt64 = 14_695_981_039_346_656_037
        let fnvPrime: UInt64 = 1_099_511_628_211
        @inline(__always)
        func mix(_ str: String) {
            for byte in str.utf8 {
                hash ^= UInt64(byte)
                hash &*= fnvPrime
            }
            hash ^= 0x1F
            hash &*= fnvPrime
        }
        for kw in uniqueBlocked.sorted() { mix(kw) }
        hash ^= 0x1D; hash &*= fnvPrime
        for ig in self.ignoredKeywords.sorted() { mix(ig) }
        hash ^= 0x1D; hash &*= fnvPrime
        for pat in self.normalizedAllowedPatterns.sorted() { mix(pat) }
        hash ^= allowlistExemptsKeywords ? 1 : 0
        hash &*= fnvPrime
        self.contentFingerprint = hash
    }

    public func findMatch(in texts: [String]) -> String? {
        findMatch(in: texts, browserTabURL: nil, restrictAllowlistToBrowserURL: false)
    }

    public func findMatch(
        in texts: [String],
        browserTabURL: String?,
        restrictAllowlistToBrowserURL: Bool
    ) -> String? {
        guard !isEmpty else { return nil }

        if allowlistExemptsKeywords && !normalizedAllowedPatterns.isEmpty {
            if restrictAllowlistToBrowserURL {
                if let browserTabURL,
                   !browserTabURL.isEmpty,
                   Self.urlMatchesAnyAllowlistPattern(browserTabURL, patterns: normalizedAllowedPatterns)
                {
                    return nil
                }
            } else if texts.contains(where: { text in
                Self.urlMatchesAnyAllowlistPattern(text, patterns: normalizedAllowedPatterns)
            }) {
                return nil
            }
        }

        for raw in texts where !raw.isEmpty {
            let normalizedRaw = KeywordMatcher.stripInvisibleCharacters(raw)
            var variants: [(text: String, isLeetspeak: Bool)] = [(normalizedRaw, false)]
            var seenVariants = Set<String>([normalizedRaw])
            func addVariant(_ v: String, isLeetspeak: Bool = false) {
                guard !v.isEmpty, seenVariants.insert(v).inserted else { return }
                variants.append((v, isLeetspeak))
            }

            if normalizedRaw.contains("+") || normalizedRaw.contains("%") {
                var current = normalizedRaw
                for _ in 0 ..< 2 {
                    let plusDecoded = current.replacingOccurrences(of: "+", with: " ")
                    let decoded = KeywordMatcher.lenientPercentDecode(plusDecoded)
                    if decoded != current && !decoded.isEmpty {
                        addVariant(decoded)
                        let decFolded = KeywordMatcher.foldConfusables(decoded)
                        addVariant(decFolded)
                        addVariant(KeywordMatcher.foldLeetspeak(decFolded), isLeetspeak: true)
                        current = decoded
                    } else {
                        break
                    }
                }
            }

            let confusableFolded = KeywordMatcher.foldConfusables(normalizedRaw)
            addVariant(confusableFolded)
            addVariant(KeywordMatcher.foldLeetspeak(confusableFolded), isLeetspeak: true)

            for (variant, isLeetspeak) in variants {
                var candidate = variant
                for ignored in ignoredKeywords {
                    candidate = KeywordMatcher.replaceWordBoundedCaseInsensitive(ignored, in: candidate, with: " ")
                }

                let tokens = KeywordMatcher.extractWordTokens(from: candidate)
                var matchedForText: [String] = []

                if !tokens.isEmpty {
                    var candidateKeywords: [IndexedKeyword] = []
                    for token in tokens {
                        if let bucket = keywordsByFirstToken[token] {
                            candidateKeywords.append(contentsOf: bucket)
                        }
                    }
                    for entry in candidateKeywords {
                        if isLeetspeak && entry.keyword.count < 4 {
                            continue
                        }
                        if !entry.extraTokens.isEmpty && !entry.extraTokens.allSatisfy({ tokens.contains($0) }) {
                            continue
                        }
                        if KeywordMatcher.matchesWordBoundary(entry.keyword, in: candidate) {
                            matchedForText.append(entry.keyword)
                        }
                    }
                }

                for keyword in fallbackSymbolKeywords {
                    if isLeetspeak && keyword.count < 4 {
                        continue
                    }
                    if KeywordMatcher.matchesWordBoundary(keyword, in: candidate) {
                        matchedForText.append(keyword)
                    }
                }

                if matchedForText.isEmpty && !isLeetspeak && (!multiWordPhrasesByToken.isEmpty || !longSingleWordsByTranspositionSig.isEmpty) {
                    let orderedTokens = KeywordMatcher.extractOrderedWordTokens(from: candidate)
                    if orderedTokens.count >= 2 && !multiWordPhrasesByToken.isEmpty {
                        let candidateScalars = orderedTokens.map { Array($0.unicodeScalars) }
                        var seenPhraseIDs = Set<Int>()
                        for tok in orderedTokens {
                            guard let bucket = multiWordPhrasesByToken[tok] else { continue }
                            for phrase in bucket where seenPhraseIDs.insert(phrase.id).inserted {
                                let forwardHit = Self.matchesOrderedPhrase(
                                    phraseTokens: phrase.tokens,
                                    phraseScalars: phrase.tokenScalars,
                                    in: orderedTokens,
                                    candidateScalars: candidateScalars,
                                    maxGap: 2,
                                    maxFuzzyTokens: 1
                                )
                                let reverseHit = !forwardHit && phrase.allowReversed && Self.matchesOrderedPhrase(
                                    phraseTokens: [phrase.tokens[1], phrase.tokens[0]],
                                    phraseScalars: [phrase.tokenScalars[1], phrase.tokenScalars[0]],
                                    in: orderedTokens,
                                    candidateScalars: candidateScalars,
                                    maxGap: 1,
                                    maxFuzzyTokens: 1
                                )
                                if forwardHit || reverseHit {
                                    matchedForText.append(phrase.keyword)
                                }
                            }
                        }
                    }

                    if !longSingleWordsByTranspositionSig.isEmpty {
                        for token in orderedTokens where token.count >= 7 {
                            guard let sig = KeywordMatcher.transpositionSignature(for: token),
                                  let candidates = longSingleWordsByTranspositionSig[sig]
                            else {
                                continue
                            }
                            for keyword in candidates where KeywordMatcher.isSingleAdjacentTransposition(token, keyword) {
                                matchedForText.append(keyword)
                            }
                        }
                    }
                }

                if let earliest = matchedForText.min() {
                    return earliest
                }
            }
        }

        return nil
    }

    private static func urlMatchesAnyAllowlistPattern(_ rawText: String, patterns: [String]) -> Bool {
        let lower = rawText.lowercased()
        guard let httpRange = lower.range(of: "https://") ?? lower.range(of: "http://") else {
            return false
        }
        var candidates: [String] = []
        var searchStart = httpRange.lowerBound
        while searchStart < lower.endIndex,
              let start = lower.range(of: "https://", range: searchStart ..< lower.endIndex)?.lowerBound
              ?? lower.range(of: "http://", range: searchStart ..< lower.endIndex)?.lowerBound
        {
            var end = start
            while end < lower.endIndex && !lower[end].isWhitespace {
                end = lower.index(after: end)
            }
            candidates.append(String(lower[start ..< end]))
            searchStart = end
        }
        return candidates.contains { rawURL in
            let normalizedURL = KeywordMatcher.normalizeWebPattern(rawURL)
            guard !normalizedURL.isEmpty else { return false }
            let pathOnly: String
            if let qIdx = normalizedURL.firstIndex(of: "?") {
                pathOnly = String(normalizedURL[..<qIdx])
            } else if let fIdx = normalizedURL.firstIndex(of: "#") {
                pathOnly = String(normalizedURL[..<fIdx])
            } else {
                pathOnly = normalizedURL
            }
            return patterns.contains { pattern in
                let target = pattern.contains("?") ? normalizedURL : pathOnly
                guard let range = target.range(of: pattern) else { return false }
                let beforeOK = range.lowerBound == target.startIndex
                    || target[target.index(before: range.lowerBound)] == "."
                    || target[target.index(before: range.lowerBound)] == "/"
                let afterOK = range.upperBound == target.endIndex
                    || target[range.upperBound] == "/"
                    || target[range.upperBound] == ":"
                    || target[range.upperBound] == "?"
                return beforeOK && afterOK
            }
        }
    }

    private static func matchesOrderedPhrase(
        phraseTokens: [String],
        phraseScalars: [[Unicode.Scalar]],
        in candidateTokens: [String],
        candidateScalars: [[Unicode.Scalar]],
        maxGap: Int,
        maxFuzzyTokens: Int
    ) -> Bool {
        guard phraseTokens.count >= 2, candidateTokens.count >= phraseTokens.count else {
            return false
        }

        func search(phraseIndex: Int, startPos: Int, maxPos: Int, exactCount: Int, fuzzyUsed: Int) -> Bool {
            if phraseIndex == phraseTokens.count {
                return exactCount >= 1
            }
            let remainingNeeded = phraseTokens.count - phraseIndex - 1
            let upper = min(maxPos, candidateTokens.count - 1 - remainingNeeded)
            guard startPos <= upper else { return false }

            let targetToken = phraseTokens[phraseIndex]
            let targetScalars = phraseScalars[phraseIndex]

            for pos in startPos ... upper {
                let candidateToken = candidateTokens[pos]
                if candidateToken == targetToken {
                    if search(
                        phraseIndex: phraseIndex + 1,
                        startPos: pos + 1,
                        maxPos: pos + 1 + maxGap,
                        exactCount: exactCount + 1,
                        fuzzyUsed: fuzzyUsed
                    ) {
                        return true
                    }
                } else if fuzzyUsed < maxFuzzyTokens,
                          targetScalars.count >= 4,
                          candidateScalars[pos].count >= 4,
                          KeywordMatcher.isDamerauLevenshteinAtMostOne(candidateScalars[pos], targetScalars)
                {
                    if search(
                        phraseIndex: phraseIndex + 1,
                        startPos: pos + 1,
                        maxPos: pos + 1 + maxGap,
                        exactCount: exactCount,
                        fuzzyUsed: fuzzyUsed + 1
                    ) {
                        return true
                    }
                }
            }
            return false
        }

        return search(
            phraseIndex: 0,
            startPos: 0,
            maxPos: candidateTokens.count - phraseTokens.count,
            exactCount: 0,
            fuzzyUsed: 0
        )
    }
}

/// Shared word-boundary keyword matcher with ignored-word and allowlisted-page exemptions.
///
/// Prevents false-positive substring collisions (for example matching short words inside
/// legitimate code, documentation, or unrelated words) across both `ContentKeywordScanner`
/// and `ProcessEnforcer`.
public enum KeywordMatcher {
    public static func findMatch(
        in texts: [String],
        blockedKeywords: Set<String>,
        ignoredKeywords: Set<String> = [],
        allowedWebPatterns: Set<String> = [],
        allowlistExemptsKeywords: Bool = true
    ) -> String? {
        CompiledKeywordMatcher(
            blockedKeywords: blockedKeywords,
            ignoredKeywords: ignoredKeywords,
            allowedWebPatterns: allowedWebPatterns,
            allowlistExemptsKeywords: allowlistExemptsKeywords
        ).findMatch(in: texts)
    }

    fileprivate static func extractWordTokens(from text: String) -> Set<String> {
        var tokens = Set<String>()
        var segments: [String] = []
        var current: [Unicode.Scalar] = []
        var prevScalar: Unicode.Scalar?

        func flushRun() {
            if !current.isEmpty {
                segments.append(String(String.UnicodeScalarView(current)).lowercased())
                current.removeAll(keepingCapacity: true)
            }
            guard !segments.isEmpty else { return }
            if segments.count == 1 {
                tokens.insert(segments[0])
            } else {
                tokens.insert(segments.joined())
                let limitStart = min(segments.count, 16)
                for i in 0 ..< limitStart {
                    var acc = ""
                    let limitEnd = min(segments.count, i + 6)
                    for j in i ..< limitEnd {
                        acc += segments[j]
                        tokens.insert(acc)
                    }
                }
            }
            segments.removeAll(keepingCapacity: true)
            prevScalar = nil
        }

        for scalar in text.unicodeScalars {
            if isWordScalar(scalar) {
                if let prev = prevScalar,
                   CharacterSet.lowercaseLetters.contains(prev),
                   CharacterSet.uppercaseLetters.contains(scalar),
                   !current.isEmpty
                {
                    segments.append(String(String.UnicodeScalarView(current)).lowercased())
                    current.removeAll(keepingCapacity: true)
                }
                current.append(scalar)
                prevScalar = scalar
            } else {
                flushRun()
            }
        }
        flushRun()
        return tokens
    }

    fileprivate static func firstWordToken(in keyword: String) -> String? {
        var current: [Unicode.Scalar] = []
        for scalar in keyword.unicodeScalars {
            if isWordScalar(scalar) {
                current.append(scalar)
            } else if !current.isEmpty {
                break
            }
        }
        return current.isEmpty ? nil : String(String.UnicodeScalarView(current)).lowercased()
    }

    public static func matchesWordBoundary(_ keyword: String, in text: String) -> Bool {
        guard !keyword.isEmpty, !text.isEmpty else { return false }

        let scalars = Array(keyword.unicodeScalars)
        let prefixBoundary = scalars.first.map(CharacterSet.alphanumerics.contains) ?? false
        let suffixBoundary = scalars.last.map(CharacterSet.alphanumerics.contains) ?? false

        var searchStart = text.startIndex
        while searchStart < text.endIndex,
              let range = text.range(of: keyword, options: [.caseInsensitive], range: searchStart ..< text.endIndex)
        {
            let beforeOK: Bool
            if prefixBoundary && range.lowerBound > text.startIndex {
                let prevIndex = text.index(before: range.lowerBound)
                let prevScalar = text.unicodeScalars[prevIndex]
                let matchStartScalar = text.unicodeScalars[range.lowerBound]
                let camelBoundary = CharacterSet.lowercaseLetters.contains(prevScalar)
                    && CharacterSet.uppercaseLetters.contains(matchStartScalar)
                beforeOK = !isWordScalar(prevScalar) || camelBoundary
            } else {
                beforeOK = true
            }

            let afterOK: Bool
            if suffixBoundary && range.upperBound < text.endIndex {
                let lastMatchIndex = text.index(before: range.upperBound)
                let lastMatchScalar = text.unicodeScalars[lastMatchIndex]
                let nextScalar = text.unicodeScalars[range.upperBound]
                let camelBoundary = CharacterSet.lowercaseLetters.contains(lastMatchScalar)
                    && CharacterSet.uppercaseLetters.contains(nextScalar)
                afterOK = !isWordScalar(nextScalar) || camelBoundary
            } else {
                afterOK = true
            }

            if beforeOK && afterOK {
                return true
            }
            searchStart = range.upperBound
        }
        return false
    }

    private static let confusableScalarMap: [Unicode.Scalar: Character] = [
        // Cyrillic lookalikes
        "\u{0430}": "a", "\u{0410}": "a",
        "\u{0435}": "e", "\u{0415}": "e",
        "\u{043E}": "o", "\u{041E}": "o",
        "\u{0440}": "p", "\u{0420}": "p",
        "\u{0441}": "c", "\u{0421}": "c",
        "\u{0445}": "x", "\u{0425}": "x",
        "\u{0456}": "i", "\u{0406}": "i",
        "\u{0443}": "y", "\u{0423}": "y",
        "\u{043A}": "k", "\u{041A}": "k",
        "\u{043C}": "m", "\u{041C}": "m",
        "\u{043D}": "h", "\u{041D}": "h",
        "\u{0442}": "t", "\u{0422}": "t",
        // Greek lookalikes
        "\u{03B1}": "a", "\u{0391}": "a",
        "\u{03B5}": "e", "\u{0395}": "e",
        "\u{03BF}": "o", "\u{039F}": "o",
        "\u{03C1}": "p", "\u{03A1}": "p",
    ]

    public static func foldConfusables(_ input: String) -> String {
        let diacriticFolded = input.folding(options: [.diacriticInsensitive], locale: Locale(identifier: "en_US_POSIX"))
        var out = ""
        out.reserveCapacity(diacriticFolded.count)
        for scalar in diacriticFolded.unicodeScalars {
            if let mapped = confusableScalarMap[scalar] {
                out.append(mapped)
            } else {
                out.unicodeScalars.append(scalar)
            }
        }
        return out
    }

    public static func foldLeetspeak(_ input: String) -> String {
        var out = ""
        out.reserveCapacity(input.count)
        for ch in input {
            switch ch {
            case "0": out.append("o")
            case "1": out.append("i")
            case "3": out.append("e")
            case "4": out.append("a")
            case "5": out.append("s")
            case "7": out.append("t")
            case "@": out.append("a")
            case "$": out.append("s")
            default: out.append(ch)
            }
        }
        return out
    }

    fileprivate static func replaceWordBoundedCaseInsensitive(_ needle: String, in haystack: String, with replacement: String) -> String {
        guard !needle.isEmpty, !haystack.isEmpty else { return haystack }
        let scalars = Array(needle.unicodeScalars)
        let prefixBoundary = scalars.first.map(CharacterSet.alphanumerics.contains) ?? false
        let suffixBoundary = scalars.last.map(CharacterSet.alphanumerics.contains) ?? false

        var result = haystack
        var searchStart = result.startIndex
        while searchStart < result.endIndex,
              let range = result.range(of: needle, options: [.caseInsensitive], range: searchStart ..< result.endIndex)
        {
            let beforeOK: Bool
            if prefixBoundary && range.lowerBound > result.startIndex {
                let prevIndex = result.index(before: range.lowerBound)
                beforeOK = !isWordScalar(result.unicodeScalars[prevIndex])
            } else {
                beforeOK = true
            }

            let afterOK: Bool
            if suffixBoundary && range.upperBound < result.endIndex {
                afterOK = !isWordScalar(result.unicodeScalars[range.upperBound])
            } else {
                afterOK = true
            }

            if beforeOK && afterOK {
                result.replaceSubrange(range, with: replacement)
                searchStart = result.index(range.lowerBound, offsetBy: replacement.count, limitedBy: result.endIndex) ?? result.endIndex
            } else {
                searchStart = result.index(after: range.lowerBound)
            }
        }
        return result
    }

    public static func normalizeWebPattern(_ raw: String) -> String {
        var cleaned = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        for scheme in ["https://", "http://"] {
            if cleaned.hasPrefix(scheme) {
                cleaned.removeFirst(scheme.count)
            }
        }
        if cleaned.hasPrefix("*.") {
            cleaned.removeFirst(2)
        }
        while cleaned.hasSuffix("/") && cleaned.count > 1 {
            cleaned.removeLast()
        }
        return cleaned
    }

    fileprivate static func extractOrderedWordTokens(from text: String) -> [String] {
        var tokens: [String] = []
        var current: [Unicode.Scalar] = []

        func flushCurrent() {
            guard !current.isEmpty else { return }
            tokens.append(String(String.UnicodeScalarView(current)).lowercased())
            current.removeAll(keepingCapacity: true)
        }

        for scalar in text.unicodeScalars {
            if isWordScalar(scalar) {
                current.append(scalar)
            } else {
                flushCurrent()
            }
        }
        flushCurrent()
        return tokens
    }

    fileprivate static func isDamerauLevenshteinAtMostOne(
        _ a: [Unicode.Scalar],
        _ b: [Unicode.Scalar]
    ) -> Bool {
        let lenA = a.count
        let lenB = b.count
        if abs(lenA - lenB) > 1 {
            return false
        }
        let minLen = min(lenA, lenB)
        var i = 0
        while i < minLen && a[i] == b[i] {
            i += 1
        }
        if i == minLen {
            return true
        }
        if lenA == lenB {
            if a[(i + 1)...].elementsEqual(b[(i + 1)...]) {
                return true
            }
            if i + 1 < lenA && a[i] == b[i + 1] && a[i + 1] == b[i] {
                return a[(i + 2)...].elementsEqual(b[(i + 2)...])
            }
            return false
        }
        if lenA == lenB + 1 {
            return a[(i + 1)...].elementsEqual(b[i...])
        }
        return a[i...].elementsEqual(b[(i + 1)...])
    }

    fileprivate static func isSingleAdjacentTransposition(_ a: String, _ b: String) -> Bool {
        guard a != b else { return false }
        let scalarsA = Array(a.unicodeScalars)
        let scalarsB = Array(b.unicodeScalars)
        guard scalarsA.count == scalarsB.count,
              scalarsA.count >= 2,
              scalarsA[0] == scalarsB[0]
        else {
            return false
        }
        var i = 1
        while i < scalarsA.count && scalarsA[i] == scalarsB[i] {
            i += 1
        }
        guard i + 1 < scalarsA.count,
              scalarsA[i] == scalarsB[i + 1],
              scalarsA[i + 1] == scalarsB[i]
        else {
            return false
        }
        return scalarsA[(i + 2)...].elementsEqual(scalarsB[(i + 2)...])
    }

    fileprivate static func transpositionSignature(for word: String) -> String? {
        guard word.count >= 7,
              word.unicodeScalars.allSatisfy({
                  ($0.value >= 97 && $0.value <= 122) || ($0.value >= 48 && $0.value <= 57)
              }),
              let first = word.first
        else {
            return nil
        }
        return String(first) + String(word.dropFirst().sorted())
    }

    fileprivate static func isWordScalar(_ scalar: Unicode.Scalar) -> Bool {
        CharacterSet.alphanumerics.contains(scalar)
    }

    fileprivate static func stripInvisibleCharacters(_ text: String) -> String {
        let invisibleScalars: Set<UInt32> = [0x00AD, 0x200B, 0x200C, 0x200D, 0x200E, 0x200F, 0x2060, 0xFEFF]
        guard text.unicodeScalars.contains(where: { invisibleScalars.contains($0.value) }) else {
            return text
        }
        return String(String.UnicodeScalarView(text.unicodeScalars.filter { !invisibleScalars.contains($0.value) }))
    }

    fileprivate static func lenientPercentDecode(_ text: String) -> String {
        if let exact = text.removingPercentEncoding {
            return exact
        }
        var bytes: [UInt8] = []
        let utf8 = Array(text.utf8)
        var i = 0
        while i < utf8.count {
            if utf8[i] == 0x25, i + 2 < utf8.count,
               let hi = hexValue(utf8[i + 1]),
               let lo = hexValue(utf8[i + 2])
            {
                bytes.append((hi << 4) | lo)
                i += 3
            } else {
                bytes.append(utf8[i])
                i += 1
            }
        }
        return String(decoding: bytes, as: UTF8.self)
    }

    private static func hexValue(_ byte: UInt8) -> UInt8? {
        switch byte {
        case 0x30 ... 0x39: return byte - 0x30
        case 0x41 ... 0x46: return byte - 0x41 + 10
        case 0x61 ... 0x66: return byte - 0x61 + 10
        default: return nil
        }
    }
}
