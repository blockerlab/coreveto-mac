import Foundation

/// Layer-by-layer verdict computed deterministically for the Dashboard / Web Filter Rule Tester.
public struct RuleEvaluationResult: Equatable, Sendable {
    public let query: String
    public let isBlocked: Bool
    public let summary: String
    public let layerNotes: [String]
}

/// Evaluates whether a URL/domain or application would be allowed or blocked under a `PolicyConfiguration`.
public enum RuleEvaluator {
    public static func evaluateURL(
        _ rawInput: String,
        configuration: PolicyConfiguration,
        remoteBundle: RemoteBlocklistBundle = .empty,
        at now: Date = Date()
    ) -> RuleEvaluationResult {
        evaluateNavigationURL(
            rawInput,
            configuration: configuration,
            remoteBundle: remoteBundle,
            enforceSafariActiveGuard: false,
            at: now
        )
    }

    /// Evaluates active Safari navigation URLs across blocked domains, remote URL substrings,
    /// `.dmg`/`.pkg` installers, SafeSearch opt-out parameters, and word-boundary keywords.
    public static func evaluateSafariURL(
        _ rawURL: String,
        configuration: PolicyConfiguration,
        remoteBundle: RemoteBlocklistBundle = .empty,
        at now: Date = Date()
    ) -> RuleEvaluationResult {
        evaluateNavigationURL(
            rawURL,
            configuration: configuration,
            remoteBundle: remoteBundle,
            enforceSafariActiveGuard: true,
            at: now
        )
    }

    private static func evaluateNavigationURL(
        _ rawInput: String,
        configuration: PolicyConfiguration,
        remoteBundle: RemoteBlocklistBundle,
        enforceSafariActiveGuard: Bool,
        at now: Date
    ) -> RuleEvaluationResult {
        let cleaned = rawInput.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleaned.isEmpty else {
            return RuleEvaluationResult(query: rawInput, isBlocked: false, summary: "Enter a URL or domain to test.", layerNotes: [])
        }

        let normalizedURL = KeywordMatcher.normalizeWebPattern(cleaned)
        let host = WebFilterPolicy.extractHost(from: normalizedURL) ?? normalizedURL
        var notes: [String] = []
        var blockingReasons: [String] = []

        if configuration.dns.firewallMode == .internetBlackout
            || (configuration.appBlocker.dailySchedule.isActive(at: now) && configuration.appBlocker.dailySchedule.enforcesInternetBlackout)
        {
            blockingReasons.append("PF Firewall: Internet Blackout blocks outbound HTTP/HTTPS (80/443)")
        } else if configuration.dns.firewallMode == .allowlistOnly {
            let domainAllowed = configuration.dns.allowedDomains.contains { allow in
                let a = allow.lowercased()
                return host == a || host.hasSuffix(".\(a)")
            }
            if !domainAllowed {
                blockingReasons.append("PF Firewall (Allowlist-Only): only explicitly allowlisted resolver IPs are permitted on 80/443")
            } else {
                notes.append("PF / No-Images Allowed Domains: matches '\(host)'")
            }
        }

        let matchesException = configuration.webFilter.allowedWebPatterns.contains { pattern in
            let p = KeywordMatcher.normalizeWebPattern(pattern)
            return !p.isEmpty && (normalizedURL == p || normalizedURL.hasPrefix(p + "/") || host == p || host.hasSuffix(".\(p)"))
        }
        if matchesException {
            notes.append("Website Exception (`URLAllowlist`): matches allowlisted pattern")
        }

        let exceptionHosts = Set(configuration.webFilter.allowedWebPatterns.compactMap { WebFilterPolicy.extractHost(from: $0) })
        let hostExempted = exceptionHosts.contains { ex in
            host == ex || host.hasSuffix(".\(ex)") || ex.hasSuffix(".\(host)")
        }

        if configuration.webFilter.hostsProtectionEnabled {
            let hostsSet = configuration.webFilter.effectiveHostBlockedDomains
            if hostsSet.contains(where: { host == $0 || host.hasSuffix(".\($0)") }) {
                blockingReasons.append("/etc/hosts: host '\(host)' sinkholed to 0.0.0.0")
            } else if !hostExempted,
                      let remoteHost = remoteBundle.domains.first(where: { host == $0 || host.hasSuffix(".\($0)") })
            {
                blockingReasons.append("/etc/hosts (GitLab Feed): host '\(remoteHost)' sinkholed to 0.0.0.0")
            }
        }

        if (configuration.browserHardening.managedBrowsersEnabled || enforceSafariActiveGuard) && !matchesException {
            let blockedPatterns = configuration.webFilter.effectiveBlockedDomains.map { $0.lowercased() }
            if blockedPatterns.contains("*") {
                blockingReasons.append("Browser URLBlocklist: wildcard '*' blocks all non-exempt pages")
            } else if let match = blockedPatterns.first(where: { pattern in
                pattern != "*" && (normalizedURL.contains(pattern) || host == pattern || host.hasSuffix(".\(pattern)"))
            }) {
                blockingReasons.append("Browser URLBlocklist: matches rule '\(match)'")
            } else if let highPriorityMatch = remoteBundle.highPriorityDomains.first(where: { host == $0 || host.hasSuffix(".\($0)") }) {
                blockingReasons.append("Remote Feed Domain (High Priority): matches '\(highPriorityMatch)'")
            } else if let remoteDomain = remoteBundle.domains.first(where: { host == $0 || host.hasSuffix(".\($0)") }) {
                blockingReasons.append("Remote Feed Domain: matches '\(remoteDomain)'")
            } else if let communityDomain = remoteBundle.communityDNSDomains.first(where: { host == $0 || host.hasSuffix(".\($0)") }) {
                blockingReasons.append("Community DNS List: matches '\(communityDomain)'")
            } else if let subMatch = remoteBundle.urlSubstrings.first(where: { sub in
                !ContextBrain.ambiguousKeywords.contains(sub)
                    && !RemoteBlocklistParser.noisyRemoteKeywordExclusions.contains(sub)
                    && normalizedURL.contains(sub)
            }) {
                blockingReasons.append("Browser URLBlocklist (URL Substring Feed): matches '*://*/*\(subMatch)*'")
            }

            if configuration.browserHardening.blockInstallerDownloads, isInstallerDownloadURL(cleaned) {
                blockingReasons.append("Installer Download Lock: blocks '.dmg'/'.pkg' package downloads")
            }
            if configuration.webFilter.safeSearchEnforced && configuration.browserHardening.lockSafeSearchURLParameters,
               let bypassPattern = SearchEngineCatalog.matchedSafeSearchBypassPattern(for: cleaned)
            {
                blockingReasons.append("SafeSearch Lock: blocked opt-out parameter matching '\(bypassPattern)'")
            }
        }

        let hardRemoteKeywords = Set(remoteBundle.keywords.filter { ContextBrain.hardExplicitKeywords.contains($0) })
        let hardKeywords = configuration.webFilter.blockedKeywords.union(hardRemoteKeywords)
        let softKeywords = Set(remoteBundle.keywords).subtracting(hardKeywords)
        let keywordScanURL = cleaned.contains("://") ? cleaned : "https://" + normalizedURL
        if let kwHit = KeywordMatcher.findMatch(
            in: [keywordScanURL],
            blockedKeywords: hardKeywords,
            ignoredKeywords: configuration.webFilter.ignoredKeywords,
            allowedWebPatterns: configuration.webFilter.effectiveKeywordExemptAllowedPatterns,
            allowlistExemptsKeywords: configuration.webFilter.allowlistExemptsKeywords
        ) {
            if configuration.webFilter.contextBrainEnabled {
                let eval = ContextBrain.evaluatePageContext(
                    url: keywordScanURL,
                    title: "",
                    text: "",
                    matchedKeywords: [kwHit],
                    isSearchPage: ContextBrain.isSearchQueryURL(keywordScanURL),
                    strictTopics: Array(configuration.webFilter.brainStrictTopics),
                    allowedContextNotes: Array(configuration.webFilter.brainAllowedContextNotes)
                )
                if eval.verdict != .allow {
                    blockingReasons.append("Keyword Matcher: matches word-boundary keyword '\(kwHit)'")
                }
            } else {
                blockingReasons.append("Keyword Matcher: matches word-boundary keyword '\(kwHit)'")
            }
        } else if let softHit = KeywordMatcher.findMatch(
            in: [keywordScanURL],
            blockedKeywords: softKeywords,
            ignoredKeywords: configuration.webFilter.ignoredKeywords,
            allowedWebPatterns: configuration.webFilter.effectiveKeywordExemptAllowedPatterns,
            allowlistExemptsKeywords: configuration.webFilter.allowlistExemptsKeywords
        ) {
            if configuration.webFilter.contextBrainEnabled {
                let eval = ContextBrain.evaluatePageContext(
                    url: keywordScanURL,
                    title: "",
                    text: "",
                    matchedKeywords: [],
                    softKeywords: [softHit],
                    isSearchPage: ContextBrain.isSearchQueryURL(keywordScanURL),
                    strictTopics: Array(configuration.webFilter.brainStrictTopics),
                    allowedContextNotes: Array(configuration.webFilter.brainAllowedContextNotes)
                )
                if eval.verdict != .allow {
                    blockingReasons.append("Smart Shield (Keyword Soft): matches '\(softHit)'")
                }
            } else {
                blockingReasons.append("Keyword Matcher: matches word-boundary keyword '\(softHit)'")
            }
        }

        if blockingReasons.isEmpty {
            if matchesException {
                return RuleEvaluationResult(
                    query: cleaned,
                    isBlocked: false,
                    summary: "Allowed — matched Website Exception (while bypassing DNS/Browser blocks).",
                    layerNotes: notes
                )
            }
            return RuleEvaluationResult(
                query: cleaned,
                isBlocked: false,
                summary: "Allowed by local rules (external Filtering DNS preset \(configuration.dns.provider.displayName) still screens domain categories upstream).",
                layerNotes: notes
            )
        }

        return RuleEvaluationResult(
            query: cleaned,
            isBlocked: true,
            summary: blockingReasons.first ?? "Blocked",
            layerNotes: blockingReasons + notes
        )
    }

    private static func isInstallerDownloadURL(_ rawURL: String) -> Bool {
        let withScheme = rawURL.contains("://") ? rawURL : "https://\(rawURL)"
        if let path = URLComponents(string: withScheme)?.path.lowercased() {
            if path.hasSuffix(".dmg") || path.hasSuffix(".pkg") {
                return true
            }
        }
        let lower = rawURL.lowercased()
        return lower.contains(".dmg?") || lower.contains(".pkg?")
    }
}
