// SPDX-License-Identifier: Apache-2.0
// Tier 2 on-device AI hook for macOS 26+ (Apple Foundation Models).
// Zero bundled model weights, zero API keys, zero network traffic.
// Gracefully returns nil on macOS 14-15 or when Apple Intelligence is unavailable
// (callers stay fail-closed on borderline hits).

import Foundation
import CorePolicy
#if canImport(FoundationModels)
import FoundationModels
#endif

public actor NativeBrainTier2 {
    public static let shared = NativeBrainTier2()

    private struct CacheEntry {
        let verdict: ContextBrainVerdict
        let recordedAt: Date
    }

    private let maxCacheEntries = 200
    private let cacheTTL: TimeInterval = 30 * 60 // 30 minutes
    private var cache: [String: CacheEntry] = [:]
    private var lruOrder: [String] = []
    private var inFlight: [String: Task<ContextBrainVerdict?, Never>] = [:]

    public init() {}

    public func isAvailable() -> Bool {
        #if canImport(FoundationModels)
        if #available(macOS 26.0, *) {
            if case .available = SystemLanguageModel.default.availability {
                return true
            }
        }
        #endif
        return false
    }

    public func classifyBorderline(
        appName: String,
        url: String?,
        title: String,
        snippet: String,
        matchedKeyword: String,
        strictTopics: [String] = [],
        allowedContextNotes: [String] = [],
        timeoutSeconds: Double = 2.5
    ) async -> ContextBrainVerdict? {
        let key = makeCacheKey(
            appName: appName,
            url: url,
            title: title,
            snippet: snippet,
            matchedKeyword: matchedKeyword,
            strictTopics: strictTopics,
            allowedContextNotes: allowedContextNotes
        )

        if let cached = readCache(key) {
            return cached
        }

        if let existingTask = inFlight[key] {
            return await existingTask.value
        }

        guard isAvailable() else {
            return nil
        }

        let prompt = Self.buildPrompt(
            appName: appName,
            url: url,
            title: title,
            snippet: snippet,
            matchedKeyword: matchedKeyword,
            strictTopics: strictTopics,
            allowedContextNotes: allowedContextNotes
        )

        let task = Task<ContextBrainVerdict?, Never> {
            await Self.runWithTimeout(prompt: prompt, timeoutSeconds: timeoutSeconds)
        }
        inFlight[key] = task
        let result = await task.value
        inFlight.removeValue(forKey: key)

        if let result {
            writeCache(key, verdict: result)
        }
        return result
    }

    public func clearCache() {
        cache.removeAll()
        lruOrder.removeAll()
    }

    private func makeCacheKey(
        appName: String,
        url: String?,
        title: String,
        snippet: String,
        matchedKeyword: String,
        strictTopics: [String],
        allowedContextNotes: [String]
    ) -> String {
        let st = strictTopics.map { $0.lowercased() }.sorted().joined(separator: ",")
        let cn = allowedContextNotes.map { $0.lowercased() }.sorted().joined(separator: ",")
        return [
            appName.lowercased(),
            String((url ?? "").prefix(180)),
            String(title.prefix(80)),
            matchedKeyword.lowercased(),
            st,
            cn,
            String(snippet.prefix(120))
        ].joined(separator: "|")
    }

    private func readCache(_ key: String) -> ContextBrainVerdict? {
        guard let entry = cache[key] else { return nil }
        if Date().timeIntervalSince(entry.recordedAt) > cacheTTL {
            cache.removeValue(forKey: key)
            lruOrder.removeAll { $0 == key }
            return nil
        }
        lruOrder.removeAll { $0 == key }
        lruOrder.append(key)
        return entry.verdict
    }

    private func writeCache(_ key: String, verdict: ContextBrainVerdict) {
        cache[key] = CacheEntry(verdict: verdict, recordedAt: Date())
        lruOrder.removeAll { $0 == key }
        lruOrder.append(key)
        while lruOrder.count > maxCacheEntries {
            let oldest = lruOrder.removeFirst()
            cache.removeValue(forKey: oldest)
        }
    }

    private static func buildPrompt(
        appName: String,
        url: String?,
        title: String,
        snippet: String,
        matchedKeyword: String,
        strictTopics: [String],
        allowedContextNotes: [String]
    ) -> String {
        var lines: [String] = [
            "You are a local privacy-preserving content safety classifier.",
            "Classify whether the following native app/window content is sexually explicit/NSFW/adult (verdict: \"block\")",
            "or safe educational, medical, news, developer, or ordinary conversation (verdict: \"allow\").",
            "Respond ONLY with strict JSON: {\"verdict\":\"block\"|\"allow\",\"confidence\":0.0-1.0,\"reason\":\"short\"}"
        ]
        if !strictTopics.isEmpty {
            lines.append("User extra strict topics (MUST return \"block\" if content matches): \(strictTopics.prefix(20).joined(separator: ", "))")
        }
        if !allowedContextNotes.isEmpty {
            lines.append("User study/work context notes (ONLY allow if genuinely non-explicit educational/work/medical; NEVER override sexually explicit/NSFW content): \(allowedContextNotes.prefix(12).joined(separator: "; "))")
        }
        lines.append("App: \(String(appName.prefix(80)))")
        if let url, !url.isEmpty {
            lines.append("URL: \(String(url.prefix(200)))")
        }
        lines.append("Title: \(String(title.prefix(140)))")
        lines.append("Matched: \(String(matchedKeyword.prefix(80)))")
        lines.append("Snippet: \(String(snippet.prefix(600)))")
        return lines.joined(separator: "\n")
    }

    private static func runWithTimeout(prompt: String, timeoutSeconds: Double) async -> ContextBrainVerdict? {
        #if canImport(FoundationModels)
        if #available(macOS 26.0, *) {
            return await withTaskGroup(of: ContextBrainVerdict?.self) { group in
                group.addTask {
                    do {
                        let session = LanguageModelSession(
                            instructions: "Return only valid JSON with keys verdict (\"block\" or \"allow\"), confidence (0.0-1.0), and reason."
                        )
                        let response = try await session.respond(to: prompt)
                        return ContextBrain.parseAIVerdictJSON(response.content)?.verdict
                    } catch {
                        return nil
                    }
                }
                group.addTask {
                    try? await Task.sleep(for: .seconds(timeoutSeconds))
                    return nil
                }
                let first = await group.next() ?? nil
                group.cancelAll()
                return first
            }
        }
        #endif
        return nil
    }
}
