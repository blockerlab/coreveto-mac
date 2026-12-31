// SPDX-License-Identifier: Apache-2.0
import Foundation
import Testing
@testable import CorePolicy
@testable import coreguardd

@Suite("Native Messaging Host (com.blockerlab.coreguard) & Cross-Platform Manifests")
struct NativeMessagingProtocolTests {

    @Test("NativeMessagingFraming round-trips 4-byte little-endian frames and rejects oversize payloads")
    func framingRoundTrip() throws {
        let payload = Data("{\"v\":1,\"op\":\"hello\"}".utf8)
        let encoded = try NativeMessagingFraming.encodeFrame(payload)
        #expect(encoded.count == 4 + payload.count)
        let decoded = try NativeMessagingFraming.decodeFrame(from: encoded)
        #expect(decoded?.payload == payload)
        #expect(decoded?.consumed == encoded.count)

        let oversize = Data(repeating: 0x41, count: NativeMessagingFraming.maxFrameBytes + 1)
        #expect(throws: NativeMessagingFraming.FramingError.self) {
            _ = try NativeMessagingFraming.encodeFrame(oversize)
        }
        // Incomplete header returns nil
        #expect(try NativeMessagingFraming.decodeFrame(from: Data([1, 2])) == nil)
    }

    @Test("NativeMessagingDispatcher handles hello, heartbeat.ping, selectors.add, and rejects bad payloads")
    func dispatcherRPC() async throws {
        actor Recorder {
            var seenHeartbeat = false
            var seenSelectorHost = ""
            var seenSelector = ""
            func markHeartbeat() { seenHeartbeat = true }
            func recordSelector(_ host: String, _ sel: String) {
                seenSelectorHost = host
                seenSelector = sel
            }
        }
        let rec = Recorder()
        let dispatcher = NativeMessagingDispatcher { req in
            switch req {
            case .ping:
                return .pong(version: "1.13.0")
            case .reportExtensionHeartbeat:
                await rec.markHeartbeat()
                return .pong(version: "1.13.0")
            case let .addExtensionCosmeticSelector(host, sel):
                await rec.recordSelector(host, sel)
                return .ok
            default:
                return .ok
            }
        }

        let helloReq = NativeMessagingRequest(id: "1", op: "hello")
        let helloResp = try #require(try JSONSerialization.jsonObject(with: await dispatcher.handle(helloReq)) as? [String: Any])
        #expect(helloResp["ok"] as? Bool == true)
        #expect((helloResp["result"] as? [String: Any])?["hostVersion"] as? String == "1.13.0")

        let hbReq = NativeMessagingRequest(
            id: "2",
            op: "heartbeat.ping",
            payload: ["extensionId": .string("ojggippnioiklpoieenpbgkndnnmobel"), "dnrRuleCount": .int(12)]
        )
        let hbResp = try #require(try JSONSerialization.jsonObject(with: await dispatcher.handle(hbReq)) as? [String: Any])
        #expect(hbResp["ok"] as? Bool == true)
        #expect(await rec.seenHeartbeat == true)

        let selReq = NativeMessagingRequest(
            id: "3",
            op: "selectors.add",
            payload: ["host": .string("youtube.com"), "selector": .string("#related")]
        )
        let selResp = try #require(try JSONSerialization.jsonObject(with: await dispatcher.handle(selReq)) as? [String: Any])
        #expect(selResp["ok"] as? Bool == true)
        #expect(await rec.seenSelectorHost == "youtube.com")
        #expect(await rec.seenSelector == "#related")

        let badSel = NativeMessagingRequest(id: "4", op: "selectors.add", payload: ["host": .string("youtube.com")])
        let badResp = try #require(try JSONSerialization.jsonObject(with: await dispatcher.handle(badSel)) as? [String: Any])
        #expect(badResp["ok"] as? Bool == false)
        #expect(badResp["errorCode"] as? String == "ERR_INVALID_PAYLOAD")
    }

    @Test("NativeMessagingDispatcher rules.pull returns full companion policy within frame budget")
    func dispatcherRulesPull() async throws {
        var config = PolicyConfiguration.default
        config.webFilter.blockedDomains = ["pull-test.example"]
        config.webFilter.blockedKeywords = ["pullbadword"]
        config.webFilter.safeSearchEnforced = true
        config.browserHardening.blockPageStyle = .simple

        let engine = PolicyEngine(configuration: config)
        let snap = DaemonSnapshot(
            daemonVersion: "1.13.0",
            pid: 1,
            isRunningAsRoot: false,
            serverTimestamp: Date(),
            engine: engine,
            installedProfileIdentifiers: [],
            dnsProfileRemovalPasscodeConfigured: false,
            browserProfileRemovalPasscodeConfigured: false,
            remoteListsStatus: RemoteBlocklistStatus(),
            resourceProtectorErrors: [:],
            daemonHasFullDiskAccess: false
        )
        let bundle = RemoteBlocklistBundle(
            revisionID: "rev-pull",
            highPriorityDomains: ["remote-pull.example"],
            domains: [],
            communityDNSDomains: [],
            customSubscriptionDomains: [],
            customBlockedIPRanges: [],
            keywords: ["remotepullkw"],
            urlSubstrings: [],
            unmanagedBrowserTokens: []
        )

        let dispatcher = NativeMessagingDispatcher { req in
            if case .getRemoteBlocklistBundle = req {
                return .remoteBlocklistBundle(bundle, snapshot: snap)
            }
            return .snapshot(snap)
        }

        let pullData = await dispatcher.handle(NativeMessagingRequest(id: "5", op: "rules.pull"))
        #expect(pullData.count <= NativeMessagingFraming.maxFrameBytes)
        let pullObj = try #require(try JSONSerialization.jsonObject(with: pullData) as? [String: Any])
        #expect(pullObj["ok"] as? Bool == true)
        let result = try #require(pullObj["result"] as? [String: Any])
        let policy = try #require(result["policy"] as? [String: Any])
        let blocked = Set(policy["blockedDomains"] as? [String] ?? [])
        let keywords = Set(policy["fleeKeywords"] as? [String] ?? [])
        #expect(blocked.contains("pull-test.example"))
        #expect(blocked.contains("remote-pull.example"))
        #expect(keywords.contains("pullbadword"))
        #expect(keywords.contains("remotepullkw"))
        #expect(policy["safeSearch"] as? Bool == true)
        #expect(policy["blockPageStyle"] as? String == "simple")
    }

    @Test("BrowserPolicyWriter writes NativeMessagingHosts manifests pinning custom local Edge dev ID and cleans up on teardown")
    func writesNativeMessagingManifests() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("cg-nm-test-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let env = EnforcementEnvironment.testing(rootURL: root)
        var config = PolicyConfiguration.default
        let devEdgeID = "bcbficpjcjpfgfkmbbflkplkdnckimjb"
        config.browserHardening.companionExtensionID = devEdgeID
        config.browserHardening.distractionRemovalPresets = [.youtubeShorts]

        let writer = BrowserPolicyWriter()
        try writer.sync(config: config, in: env, writeFirefoxIfMissingBundle: true)

        for target in env.nativeMessagingManifestTargets {
            let data = try Data(contentsOf: target.url)
            let obj = try #require(try JSONSerialization.jsonObject(with: data) as? [String: Any])
            #expect(obj["name"] as? String == CoreGuardPaths.nativeHostName)
            #expect(obj["type"] as? String == "stdio")
            if target.isFirefox {
                let allowed = Set(obj["allowed_extensions"] as? [String] ?? [])
                #expect(allowed.contains(BrowserExtensionParser.coreVetoFirefoxExtensionID))
            } else {
                let origins = Set(obj["allowed_origins"] as? [String] ?? [])
                #expect(origins.contains("chrome-extension://\(BrowserExtensionParser.coreVetoChromeExtensionID)/"))
                #expect(origins.contains("chrome-extension://\(BrowserExtensionParser.coreVetoEdgeExtensionID)/"))
                #expect(origins.contains("chrome-extension://\(devEdgeID)/"))
            }
        }

        try writer.teardown(in: env)
        for target in env.nativeMessagingManifestTargets {
            #expect(!FileManager.default.fileExists(atPath: target.url.path))
        }
    }
}
