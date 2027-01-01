import Foundation

/// Filtering DoH DNS providers supported by CoreGuard.
public enum DNSProvider: Codable, Equatable, Hashable, Sendable {
    case cleanBrowsingFamily
    case cleanBrowsingAdult
    case cloudflareFamily
    case adGuardFamily
    case controlDFamily
    case quad9
    case customDoH(displayName: String, serverURL: String, serverAddresses: [String])

    public var displayName: String {
        switch self {
        case .cleanBrowsingFamily:
            return "CleanBrowsing Family"
        case .cleanBrowsingAdult:
            return "CleanBrowsing Adult"
        case .cloudflareFamily:
            return "Cloudflare Family (1.1.1.3)"
        case .adGuardFamily:
            return "AdGuard Family"
        case .controlDFamily:
            return "Control D Family"
        case .quad9:
            return "Quad9 Security"
        case let .customDoH(displayName, _, _):
            return displayName
        }
    }

    public var serverURL: String {
        switch self {
        case .cleanBrowsingFamily:
            return "https://doh.cleanbrowsing.org/doh/family-filter/"
        case .cleanBrowsingAdult:
            return "https://doh.cleanbrowsing.org/doh/adult-filter/"
        case .cloudflareFamily:
            return "https://family.cloudflare-dns.com/dns-query"
        case .adGuardFamily:
            return "https://family.adguard-dns.com/dns-query"
        case .controlDFamily:
            return "https://freedns.controld.com/family"
        case .quad9:
            return "https://dns.quad9.net/dns-query"
        case let .customDoH(_, serverURL, _):
            return serverURL
        }
    }

    public var serverAddresses: [String] {
        switch self {
        case .cleanBrowsingFamily:
            return ["185.228.168.168", "185.228.169.168", "2a0d:2a00:1::", "2a0d:2a00:2::"]
        case .cleanBrowsingAdult:
            return ["185.228.168.10", "185.228.169.11", "2a0d:2a00:1::1", "2a0d:2a00:2::1"]
        case .cloudflareFamily:
            return ["1.1.1.3", "1.0.0.3", "2606:4700:4700::1113", "2606:4700:4700::1003"]
        case .adGuardFamily:
            return ["94.140.14.15", "94.140.15.16", "2a10:50c0::bad1:ff", "2a10:50c0::bad2:ff"]
        case .controlDFamily:
            return ["76.76.2.4", "76.76.10.4", "2606:1a40::4", "2606:1a40:1::4"]
        case .quad9:
            return ["9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9"]
        case let .customDoH(_, _, serverAddresses):
            return serverAddresses
        }
    }

    /// Official NextDNS anycast IPv4 and IPv6 endpoints for direct-IP DoH transport.
    public static let nextDNSServerAddresses: [String] = [
        "45.90.28.0",
        "45.90.30.0",
        "2a07:a8c0::",
        "2a07:a8c1::",
    ]

    /// Normalizes a 6-character hex NextDNS profile ID or pasted `dns.nextdns.io/<id>` URL.
    public static func normalizeNextDNSProfileID(_ raw: String) -> String? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }

        let candidate: String
        let lower = trimmed.lowercased()
        if lower.contains("://") || lower.hasPrefix("dns.nextdns.io") {
            let normalizedURLString = lower.contains("://") ? trimmed : "https://\(trimmed)"
            guard let url = URL(string: normalizedURLString),
                  url.host?.lowercased() == "dns.nextdns.io",
                  let pathPart = url.pathComponents.first(where: { $0 != "/" && !$0.isEmpty })
            else {
                return nil
            }
            candidate = pathPart.lowercased()
        } else {
            candidate = lower
        }

        guard candidate.count == 6,
              candidate.unicodeScalars.allSatisfy({ scalar in
                  (scalar >= "0" && scalar <= "9") || (scalar >= "a" && scalar <= "f")
              })
        else {
            return nil
        }
        return candidate
    }

    /// Builds a `customDoH` provider configured for NextDNS using a validated 6-char hex profile ID.
    public static func nextDNS(profileID raw: String) -> DNSProvider? {
        guard let id = normalizeNextDNSProfileID(raw) else { return nil }
        return .customDoH(
            displayName: "NextDNS (\(id))",
            serverURL: "https://dns.nextdns.io/\(id)",
            serverAddresses: nextDNSServerAddresses
        )
    }

    /// Extracts the normalized 6-char hex NextDNS profile ID if this provider points to `dns.nextdns.io`.
    public var extractedNextDNSProfileID: String? {
        guard case let .customDoH(_, serverURL, _) = self,
              let url = URL(string: serverURL),
              url.host?.lowercased() == "dns.nextdns.io"
        else {
            return nil
        }
        return Self.normalizeNextDNSProfileID(serverURL)
    }

    /// Validates custom DoH settings before accepting them into policy state.
    public func validate() throws {
        guard case let .customDoH(displayName, serverURL, serverAddresses) = self else {
            return
        }
        guard !displayName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw PolicyError.invalidDNSProviderConfiguration("Display name must not be empty.")
        }
        guard let url = URL(string: serverURL),
              url.scheme?.lowercased() == "https",
              let host = url.host,
              !host.isEmpty
        else {
            throw PolicyError.invalidDNSProviderConfiguration("Custom DoH server URL must use https:// with a valid host.")
        }
        guard !serverAddresses.isEmpty,
              serverAddresses.allSatisfy({ !$0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty })
        else {
            throw PolicyError.invalidDNSProviderConfiguration("At least one valid DNS IP address is required.")
        }
    }
}

/// Packet-filter network firewall tiers managed by `coreguardd`.
public enum FirewallMode: String, Codable, Equatable, Hashable, Sendable, CaseIterable {
    /// Locks outbound port 53/853 to the active filtering DNS.
    case standard
    /// Also blocks UDP 443 (QUIC) and known public unfiltered DoH server IPs on port 443.
    case strictAntiBypass
    /// Allowlist-only mode: blocks all outbound HTTP/HTTPS (80/443) except allowed resolver/site IPs.
    case allowlistOnly
    /// Complete outbound HTTP/HTTPS (80/443) internet blackout.
    case internetBlackout

    public var displayName: String {
        switch self {
        case .standard:
            return "Standard DNS Lock"
        case .strictAntiBypass:
            return "Strong Anti-Bypass (Recommended)"
        case .allowlistOnly:
            return "Allowlist Only (Strict Web Lock)"
        case .internetBlackout:
            return "Internet Blackout (Cut Web Traffic)"
        }
    }

    public var summary: String {
        switch self {
        case .standard:
            return "Locks direct DNS traffic to your chosen filtering provider. Does not block normal websites."
        case .strictAntiBypass:
            return "Prevents browsers and apps from bypassing your DNS filter via encrypted channels. Normal websites continue working."
        case .allowlistOnly:
            return "Emergency lockdown: blocks all websites except your explicitly allowed sites."
        case .internetBlackout:
            return "Emergency lockdown: blocks all outbound web traffic system-wide."
        }
    }

    public var strictnessRank: Int {
        switch self {
        case .standard: return 0
        case .strictAntiBypass: return 1
        case .allowlistOnly: return 2
        case .internetBlackout: return 3
        }
    }
}

/// Curated 1-click domain and companion-app blocklist packs.
public enum BlocklistCategoryPack: String, Codable, Equatable, Hashable, Sendable, CaseIterable {
    case socialMedia
    case videoStreaming
    case gamingAndChat
    case vpnAndProxies
    case unmoderatedAITools
    case adultAndMixed

    public var displayName: String {
        switch self {
        case .socialMedia: return "Social Media"
        case .videoStreaming: return "Video & Streaming"
        case .gamingAndChat: return "Gaming & Chat"
        case .vpnAndProxies: return "Web Proxies, Viewers & VPN Portals"
        case .unmoderatedAITools: return "Unmoderated AI Companion & Image Sites"
        case .adultAndMixed: return "Adult & Mixed Platforms"
        }
    }

    public var summary: String {
        switch self {
        case .socialMedia: return "X/Twitter, Instagram, TikTok, Reddit, Facebook, Threads"
        case .videoStreaming: return "YouTube, Twitch, Netflix, Kick, Dailymotion"
        case .gamingAndChat: return "Steam, Epic Games, Discord, Battle.net, Roblox"
        case .vpnAndProxies: return "Web proxy unblockers, anonymous social viewers, and consumer VPN portals"
        case .unmoderatedAITools: return "Unfiltered AI companion and image-generation sites"
        case .adultAndMixed: return "High-risk adult subscription and imageboard platforms"
        }
    }

    public var domains: Set<String> {
        switch self {
        case .socialMedia:
            return ["x.com", "twitter.com", "instagram.com", "tiktok.com", "reddit.com", "old.reddit.com", "facebook.com", "threads.net", "bsky.app"]
        case .videoStreaming:
            return ["youtube.com", "youtu.be", "m.youtube.com", "twitch.tv", "netflix.com", "kick.com", "dailymotion.com", "vimeo.com"]
        case .gamingAndChat:
            return ["steampowered.com", "steamcommunity.com", "epicgames.com", "discord.com", "discord.gg", "battle.net", "roblox.com"]
        case .vpnAndProxies:
            return [
                "nordvpn.com", "expressvpn.com", "mullvad.net", "protonvpn.com",
                "hide.me", "croxyproxy.com", "kproxy.com", "hidester.com",
                "4everproxy.com", "blockaway.net", "proxyium.com", "plainproxies.com",
                "megaproxy.com", "picuki.com", "sotwe.com", "twuko.com", "urlebird.com",
            ]
        case .unmoderatedAITools:
            return [
                "agnai.chat", "candy.ai", "cfake.com", "chub.ai", "civitai.com",
                "dreamgf.ai", "fantacy.ai", "harpy.chat", "icegirls.ai", "kupid.ai",
                "muah.ai", "nastia.ai", "risuai.xyz", "seduced.ai", "soulgen.ai",
                "soulgen.net", "undress.ai", "undress.app", "venus.chub.ai",
            ]
        case .adultAndMixed:
            return ["onlyfans.com", "fansly.com", "chaturbate.com", "stripchat.com", "4chan.org", "4channel.org", "rule34.xxx"]
        }
    }

    public var defaultAppNames: Set<String> {
        switch self {
        case .gamingAndChat:
            return ["Steam", "Epic Games Launcher", "Discord", "Battle.net", "Roblox"]
        default:
            return []
        }
    }
}

/// Mixed-content social/chat platforms where adult material is reachable through both a native app
/// and a web version. Each service has its own switch (off by default) with an explicit `MixedServiceScope`.
public enum MixedService: String, Codable, Equatable, Hashable, Sendable, CaseIterable {
    case telegram
    case reddit
    case discord
    case xTwitter
    case instagram
    case tiktok
    case snapchat
    case tumblr

    public var displayName: String {
        switch self {
        case .telegram: return "Telegram"
        case .reddit: return "Reddit"
        case .discord: return "Discord"
        case .xTwitter: return "X (Twitter)"
        case .instagram: return "Instagram"
        case .tiktok: return "TikTok"
        case .snapchat: return "Snapchat"
        case .tumblr: return "Tumblr"
        }
    }

    public var summary: String {
        switch self {
        case .telegram: return "Telegram Desktop & Mac apps, web.telegram.org, t.me links"
        case .reddit: return "reddit.com and its CDNs, plus the iPhone/iPad Reddit app on Apple Silicon (no official Mac app)"
        case .discord: return "Discord desktop app, discord.com web client, invite links and CDN"
        case .xTwitter: return "X/Twitter Mac app, x.com, twitter.com, t.co and image/video CDN"
        case .instagram: return "Instagram iPhone/iPad app on Apple Silicon, instagram.com and CDN"
        case .tiktok: return "TikTok iPhone/iPad app on Apple Silicon, tiktok.com and CDN"
        case .snapchat: return "Snapchat iPhone/iPad app on Apple Silicon and web.snapchat.com"
        case .tumblr: return "Tumblr app and tumblr.com"
        }
    }

    /// Hostnames blocked in `/etc/hosts` and browser policies for the web version. `/etc/hosts` has no
    /// wildcard support, so well-known subdomains are listed explicitly (browser policies cover subdomains).
    public var domains: Set<String> {
        switch self {
        case .telegram:
            return [
                "telegram.org", "web.telegram.org", "k.web.telegram.org", "z.web.telegram.org",
                "a.web.telegram.org", "desktop.telegram.org", "t.me", "telegram.me", "telegram.dog",
                "telegra.ph", "telesco.pe", "tdesktop.com", "cdn-telegram.org",
            ]
        case .reddit:
            return [
                "reddit.com", "old.reddit.com", "new.reddit.com", "i.reddit.com", "m.reddit.com",
                "np.reddit.com", "sh.reddit.com", "amp.reddit.com", "oauth.reddit.com", "gateway.reddit.com",
                "redd.it", "i.redd.it", "v.redd.it", "preview.redd.it", "external-preview.redd.it",
                "redditmedia.com", "redditstatic.com",
            ]
        case .discord:
            return [
                "discord.com", "canary.discord.com", "ptb.discord.com", "discord.gg", "gateway.discord.gg",
                "discordapp.com", "cdn.discordapp.com", "discordapp.net", "media.discordapp.net",
                "discord.media", "discord.gift", "discord.new",
            ]
        case .xTwitter:
            return [
                "x.com", "mobile.x.com", "api.x.com", "twitter.com", "mobile.twitter.com", "api.twitter.com",
                "t.co", "twimg.com", "pbs.twimg.com", "video.twimg.com", "abs.twimg.com",
            ]
        case .instagram:
            return ["instagram.com", "i.instagram.com", "graph.instagram.com", "cdninstagram.com", "instagr.am"]
        case .tiktok:
            return ["tiktok.com", "m.tiktok.com", "vm.tiktok.com", "tiktokcdn.com", "tiktokv.com"]
        case .snapchat:
            return ["snapchat.com", "web.snapchat.com", "accounts.snapchat.com", "sc-cdn.net"]
        case .tumblr:
            return ["tumblr.com", "api.tumblr.com", "assets.tumblr.com"]
        }
    }

    /// Process names and bundle identifiers terminated 24/7 when the native app scope is enabled.
    /// Matching is exact (case-insensitive) against name, bundle ID, or `.app` folder name.
    public var appTokens: Set<String> {
        switch self {
        case .telegram:
            return ["Telegram", "Telegram Desktop", "ru.keepcoder.Telegram", "org.telegram.desktop", "ph.telegra.Telegraph"]
        case .reddit:
            return ["Reddit", "com.reddit.Reddit"]
        case .discord:
            return ["Discord", "Discord PTB", "Discord Canary", "com.hnc.Discord", "com.hammerandchisel.discord"]
        case .xTwitter:
            return ["Twitter", "com.atebits.Tweetie2"]
        case .instagram:
            return ["Instagram", "com.burbn.instagram"]
        case .tiktok:
            return ["TikTok", "com.zhiliaoapp.musically"]
        case .snapchat:
            return ["Snapchat", "com.toyopagroup.picaboo"]
        case .tumblr:
            return ["Tumblr", "com.tumblr.tumblr"]
        }
    }
}

/// Where a `MixedService` block applies.
public enum MixedServiceScope: String, Codable, Equatable, Hashable, Sendable, CaseIterable {
    /// Terminates the native/installed app AND blocks the web version in every browser.
    case appAndWeb
    /// Terminates only the native/installed app; the web version stays reachable.
    case appOnly
    /// Blocks only the web version (hosts file + browser policies + Safari URL guard); the app may run.
    case webOnly

    public var displayName: String {
        switch self {
        case .appAndWeb: return "App + Web"
        case .appOnly: return "App only"
        case .webOnly: return "Web only"
        }
    }

    public var blocksApp: Bool { self == .appAndWeb || self == .appOnly }
    public var blocksWeb: Bool { self == .appAndWeb || self == .webOnly }

    /// `true` when `self` blocks everything `other` blocks (switching to it is a pure tightening).
    public func covers(_ other: MixedServiceScope) -> Bool {
        (!other.blocksApp || blocksApp) && (!other.blocksWeb || blocksWeb)
    }
}

/// One enabled `MixedService` switch together with its scope.
public struct MixedServiceBlock: Codable, Equatable, Hashable, Sendable {
    public var service: MixedService
    public var scope: MixedServiceScope

    public init(service: MixedService, scope: MixedServiceScope = .appAndWeb) {
        self.service = service
        self.scope = scope
    }
}

/// Scope controlling where blocked keywords are enforced.
public enum KeywordBlockingScope: String, Codable, Equatable, Hashable, Sendable, CaseIterable {
    case browsersAndWebApps
    case allApps

    public var displayName: String {
        switch self {
        case .browsersAndWebApps:
            return "Browsers & In-App Web Apps (Recommended)"
        case .allApps:
            return "All Apps (System-Wide)"
        }
    }

    public var shortDisplayName: String {
        switch self {
        case .browsersAndWebApps:
            return "Browsers & In-App Web Apps"
        case .allApps:
            return "All Apps (System-Wide)"
        }
    }

    public var strictnessRank: Int {
        switch self {
        case .browsersAndWebApps: return 1
        case .allApps: return 2
        }
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        let raw = try container.decode(String.self)
        switch raw {
        case "browsersOnly", "browsersOnlyURLs", "browsersAndApps", "browsersAndWebApps":
            self = .browsersAndWebApps
        case "browsersAndWindowContent", "allApps":
            self = .allApps
        default:
            self = .browsersAndWebApps
        }
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(rawValue)
    }
}

/// Controls how CoreGuard responds when a blocked keyword appears inside a non-browser app window
/// (such as AI assistants, editors, chat apps, or terminals) while Live Window Content scanning is active.
public enum NonBrowserKeywordAction: String, Codable, Equatable, Hashable, Sendable, CaseIterable {
    case warnOnly
    case hideApp
    case gracePeriodThenClose
    case closeImmediately

    public var displayName: String {
        switch self {
        case .warnOnly:
            return "Warn Only"
        case .hideApp:
            return "Hide App"
        case .gracePeriodThenClose:
            return "5s Grace, Then Close"
        case .closeImmediately:
            return "Close Immediately"
        }
    }

    public var summary: String {
        switch self {
        case .warnOnly:
            return "Shows a floating warning banner and logs the match without hiding or closing the app."
        case .hideApp:
            return "Immediately hides the app (⌘H) and warns you while preserving unsaved work."
        case .gracePeriodThenClose:
            return "Shows a 5-second non-focus-stealing countdown so you can clear accidental text; closes the app if the keyword stays on screen."
        case .closeImmediately:
            return "Strict zero-tolerance mode — terminates the non-browser app immediately on the first match."
        }
    }

    public var strictnessRank: Int {
        switch self {
        case .warnOnly: return 0
        case .hideApp: return 1
        case .gracePeriodThenClose: return 2
        case .closeImmediately: return 3
        }
    }
}

/// Controls whether newly downloaded or unlisted third-party apps can launch.
public enum NewAppGuardMode: String, Codable, Equatable, Hashable, Sendable, CaseIterable {
    /// Any app not explicitly blocked may launch.
    case off
    /// Dry-run learning mode: logs unapproved apps & dev tools to the Inbox without terminating them.
    case auditLearning
    /// Blocks new/unlisted apps until explicitly approved after waiting out the Cooldown Delay.
    case delayBeforeLaunch
    /// Completely locks out all new/unlisted apps until New App Guard is stepped down via cooldown.
    case lockCompletely

    public var displayName: String {
        switch self {
        case .off:
            return "Off"
        case .auditLearning:
            return "Audit Learning (Dry-Run Inbox)"
        case .delayBeforeLaunch:
            return "Smart Quarantine (Cooldown Before Launch)"
        case .lockCompletely:
            return "Lock All New Apps Completely"
        }
    }

    public var summary: String {
        switch self {
        case .off:
            return "Newly installed apps can launch immediately unless blocked by name or browser rules."
        case .auditLearning:
            return "Logs unapproved apps and developer tools to the Unified Inbox without killing them. Zero-delay approval while learning."
        case .delayBeforeLaunch:
            return "Unapproved apps and DMGs are blocked until approved after waiting out your Cooldown Delay."
        case .lockCompletely:
            return "Completely prevents launching any app outside your pre-lock baseline."
        }
    }

    public var strictnessRank: Int {
        switch self {
        case .off: return 0
        case .auditLearning: return 1
        case .delayBeforeLaunch: return 2
        case .lockCompletely: return 3
        }
    }
}

/// Recurring daily/weekday schedule window for automatic Focus Mode, Internet Curfew, or Screen Lock.
public struct DailyScheduleWindow: Codable, Equatable, Hashable, Sendable {
    public var enabled: Bool
    public var startHour: Int
    public var startMinute: Int
    public var endHour: Int
    public var endMinute: Int
    public var activeWeekdays: Set<Int>
    public var enforcesInternetBlackout: Bool
    public var enforcesFocusAppsAndWeb: Bool
    public var enforcesScreenLock: Bool
    public var enforcesFrozenScreenOverlay: Bool

    public init(
        enabled: Bool = false,
        startHour: Int = 22,
        startMinute: Int = 0,
        endHour: Int = 6,
        endMinute: Int = 30,
        activeWeekdays: Set<Int> = Set(1 ... 7),
        enforcesInternetBlackout: Bool = false,
        enforcesFocusAppsAndWeb: Bool = true,
        enforcesScreenLock: Bool = false,
        enforcesFrozenScreenOverlay: Bool = false
    ) {
        self.enabled = enabled
        self.startHour = max(0, min(23, startHour))
        self.startMinute = max(0, min(59, startMinute))
        self.endHour = max(0, min(23, endHour))
        self.endMinute = max(0, min(59, endMinute))
        let filteredDays = Set(activeWeekdays.filter { (1 ... 7).contains($0) })
        self.activeWeekdays = filteredDays.isEmpty ? Set(1 ... 7) : filteredDays
        self.enforcesInternetBlackout = enforcesInternetBlackout
        self.enforcesFocusAppsAndWeb = enforcesFocusAppsAndWeb
        self.enforcesScreenLock = enforcesScreenLock
        self.enforcesFrozenScreenOverlay = enforcesFrozenScreenOverlay
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let enabled = try c.decode(Bool.self, forKey: .enabled)
        let startHour = try c.decode(Int.self, forKey: .startHour)
        let startMinute = try c.decode(Int.self, forKey: .startMinute)
        let endHour = try c.decode(Int.self, forKey: .endHour)
        let endMinute = try c.decode(Int.self, forKey: .endMinute)
        let days = try c.decodeIfPresent(Set<Int>.self, forKey: .activeWeekdays) ?? Set(1 ... 7)
        let blackout = try c.decode(Bool.self, forKey: .enforcesInternetBlackout)
        let focus = try c.decode(Bool.self, forKey: .enforcesFocusAppsAndWeb)
        let screenLock = try c.decodeIfPresent(Bool.self, forKey: .enforcesScreenLock) ?? false
        let frozenOverlay = try c.decodeIfPresent(Bool.self, forKey: .enforcesFrozenScreenOverlay) ?? false
        self.init(
            enabled: enabled,
            startHour: startHour,
            startMinute: startMinute,
            endHour: endHour,
            endMinute: endMinute,
            activeWeekdays: days,
            enforcesInternetBlackout: blackout,
            enforcesFocusAppsAndWeb: focus,
            enforcesScreenLock: screenLock,
            enforcesFrozenScreenOverlay: frozenOverlay
        )
    }

    public func isActive(at date: Date, calendar: Calendar = .current) -> Bool {
        guard enabled else { return false }
        let comps = calendar.dateComponents([.hour, .minute, .weekday], from: date)
        let currentMinutes = (comps.hour ?? 0) * 60 + (comps.minute ?? 0)
        let weekday = comps.weekday ?? 1
        let startTotal = startHour * 60 + startMinute
        let endTotal = endHour * 60 + endMinute

        if startTotal == endTotal {
            return activeWeekdays.contains(weekday)
        }
        if startTotal < endTotal {
            return activeWeekdays.contains(weekday) && currentMinutes >= startTotal && currentMinutes < endTotal
        } else {
            if currentMinutes >= startTotal {
                return activeWeekdays.contains(weekday)
            }
            if currentMinutes < endTotal {
                let yesterday = weekday == 1 ? 7 : weekday - 1
                return activeWeekdays.contains(yesterday)
            }
            return false
        }
    }

    public var formattedRange: String {
        String(format: "%02d:%02d – %02d:%02d", startHour, startMinute, endHour, endMinute)
    }
}

/// DNS, DoH profile, and pf firewall enforcement configuration.
public struct DNSPolicy: Codable, Equatable, Sendable {
    public var enforcementEnabled: Bool
    public var provider: DNSProvider
    public var pfPortBlockEnabled: Bool
    public var captivePortalBypassAllowed: Bool
    public var firewallMode: FirewallMode
    public var blockQUICAndDoHBypassIPs: Bool
    public var blockVPNDatacenterIPRanges: Bool
    public var allowedDomains: Set<String>
    public var allowQUICCompatibilityOptOut: Bool

    public init(
        enforcementEnabled: Bool = false,
        provider: DNSProvider = .cleanBrowsingFamily,
        pfPortBlockEnabled: Bool = false,
        captivePortalBypassAllowed: Bool = true,
        firewallMode: FirewallMode = .standard,
        blockQUICAndDoHBypassIPs: Bool = false,
        blockVPNDatacenterIPRanges: Bool = false,
        allowedDomains: Set<String> = [],
        allowQUICCompatibilityOptOut: Bool = false
    ) {
        self.enforcementEnabled = enforcementEnabled
        self.provider = provider
        self.pfPortBlockEnabled = pfPortBlockEnabled
        self.captivePortalBypassAllowed = captivePortalBypassAllowed
        self.firewallMode = firewallMode
        self.blockQUICAndDoHBypassIPs = blockQUICAndDoHBypassIPs
        self.blockVPNDatacenterIPRanges = blockVPNDatacenterIPRanges
        self.allowedDomains = allowedDomains
        self.allowQUICCompatibilityOptOut = allowQUICCompatibilityOptOut
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.enforcementEnabled = try c.decode(Bool.self, forKey: .enforcementEnabled)
        self.provider = try c.decode(DNSProvider.self, forKey: .provider)
        self.pfPortBlockEnabled = try c.decode(Bool.self, forKey: .pfPortBlockEnabled)
        self.captivePortalBypassAllowed = try c.decodeIfPresent(Bool.self, forKey: .captivePortalBypassAllowed) ?? true
        self.firewallMode = try c.decodeIfPresent(FirewallMode.self, forKey: .firewallMode) ?? .standard
        self.blockQUICAndDoHBypassIPs = try c.decodeIfPresent(Bool.self, forKey: .blockQUICAndDoHBypassIPs) ?? false
        self.blockVPNDatacenterIPRanges = try c.decodeIfPresent(Bool.self, forKey: .blockVPNDatacenterIPRanges) ?? false
        self.allowedDomains = try c.decodeIfPresent(Set<String>.self, forKey: .allowedDomains) ?? []
        self.allowQUICCompatibilityOptOut = try c.decodeIfPresent(Bool.self, forKey: .allowQUICCompatibilityOptOut) ?? false
    }

    public var hasActiveRestrictions: Bool {
        enforcementEnabled
            || pfPortBlockEnabled
            || firewallMode != .standard
            || blockQUICAndDoHBypassIPs
            || blockVPNDatacenterIPRanges
    }

    /// True when the full anti-bypass DNS + firewall stack is active without QUIC compatibility opt-out.
    public var isFullAntiBypassActive: Bool {
        enforcementEnabled
            && pfPortBlockEnabled
            && blockQUICAndDoHBypassIPs
            && firewallMode.strictnessRank >= FirewallMode.strictAntiBypass.strictnessRank
            && !allowQUICCompatibilityOptOut
    }

    /// True when Emergency Internet Lockdown (`allowlistOnly` or `internetBlackout`) is active.
    public var isEmergencyLockdownActive: Bool {
        firewallMode == .allowlistOnly || firewallMode == .internetBlackout
    }
}

/// Domain, keyword, SafeSearch, exceptions, search-engine control, category packs, and hosts filtering configuration.
public struct WebFilterPolicy: Codable, Equatable, Sendable {
    public var blockedDomains: Set<String>
    /// Concrete domains/patterns where CoreVeto also blocks any host page that embeds, loads, or links to them.
    /// Never contains standalone `"*"`. Every entry is also enforced directly via `effectiveBlockedDomains`.
    public var cascadeBlockedSites: Set<String>
    public var allowedWebPatterns: Set<String>
    public var blockedKeywords: Set<String>
    public var ignoredKeywords: Set<String>
    public var allowlistExemptsKeywords: Bool
    public var autoTrustSafeAppleApps: Bool
    public var trustedScannerAppBundleIdentifiers: Set<String>
    public var safeSearchEnforced: Bool
    public var hostsProtectionEnabled: Bool
    public var enabledCategoryPacks: Set<BlocklistCategoryPack>
    public var keywordScope: KeywordBlockingScope
    public var scanTypedTextFields: Bool
    public var nonBrowserKeywordAction: NonBrowserKeywordAction
    public var searchEngineMode: SearchEngineEnforcementMode
    public var approvedSearchEngineIDs: Set<String>
    /// Per-service Telegram/Reddit/Discord/etc. switches. Empty by default (every service is OFF).
    public var mixedServiceBlocks: [MixedServiceBlock]
    /// Unified per-service catalog blocks keyed by `ServiceCatalogItem.id`.
    public var serviceBlocks: [String: MixedServiceScope]
    /// Allowed website patterns where keyword scanning remains active even when `allowlistExemptsKeywords` is enabled.
    public var keywordScannedAllowedPatterns: Set<String>
    /// Automatically blocks known alternative front-ends/mirrors (Invidious, Redlib, Nitter, Imginn, etc.) for blocked web services.
    public var blockAlternativeMirrors: Bool
    /// Enables Tier 1 (<2ms) local Context Brain to reduce false positives on ambiguous keywords.
    public var contextBrainEnabled: Bool
    /// User-added extra strict topics (instant tightening) enforced by both native and browser Context Brain.
    public var brainStrictTopics: Set<String>
    /// User-added study/work context notes (cooldown-locked loosening) that can never override hard-blocked keywords/searches/NSFW.
    public var brainAllowedContextNotes: Set<String>

    /// User-added extra apps or canonical binary paths to scan in Browsers & In-App Web Apps mode.
    public var extraScannedAppIdentifiers: Set<String>
    /// Verified offline Apple app bundle IDs explicitly unchecked by the user (so they remain scanned).
    public var excludedAutoTrustedAppleBundleIDs: Set<String>
    /// Standalone executable binaries exempted from keyword scanning, pinned by canonical path and code signature.
    public var trustedScannerBinaryRules: Set<TrustedScannerBinaryRule>

    public struct TrustedScannerBinaryRule: Codable, Hashable, Sendable, Identifiable {
        public let canonicalPath: String
        public let displayName: String
        public let signingIdentifier: String?
        public let cdHash: String?
        public var id: String { canonicalPath }

        public init(
            canonicalPath: String,
            displayName: String,
            signingIdentifier: String? = nil,
            cdHash: String? = nil
        ) {
            let cleanPath = URL(fileURLWithPath: canonicalPath).standardizedFileURL.path
            self.canonicalPath = cleanPath
            let cleanName = displayName.trimmingCharacters(in: .whitespacesAndNewlines)
            self.displayName = cleanName.isEmpty ? URL(fileURLWithPath: cleanPath).lastPathComponent : cleanName
            let cleanSig = signingIdentifier?.trimmingCharacters(in: .whitespacesAndNewlines)
            self.signingIdentifier = (cleanSig?.isEmpty == false) ? cleanSig : nil
            let cleanCD = cdHash?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            self.cdHash = (cleanCD?.isEmpty == false) ? cleanCD : nil
        }

        public var isUnsafeUnsignedTempPath: Bool {
            let hasSig = (signingIdentifier != nil || cdHash != nil)
            if hasSig { return false }
            let lower = canonicalPath.lowercased()
            return lower.hasPrefix("/tmp/") || lower.hasPrefix("/var/tmp/") || lower.hasPrefix("/private/tmp/")
        }
    }

    public struct SafeAppleAppEntry: Identifiable, Hashable, Sendable {
        public let bundleIdentifier: String
        public let displayName: String
        public var id: String { bundleIdentifier }

        public init(bundleIdentifier: String, displayName: String) {
            self.bundleIdentifier = bundleIdentifier
            self.displayName = displayName
        }
    }

    /// Apple-signed offline productivity, media, and utility apps safe to skip during broad keyword scanning
    /// (strictly excludes Safari, Mail, Messages, FaceTime, News, Podcasts, TV, App Store, Terminal, and third-party apps).
    public static let autoTrustedSafeAppleAppCatalog: [SafeAppleAppEntry] = [
        SafeAppleAppEntry(bundleIdentifier: "com.apple.Notes", displayName: "Notes"),
        SafeAppleAppEntry(bundleIdentifier: "com.apple.calculator", displayName: "Calculator"),
        SafeAppleAppEntry(bundleIdentifier: "com.apple.iCal", displayName: "Calendar"),
        SafeAppleAppEntry(bundleIdentifier: "com.apple.reminders", displayName: "Reminders"),
        SafeAppleAppEntry(bundleIdentifier: "com.apple.AddressBook", displayName: "Contacts"),
        SafeAppleAppEntry(bundleIdentifier: "com.apple.clock", displayName: "Clock"),
        SafeAppleAppEntry(bundleIdentifier: "com.apple.weather", displayName: "Weather"),
        SafeAppleAppEntry(bundleIdentifier: "com.apple.Preview", displayName: "Preview"),
        SafeAppleAppEntry(bundleIdentifier: "com.apple.TextEdit", displayName: "TextEdit"),
        SafeAppleAppEntry(bundleIdentifier: "com.apple.VoiceMemos", displayName: "Voice Memos"),
        SafeAppleAppEntry(bundleIdentifier: "com.apple.Dictionary", displayName: "Dictionary"),
        SafeAppleAppEntry(bundleIdentifier: "com.apple.FontBook", displayName: "Font Book"),
        SafeAppleAppEntry(bundleIdentifier: "com.apple.Stickies", displayName: "Stickies"),
        SafeAppleAppEntry(bundleIdentifier: "com.apple.screenshot.launcher", displayName: "Screenshot"),
        SafeAppleAppEntry(bundleIdentifier: "com.apple.ActivityMonitor", displayName: "Activity Monitor"),
        SafeAppleAppEntry(bundleIdentifier: "com.apple.DiskUtility", displayName: "Disk Utility"),
        SafeAppleAppEntry(bundleIdentifier: "com.apple.keychainaccess", displayName: "Keychain Access"),
        SafeAppleAppEntry(bundleIdentifier: "com.apple.iWork.Pages", displayName: "Pages"),
        SafeAppleAppEntry(bundleIdentifier: "com.apple.iWork.Numbers", displayName: "Numbers"),
        SafeAppleAppEntry(bundleIdentifier: "com.apple.iWork.Keynote", displayName: "Keynote"),
        SafeAppleAppEntry(bundleIdentifier: "com.apple.freeform", displayName: "Freeform"),
        SafeAppleAppEntry(bundleIdentifier: "com.apple.iBooksX", displayName: "Books"),
        SafeAppleAppEntry(bundleIdentifier: "com.apple.Maps", displayName: "Maps"),
        SafeAppleAppEntry(bundleIdentifier: "com.apple.Photos", displayName: "Photos"),
        SafeAppleAppEntry(bundleIdentifier: "com.apple.Music", displayName: "Music"),
        SafeAppleAppEntry(bundleIdentifier: "com.apple.Journal", displayName: "Journal"),
        SafeAppleAppEntry(bundleIdentifier: "com.apple.Passwords", displayName: "Passwords"),
        SafeAppleAppEntry(bundleIdentifier: "com.apple.Home", displayName: "Home"),
        SafeAppleAppEntry(bundleIdentifier: "com.apple.Stocks", displayName: "Stocks"),
        SafeAppleAppEntry(bundleIdentifier: "com.apple.Chess", displayName: "Chess"),
        SafeAppleAppEntry(bundleIdentifier: "com.apple.Console", displayName: "Console"),
        SafeAppleAppEntry(bundleIdentifier: "com.apple.DigitalColorMeter", displayName: "Digital Color Meter"),
        SafeAppleAppEntry(bundleIdentifier: "com.apple.Image_Capture", displayName: "Image Capture"),
        SafeAppleAppEntry(bundleIdentifier: "com.apple.Grapher", displayName: "Grapher"),
        SafeAppleAppEntry(bundleIdentifier: "com.apple.QuickTimePlayerX", displayName: "QuickTime Player"),
        SafeAppleAppEntry(bundleIdentifier: "com.apple.garageband10", displayName: "GarageBand"),
        SafeAppleAppEntry(bundleIdentifier: "com.apple.iMovieApp", displayName: "iMovie"),
    ]

    public static let autoTrustedSafeAppleBundleIdentifiers: Set<String> = Set(
        autoTrustedSafeAppleAppCatalog.map { $0.bundleIdentifier.lowercased() }
    )

    /// Apple Info.plist `LSApplicationCategoryType` UTIs considered offline/innocent app categories
    /// (never utilities or developer-tools, which include VMs, terminals, and remote-desktop clients).
    public static let safeKeywordExemptionCategoryUTIs: Set<String> = [
        "public.app-category.productivity",
        "public.app-category.education",
        "public.app-category.finance",
        "public.app-category.business",
        "public.app-category.graphics-design",
        "public.app-category.music",
        "public.app-category.photography",
        "public.app-category.video",
        "public.app-category.reference",
        "public.app-category.weather",
        "public.app-category.healthcare-fitness",
        "public.app-category.medical",
    ]

    /// VMs, containers, emulators, remote-desktop clients, terminals, IDEs, and AI agent apps
    /// that must never be suggested as safe keyword exemptions.
    public static let vmRemoteAndAIAgentDisallowedTokens: Set<String> = [
        "utm", "parallels", "vmware", "virtualbox", "orbstack", "docker", "colima", "lima",
        "qemu", "tart", "crossover", "whisky", "wine", "bluestacks", "emulator",
        "anydesk", "teamviewer", "rustdesk", "parsec", "remotedesktop", "windowsapp",
        "jumpdesktop", "screens", "vnc", "moonlight", "sunshine", "splashtop", "logmein",
        "nomachine", "screensharing",
        "antigravity", "cursor", "vscode", "visual studio code", "windsurf", "claude",
        "chatgpt", "zed", "xcode", "jetbrains", "intellij", "pycharm", "webstorm",
        "warp", "iterm", "terminal", "ghostty", "alacritty", "kitty", "lmstudio",
        "ollama", "openwebui", "perplexity", "poe",
    ]

    public static func isVMRemoteOrAIAgentToken(bundleIdentifier: String, name: String) -> Bool {
        let lowerID = bundleIdentifier.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let lowerName = name.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let combinedParts = Set(
            (lowerID + " " + lowerName)
                .components(separatedBy: CharacterSet.alphanumerics.inverted)
                .filter { !$0.isEmpty }
        )
        return vmRemoteAndAIAgentDisallowedTokens.contains { token in
            if token.contains(" ") {
                return lowerName.contains(token) || lowerID.contains(token)
            }
            if token.count <= 4 {
                return combinedParts.contains(token)
            }
            return lowerID.contains(token) || lowerName.contains(token)
        }
    }

    public func isEffectivelyAutoTrustedAppleApp(_ bundleID: String) -> Bool {
        guard autoTrustSafeAppleApps else { return false }
        let lower = bundleID.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard Self.autoTrustedSafeAppleBundleIdentifiers.contains(lower) else { return false }
        return !excludedAutoTrustedAppleBundleIDs.contains { $0.lowercased() == lower }
    }

    /// Communication, browser, store, and social app tokens excluded from safe-app keyword exemptions.
    public static let keywordExemptionBlockedBrowserAndSocialTokens: Set<String> = [
        "com.apple.safari",
        "com.apple.mail",
        "com.apple.mobilesms",
        "com.apple.facetime",
        "com.apple.appstore",
        "com.apple.news",
        "com.apple.terminal",
        "telegram",
        "discord",
        "whatsapp",
        "slack",
        "reddit",
        "signal",
        "messenger",
        "wechat",
        "viber",
        "teams",
        "tiktok",
        "instagram",
        "twitter",
    ]

    public static func isManagedBrowserBundleIdentifier(_ raw: String) -> Bool {
        let lower = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !lower.isEmpty else { return false }
        if lower == "com.apple.safari" {
            return true
        }
        return BrowserHardeningPolicy.managedBrowserBundleIdentifiers.contains {
            $0.lowercased() == lower
        }
    }

    public static func isDisallowedScannerExemptionBundleIdentifier(_ raw: String) -> Bool {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !trimmed.isEmpty else { return false }
        if isManagedBrowserBundleIdentifier(trimmed) {
            return true
        }
        let canon = PolicyConfiguration.canonicalAppToken(trimmed)
        guard !canon.isEmpty else { return false }
        let segments = Set(
            trimmed
                .components(separatedBy: CharacterSet(charactersIn: ".-_/ "))
                .map { PolicyConfiguration.canonicalAppToken($0) }
                .filter { !$0.isEmpty }
        )
        return BrowserHardeningPolicy.defaultUnmanagedBrowsers.contains { browser in
            let b = PolicyConfiguration.canonicalAppToken(browser)
            guard !b.isEmpty else { return false }
            if canon == b || segments.contains(b) {
                return true
            }
            return b.count >= 6 && canon.contains(b)
        }
    }

    public init(
        blockedDomains: Set<String> = [],
        cascadeBlockedSites: Set<String> = [],
        allowedWebPatterns: Set<String> = [],
        blockedKeywords: Set<String> = [],
        ignoredKeywords: Set<String> = [],
        allowlistExemptsKeywords: Bool = true,
        trustedScannerAppBundleIdentifiers: Set<String> = [],
        safeSearchEnforced: Bool = false,
        hostsProtectionEnabled: Bool = true,
        enabledCategoryPacks: Set<BlocklistCategoryPack> = [],
        keywordScope: KeywordBlockingScope = .browsersAndWebApps,
        scanTypedTextFields: Bool = false,
        nonBrowserKeywordAction: NonBrowserKeywordAction = .gracePeriodThenClose,
        searchEngineMode: SearchEngineEnforcementMode = .unrestricted,
        approvedSearchEngineIDs: Set<String> = SearchEngineCatalog.defaultApprovedEngineIDs,
        mixedServiceBlocks: [MixedServiceBlock] = [],
        autoTrustSafeAppleApps: Bool = true,
        serviceBlocks: [String: MixedServiceScope] = [:],
        keywordScannedAllowedPatterns: Set<String> = [],
        blockAlternativeMirrors: Bool = false,
        contextBrainEnabled: Bool = true,
        brainStrictTopics: Set<String> = [],
        brainAllowedContextNotes: Set<String> = [],
        extraScannedAppIdentifiers: Set<String> = [],
        excludedAutoTrustedAppleBundleIDs: Set<String> = [],
        trustedScannerBinaryRules: Set<TrustedScannerBinaryRule> = []
    ) {
        self.blockedDomains = blockedDomains
        self.cascadeBlockedSites = Set(
            cascadeBlockedSites
                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
                .filter { !$0.isEmpty && $0 != "*" && !$0.contains(where: \.isWhitespace) }
        )
        self.allowedWebPatterns = allowedWebPatterns
        self.blockedKeywords = blockedKeywords
        self.ignoredKeywords = ignoredKeywords
        self.allowlistExemptsKeywords = allowlistExemptsKeywords
        self.autoTrustSafeAppleApps = autoTrustSafeAppleApps
        self.trustedScannerAppBundleIdentifiers = trustedScannerAppBundleIdentifiers
        self.safeSearchEnforced = safeSearchEnforced
        self.hostsProtectionEnabled = hostsProtectionEnabled
        self.enabledCategoryPacks = enabledCategoryPacks
        self.keywordScope = keywordScope
        self.scanTypedTextFields = scanTypedTextFields
        self.nonBrowserKeywordAction = nonBrowserKeywordAction
        self.searchEngineMode = searchEngineMode
        self.approvedSearchEngineIDs = approvedSearchEngineIDs
        self.mixedServiceBlocks = mixedServiceBlocks
        self.serviceBlocks = serviceBlocks
        self.keywordScannedAllowedPatterns = keywordScannedAllowedPatterns
        self.blockAlternativeMirrors = blockAlternativeMirrors
        self.contextBrainEnabled = contextBrainEnabled
        self.brainStrictTopics = brainStrictTopics
        self.brainAllowedContextNotes = brainAllowedContextNotes
        self.extraScannedAppIdentifiers = Set(
            extraScannedAppIdentifiers.map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }.filter { !$0.isEmpty }
        )
        self.excludedAutoTrustedAppleBundleIDs = Set(
            excludedAutoTrustedAppleBundleIDs.map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }.filter { !$0.isEmpty }
        )
        self.trustedScannerBinaryRules = trustedScannerBinaryRules
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.blockedDomains = try c.decode(Set<String>.self, forKey: .blockedDomains)
        self.cascadeBlockedSites = Set(
            (try c.decodeIfPresent(Set<String>.self, forKey: .cascadeBlockedSites) ?? [])
                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
                .filter { !$0.isEmpty && $0 != "*" && !$0.contains(where: \.isWhitespace) }
        )
        self.allowedWebPatterns = try c.decodeIfPresent(Set<String>.self, forKey: .allowedWebPatterns) ?? []
        self.blockedKeywords = try c.decode(Set<String>.self, forKey: .blockedKeywords)
        self.ignoredKeywords = try c.decodeIfPresent(Set<String>.self, forKey: .ignoredKeywords) ?? []
        self.allowlistExemptsKeywords = try c.decodeIfPresent(Bool.self, forKey: .allowlistExemptsKeywords) ?? true
        self.autoTrustSafeAppleApps = try c.decodeIfPresent(Bool.self, forKey: .autoTrustSafeAppleApps) ?? true
        self.trustedScannerAppBundleIdentifiers = try c.decodeIfPresent(Set<String>.self, forKey: .trustedScannerAppBundleIdentifiers) ?? []
        self.safeSearchEnforced = try c.decode(Bool.self, forKey: .safeSearchEnforced)
        self.hostsProtectionEnabled = try c.decodeIfPresent(Bool.self, forKey: .hostsProtectionEnabled) ?? true
        self.enabledCategoryPacks = try c.decode(Set<BlocklistCategoryPack>.self, forKey: .enabledCategoryPacks)
        self.keywordScope = try c.decodeIfPresent(KeywordBlockingScope.self, forKey: .keywordScope) ?? .browsersAndWebApps
        self.scanTypedTextFields = try c.decodeIfPresent(Bool.self, forKey: .scanTypedTextFields) ?? false
        self.nonBrowserKeywordAction = try c.decodeIfPresent(NonBrowserKeywordAction.self, forKey: .nonBrowserKeywordAction) ?? .gracePeriodThenClose
        self.searchEngineMode = try c.decodeIfPresent(SearchEngineEnforcementMode.self, forKey: .searchEngineMode) ?? .unrestricted
        self.approvedSearchEngineIDs = try c.decodeIfPresent(Set<String>.self, forKey: .approvedSearchEngineIDs) ?? SearchEngineCatalog.defaultApprovedEngineIDs
        self.mixedServiceBlocks = try c.decodeIfPresent([MixedServiceBlock].self, forKey: .mixedServiceBlocks) ?? []
        self.serviceBlocks = try c.decodeIfPresent([String: MixedServiceScope].self, forKey: .serviceBlocks) ?? [:]
        self.keywordScannedAllowedPatterns = try c.decodeIfPresent(Set<String>.self, forKey: .keywordScannedAllowedPatterns) ?? []
        self.blockAlternativeMirrors = try c.decodeIfPresent(Bool.self, forKey: .blockAlternativeMirrors) ?? false
        self.contextBrainEnabled = try c.decodeIfPresent(Bool.self, forKey: .contextBrainEnabled) ?? true
        self.brainStrictTopics = try c.decodeIfPresent(Set<String>.self, forKey: .brainStrictTopics) ?? []
        self.brainAllowedContextNotes = try c.decodeIfPresent(Set<String>.self, forKey: .brainAllowedContextNotes) ?? []
        self.extraScannedAppIdentifiers = Set(
            (try c.decodeIfPresent(Set<String>.self, forKey: .extraScannedAppIdentifiers) ?? [])
                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
                .filter { !$0.isEmpty }
        )
        self.excludedAutoTrustedAppleBundleIDs = Set(
            (try c.decodeIfPresent(Set<String>.self, forKey: .excludedAutoTrustedAppleBundleIDs) ?? [])
                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
                .filter { !$0.isEmpty }
        )
        self.trustedScannerBinaryRules = try c.decodeIfPresent(Set<TrustedScannerBinaryRule>.self, forKey: .trustedScannerBinaryRules) ?? []
    }

    /// Effective scope of a catalog service across `serviceBlocks`, legacy `mixedServiceBlocks`, and legacy `enabledCategoryPacks`.
    public func effectiveServiceScope(for item: ServiceCatalogItem) -> MixedServiceScope? {
        if let explicit = serviceBlocks[item.id] {
            return explicit
        }
        if let legacyMixed = item.legacyMixedService, let mixedScope = mixedServiceScope(for: legacyMixed) {
            return mixedScope
        }
        if let legacyPack = item.legacyPack, enabledCategoryPacks.contains(legacyPack) {
            return item.supportsAppScope ? .appAndWeb : .webOnly
        }
        return nil
    }

    /// Number of effectively blocked services inside `category`.
    public func activeServiceCount(in category: ServiceCategory) -> Int {
        ServiceCatalog.services(in: category).reduce(0) { count, item in
            count + (effectiveServiceScope(for: item) != nil ? 1 : 0)
        }
    }

    /// Web domains contributed by `serviceBlocks` entries whose scope includes web blocking.
    public var serviceBlockedDomains: Set<String> {
        var result = Set<String>()
        for (serviceID, scope) in serviceBlocks where scope.blocksWeb {
            if let item = ServiceCatalog.service(id: serviceID) {
                result.formUnion(item.domains)
            }
        }
        return result
    }

    /// App names/bundle IDs contributed by `serviceBlocks` entries whose scope includes native app blocking.
    public var serviceBlockedAppTokens: Set<String> {
        var result = Set<String>()
        for (serviceID, scope) in serviceBlocks where scope.blocksApp {
            if let item = ServiceCatalog.service(id: serviceID) {
                result.formUnion(item.appTokens)
            }
        }
        return result
    }

    /// Allowed patterns that actually skip keyword scanning (honors per-site `keywordScannedAllowedPatterns` overrides).
    public var effectiveKeywordExemptAllowedPatterns: Set<String> {
        guard allowlistExemptsKeywords else { return [] }
        let scanned = Set(keywordScannedAllowedPatterns.map(KeywordMatcher.normalizeWebPattern))
        return Set(allowedWebPatterns.filter { !scanned.contains(KeywordMatcher.normalizeWebPattern($0)) })
    }

    /// Returns true if keyword scanning remains active for the given allowed pattern.
    public func isAllowedPatternKeywordScanned(_ pattern: String) -> Bool {
        let norm = KeywordMatcher.normalizeWebPattern(pattern)
        guard !norm.isEmpty else { return false }
        return keywordScannedAllowedPatterns.contains { KeywordMatcher.normalizeWebPattern($0) == norm }
    }

    /// Current scope of `service`, or `nil` when its switch is OFF.
    public func mixedServiceScope(for service: MixedService) -> MixedServiceScope? {
        mixedServiceBlocks.first { $0.service == service }?.scope
    }

    /// Turns `service` ON with `scope`, or OFF when `scope` is `nil`, keeping a stable sorted order.
    public mutating func setMixedServiceScope(_ scope: MixedServiceScope?, for service: MixedService) {
        mixedServiceBlocks.removeAll { $0.service == service }
        if let scope {
            mixedServiceBlocks.append(MixedServiceBlock(service: service, scope: scope))
        }
        mixedServiceBlocks.sort { $0.service.rawValue < $1.service.rawValue }
    }

    /// Web domains of every enabled service whose scope includes the web version.
    public var mixedServiceBlockedDomains: Set<String> {
        var result = Set<String>()
        for block in mixedServiceBlocks where block.scope.blocksWeb {
            result.formUnion(block.service.domains)
        }
        return result
    }

    /// Mirror/alternative front-end domains automatically blocked when `blockAlternativeMirrors` is enabled.
    public var effectiveMirrorBlockedDomains: Set<String> {
        guard blockAlternativeMirrors else { return [] }
        var result = Set<String>()
        for item in ServiceCatalog.allServices where !item.mirrorDomains.isEmpty {
            if effectiveServiceScope(for: item)?.blocksWeb == true {
                result.formUnion(item.mirrorDomains)
            }
        }
        return result
    }

    /// `/etc/hosts`-enforceable subset of `mixedServiceBlockedDomains`, `serviceBlockedDomains`, and active mirror domains (honors website exceptions).
    public var mixedServiceHostDomains: Set<String> {
        hostEnforceable(mixedServiceBlockedDomains.union(serviceBlockedDomains).union(effectiveMirrorBlockedDomains))
    }

    /// App names/bundle IDs of every enabled service whose scope includes the native app.
    public var mixedServiceBlockedAppTokens: Set<String> {
        var result = serviceBlockedAppTokens
        for block in mixedServiceBlocks where block.scope.blocksApp {
            result.formUnion(block.service.appTokens)
        }
        return result
    }

    public var effectiveBlockedDomains: Set<String> {
        var result = blockedDomains
        result.formUnion(cascadeBlockedSites.filter { $0 != "*" })
        for pack in enabledCategoryPacks {
            result.formUnion(pack.domains)
        }
        result.formUnion(mixedServiceBlockedDomains)
        result.formUnion(serviceBlockedDomains)
        result.formUnion(effectiveMirrorBlockedDomains)
        result.formUnion(
            SearchEngineCatalog.blockedSearchDomains(
                mode: searchEngineMode,
                approvedIDs: approvedSearchEngineIDs
            )
        )
        return result
    }

    /// Hostnames enforced at `/etc/hosts` level (excludes `"*"` / path patterns and skips
    /// domains with active website exceptions so browser URLAllowlist handles subpage exceptions).
    public var effectiveHostBlockedDomains: Set<String> {
        hostEnforceable(effectiveBlockedDomains)
    }

    private func hostEnforceable(_ domains: Set<String>) -> Set<String> {
        let exceptionHosts = Set(allowedWebPatterns.compactMap { Self.extractHost(from: $0) })
        return Set(domains.filter { raw in
            let cleaned = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            guard cleaned != "*", !cleaned.contains("/"), !cleaned.contains("*") else {
                return false
            }
            if exceptionHosts.contains(cleaned) {
                return false
            }
            // Also spare parent hostname if a subdomain/path exception requires DNS resolution.
            if exceptionHosts.contains(where: { $0.hasSuffix(".\(cleaned)") || cleaned.hasSuffix(".\($0)") }) {
                return false
            }
            return true
        })
    }

    public static func extractHost(from pattern: String) -> String? {
        var trimmed = KeywordMatcher.normalizeWebPattern(pattern)
        if let slash = trimmed.firstIndex(of: "/") {
            trimmed = String(trimmed[..<slash])
        }
        if let colon = trimmed.firstIndex(of: ":") {
            trimmed = String(trimmed[..<colon])
        }
        return trimmed.isEmpty ? nil : trimmed
    }

    public var hasActiveRestrictions: Bool {
        !blockedDomains.isEmpty
            || !cascadeBlockedSites.isEmpty
            || !blockedKeywords.isEmpty
            || !enabledCategoryPacks.isEmpty
            || !mixedServiceBlocks.isEmpty
            || !serviceBlocks.isEmpty
            || safeSearchEnforced
            || (hostsProtectionEnabled && !effectiveHostBlockedDomains.isEmpty)
            || searchEngineMode != .unrestricted
    }
}

/// Managed desktop browsers supported by native enterprise policies.
public enum ManagedBrowserKind: String, Codable, CaseIterable, Identifiable, Hashable, Sendable {
    case chrome
    case edge
    case brave
    case firefox

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .chrome: return "Google Chrome"
        case .edge: return "Microsoft Edge"
        case .brave: return "Brave Browser"
        case .firefox: return "Mozilla Firefox"
        }
    }

    public var bundleIdentifiers: Set<String> {
        switch self {
        case .chrome:
            return [
                "com.google.Chrome",
                "com.google.Chrome.helper",
                "com.google.Chrome.helper.renderer",
                "com.google.Chrome.framework.AlertNotificationService",
                "com.google.GoogleUpdater",
                "com.google.Keystone",
                "com.google.Keystone.Agent",
                "com.google.Keystone.Daemon",
                "com.google.Keystone.Registration",
            ]
        case .edge:
            // macOS bundle/signing ID is com.microsoft.edgemac; com.microsoft.Edge is the MCX policy domain.
            return [
                "com.microsoft.edgemac",
                "com.microsoft.edgemac.helper",
                "com.microsoft.edgemac.helper.renderer",
                "com.microsoft.edgemac.framework.AlertNotificationService",
                "com.microsoft.edgespotlight",
                "com.microsoft.EdgeUpdater",
                "com.microsoft.Edge",
            ]
        case .brave:
            return [
                "com.brave.Browser",
                "com.brave.Browser.helper",
                "com.brave.Browser.helper.renderer",
                "com.brave.Browser.framework.AlertNotificationService",
                "com.brave.BraveUpdater",
            ]
        case .firefox:
            return [
                "org.mozilla.firefox",
                "org.mozilla.plugincontainer",
                "org.mozilla.updater",
                "org.mozilla.crashreporter",
            ]
        }
    }

    public static func matchingKind(forBundleOrSigningID rawID: String) -> ManagedBrowserKind? {
        let normalized = rawID.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !normalized.isEmpty else { return nil }
        for kind in ManagedBrowserKind.allCases {
            if kind.bundleIdentifiers.contains(where: { $0.lowercased() == normalized }) {
                return kind
            }
        }
        if normalized.hasPrefix("com.microsoft.edgeupdater.") {
            return .edge
        }
        if normalized.hasPrefix("com.google.googleupdater.") || normalized.hasPrefix("com.google.keystone.") {
            return .chrome
        }
        if normalized.hasPrefix("com.brave.braveupdater.") {
            return .brave
        }
        return nil
    }
}

/// High-level browser hardening preset tier presented in the Browsers view.
public enum BrowserProtectionLevel: String, Codable, Equatable, Hashable, Sendable, CaseIterable {
    case off
    case standard
    case strict

    public var displayTitle: String {
        switch self {
        case .off: return "Off"
        case .standard: return "Standard (Recommended)"
        case .strict: return "Strict"
        }
    }

    public var shortDescription: String {
        switch self {
        case .off:
            return "No extra browser restrictions beyond your website/keyword filters."
        case .standard:
            return "Blocks Incognito, Guest & new profiles, unapproved extensions, browser escape pages, SafeSearch opt-outs, and iCloud Private Relay."
        case .strict:
            return "Everything in Standard, plus blocks history deletion, Developer Tools, and .dmg / .pkg downloads."
        }
    }

    public var strictnessRank: Int {
        switch self {
        case .off: return 0
        case .standard: return 1
        case .strict: return 2
        }
    }
}

/// Native browser enterprise policies, heuristic browser detection, and media controls.
public struct BrowserHardeningPolicy: Codable, Equatable, Sendable {
    /// Approved managed browsers supported by native enterprise policies, including their signed macOS helper IDs.
    public static let managedBrowserBundleIdentifiers: Set<String> = Set(
        ManagedBrowserKind.allCases.flatMap(\.bundleIdentifiers)
    )

    /// Embedded web-engine frameworks flagged by the embedded web-engine rule and UI preview.
    public static let embeddedWebEngineFrameworkNames: Set<String> = [
        "Electron Framework.framework",
        "Chromium Embedded Framework.framework",
        "nwjs Framework.framework",
        "QtWebEngineCore.framework",
    ]

    /// Default unmanaged/unsupported browser process identifiers informed by AGENTS.md and legacy rules.
    public static let defaultUnmanagedBrowsers: Set<String> = [
        "Tor Browser",
        "tor.real",
        "Opera GX",
        "Opera Dev",
        "Opera Developer",
        "Opera",
        "Yandex",
        "Vivaldi",
        "Vivaldi Snapshot",
        "Zen",
        "Epic",
        "Blisk",
        "Maxthon",
        "CocCoc",
        "QQBrowser",
        "SeaMonkey",
        "Firefox Nightly",
        "Firefox Dev",
        "Firefox Beta",
        "Brave Browser Nightly",
        "Brave Browser Beta",
        "Brave Browser Dev",
        "Arc",
        "Orion",
        "DuckDuckGo",
        "SigmaOS",
        "Floorp",
        "Waterfox",
        "LibreWolf",
        "Mullvad Browser",
        "Pale Moon",
        "Min",
        "Midori",
        "Wavebox",
        "Sidekick",
        "Dia",
        "Comet",
        "Chromium",
        "Ungoogled Chromium",
        "Thorium",
        "Helium",
        "Ladybird",
        "Shift",
        "Biscuit",
        "Polypane",
        "Cromite",
    ]

    public var managedBrowsersEnabled: Bool
    public var disableIncognito: Bool
    public var disableHistoryDeletion: Bool
    public var disableGuestAndProfileCreation: Bool
    public var disableDeveloperTools: Bool
    public var textOnlyNoImagesMode: Bool
    public var forceExtensions: Set<String>
    public var forcedExtensionAddedAt: [String: Date]
    public var forceBrowserDoH: Bool {
        didSet {
            if forceBrowserDoH && browserDoHMode != .directProvider {
                browserDoHMode = .directProvider
            } else if !forceBrowserDoH && browserDoHMode == .directProvider {
                browserDoHMode = .localProxy
            }
        }
    }
    public var browserDoHMode: BrowserDoHPolicyMode {
        didSet {
            let shouldForce = (browserDoHMode == .directProvider)
            if forceBrowserDoH != shouldForce {
                forceBrowserDoH = shouldForce
            }
        }
    }
    public var blockUnmanagedBrowsers: Bool
    public var autoDetectHeuristicBrowsers: Bool
    public var allowSafari: Bool
    public var blockEmbeddedWebViewApps: Bool
    public var blockedBrowserNames: Set<String>
    public var blockInternalBrowserEscapeRoutes: Bool
    public var blockInstallerDownloads: Bool
    public var strictYouTubeRestrict: Bool
    public var youtubeMode: YouTubeRestrictionMode
    public var lockSafeSearchURLParameters: Bool
    public var blockICloudPrivateRelay: Bool
    public var allowedManagedBrowsers: Set<ManagedBrowserKind>
    public var blockUnapprovedExtensions: Bool
    public var protectForcedExtensionSettingsOnDisk: Bool
    public var lockBrowserProxyDirect: Bool
    public var distractionRemovalPresets: Set<DistractionRemovalPreset>
    public var mediaRules: [BrowserMediaRule]
    public var blockPageStyle: BrowserBlockPageStyle
    public var extensionTamperWatchdogEnabled: Bool
    public var companionExtensionID: String
    public var extensionVisualShieldEnabled: Bool
    public var extensionVisualShieldMode: String
    public var extensionVisualShieldSensitivity: String

    public var allowedManagedBrowserBundleIdentifiers: Set<String> {
        Set(allowedManagedBrowsers.flatMap(\.bundleIdentifiers))
    }

    public var isSingleBrowserMode: Bool {
        allowedManagedBrowsers.count == 1 && !allowSafari
    }

    public var isFullStandardProtectionActive: Bool {
        managedBrowsersEnabled
            && disableIncognito
            && disableGuestAndProfileCreation
            && blockUnapprovedExtensions
            && protectForcedExtensionSettingsOnDisk
            && blockInternalBrowserEscapeRoutes
            && lockSafeSearchURLParameters
            && blockICloudPrivateRelay
    }

    public var isFullStrictProtectionActive: Bool {
        isFullStandardProtectionActive
            && disableHistoryDeletion
            && disableDeveloperTools
            && blockInstallerDownloads
    }

    public var hasAnyHardeningLockActive: Bool {
        disableIncognito
            || disableGuestAndProfileCreation
            || blockUnapprovedExtensions
            || protectForcedExtensionSettingsOnDisk
            || blockInternalBrowserEscapeRoutes
            || lockSafeSearchURLParameters
            || blockICloudPrivateRelay
            || disableHistoryDeletion
            || disableDeveloperTools
            || blockInstallerDownloads
            || textOnlyNoImagesMode
            || lockBrowserProxyDirect
    }

    public var hasCriticalHardeningLockActive: Bool {
        disableIncognito
            || disableGuestAndProfileCreation
            || blockUnapprovedExtensions
            || protectForcedExtensionSettingsOnDisk
            || blockInternalBrowserEscapeRoutes
            || blockICloudPrivateRelay
            || blockInstallerDownloads
            || lockBrowserProxyDirect
    }

    public var effectiveProtectionLevel: BrowserProtectionLevel? {
        if !hasAnyHardeningLockActive {
            return .off
        }
        if isFullStrictProtectionActive {
            return .strict
        }
        if isFullStandardProtectionActive
            && !disableHistoryDeletion
            && !disableDeveloperTools
            && !blockInstallerDownloads
        {
            return .standard
        }
        return nil
    }

    public var isFullUnmanagedBrowserBlockActive: Bool {
        blockUnmanagedBrowsers && autoDetectHeuristicBrowsers
    }

    public var hasAnyUnmanagedBrowserBlockActive: Bool {
        blockUnmanagedBrowsers || autoDetectHeuristicBrowsers
    }

    public init(
        managedBrowsersEnabled: Bool = false,
        disableIncognito: Bool = false,
        disableHistoryDeletion: Bool = false,
        disableGuestAndProfileCreation: Bool = false,
        disableDeveloperTools: Bool = false,
        textOnlyNoImagesMode: Bool = false,
        forceExtensions: Set<String> = [],
        forcedExtensionAddedAt: [String: Date] = [:],
        forceBrowserDoH: Bool = false,
        browserDoHMode: BrowserDoHPolicyMode? = nil,
        blockUnmanagedBrowsers: Bool = false,
        autoDetectHeuristicBrowsers: Bool = false,
        allowSafari: Bool = true,
        blockEmbeddedWebViewApps: Bool = false,
        blockedBrowserNames: Set<String> = BrowserHardeningPolicy.defaultUnmanagedBrowsers,
        blockInternalBrowserEscapeRoutes: Bool = false,
        blockInstallerDownloads: Bool = false,
        strictYouTubeRestrict: Bool = false,
        youtubeMode: YouTubeRestrictionMode? = nil,
        lockSafeSearchURLParameters: Bool = false,
        blockICloudPrivateRelay: Bool = false,
        allowedManagedBrowsers: Set<ManagedBrowserKind> = Set(ManagedBrowserKind.allCases),
        blockUnapprovedExtensions: Bool = false,
        protectForcedExtensionSettingsOnDisk: Bool = false,
        lockBrowserProxyDirect: Bool = false,
        distractionRemovalPresets: Set<DistractionRemovalPreset> = [],
        mediaRules: [BrowserMediaRule] = [],
        blockPageStyle: BrowserBlockPageStyle = .standard,
        extensionTamperWatchdogEnabled: Bool = false,
        companionExtensionID: String = "",
        extensionVisualShieldEnabled: Bool = false,
        extensionVisualShieldMode: String = "blur",
        extensionVisualShieldSensitivity: String = "standard"
    ) {
        self.managedBrowsersEnabled = managedBrowsersEnabled
        self.disableIncognito = disableIncognito
        self.disableHistoryDeletion = disableHistoryDeletion
        self.disableGuestAndProfileCreation = disableGuestAndProfileCreation
        self.disableDeveloperTools = disableDeveloperTools
        self.textOnlyNoImagesMode = textOnlyNoImagesMode
        self.forceExtensions = forceExtensions
        self.forcedExtensionAddedAt = forcedExtensionAddedAt
        let resolvedBrowserDoHMode = browserDoHMode ?? (forceBrowserDoH ? .directProvider : .localProxy)
        self.browserDoHMode = resolvedBrowserDoHMode
        self.forceBrowserDoH = (resolvedBrowserDoHMode == .directProvider)
        self.blockUnmanagedBrowsers = blockUnmanagedBrowsers
        self.autoDetectHeuristicBrowsers = autoDetectHeuristicBrowsers
        self.allowSafari = allowSafari
        self.blockEmbeddedWebViewApps = blockEmbeddedWebViewApps
        self.blockedBrowserNames = blockedBrowserNames
        self.blockInternalBrowserEscapeRoutes = blockInternalBrowserEscapeRoutes
        self.blockInstallerDownloads = blockInstallerDownloads
        let resolvedYouTubeMode = youtubeMode ?? (strictYouTubeRestrict ? .strict : .unrestricted)
        self.youtubeMode = resolvedYouTubeMode
        self.strictYouTubeRestrict = (resolvedYouTubeMode == .strict)
        self.lockSafeSearchURLParameters = lockSafeSearchURLParameters
        self.blockICloudPrivateRelay = blockICloudPrivateRelay
        self.allowedManagedBrowsers = allowedManagedBrowsers
        self.blockUnapprovedExtensions = blockUnapprovedExtensions
        self.protectForcedExtensionSettingsOnDisk = protectForcedExtensionSettingsOnDisk
        self.lockBrowserProxyDirect = lockBrowserProxyDirect
        self.distractionRemovalPresets = distractionRemovalPresets
        self.mediaRules = mediaRules
        self.blockPageStyle = blockPageStyle
        self.extensionTamperWatchdogEnabled = extensionTamperWatchdogEnabled
        self.companionExtensionID = companionExtensionID.trimmingCharacters(in: .whitespacesAndNewlines)
        self.extensionVisualShieldEnabled = extensionVisualShieldEnabled
        self.extensionVisualShieldMode = extensionVisualShieldMode == "strict" ? "strict" : "blur"
        self.extensionVisualShieldSensitivity = extensionVisualShieldSensitivity == "strict" ? "strict" : "standard"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.managedBrowsersEnabled = try c.decode(Bool.self, forKey: .managedBrowsersEnabled)
        self.disableIncognito = try c.decode(Bool.self, forKey: .disableIncognito)
        self.disableHistoryDeletion = try c.decode(Bool.self, forKey: .disableHistoryDeletion)
        self.disableGuestAndProfileCreation = try c.decode(Bool.self, forKey: .disableGuestAndProfileCreation)
        self.disableDeveloperTools = try c.decode(Bool.self, forKey: .disableDeveloperTools)
        self.textOnlyNoImagesMode = try c.decode(Bool.self, forKey: .textOnlyNoImagesMode)
        self.forceExtensions = try c.decode(Set<String>.self, forKey: .forceExtensions)
        self.forcedExtensionAddedAt = try c.decodeIfPresent([String: Date].self, forKey: .forcedExtensionAddedAt) ?? [:]
        let legacyForceBrowserDoH = try c.decode(Bool.self, forKey: .forceBrowserDoH)
        let decodedBrowserDoHMode = try c.decodeIfPresent(BrowserDoHPolicyMode.self, forKey: .browserDoHMode)
        let resolvedBrowserDoHMode = decodedBrowserDoHMode ?? (legacyForceBrowserDoH ? .directProvider : .localProxy)
        self.browserDoHMode = resolvedBrowserDoHMode
        self.forceBrowserDoH = (resolvedBrowserDoHMode == .directProvider)
        self.blockUnmanagedBrowsers = try c.decode(Bool.self, forKey: .blockUnmanagedBrowsers)
        self.autoDetectHeuristicBrowsers = try c.decode(Bool.self, forKey: .autoDetectHeuristicBrowsers)
        self.allowSafari = try c.decode(Bool.self, forKey: .allowSafari)
        self.blockEmbeddedWebViewApps = try c.decode(Bool.self, forKey: .blockEmbeddedWebViewApps)
        self.blockedBrowserNames = try c.decode(Set<String>.self, forKey: .blockedBrowserNames)
        self.blockInternalBrowserEscapeRoutes = try c.decodeIfPresent(Bool.self, forKey: .blockInternalBrowserEscapeRoutes) ?? false
        self.blockInstallerDownloads = try c.decodeIfPresent(Bool.self, forKey: .blockInstallerDownloads) ?? false
        let decodedStrictYouTube = try c.decodeIfPresent(Bool.self, forKey: .strictYouTubeRestrict) ?? false
        let decodedYouTubeMode = try c.decodeIfPresent(YouTubeRestrictionMode.self, forKey: .youtubeMode)
        let resolvedYouTubeMode = decodedYouTubeMode ?? (decodedStrictYouTube ? .strict : .unrestricted)
        self.youtubeMode = resolvedYouTubeMode
        self.strictYouTubeRestrict = (resolvedYouTubeMode == .strict)
        self.lockSafeSearchURLParameters = try c.decodeIfPresent(Bool.self, forKey: .lockSafeSearchURLParameters) ?? false
        self.blockICloudPrivateRelay = try c.decodeIfPresent(Bool.self, forKey: .blockICloudPrivateRelay) ?? false
        self.allowedManagedBrowsers = try c.decodeIfPresent(Set<ManagedBrowserKind>.self, forKey: .allowedManagedBrowsers) ?? Set(ManagedBrowserKind.allCases)
        self.blockUnapprovedExtensions = try c.decodeIfPresent(Bool.self, forKey: .blockUnapprovedExtensions) ?? false
        self.protectForcedExtensionSettingsOnDisk = try c.decodeIfPresent(Bool.self, forKey: .protectForcedExtensionSettingsOnDisk) ?? false
        self.lockBrowserProxyDirect = try c.decodeIfPresent(Bool.self, forKey: .lockBrowserProxyDirect) ?? false
        self.distractionRemovalPresets = try c.decodeIfPresent(Set<DistractionRemovalPreset>.self, forKey: .distractionRemovalPresets) ?? []
        self.mediaRules = try c.decodeIfPresent([BrowserMediaRule].self, forKey: .mediaRules) ?? []
        self.blockPageStyle = try c.decodeIfPresent(BrowserBlockPageStyle.self, forKey: .blockPageStyle) ?? .standard
        self.extensionTamperWatchdogEnabled = try c.decodeIfPresent(Bool.self, forKey: .extensionTamperWatchdogEnabled) ?? false
        self.companionExtensionID = try c.decodeIfPresent(String.self, forKey: .companionExtensionID) ?? ""
        self.extensionVisualShieldEnabled = try c.decodeIfPresent(Bool.self, forKey: .extensionVisualShieldEnabled) ?? false
        let rawVisMode = try c.decodeIfPresent(String.self, forKey: .extensionVisualShieldMode) ?? "blur"
        self.extensionVisualShieldMode = rawVisMode == "strict" ? "strict" : "blur"
        let rawVisSens = try c.decodeIfPresent(String.self, forKey: .extensionVisualShieldSensitivity) ?? "standard"
        self.extensionVisualShieldSensitivity = rawVisSens == "strict" ? "strict" : "standard"
    }

    public var hasAnyManagedBrowserRule: Bool {
        managedBrowsersEnabled
            || disableIncognito
            || disableHistoryDeletion
            || disableGuestAndProfileCreation
            || disableDeveloperTools
            || textOnlyNoImagesMode
            || !forceExtensions.isEmpty
            || blockUnapprovedExtensions
            || browserDoHMode == .directProvider
            || forceBrowserDoH
            || blockInternalBrowserEscapeRoutes
            || blockInstallerDownloads
            || youtubeMode != .unrestricted
            || lockBrowserProxyDirect
            || !distractionRemovalPresets.isEmpty
            || mediaRules.contains(where: \.enabled)
            || extensionTamperWatchdogEnabled
    }

    public var hasActiveRestrictions: Bool {
        managedBrowsersEnabled
            || disableIncognito
            || disableHistoryDeletion
            || disableGuestAndProfileCreation
            || disableDeveloperTools
            || textOnlyNoImagesMode
            || !forceExtensions.isEmpty
            || browserDoHMode == .directProvider
            || forceBrowserDoH
            || blockUnmanagedBrowsers
            || autoDetectHeuristicBrowsers
            || !allowSafari
            || blockEmbeddedWebViewApps
            || blockInternalBrowserEscapeRoutes
            || blockInstallerDownloads
            || strictYouTubeRestrict
            || youtubeMode != .unrestricted
            || blockICloudPrivateRelay
            || allowedManagedBrowsers.count < ManagedBrowserKind.allCases.count
            || blockUnapprovedExtensions
            || protectForcedExtensionSettingsOnDisk
            || lockBrowserProxyDirect
            || !distractionRemovalPresets.isEmpty
            || mediaRules.contains(where: \.enabled)
            || extensionTamperWatchdogEnabled
    }
}

/// Application blocking, Timed Commitment Lock, New-App Guard, Daily Schedule, and Daily Allowances.
public struct AppBlockerPolicy: Codable, Equatable, Sendable {
    public var focusModeEnabled: Bool
    public var alwaysBlockedAppIdentifiers: Set<String>
    public var blockedAppIdentifiers: Set<String>
    public var lockedUntil: Date?
    public var dailySchedule: DailyScheduleWindow
    public var newAppGuardMode: NewAppGuardMode
    public var protectionMode: AppProtectionMode?
    public var smartQuarantineScope: SmartQuarantineScope
    public var activeInstallWindow: InstallWindowState
    public var developerWorkspaces: [DeveloperWorkspaceEntry]
    public var approvedAppIdentifiers: Set<String>
    public var appTrustRules: [AppTrustRule]
    public var auditLearningWindowPreset: AuditLearningWindowPreset
    public var auditLearningEndsAt: Date?
    public var dailyAllowance: DailyAllowanceConfig
    public var activeAllowanceLease: TemporaryAllowanceLease
    public var blockSets: [IndependentBlockSet]
    public var frozenScreenLockedUntil: Date?
    public var frozenScreenScheduleOverrideUntil: Date?

    public var effectiveProtectionMode: AppProtectionMode {
        if let protectionMode {
            return protectionMode
        }
        switch newAppGuardMode {
        case .off:
            return .off
        case .auditLearning, .delayBeforeLaunch:
            return .smartProtection
        case .lockCompletely:
            return .strictLockdown
        }
    }

    public init(
        focusModeEnabled: Bool = false,
        alwaysBlockedAppIdentifiers: Set<String> = [],
        blockedAppIdentifiers: Set<String> = [],
        lockedUntil: Date? = nil,
        dailySchedule: DailyScheduleWindow = DailyScheduleWindow(),
        newAppGuardMode: NewAppGuardMode = .off,
        protectionMode: AppProtectionMode? = nil,
        smartQuarantineScope: SmartQuarantineScope = .allNewApps,
        activeInstallWindow: InstallWindowState = InstallWindowState(),
        developerWorkspaces: [DeveloperWorkspaceEntry] = [],
        approvedAppIdentifiers: Set<String> = [],
        appTrustRules: [AppTrustRule] = [],
        auditLearningWindowPreset: AuditLearningWindowPreset = .hours72,
        auditLearningEndsAt: Date? = nil,
        dailyAllowance: DailyAllowanceConfig = DailyAllowanceConfig(),
        activeAllowanceLease: TemporaryAllowanceLease = TemporaryAllowanceLease(),
        blockSets: [IndependentBlockSet] = [],
        frozenScreenLockedUntil: Date? = nil,
        frozenScreenScheduleOverrideUntil: Date? = nil
    ) {
        self.focusModeEnabled = focusModeEnabled
        self.alwaysBlockedAppIdentifiers = alwaysBlockedAppIdentifiers
        self.blockedAppIdentifiers = blockedAppIdentifiers
        self.lockedUntil = lockedUntil
        self.dailySchedule = dailySchedule
        self.newAppGuardMode = newAppGuardMode
        self.protectionMode = protectionMode
        self.smartQuarantineScope = smartQuarantineScope
        self.activeInstallWindow = activeInstallWindow
        self.developerWorkspaces = developerWorkspaces
        self.approvedAppIdentifiers = approvedAppIdentifiers
        self.appTrustRules = appTrustRules
        self.auditLearningWindowPreset = auditLearningWindowPreset
        self.auditLearningEndsAt = auditLearningEndsAt
        self.dailyAllowance = dailyAllowance
        self.activeAllowanceLease = activeAllowanceLease
        self.blockSets = blockSets
        self.frozenScreenLockedUntil = frozenScreenLockedUntil
        self.frozenScreenScheduleOverrideUntil = frozenScreenScheduleOverrideUntil
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.focusModeEnabled = try c.decode(Bool.self, forKey: .focusModeEnabled)
        self.alwaysBlockedAppIdentifiers = try c.decodeIfPresent(Set<String>.self, forKey: .alwaysBlockedAppIdentifiers) ?? []
        self.blockedAppIdentifiers = try c.decode(Set<String>.self, forKey: .blockedAppIdentifiers)
        self.lockedUntil = try c.decodeIfPresent(Date.self, forKey: .lockedUntil)
        self.dailySchedule = try c.decode(DailyScheduleWindow.self, forKey: .dailySchedule)
        self.newAppGuardMode = try c.decode(NewAppGuardMode.self, forKey: .newAppGuardMode)
        self.protectionMode = try c.decodeIfPresent(AppProtectionMode.self, forKey: .protectionMode)
        self.smartQuarantineScope = try c.decodeIfPresent(SmartQuarantineScope.self, forKey: .smartQuarantineScope) ?? .allNewApps
        self.activeInstallWindow = try c.decodeIfPresent(InstallWindowState.self, forKey: .activeInstallWindow) ?? InstallWindowState()
        self.developerWorkspaces = try c.decodeIfPresent([DeveloperWorkspaceEntry].self, forKey: .developerWorkspaces) ?? []
        self.approvedAppIdentifiers = try c.decode(Set<String>.self, forKey: .approvedAppIdentifiers)
        self.appTrustRules = try c.decodeIfPresent([AppTrustRule].self, forKey: .appTrustRules) ?? []
        self.auditLearningWindowPreset = try c.decodeIfPresent(AuditLearningWindowPreset.self, forKey: .auditLearningWindowPreset) ?? .hours72
        self.auditLearningEndsAt = try c.decodeIfPresent(Date.self, forKey: .auditLearningEndsAt)
        self.dailyAllowance = try c.decodeIfPresent(DailyAllowanceConfig.self, forKey: .dailyAllowance) ?? DailyAllowanceConfig()
        self.activeAllowanceLease = try c.decodeIfPresent(TemporaryAllowanceLease.self, forKey: .activeAllowanceLease) ?? TemporaryAllowanceLease()
        self.blockSets = try c.decodeIfPresent([IndependentBlockSet].self, forKey: .blockSets) ?? []
        self.frozenScreenLockedUntil = try c.decodeIfPresent(Date.self, forKey: .frozenScreenLockedUntil)
        self.frozenScreenScheduleOverrideUntil = try c.decodeIfPresent(Date.self, forKey: .frozenScreenScheduleOverrideUntil)
    }

    public func isLocked(at date: Date) -> Bool {
        guard let lockedUntil else { return false }
        return date < lockedUntil
    }

    public func isAllowanceTemporarilyActive(forCandidates candidates: [String], at now: Date) -> Bool {
        guard dailyAllowance.enabled,
              activeAllowanceLease.isActive(at: now),
              !isLocked(at: now)
        else {
            return false
        }
        let normalizedEligible = Set(dailyAllowance.eligibleAppIdentifiers.map { $0.lowercased() })
        return candidates.contains { normalizedEligible.contains($0.lowercased()) }
    }

    public var hasActiveRestrictions: Bool {
        focusModeEnabled
            || !alwaysBlockedAppIdentifiers.isEmpty
            || !blockedAppIdentifiers.isEmpty
            || lockedUntil != nil
            || dailySchedule.enabled
            || newAppGuardMode != .off
            || blockSets.contains(where: \.enabled)
            || frozenScreenLockedUntil != nil
    }
}

/// Non-destructive protection modes for macOS folders managed by Folder Protector.
public enum FolderProtectionMode: String, Codable, Equatable, Hashable, Sendable, CaseIterable {
    /// Protects the root folder container itself from Trash/rename/deletion (`chown root` + container ACL)
    /// while leaving full read/write/create/atomic-save behavior inside intact for running apps.
    case preventFolderDeleteAllowAppWrites

    /// Applies recursive anti-delete ACLs across the folder and its contents: reading and adding new files work,
    /// while deleting or `rm -rf` of existing files/subfolders fails cleanly.
    case preserveContentsAppendFriendly

    /// Applies kernel `chflags schg` across the folder and its contents for a full read-only freeze.
    case strictImmutableVault

    public var strictnessRank: Int {
        switch self {
        case .preventFolderDeleteAllowAppWrites: return 0
        case .preserveContentsAppendFriendly: return 1
        case .strictImmutableVault: return 2
        }
    }

    public var displayName: String {
        switch self {
        case .preventFolderDeleteAllowAppWrites:
            return "No-Delete Folder (Apps Work Normally)"
        case .preserveContentsAppendFriendly:
            return "Append-Only / No-Delete Contents"
        case .strictImmutableVault:
            return "Read-Only Frozen Vault"
        }
    }

    public var summary: String {
        switch self {
        case .preventFolderDeleteAllowAppWrites:
            return "Protects the folder itself from being deleted or trashed while apps inside can create, update, and save files normally."
        case .preserveContentsAppendFriendly:
            return "Apps can read, edit, and add new files inside, but neither the folder nor existing files inside it can be deleted."
        case .strictImmutableVault:
            return "Freezes the entire folder and everything inside read-only until unlocked."
        }
    }
}

/// User-selected application protected from blocking, termination, tamper commands, and bundle deletion.
public struct ProtectedAppEntry: Codable, Equatable, Hashable, Sendable, Identifiable {
    public var id: String {
        let bid = bundleIdentifier.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if !bid.isEmpty { return bid }
        return URL(fileURLWithPath: bundlePath).standardizedFileURL.path.lowercased()
    }

    public var bundleIdentifier: String
    public var displayName: String
    public var bundlePath: String
    public var protectBundleImmutable: Bool
    public var updateWindowUntil: Date?
    public var pinnedTeamID: String?
    public var lastUpdateVerificationWarning: String?

    enum CodingKeys: String, CodingKey {
        case bundleIdentifier
        case displayName
        case bundlePath
        case protectBundleImmutable
        case updateWindowUntil
        case pinnedTeamID
        case lastUpdateVerificationWarning
    }

    public init(
        bundleIdentifier: String,
        displayName: String,
        bundlePath: String,
        protectBundleImmutable: Bool = true,
        updateWindowUntil: Date? = nil,
        pinnedTeamID: String? = nil,
        lastUpdateVerificationWarning: String? = nil
    ) {
        self.bundleIdentifier = bundleIdentifier.trimmingCharacters(in: .whitespacesAndNewlines)
        self.displayName = displayName.trimmingCharacters(in: .whitespacesAndNewlines)
        self.bundlePath = URL(fileURLWithPath: bundlePath).standardizedFileURL.path
        self.protectBundleImmutable = protectBundleImmutable
        self.updateWindowUntil = updateWindowUntil
        let trimmedTeam = pinnedTeamID?.trimmingCharacters(in: .whitespacesAndNewlines)
        self.pinnedTeamID = (trimmedTeam?.isEmpty == false) ? trimmedTeam : nil
        let trimmedWarning = lastUpdateVerificationWarning?.trimmingCharacters(in: .whitespacesAndNewlines)
        self.lastUpdateVerificationWarning = (trimmedWarning?.isEmpty == false) ? trimmedWarning : nil
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.bundleIdentifier = try c.decode(String.self, forKey: .bundleIdentifier).trimmingCharacters(in: .whitespacesAndNewlines)
        self.displayName = try c.decode(String.self, forKey: .displayName).trimmingCharacters(in: .whitespacesAndNewlines)
        let rawPath = try c.decode(String.self, forKey: .bundlePath)
        self.bundlePath = URL(fileURLWithPath: rawPath).standardizedFileURL.path
        self.protectBundleImmutable = try c.decodeIfPresent(Bool.self, forKey: .protectBundleImmutable) ?? true
        self.updateWindowUntil = try c.decodeIfPresent(Date.self, forKey: .updateWindowUntil)
        let rawTeam = try c.decodeIfPresent(String.self, forKey: .pinnedTeamID)?.trimmingCharacters(in: .whitespacesAndNewlines)
        self.pinnedTeamID = (rawTeam?.isEmpty == false) ? rawTeam : nil
        let rawWarning = try c.decodeIfPresent(String.self, forKey: .lastUpdateVerificationWarning)?.trimmingCharacters(in: .whitespacesAndNewlines)
        self.lastUpdateVerificationWarning = (rawWarning?.isEmpty == false) ? rawWarning : nil
    }

    public func isUpdateWindowActive(at now: Date = Date()) -> Bool {
        guard protectBundleImmutable, let until = updateWindowUntil else { return false }
        return until > now
    }

    public func updateWindowRemainingSeconds(at now: Date = Date()) -> TimeInterval {
        guard isUpdateWindowActive(at: now), let until = updateWindowUntil else { return 0 }
        return max(0, until.timeIntervalSince(now))
    }
}

/// User-selected folder protected by Folder Protector with a non-destructive OS lock mode.
public struct ProtectedFolderEntry: Codable, Equatable, Hashable, Sendable, Identifiable {
    public var id: String { path }
    public var path: String
    public var displayName: String
    public var mode: FolderProtectionMode

    public init(
        path: String,
        displayName: String? = nil,
        mode: FolderProtectionMode = .preventFolderDeleteAllowAppWrites
    ) {
        let cleanPath = URL(fileURLWithPath: path).standardizedFileURL.path
        self.path = cleanPath
        let fallbackName = URL(fileURLWithPath: cleanPath).lastPathComponent
        let chosen = displayName?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        self.displayName = chosen.isEmpty ? (fallbackName.isEmpty ? cleanPath : fallbackName) : chosen
        self.mode = mode
    }

    private static let forbiddenSystemPaths: Set<String> = [
        "/", "/system", "/usr", "/bin", "/sbin", "/etc", "/var", "/private",
        "/library", "/applications", "/users", "/volumes", "/dev", "/cores",
    ]

    /// Rejects macOS root/system directories and bare `/Users/<username>` home roots so macOS can never lock itself out.
    public static func isSafeProtectableFolderPath(_ rawPath: String) -> Bool {
        let cleaned = URL(fileURLWithPath: rawPath).standardizedFileURL.path
        guard cleaned.hasPrefix("/"), !cleaned.isEmpty else { return false }
        let lower = cleaned.lowercased()
        if forbiddenSystemPaths.contains(lower) {
            return false
        }
        if lower.hasPrefix("/system/") || lower.hasPrefix("/usr/") || lower.hasPrefix("/bin/")
            || lower.hasPrefix("/sbin/") || lower.hasPrefix("/dev/")
        {
            return false
        }
        // Reject raw home directory `/Users/<username>` while permitting subfolders like `/Users/<username>/Documents/...`.
        let components = cleaned.split(separator: "/")
        if components.count == 2 && components.first?.lowercased() == "users" {
            return false
        }
        return true
    }
}

/// Stores original POSIX ownership for protected apps/folders so `coreguardd` always restores exact UID/GID on unlock/uninstall.
public struct ProtectedResourceOwnership: Codable, Equatable, Sendable {
    public let uid: UInt32
    public let gid: UInt32

    public init(uid: UInt32, gid: UInt32) {
        self.uid = uid
        self.gid = gid
    }
}

/// Protected Applications and Protected Folders policy configuration.
public struct ResourceProtectionPolicy: Codable, Equatable, Sendable {
    public var protectedApps: [ProtectedAppEntry]
    public var protectedFolders: [ProtectedFolderEntry]

    public init(
        protectedApps: [ProtectedAppEntry] = [],
        protectedFolders: [ProtectedFolderEntry] = []
    ) {
        self.protectedApps = protectedApps
        self.protectedFolders = protectedFolders
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.protectedApps = try c.decodeIfPresent([ProtectedAppEntry].self, forKey: .protectedApps) ?? []
        self.protectedFolders = try c.decodeIfPresent([ProtectedFolderEntry].self, forKey: .protectedFolders) ?? []
    }

    public var hasActiveRestrictions: Bool {
        !protectedApps.isEmpty || !protectedFolders.isEmpty
    }
}

/// Browser Secure DNS (DoH) enforcement strategy when DNS protection is active.
public enum BrowserDoHPolicyMode: String, Codable, CaseIterable, Identifiable, Equatable, Hashable, Sendable {
    case localProxy
    case directProvider
    case unlocked

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .localProxy: return "Local Proxy (Recommended)"
        case .directProvider: return "Direct Provider"
        case .unlocked: return "Unlocked"
        }
    }

    public var shortSummary: String {
        switch self {
        case .localProxy:
            return "Locks browser DoH OFF and routes all queries through CoreVeto's encrypted local proxy (127.0.0.1:53) so custom blocks, SafeSearch, and YouTube Split-DNS all apply."
        case .directProvider:
            return "Locks browser DoH ON directly to your selected DNS provider. Bypasses CoreVeto's local proxy, so custom domain blocks and YouTube Split-DNS may not apply inside browsers."
        case .unlocked:
            return "Leaves browser Secure DNS editable inside Chrome, Edge, Brave, and Firefox. Not recommended for anti-bypass: switching DoH inside the browser can bypass DNS filtering."
        }
    }
}

/// Lock mode for a System Settings pane, switch, option, or button.
public enum YouTubeRestrictionMode: String, Codable, CaseIterable, Identifiable, Equatable, Hashable, Sendable {
    case unrestricted
    case moderate
    case strict

    public var id: String { rawValue }

    public var strictnessRank: Int {
        switch self {
        case .unrestricted: return 0
        case .moderate: return 1
        case .strict: return 2
        }
    }

    public var displayName: String {
        switch self {
        case .unrestricted: return "Unrestricted (Normal YouTube + Comments)"
        case .moderate: return "Moderate Restricted Mode (Hides Comments)"
        case .strict: return "Strict Restricted Mode (Blocks Many Videos & Comments)"
        }
    }
}

public enum SettingsControlLockMode: String, Codable, CaseIterable, Sendable, Identifiable {
    case block = "block"
    case lockOn = "lock_on"
    case lockOff = "lock_off"
    case lockValue = "lock_value"
    case trapClose = "trap_close"

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .block: return "Block Control / Page (0ms)"
        case .lockOn: return "Lock Switch to ON"
        case .lockOff: return "Lock Switch to OFF"
        case .lockValue: return "Lock Option / Value"
        case .trapClose: return "Close App on Click (Trap Mode)"
        }
    }

    public var shortBadge: String {
        switch self {
        case .block: return "Blocked"
        case .lockOn: return "Locked ON"
        case .lockOff: return "Locked OFF"
        case .lockValue: return "Locked Value"
        case .trapClose: return "Trap: Close App"
        }
    }
}

/// Command-line self-protection depth when Administrative Lock is active.
public enum CLISelfProtectionLevel: String, Codable, CaseIterable, Identifiable, Equatable, Hashable, Sendable {
    case balanced
    case strict

    public var id: String { rawValue }

    public var strictnessRank: Int {
        switch self {
        case .balanced: return 0
        case .strict: return 1
        }
    }

    public var displayName: String {
        switch self {
        case .balanced: return "Balanced (Recommended)"
        case .strict: return "Strict (Maximum Lock)"
        }
    }

    public var summary: String {
        switch self {
        case .balanced:
            return "Blocks tampering with CoreVeto, DNS/firewall rules, system time, profiles, Screen Time, and protected apps while letting normal Terminal workflows, package managers, and other app installers run cleanly."
        case .strict:
            return "Also restricts elevated shell escapes, scripting runtimes, and broad file utilities so administrative sessions cannot bypass protection."
        }
    }
}

/// High-level tamper-protection preset tier presented in Protection & Cooldown.
public enum TamperProtectionTier: String, Codable, Equatable, Hashable, Sendable, CaseIterable {
    case off
    case standard
    case strict

    public var displayTitle: String {
        switch self {
        case .off: return "Off"
        case .standard: return "Standard (Recommended)"
        case .strict: return "Strict"
        }
    }

    public var shortDescription: String {
        switch self {
        case .off:
            return "No anti-tamper protections active."
        case .standard:
            return "Keeps CoreVeto running continuously, blocks clock rollback and tamper tools, and locks config files. Terminal keeps working."
        case .strict:
            return "Everything in Standard, plus Strict CLI tamper shield and blocks Terminal, shell apps, and Activity Monitor while shielded."
        }
    }

    public var strictnessRank: Int {
        switch self {
        case .off: return 0
        case .standard: return 1
        case .strict: return 2
        }
    }
}

/// Daemon self-protection and system tamper-hardening flags.
public struct ShieldProtectionPolicy: Codable, Equatable, Sendable {
    public struct SettingsPresetItem: Identifiable, Equatable, Sendable {
        public let id: String
        public let title: String
        public let subtitle: String

        public init(id: String, title: String, subtitle: String) {
            self.id = id
            self.title = title
            self.subtitle = subtitle
        }
    }

    public struct SettingsSwitchPresetItem: Identifiable, Equatable, Sendable {
        public let id: String
        public let title: String
        public let subtitle: String
        public let recommendedMode: SettingsControlLockMode

        public init(
            id: String,
            title: String,
            subtitle: String,
            recommendedMode: SettingsControlLockMode
        ) {
            self.id = id
            self.title = title
            self.subtitle = subtitle
            self.recommendedMode = recommendedMode
        }
    }

    public struct ScreenTimeGuardPresetItem: Identifiable, Equatable, Sendable {
        public let id: String
        public let title: String
        public let subtitle: String
        public let defaultMode: SettingsControlLockMode
        public let defaultLockedValue: String?

        public var encodedRule: String {
            ShieldProtectionPolicy.encodeSettingsRule(target: id, mode: defaultMode, lockedValue: defaultLockedValue)
        }

        public init(
            id: String,
            title: String,
            subtitle: String,
            defaultMode: SettingsControlLockMode,
            defaultLockedValue: String? = nil
        ) {
            self.id = id
            self.title = title
            self.subtitle = subtitle
            self.defaultMode = defaultMode
            self.defaultLockedValue = defaultLockedValue
        }
    }

    public struct ParsedSettingsRule: Identifiable, Equatable, Sendable {
        public let rawEntry: String
        public let target: String
        public let mode: SettingsControlLockMode
        public let lockedValue: String?

        public var id: String { rawEntry }

        public init(
            rawEntry: String,
            target: String,
            mode: SettingsControlLockMode,
            lockedValue: String? = nil
        ) {
            self.rawEntry = rawEntry
            self.target = target
            self.mode = mode
            self.lockedValue = lockedValue
        }
    }

    public static let defaultBlockedSettingsItems: Set<String> = [
        "lock_on:set time and date automatically",
        "users & groups",
        "startup disk",
        "sharing",
    ]

    public static let presetSettingsItems: [SettingsPresetItem] = [
        SettingsPresetItem(id: "date & time", title: "Date & Time", subtitle: "Locks system date and time settings"),
        SettingsPresetItem(id: "users & groups", title: "Users & Groups", subtitle: "Locks user account management"),
        SettingsPresetItem(id: "startup disk", title: "Startup Disk", subtitle: "Locks startup disk selection"),
        SettingsPresetItem(id: "sharing", title: "Sharing (Whole Pane)", subtitle: "Blocks opening the Sharing settings pane"),
        SettingsPresetItem(id: "device management / profiles", title: "Device Management / Profiles", subtitle: "Optional: CoreVeto profiles are already password-protected; toggle this only to block installing new profiles"),
        SettingsPresetItem(id: "vpn", title: "VPN & Filters", subtitle: "Blocks modifying system VPN configurations"),
        SettingsPresetItem(id: "login items & extensions", title: "Login Items & Extensions (Whole Pane)", subtitle: "Blocks opening the Login Items pane"),
        SettingsPresetItem(id: "privacy & security", title: "Privacy & Security (Whole Pane)", subtitle: "Blocks opening the Privacy & Security pane"),
        SettingsPresetItem(id: "touch id & password", title: "Touch ID & Password", subtitle: "Blocks changing login password or Touch ID settings"),
        SettingsPresetItem(id: "screen time", title: "Screen Time", subtitle: "Blocks modifying macOS Screen Time"),
        SettingsPresetItem(id: "firewall", title: "Firewall (Whole Pane)", subtitle: "Blocks opening the macOS Firewall pane"),
    ]

    public static let presetSwitchItems: [SettingsSwitchPresetItem] = [
        SettingsSwitchPresetItem(
            id: "set time and date automatically",
            title: "Set Time and Date Automatically (Date & Time)",
            subtitle: "Keeps network time sync locked ON while letting you browse the Date & Time pane",
            recommendedMode: .lockOn
        ),
        SettingsSwitchPresetItem(
            id: "firewall",
            title: "Firewall Switch",
            subtitle: "Locks Firewall to ON",
            recommendedMode: .lockOn
        ),
        SettingsSwitchPresetItem(
            id: "filevault",
            title: "FileVault Disk Encryption",
            subtitle: "Locks FileVault disk encryption to ON",
            recommendedMode: .lockOn
        ),
        SettingsSwitchPresetItem(
            id: "remote login",
            title: "Remote Login (SSH) Switch",
            subtitle: "Locks Remote Login to OFF",
            recommendedMode: .lockOff
        ),
        SettingsSwitchPresetItem(
            id: "screen sharing",
            title: "Screen Sharing Switch",
            subtitle: "Locks Screen Sharing to OFF",
            recommendedMode: .lockOff
        ),
        SettingsSwitchPresetItem(
            id: "file sharing",
            title: "File Sharing Switch",
            subtitle: "Locks File Sharing to OFF",
            recommendedMode: .lockOff
        ),
        SettingsSwitchPresetItem(
            id: "internet sharing",
            title: "Internet Sharing Switch",
            subtitle: "Locks Internet Sharing to OFF",
            recommendedMode: .lockOff
        ),
    ]

    /// System Settings switch targets that `coreguardd` actively sets and enforces natively via macOS CLI tools
    /// (in addition to 0ms System Settings UI lock protection).
    public static let daemonEnforcedSwitchTargets: Set<String> = [
        "set time and date automatically",
        "firewall",
        "remote login",
        "screen sharing",
        "file sharing",
    ]

    /// Supported macOS Screen Time Web Content restriction modes selectable directly from CoreGuard.
    public struct ScreenTimeWebContentOption: Identifiable, Equatable, Sendable {
        public let value: String
        public let title: String
        public let subtitle: String
        public var id: String { value }

        public init(value: String, title: String, subtitle: String) {
            self.value = value
            self.title = title
            self.subtitle = subtitle
        }
    }

    public static let webContentLockValueOptions: [ScreenTimeWebContentOption] = [
        ScreenTimeWebContentOption(
            value: "limit adult websites",
            title: "Limit Adult Websites",
            subtitle: "Automatically filters adult sites in Safari & WebKit"
        ),
        ScreenTimeWebContentOption(
            value: "allowed websites only",
            title: "Allowed Websites Only",
            subtitle: "Strictest mode — only explicitly allowed websites load in Safari & WebKit"
        ),
    ]

    public static let screenTimePresetItems: [ScreenTimeGuardPresetItem] = [
        ScreenTimeGuardPresetItem(
            id: "app & website activity",
            title: "App & Website Activity",
            subtitle: "Locks Screen Time activity tracking to ON",
            defaultMode: .lockOn
        ),
        ScreenTimeGuardPresetItem(
            id: "screen distance",
            title: "Screen Distance",
            subtitle: "Locks Screen Distance to ON",
            defaultMode: .lockOn
        ),
        ScreenTimeGuardPresetItem(
            id: "communication safety",
            title: "Communication Safety",
            subtitle: "Locks sensitive photo and video blurring to ON",
            defaultMode: .lockOn
        ),
        ScreenTimeGuardPresetItem(
            id: "content & privacy",
            title: "Content & Privacy (Master Toggle)",
            subtitle: "Locks the Content & Privacy master switch to ON while allowing browsing inside its menus",
            defaultMode: .lockOn
        ),
        ScreenTimeGuardPresetItem(
            id: "web content",
            title: "Safari & Web Content (Limit Adult Websites)",
            subtitle: "Locks Web Content to Limit Adult Websites (blocks Unrestricted, Allowed Websites Only, and Customize); manage extra blocked websites in Web Filter",
            defaultMode: .lockValue,
            defaultLockedValue: "limit adult websites"
        ),
        ScreenTimeGuardPresetItem(
            id: "store, web, siri & game center content",
            title: "Store, Web, Siri & Game Center Content",
            subtitle: "Optionally blocks entering web, App Store, media, and Siri content restriction sub-panes",
            defaultMode: .block
        ),
        ScreenTimeGuardPresetItem(
            id: "preference restrictions",
            title: "Preference Restrictions",
            subtitle: "Locks passcode, account, and background activity restrictions",
            defaultMode: .block
        ),
        ScreenTimeGuardPresetItem(
            id: "downtime",
            title: "Downtime",
            subtitle: "Locks your Downtime schedule until cooldown completes",
            defaultMode: .block
        ),
        ScreenTimeGuardPresetItem(
            id: "app limits",
            title: "App Limits",
            subtitle: "Locks your App Limits configuration until cooldown completes",
            defaultMode: .block
        ),
        ScreenTimeGuardPresetItem(
            id: "always allowed",
            title: "Always Allowed",
            subtitle: "Locks the Always Allowed apps list",
            defaultMode: .block
        ),
        ScreenTimeGuardPresetItem(
            id: "communication limits",
            title: "Communication Limits",
            subtitle: "Locks allowed contact communication rules",
            defaultMode: .block
        ),
        ScreenTimeGuardPresetItem(
            id: "apple account sign out",
            title: "Apple Account Sign-Out Guard",
            subtitle: "Locks the Sign Out action in Apple Account settings",
            defaultMode: .block
        ),
    ]

    public static let screenTimePresetTargets: Set<String> = Set(screenTimePresetItems.map(\.id))

    public static let systemSettingsOnlyTargets: Set<String> = Set(presetSettingsItems.map(\.id))
        .union(presetSwitchItems.map(\.id))
        .union(screenTimePresetItems.map(\.id))

    public static func normalizeMatchText(_ raw: String) -> String {
        let lowered = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
            .replacingOccurrences(of: "&", with: " and ")
        var scalars: [Unicode.Scalar] = []
        scalars.reserveCapacity(lowered.unicodeScalars.count)
        var lastWasSpace = true
        for scalar in lowered.unicodeScalars {
            if CharacterSet.alphanumerics.contains(scalar) {
                scalars.append(scalar)
                lastWasSpace = false
            } else if !lastWasSpace {
                scalars.append(" ")
                lastWasSpace = true
            }
        }
        if lastWasSpace, scalars.last == " " {
            scalars.removeLast()
        }
        return String(String.UnicodeScalarView(scalars))
    }

    public static func settingsRuleMatchTerms(forTarget rawTarget: String) -> [String] {
        let target = normalizeSettingsTarget(rawTarget)
        switch target {
        case "app & website activity":
            return [
                "app & website activity",
                "turn off app & website activity",
                "turn off screen time",
                "screen time is off",
            ]
        case "communication safety":
            return ["communication safety", "check for sensitive photos", "improve communication safety"]
        case "content & privacy":
            return [
                "content & privacy",
                "content and privacy",
                "content & privacy restrictions",
                "content and privacy restrictions",
                "turn off content and privacy",
                "content and privacy is off",
            ]
        case "web content":
            return ["web content", "access to web content", "safari web content"]
        case "store, web, siri & game center content":
            return [
                "store, web, siri & game center content",
                "app store, media, web, & games",
                "app store, media, web & games",
                "content restrictions",
                "store restrictions",
                "app & feature restrictions",
                "app restrictions",
                "intelligence & siri",
            ]
        case "preference restrictions":
            return ["preference restrictions", "passcode & face id", "account changes", "allow changes"]
        case "apple account sign out":
            return ["sign out"]
        default:
            return target.isEmpty ? [] : [target]
        }
    }

    public static func settingsValueMatchTerms(forValue rawValue: String) -> [String] {
        let value = normalizeMatchText(rawValue)
        switch value {
        case "limit adult websites", "limit adult content":
            return ["limit adult websites", "limit adult content"]
        case "allowed websites", "allowed websites only":
            return ["allowed websites", "allowed websites only"]
        case "unrestricted", "unrestricted access":
            return ["unrestricted", "unrestricted access"]
        default:
            return value.isEmpty ? [] : [value]
        }
    }

    public static func isLockedValueSatisfied(
        currentValue: String,
        lockedValue: String,
        additionalAliases: [String: [String]] = [:]
    ) -> Bool {
        let normCurrent = normalizeMatchText(currentValue)
        let normLocked = normalizeMatchText(lockedValue)
        guard !normCurrent.isEmpty, !normLocked.isEmpty else { return false }

        var acceptedTerms = Set(settingsValueMatchTerms(forValue: normLocked).map(normalizeMatchText))
        for alias in additionalAliases[normLocked] ?? [] {
            acceptedTerms.insert(normalizeMatchText(alias))
        }

        return acceptedTerms.contains { term in
            !term.isEmpty && (normCurrent == term || normCurrent.contains(term))
        }
    }

    public static func normalizeSettingsItem(_ raw: String) -> String {
        raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    }

    public static func normalizeSettingsTarget(_ raw: String) -> String {
        var s = normalizeSettingsItem(raw)
        var strippedLockValue = false
        while s.hasPrefix("lock_on:") || s.hasPrefix("lock_off:") || s.hasPrefix("lock_value:") || s.hasPrefix("trap_close:") || s.hasPrefix("block:") {
            if s.hasPrefix("lock_on:") {
                s = String(s.dropFirst("lock_on:".count)).trimmingCharacters(in: .whitespacesAndNewlines)
            } else if s.hasPrefix("lock_off:") {
                s = String(s.dropFirst("lock_off:".count)).trimmingCharacters(in: .whitespacesAndNewlines)
            } else if s.hasPrefix("lock_value:") {
                strippedLockValue = true
                s = String(s.dropFirst("lock_value:".count)).trimmingCharacters(in: .whitespacesAndNewlines)
            } else if s.hasPrefix("trap_close:") {
                s = String(s.dropFirst("trap_close:".count)).trimmingCharacters(in: .whitespacesAndNewlines)
            } else if s.hasPrefix("block:") {
                s = String(s.dropFirst("block:".count)).trimmingCharacters(in: .whitespacesAndNewlines)
            }
        }
        if strippedLockValue, let eqIndex = s.firstIndex(of: "=") {
            s = String(s[..<eqIndex]).trimmingCharacters(in: .whitespacesAndNewlines)
        }
        return s
    }

    public static func encodeSettingsRule(
        target: String,
        mode: SettingsControlLockMode,
        lockedValue: String? = nil
    ) -> String {
        let cleaned = normalizeSettingsTarget(target)
        guard !cleaned.isEmpty else { return "" }
        switch mode {
        case .block:
            return cleaned
        case .lockOn:
            return "lock_on:\(cleaned)"
        case .lockOff:
            return "lock_off:\(cleaned)"
        case .lockValue:
            let cleanedValue = normalizeSettingsItem(lockedValue ?? "")
            guard !cleanedValue.isEmpty else { return "" }
            return "lock_value:\(cleaned)=\(cleanedValue)"
        case .trapClose:
            return "trap_close:\(cleaned)"
        }
    }

    public static func parseSettingsRule(_ raw: String) -> ParsedSettingsRule? {
        let normalized = normalizeSettingsItem(raw)
        guard !normalized.isEmpty else { return nil }
        if normalized.hasPrefix("lock_on:") {
            let target = normalizeSettingsTarget(String(normalized.dropFirst("lock_on:".count)))
            guard !target.isEmpty else { return nil }
            return ParsedSettingsRule(rawEntry: "lock_on:\(target)", target: target, mode: .lockOn)
        }
        if normalized.hasPrefix("lock_off:") {
            let target = normalizeSettingsTarget(String(normalized.dropFirst("lock_off:".count)))
            guard !target.isEmpty else { return nil }
            return ParsedSettingsRule(rawEntry: "lock_off:\(target)", target: target, mode: .lockOff)
        }
        if normalized.hasPrefix("lock_value:") {
            let remainder = String(normalized.dropFirst("lock_value:".count))
            guard let eqIndex = remainder.firstIndex(of: "=") else { return nil }
            let target = normalizeSettingsTarget(String(remainder[..<eqIndex]))
            let value = normalizeSettingsItem(String(remainder[remainder.index(after: eqIndex)...]))
            guard !target.isEmpty, !value.isEmpty else { return nil }
            return ParsedSettingsRule(
                rawEntry: "lock_value:\(target)=\(value)",
                target: target,
                mode: .lockValue,
                lockedValue: value
            )
        }
        if normalized.hasPrefix("trap_close:") {
            let target = normalizeSettingsTarget(String(normalized.dropFirst("trap_close:".count)))
            guard !target.isEmpty else { return nil }
            return ParsedSettingsRule(rawEntry: "trap_close:\(target)", target: target, mode: .trapClose)
        }
        let target = normalizeSettingsTarget(normalized)
        guard !target.isEmpty else { return nil }
        return ParsedSettingsRule(rawEntry: target, target: target, mode: .block)
    }

    public static let contentAndPrivacyChildTargets: Set<String> = [
        "web content",
        "store, web, siri & game center content",
        "preference restrictions",
        "app & feature restrictions",
        "intelligence & siri",
    ]

    public static func requiredParentRules(forEncodedRule raw: String) -> [String] {
        guard let parsed = parseSettingsRule(raw) else { return [] }
        if contentAndPrivacyChildTargets.contains(parsed.target) {
            return ["lock_on:content & privacy", "lock_on:app & website activity"]
        }
        if parsed.target == "content & privacy"
            || (screenTimePresetTargets.contains(parsed.target)
                && parsed.target != "app & website activity"
                && parsed.target != "apple account sign out")
        {
            return ["lock_on:app & website activity"]
        }
        return []
    }

    public func inheritedDelaySourceDelay(forEncodedRule raw: String) -> TimeInterval {
        let key = Self.normalizeSettingsItem(raw)
        guard let parsed = Self.parseSettingsRule(key) else { return 0 }
        var inherited: TimeInterval = 0
        if parsed.target == "content & privacy" {
            for activeRaw in blockedSettingsItems {
                guard let child = Self.parseSettingsRule(activeRaw),
                      Self.contentAndPrivacyChildTargets.contains(child.target)
                else {
                    continue
                }
                inherited = max(inherited, settingsRuleCustomDelays[child.rawEntry] ?? 0)
            }
        } else if parsed.target == "app & website activity" || parsed.target == "screen time" {
            for activeRaw in blockedSettingsItems {
                guard let child = Self.parseSettingsRule(activeRaw),
                      child.target != parsed.target,
                      Self.screenTimePresetTargets.contains(child.target)
                          || Self.contentAndPrivacyChildTargets.contains(child.target)
                else {
                    continue
                }
                inherited = max(inherited, settingsRuleCustomDelays[child.rawEntry] ?? 0)
            }
        }
        return min(CooldownConstants.maximumDelay, max(0, inherited))
    }

    public func effectiveMinimumDelay(
        forRemovingEncodedRule raw: String,
        baseCriticalDelay: TimeInterval
    ) -> TimeInterval {
        let key = Self.normalizeSettingsItem(raw)
        let ownDelay = settingsRuleCustomDelays[key] ?? 0
        let inherited = inheritedDelaySourceDelay(forEncodedRule: key)
        return min(CooldownConstants.maximumDelay, max(baseCriticalDelay, ownDelay, inherited))
    }

    public var maximumActiveSettingsRuleCustomDelay: TimeInterval {
        let maxDelay = blockedSettingsItems.reduce(TimeInterval(0)) { partial, raw in
            let key = Self.normalizeSettingsItem(raw)
            return max(partial, settingsRuleCustomDelays[key] ?? 0)
        }
        return min(CooldownConstants.maximumDelay, max(0, maxDelay))
    }

    public static func normalizeSettingsRuleDelays(_ raw: [String: TimeInterval]) -> [String: TimeInterval] {
        var result: [String: TimeInterval] = [:]
        for (rawKey, rawDelay) in raw {
            let key = normalizeSettingsItem(rawKey)
            guard !key.isEmpty, rawDelay.isFinite, rawDelay > 0 else { continue }
            let clamped = min(CooldownConstants.maximumDelay, max(CooldownConstants.minimumDelay, rawDelay))
            result[key] = max(result[key] ?? 0, clamped)
        }
        return result
    }

    public var parsedSettingsRules: [ParsedSettingsRule] {
        blockedSettingsItems.compactMap(Self.parseSettingsRule).sorted {
            if $0.target != $1.target {
                return $0.target < $1.target
            }
            return $0.rawEntry < $1.rawEntry
        }
    }

    public var hasActiveScreenTimeLocks: Bool {
        protectSensitiveSettingsPanesWhenLocked && parsedSettingsRules.contains {
            $0.target == "screen time" || Self.screenTimePresetTargets.contains($0.target)
        }
    }

    public var daemonProtectionEnabled: Bool
    public var systemTimeAndAuthProtectionEnabled: Bool
    public var cliSelfProtectionLevel: CLISelfProtectionLevel
    public var blockTerminalAndActivityMonitorWhenLocked: Bool
    public var lockEnforcementFilesImmutable: Bool
    public var blockVPNAndProxyAppsWhenLocked: Bool
    public var blockIPhoneMirroringWhenLocked: Bool
    public var blockVMsAndRemoteDesktopWhenLocked: Bool
    public var blockSSHTunnelsWhenLocked: Bool
    public var protectSensitiveSettingsPanesWhenLocked: Bool
    public var demoteAdminWhileLocked: Bool
    public var adminPrivilegeCustomDelay: TimeInterval?
    public var temporaryAdminWindowUntil: Date?
    public var blockedSettingsItems: Set<String>
    public var settingsRuleCustomDelays: [String: TimeInterval]
    public var autoInstallVerifiedUpdates: Bool

    public func isTemporaryAdminWindowActive(at now: Date = Date()) -> Bool {
        guard demoteAdminWhileLocked, let until = temporaryAdminWindowUntil else { return false }
        return until > now
    }

    public func temporaryAdminWindowRemainingSeconds(at now: Date = Date()) -> TimeInterval {
        guard isTemporaryAdminWindowActive(at: now), let until = temporaryAdminWindowUntil else { return 0 }
        return max(0, until.timeIntervalSince(now))
    }

    public func effectiveDemoteAdmin(at now: Date = Date()) -> Bool {
        demoteAdminWhileLocked && !isTemporaryAdminWindowActive(at: now)
    }

    public var isFullStandardTamperActive: Bool {
        daemonProtectionEnabled
            && systemTimeAndAuthProtectionEnabled
            && lockEnforcementFilesImmutable
    }

    public var isFullStrictTamperActive: Bool {
        isFullStandardTamperActive
            && cliSelfProtectionLevel == .strict
            && blockTerminalAndActivityMonitorWhenLocked
    }

    public var hasAnyTamperShieldActive: Bool {
        daemonProtectionEnabled
            || systemTimeAndAuthProtectionEnabled
            || lockEnforcementFilesImmutable
            || blockTerminalAndActivityMonitorWhenLocked
            || blockIPhoneMirroringWhenLocked
            || blockVMsAndRemoteDesktopWhenLocked
            || blockSSHTunnelsWhenLocked
            || cliSelfProtectionLevel == .strict
            || demoteAdminWhileLocked
    }

    public var effectiveTamperProtectionTier: TamperProtectionTier? {
        if !hasAnyTamperShieldActive {
            return .off
        }
        if isFullStrictTamperActive {
            return .strict
        }
        if isFullStandardTamperActive
            && !blockTerminalAndActivityMonitorWhenLocked
            && cliSelfProtectionLevel == .balanced
        {
            return .standard
        }
        return nil
    }

    public init(
        daemonProtectionEnabled: Bool = false,
        systemTimeAndAuthProtectionEnabled: Bool = false,
        cliSelfProtectionLevel: CLISelfProtectionLevel = .balanced,
        blockTerminalAndActivityMonitorWhenLocked: Bool = false,
        lockEnforcementFilesImmutable: Bool = false,
        blockVPNAndProxyAppsWhenLocked: Bool = false,
        blockIPhoneMirroringWhenLocked: Bool = false,
        blockVMsAndRemoteDesktopWhenLocked: Bool = false,
        blockSSHTunnelsWhenLocked: Bool = false,
        protectSensitiveSettingsPanesWhenLocked: Bool = false,
        demoteAdminWhileLocked: Bool = false,
        adminPrivilegeCustomDelay: TimeInterval? = nil,
        temporaryAdminWindowUntil: Date? = nil,
        blockedSettingsItems: Set<String> = ShieldProtectionPolicy.defaultBlockedSettingsItems,
        settingsRuleCustomDelays: [String: TimeInterval] = [:],
        autoInstallVerifiedUpdates: Bool = false
    ) {
        self.daemonProtectionEnabled = daemonProtectionEnabled
        self.systemTimeAndAuthProtectionEnabled = systemTimeAndAuthProtectionEnabled
        self.cliSelfProtectionLevel = cliSelfProtectionLevel
        self.blockTerminalAndActivityMonitorWhenLocked = blockTerminalAndActivityMonitorWhenLocked
        self.lockEnforcementFilesImmutable = lockEnforcementFilesImmutable
        self.blockVPNAndProxyAppsWhenLocked = blockVPNAndProxyAppsWhenLocked
        self.blockIPhoneMirroringWhenLocked = blockIPhoneMirroringWhenLocked
        self.blockVMsAndRemoteDesktopWhenLocked = blockVMsAndRemoteDesktopWhenLocked
        self.blockSSHTunnelsWhenLocked = blockSSHTunnelsWhenLocked
        self.protectSensitiveSettingsPanesWhenLocked = protectSensitiveSettingsPanesWhenLocked
        self.demoteAdminWhileLocked = demoteAdminWhileLocked
        if let rawCustomDelay = adminPrivilegeCustomDelay, rawCustomDelay.isFinite, rawCustomDelay > 0 {
            self.adminPrivilegeCustomDelay = min(CooldownConstants.maximumDelay, max(CooldownConstants.minimumDelay, rawCustomDelay))
        } else {
            self.adminPrivilegeCustomDelay = nil
        }
        self.temporaryAdminWindowUntil = temporaryAdminWindowUntil
        self.blockedSettingsItems = Set(blockedSettingsItems.map(Self.normalizeSettingsItem).filter { !$0.isEmpty })
        self.settingsRuleCustomDelays = Self.normalizeSettingsRuleDelays(settingsRuleCustomDelays)
        self.autoInstallVerifiedUpdates = autoInstallVerifiedUpdates
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.daemonProtectionEnabled = try c.decodeIfPresent(Bool.self, forKey: .daemonProtectionEnabled) ?? false
        self.systemTimeAndAuthProtectionEnabled = try c.decodeIfPresent(Bool.self, forKey: .systemTimeAndAuthProtectionEnabled) ?? false
        self.cliSelfProtectionLevel = try c.decodeIfPresent(CLISelfProtectionLevel.self, forKey: .cliSelfProtectionLevel) ?? .balanced
        self.blockTerminalAndActivityMonitorWhenLocked = try c.decodeIfPresent(Bool.self, forKey: .blockTerminalAndActivityMonitorWhenLocked) ?? false
        self.lockEnforcementFilesImmutable = try c.decodeIfPresent(Bool.self, forKey: .lockEnforcementFilesImmutable) ?? false
        self.blockVPNAndProxyAppsWhenLocked = try c.decodeIfPresent(Bool.self, forKey: .blockVPNAndProxyAppsWhenLocked) ?? false
        self.blockIPhoneMirroringWhenLocked = try c.decodeIfPresent(Bool.self, forKey: .blockIPhoneMirroringWhenLocked) ?? false
        self.blockVMsAndRemoteDesktopWhenLocked = try c.decodeIfPresent(Bool.self, forKey: .blockVMsAndRemoteDesktopWhenLocked) ?? false
        self.blockSSHTunnelsWhenLocked = try c.decodeIfPresent(Bool.self, forKey: .blockSSHTunnelsWhenLocked) ?? false
        self.protectSensitiveSettingsPanesWhenLocked = try c.decodeIfPresent(Bool.self, forKey: .protectSensitiveSettingsPanesWhenLocked) ?? false
        self.demoteAdminWhileLocked = try c.decodeIfPresent(Bool.self, forKey: .demoteAdminWhileLocked) ?? false
        if let rawCustomDelay = try c.decodeIfPresent(TimeInterval.self, forKey: .adminPrivilegeCustomDelay),
           rawCustomDelay.isFinite,
           rawCustomDelay > 0 {
            self.adminPrivilegeCustomDelay = min(CooldownConstants.maximumDelay, max(CooldownConstants.minimumDelay, rawCustomDelay))
        } else {
            self.adminPrivilegeCustomDelay = nil
        }
        self.temporaryAdminWindowUntil = try c.decodeIfPresent(Date.self, forKey: .temporaryAdminWindowUntil)
        let rawItems = try c.decodeIfPresent(Set<String>.self, forKey: .blockedSettingsItems) ?? Self.defaultBlockedSettingsItems
        self.blockedSettingsItems = Set(rawItems.map(Self.normalizeSettingsItem).filter { !$0.isEmpty })
        let rawDelays = try c.decodeIfPresent([String: TimeInterval].self, forKey: .settingsRuleCustomDelays) ?? [:]
        self.settingsRuleCustomDelays = Self.normalizeSettingsRuleDelays(rawDelays)
        self.autoInstallVerifiedUpdates = try c.decodeIfPresent(Bool.self, forKey: .autoInstallVerifiedUpdates) ?? false
    }

    public var hasActiveRestrictions: Bool {
        daemonProtectionEnabled
            || systemTimeAndAuthProtectionEnabled
            || blockTerminalAndActivityMonitorWhenLocked
            || lockEnforcementFilesImmutable
            || blockVPNAndProxyAppsWhenLocked
            || blockIPhoneMirroringWhenLocked
            || blockVMsAndRemoteDesktopWhenLocked
            || blockSSHTunnelsWhenLocked
            || protectSensitiveSettingsPanesWhenLocked
            || demoteAdminWhileLocked
    }
}

/// Complete CoreGuard enforcement configuration owned by `coreguardd`.
public struct PolicyConfiguration: Codable, Equatable, Sendable {
    public var dns: DNSPolicy
    public var webFilter: WebFilterPolicy
    public var remoteLists: RemoteBlocklistsPolicy
    public var browserHardening: BrowserHardeningPolicy
    public var appBlocker: AppBlockerPolicy
    public var shields: ShieldProtectionPolicy
    public var resourceProtection: ResourceProtectionPolicy
    public var accountability: AccountabilitySettings

    public init(
        dns: DNSPolicy = DNSPolicy(),
        webFilter: WebFilterPolicy = WebFilterPolicy(),
        remoteLists: RemoteBlocklistsPolicy = RemoteBlocklistsPolicy(),
        browserHardening: BrowserHardeningPolicy = BrowserHardeningPolicy(),
        appBlocker: AppBlockerPolicy = AppBlockerPolicy(),
        shields: ShieldProtectionPolicy = ShieldProtectionPolicy(),
        resourceProtection: ResourceProtectionPolicy = ResourceProtectionPolicy(),
        accountability: AccountabilitySettings = AccountabilitySettings()
    ) {
        self.dns = dns
        self.webFilter = webFilter
        self.remoteLists = remoteLists
        self.browserHardening = browserHardening
        self.appBlocker = appBlocker
        self.shields = shields
        self.resourceProtection = resourceProtection
        self.accountability = accountability
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.dns = try c.decode(DNSPolicy.self, forKey: .dns)
        self.webFilter = try c.decode(WebFilterPolicy.self, forKey: .webFilter)
        self.remoteLists = try c.decodeIfPresent(RemoteBlocklistsPolicy.self, forKey: .remoteLists) ?? RemoteBlocklistsPolicy()
        self.browserHardening = try c.decode(BrowserHardeningPolicy.self, forKey: .browserHardening)
        self.appBlocker = try c.decode(AppBlockerPolicy.self, forKey: .appBlocker)
        self.shields = try c.decode(ShieldProtectionPolicy.self, forKey: .shields)
        self.resourceProtection = try c.decodeIfPresent(ResourceProtectionPolicy.self, forKey: .resourceProtection) ?? ResourceProtectionPolicy()
        self.accountability = try c.decodeIfPresent(AccountabilitySettings.self, forKey: .accountability) ?? AccountabilitySettings()
    }

    /// Clean unconfigured baseline with all shields off.
    public static let `default` = PolicyConfiguration()

    /// Recommended baseline with DNS, strict firewall, browser hardening, heuristic browser detection, and daemon protection enabled.
    public static let recommendedHardened = PolicyConfiguration(
        dns: DNSPolicy(
            enforcementEnabled: true,
            provider: .cleanBrowsingFamily,
            pfPortBlockEnabled: true,
            captivePortalBypassAllowed: true,
            firewallMode: .strictAntiBypass,
            blockQUICAndDoHBypassIPs: true
        ),
        webFilter: WebFilterPolicy(
            safeSearchEnforced: true,
            hostsProtectionEnabled: true
        ),
        browserHardening: BrowserHardeningPolicy(
            managedBrowsersEnabled: true,
            disableIncognito: true,
            disableHistoryDeletion: true,
            disableGuestAndProfileCreation: true,
            disableDeveloperTools: true,
            textOnlyNoImagesMode: false,
            forceExtensions: ["CoreVeto", "uBlock Origin", "uBlock Origin Lite"],
            forceBrowserDoH: false,
            browserDoHMode: .localProxy,
            blockUnmanagedBrowsers: true,
            autoDetectHeuristicBrowsers: true,
            allowSafari: true,
            blockEmbeddedWebViewApps: false,
            blockedBrowserNames: BrowserHardeningPolicy.defaultUnmanagedBrowsers
        ),
        appBlocker: AppBlockerPolicy(),
        shields: ShieldProtectionPolicy(
            daemonProtectionEnabled: true,
            systemTimeAndAuthProtectionEnabled: true,
            blockTerminalAndActivityMonitorWhenLocked: false
        )
    )

    /// Indicates whether any shield, filter, or blocklist is currently active.
    public var hasActiveRestrictions: Bool {
        dns.hasActiveRestrictions
            || webFilter.hasActiveRestrictions
            || remoteLists.hasActiveRestrictions
            || browserHardening.hasActiveRestrictions
            || appBlocker.hasActiveRestrictions
            || shields.hasActiveRestrictions
            || resourceProtection.hasActiveRestrictions
    }

    /// Canonicalizes typed app names (e.g., `"hand brake"` -> `"handbrake"`) so spaces, hyphens, and `.app` suffixes match reliably.
    public static func canonicalAppToken(_ raw: String) -> String {
        var lower = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if lower.hasSuffix(".app") {
            lower = String(lower.dropLast(4))
        }
        return String(lower.unicodeScalars.filter { CharacterSet.alphanumerics.contains($0) })
    }

    /// CoreGuard binaries and critical macOS DNS/network/desktop daemons that must never be killed or blocked by App Blocker.
    public static let coreProtectedSystemAndSelfTokens: Set<String> = [
        "com.blockerlab.coreguard",
        "com.blockerlab.coreguard.app",
        "com.blockerlab.coreguard.agent",
        "com.blockerlab.coreguard.native-host",
        "coreguard",
        "coreguardapp",
        "coreguardd",
        "coreguardax",
        "coreguardaxagent",
        "coreguard-native-host",
        "coreveto",
        "launchd",
        "windowserver",
        "loginwindow",
        "mdnsresponder",
        "mdnsresponderhelper",
        "cfprefsd",
        "configd",
        "opendirectoryd",
        "nehelper",
        "nesessionmanager",
        "networkextension",
        "com.apple.finder",
        "finder",
        "com.apple.dock",
        "dock",
        "com.apple.systemuiserver",
        "systemuiserver",
        "notifyd",
        "trustd",
        "securityd",
    ]

    /// Returns true if `candidate` identifies CoreGuard, an essential macOS networking/system process,
    /// or any user-configured App Protector entry.
    public func isProtectedFromBlocking(_ candidate: String) -> Bool {
        let lower = candidate.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !lower.isEmpty else { return false }
        let canon = Self.canonicalAppToken(lower)

        if Self.coreProtectedSystemAndSelfTokens.contains(lower) || Self.coreProtectedSystemAndSelfTokens.contains(canon) {
            return true
        }

        for entry in resourceProtection.protectedApps {
            let bid = entry.bundleIdentifier.lowercased()
            let dname = entry.displayName.lowercased()
            let appName = URL(fileURLWithPath: entry.bundlePath).deletingPathExtension().lastPathComponent.lowercased()
            let entryPath = entry.bundlePath.lowercased()
            if lower == bid || lower == dname || lower == appName || lower == entryPath {
                return true
            }
            if canon.count >= 4 {
                if canon == Self.canonicalAppToken(dname) || canon == Self.canonicalAppToken(appName) {
                    return true
                }
            }
        }
        return false
    }
}
