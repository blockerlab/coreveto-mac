import Foundation

/// High-level service categories for the built-in clean-room Apache-2.0 per-service catalog.
public enum ServiceCategory: String, Codable, Equatable, Hashable, Sendable, CaseIterable, Identifiable {
    case socialMedia
    case videoStreaming
    case messaging
    case gaming
    case shopping
    case gambling
    case aiCompanions
    case dating
    case newsForums
    case vpnsProxiesAdult

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .socialMedia: return "Social Media"
        case .videoStreaming: return "Video & Streaming"
        case .messaging: return "Messaging & Chat"
        case .gaming: return "Gaming"
        case .shopping: return "Shopping & Marketplaces"
        case .gambling: return "Gambling & Betting"
        case .aiCompanions: return "AI Chatbots & Companions"
        case .dating: return "Dating"
        case .newsForums: return "News & Forums"
        case .vpnsProxiesAdult: return "VPNs, Proxies & Adult Hubs"
        }
    }

    public var symbolName: String {
        switch self {
        case .socialMedia: return "bubble.left.and.exclamationmark.bubble.right"
        case .videoStreaming: return "play.tv"
        case .messaging: return "message"
        case .gaming: return "gamecontroller"
        case .shopping: return "cart"
        case .gambling: return "dice"
        case .aiCompanions: return "sparkles"
        case .dating: return "heart"
        case .newsForums: return "newspaper"
        case .vpnsProxiesAdult: return "shield.lefthalf.filled.slash"
        }
    }

    public var summary: String {
        switch self {
        case .socialMedia: return "Short-form feeds, microblogging, and social networks"
        case .videoStreaming: return "Video portals, live streams, and entertainment platforms"
        case .messaging: return "Chat, community servers, and messaging apps"
        case .gaming: return "Game launchers, cloud gaming, and browser game hubs"
        case .shopping: return "Online stores, deal feeds, and impulse-buy marketplaces"
        case .gambling: return "Sportsbooks, casinos, poker, and prediction markets"
        case .aiCompanions: return "Unmoderated AI roleplay, companion, and image generators"
        case .dating: return "Dating and matchmaking apps and websites"
        case .newsForums: return "Link aggregators, imageboards, and high-churn news feeds"
        case .vpnsProxiesAdult: return "Consumer VPN portals, web proxies, and adult platforms"
        }
    }

    /// Legacy `BlocklistCategoryPack` cases represented by this category (for clean migration/clearing).
    public var legacyPacks: [BlocklistCategoryPack] {
        switch self {
        case .socialMedia: return [.socialMedia]
        case .videoStreaming: return [.videoStreaming]
        case .gaming: return [.gamingAndChat]
        case .aiCompanions: return [.unmoderatedAITools]
        case .vpnsProxiesAdult: return [.vpnAndProxies, .adultAndMixed]
        default: return []
        }
    }
}

/// An individually toggleable web service (and optional native macOS app).
public struct ServiceCatalogItem: Codable, Equatable, Hashable, Sendable, Identifiable {
    public let id: String
    public let name: String
    public let category: ServiceCategory
    public let summary: String
    public let domains: [String]
    public let mirrorDomains: [String]
    public let appTokens: [String]
    public let legacyMixedService: MixedService?
    public let legacyPack: BlocklistCategoryPack?

    public var supportsAppScope: Bool {
        !appTokens.isEmpty
    }

    public init(
        id: String,
        name: String,
        category: ServiceCategory,
        summary: String,
        domains: [String],
        mirrorDomains: [String] = [],
        appTokens: [String] = [],
        legacyMixedService: MixedService? = nil,
        legacyPack: BlocklistCategoryPack? = nil
    ) {
        self.id = id
        self.name = name
        self.category = category
        self.summary = summary
        self.domains = domains
        self.mirrorDomains = mirrorDomains
        self.appTokens = appTokens
        self.legacyMixedService = legacyMixedService
        self.legacyPack = legacyPack
    }
}

/// Clean-room Apache-2.0 catalog of individually toggleable services across 10 categories.
public enum ServiceCatalog {
    public static let allServices: [ServiceCatalogItem] = [
        // MARK: - Social Media (12)
        ServiceCatalogItem(
            id: "instagram",
            name: "Instagram",
            category: .socialMedia,
            summary: "Photos, Reels, Stories, and the Instagram iOS app on Apple Silicon",
            domains: Array(MixedService.instagram.domains).sorted(),
            mirrorDomains: ["imginn.com", "picuki.com", "dumpoir.com", "storiesig.info"],
            appTokens: Array(MixedService.instagram.appTokens).sorted(),
            legacyMixedService: .instagram,
            legacyPack: .socialMedia
        ),
        ServiceCatalogItem(
            id: "tiktok",
            name: "TikTok",
            category: .socialMedia,
            summary: "Short-form video feed, web client, and TikTok app",
            domains: Array(MixedService.tiktok.domains).sorted(),
            mirrorDomains: ["urlebird.com", "proxitok.pabloferreiro.es", "vxtiktok.com"],
            appTokens: Array(MixedService.tiktok.appTokens).sorted(),
            legacyMixedService: .tiktok,
            legacyPack: .socialMedia
        ),
        ServiceCatalogItem(
            id: "x-twitter",
            name: "X (Twitter)",
            category: .socialMedia,
            summary: "x.com, twitter.com, t.co links, media CDN, and X/Twitter Mac app",
            domains: Array(MixedService.xTwitter.domains).sorted(),
            mirrorDomains: ["nitter.net", "xcancel.com", "nitter.poast.org", "nitter.privacydev.net"],
            appTokens: Array(MixedService.xTwitter.appTokens).sorted(),
            legacyMixedService: .xTwitter,
            legacyPack: .socialMedia
        ),
        ServiceCatalogItem(
            id: "facebook",
            name: "Facebook",
            category: .socialMedia,
            summary: "facebook.com, fb.com, and Facebook media CDN",
            domains: ["facebook.com", "fb.com", "fbcdn.net", "m.facebook.com"],
            legacyPack: .socialMedia
        ),
        ServiceCatalogItem(
            id: "snapchat",
            name: "Snapchat",
            category: .socialMedia,
            summary: "web.snapchat.com, Snapchat CDN, and iOS app on Apple Silicon",
            domains: Array(MixedService.snapchat.domains).sorted(),
            appTokens: Array(MixedService.snapchat.appTokens).sorted(),
            legacyMixedService: .snapchat
        ),
        ServiceCatalogItem(
            id: "reddit",
            name: "Reddit",
            category: .socialMedia,
            summary: "reddit.com, old.reddit.com, CDNs, and Reddit app",
            domains: Array(MixedService.reddit.domains).sorted(),
            mirrorDomains: ["redlib.catsarch.com", "libreddit.tiekoetter.com", "safereddit.com", "troddit.com"],
            appTokens: Array(MixedService.reddit.appTokens).sorted(),
            legacyMixedService: .reddit,
            legacyPack: .socialMedia
        ),
        ServiceCatalogItem(
            id: "threads",
            name: "Threads",
            category: .socialMedia,
            summary: "Meta's microblogging feed on threads.net / threads.com",
            domains: ["threads.net", "threads.com"],
            legacyPack: .socialMedia
        ),
        ServiceCatalogItem(
            id: "pinterest",
            name: "Pinterest",
            category: .socialMedia,
            summary: "Visual discovery boards and pinimg CDN",
            domains: ["pinterest.com", "pinimg.com", "pin.it"]
        ),
        ServiceCatalogItem(
            id: "tumblr",
            name: "Tumblr",
            category: .socialMedia,
            summary: "Tumblr blogs, API, media assets, and native app",
            domains: Array(MixedService.tumblr.domains).sorted(),
            appTokens: Array(MixedService.tumblr.appTokens).sorted(),
            legacyMixedService: .tumblr
        ),
        ServiceCatalogItem(
            id: "bluesky",
            name: "Bluesky",
            category: .socialMedia,
            summary: "bsky.app and bsky.social feeds",
            domains: ["bsky.app", "bsky.social"],
            legacyPack: .socialMedia
        ),
        ServiceCatalogItem(
            id: "mastodon",
            name: "Mastodon",
            category: .socialMedia,
            summary: "mastodon.social flagship instance",
            domains: ["mastodon.social"]
        ),
        ServiceCatalogItem(
            id: "linkedin",
            name: "LinkedIn",
            category: .socialMedia,
            summary: "Professional social feed and messaging",
            domains: ["linkedin.com", "licdn.com"]
        ),

        // MARK: - Video & Streaming (11)
        ServiceCatalogItem(
            id: "youtube",
            name: "YouTube",
            category: .videoStreaming,
            summary: "youtube.com, youtu.be, m.youtube.com, and embedded player",
            domains: ["youtube.com", "youtu.be", "m.youtube.com", "youtube-nocookie.com"],
            mirrorDomains: ["yewtu.be", "inv.nadeko.net", "invidious.nerdvpn.de", "invidious.jing.rocks", "piped.video", "piped.kavin.rocks", "piped.adminforge.de"],
            legacyPack: .videoStreaming
        ),
        ServiceCatalogItem(
            id: "twitch",
            name: "Twitch",
            category: .videoStreaming,
            summary: "Live gaming and entertainment streams plus Twitch desktop app",
            domains: ["twitch.tv", "twitchcdn.net", "ttvnw.net"],
            appTokens: ["Twitch"],
            legacyPack: .videoStreaming
        ),
        ServiceCatalogItem(
            id: "netflix",
            name: "Netflix",
            category: .videoStreaming,
            summary: "Netflix web streaming and video CDN",
            domains: ["netflix.com", "nflxvideo.net", "nflximg.net"],
            legacyPack: .videoStreaming
        ),
        ServiceCatalogItem(
            id: "kick",
            name: "Kick",
            category: .videoStreaming,
            summary: "Kick live streaming platform",
            domains: ["kick.com"],
            legacyPack: .videoStreaming
        ),
        ServiceCatalogItem(
            id: "hulu",
            name: "Hulu",
            category: .videoStreaming,
            summary: "Hulu streaming service",
            domains: ["hulu.com"]
        ),
        ServiceCatalogItem(
            id: "disney-plus",
            name: "Disney+",
            category: .videoStreaming,
            summary: "Disney+ streaming catalog",
            domains: ["disneyplus.com"]
        ),
        ServiceCatalogItem(
            id: "prime-video",
            name: "Prime Video",
            category: .videoStreaming,
            summary: "Amazon Prime Video streaming portal",
            domains: ["primevideo.com"]
        ),
        ServiceCatalogItem(
            id: "rumble",
            name: "Rumble",
            category: .videoStreaming,
            summary: "Rumble video hosting and livestreams",
            domains: ["rumble.com"]
        ),
        ServiceCatalogItem(
            id: "dailymotion",
            name: "Dailymotion",
            category: .videoStreaming,
            summary: "Dailymotion video portal",
            domains: ["dailymotion.com", "dai.ly"],
            legacyPack: .videoStreaming
        ),
        ServiceCatalogItem(
            id: "vimeo",
            name: "Vimeo",
            category: .videoStreaming,
            summary: "Vimeo video hosting platform",
            domains: ["vimeo.com"],
            legacyPack: .videoStreaming
        ),
        ServiceCatalogItem(
            id: "bilibili",
            name: "Bilibili",
            category: .videoStreaming,
            summary: "Bilibili video and livestreaming platform",
            domains: ["bilibili.com", "b23.tv"]
        ),

        // MARK: - Messaging & Chat (8)
        ServiceCatalogItem(
            id: "telegram",
            name: "Telegram",
            category: .messaging,
            summary: "Telegram Desktop & Mac apps, web.telegram.org, and t.me links",
            domains: Array(MixedService.telegram.domains).sorted(),
            appTokens: Array(MixedService.telegram.appTokens).sorted(),
            legacyMixedService: .telegram
        ),
        ServiceCatalogItem(
            id: "discord",
            name: "Discord",
            category: .messaging,
            summary: "Discord desktop app, web client, invites, and media CDN",
            domains: Array(MixedService.discord.domains).sorted(),
            appTokens: Array(MixedService.discord.appTokens).sorted(),
            legacyMixedService: .discord,
            legacyPack: .gamingAndChat
        ),
        ServiceCatalogItem(
            id: "whatsapp",
            name: "WhatsApp",
            category: .messaging,
            summary: "WhatsApp Web and native Mac desktop app",
            domains: ["whatsapp.com", "web.whatsapp.com", "wa.me"],
            appTokens: ["WhatsApp", "net.whatsapp.WhatsApp"]
        ),
        ServiceCatalogItem(
            id: "messenger",
            name: "Messenger",
            category: .messaging,
            summary: "Meta Messenger web client and Mac app",
            domains: ["messenger.com", "m.me"],
            appTokens: ["Messenger"]
        ),
        ServiceCatalogItem(
            id: "signal",
            name: "Signal",
            category: .messaging,
            summary: "Signal website and Signal Desktop app",
            domains: ["signal.org"],
            appTokens: ["Signal", "org.whispersystems.signal-desktop"]
        ),
        ServiceCatalogItem(
            id: "slack",
            name: "Slack",
            category: .messaging,
            summary: "Slack workspaces and Mac desktop app",
            domains: ["slack.com", "slack-edge.com"],
            appTokens: ["Slack", "com.tinyspeck.slackmacgap"]
        ),
        ServiceCatalogItem(
            id: "viber",
            name: "Viber",
            category: .messaging,
            summary: "Viber web portal and desktop app",
            domains: ["viber.com"],
            appTokens: ["Viber"]
        ),
        ServiceCatalogItem(
            id: "line",
            name: "LINE",
            category: .messaging,
            summary: "LINE messenger web portal and desktop app",
            domains: ["line.me", "line-apps.com"],
            appTokens: ["LINE"]
        ),

        // MARK: - Gaming (10)
        ServiceCatalogItem(
            id: "steam",
            name: "Steam",
            category: .gaming,
            summary: "Steam store, community hubs, and Steam Mac client",
            domains: ["steampowered.com", "steamcommunity.com", "steamstatic.com"],
            appTokens: ["Steam", "com.valvesoftware.steam"],
            legacyPack: .gamingAndChat
        ),
        ServiceCatalogItem(
            id: "epic-games",
            name: "Epic Games",
            category: .gaming,
            summary: "Epic Games store and launcher",
            domains: ["epicgames.com", "unrealengine.com"],
            appTokens: ["Epic Games Launcher", "com.epicgames.EpicGamesLauncher"],
            legacyPack: .gamingAndChat
        ),
        ServiceCatalogItem(
            id: "roblox",
            name: "Roblox",
            category: .gaming,
            summary: "Roblox platform, assets CDN, and player app",
            domains: ["roblox.com", "rbxcdn.com"],
            appTokens: ["Roblox", "com.roblox.RobloxPlayer"],
            legacyPack: .gamingAndChat
        ),
        ServiceCatalogItem(
            id: "battle-net",
            name: "Battle.net",
            category: .gaming,
            summary: "Blizzard Battle.net web portal and desktop launcher",
            domains: ["battle.net", "blizzard.com"],
            appTokens: ["Battle.net", "net.battle.app"],
            legacyPack: .gamingAndChat
        ),
        ServiceCatalogItem(
            id: "riot-games",
            name: "Riot Games",
            category: .gaming,
            summary: "League of Legends, Valorant, and Riot Client",
            domains: ["riotgames.com", "leagueoflegends.com", "playvalorant.com"],
            appTokens: ["Riot Client"]
        ),
        ServiceCatalogItem(
            id: "ea-origin",
            name: "EA / Origin",
            category: .gaming,
            summary: "EA store, Origin web portals, and desktop app",
            domains: ["ea.com", "origin.com"],
            appTokens: ["EA app", "Origin"]
        ),
        ServiceCatalogItem(
            id: "xbox",
            name: "Xbox Cloud & Live",
            category: .gaming,
            summary: "Xbox cloud gaming and store",
            domains: ["xbox.com", "xboxlive.com"]
        ),
        ServiceCatalogItem(
            id: "playstation",
            name: "PlayStation",
            category: .gaming,
            summary: "PlayStation store and web portal",
            domains: ["playstation.com"]
        ),
        ServiceCatalogItem(
            id: "chess-com",
            name: "Chess.com",
            category: .gaming,
            summary: "Online chess matches and streams",
            domains: ["chess.com"]
        ),
        ServiceCatalogItem(
            id: "browser-games",
            name: "Browser Game Portals",
            category: .gaming,
            summary: "Poki, CrazyGames, Miniclip, Coolmath Games, and itch.io",
            domains: ["poki.com", "crazygames.com", "miniclip.com", "coolmathgames.com", "itch.io"]
        ),

        // MARK: - Shopping & Marketplaces (8)
        ServiceCatalogItem(
            id: "amazon",
            name: "Amazon",
            category: .shopping,
            summary: "Amazon shopping storefronts and shortlinks",
            domains: ["amazon.com", "amazon.co.uk", "amazon.de", "amzn.to"]
        ),
        ServiceCatalogItem(
            id: "ebay",
            name: "eBay",
            category: .shopping,
            summary: "eBay auctions and marketplace",
            domains: ["ebay.com", "ebay.co.uk"]
        ),
        ServiceCatalogItem(
            id: "aliexpress",
            name: "AliExpress",
            category: .shopping,
            summary: "AliExpress marketplace",
            domains: ["aliexpress.com"]
        ),
        ServiceCatalogItem(
            id: "temu",
            name: "Temu",
            category: .shopping,
            summary: "Temu shopping platform",
            domains: ["temu.com"]
        ),
        ServiceCatalogItem(
            id: "shein",
            name: "Shein",
            category: .shopping,
            summary: "Shein apparel marketplace",
            domains: ["shein.com"]
        ),
        ServiceCatalogItem(
            id: "etsy",
            name: "Etsy",
            category: .shopping,
            summary: "Etsy handmade & vintage marketplace",
            domains: ["etsy.com"]
        ),
        ServiceCatalogItem(
            id: "walmart",
            name: "Walmart",
            category: .shopping,
            summary: "Walmart online store",
            domains: ["walmart.com"]
        ),
        ServiceCatalogItem(
            id: "bestbuy",
            name: "Best Buy",
            category: .shopping,
            summary: "Best Buy electronics retail",
            domains: ["bestbuy.com"]
        ),

        // MARK: - Gambling & Betting (8)
        ServiceCatalogItem(
            id: "bet365",
            name: "Bet365",
            category: .gambling,
            summary: "Sports betting and online casino",
            domains: ["bet365.com"]
        ),
        ServiceCatalogItem(
            id: "draftkings",
            name: "DraftKings",
            category: .gambling,
            summary: "Sportsbook and daily fantasy wagering",
            domains: ["draftkings.com"]
        ),
        ServiceCatalogItem(
            id: "fanduel",
            name: "FanDuel",
            category: .gambling,
            summary: "Sportsbook and daily fantasy wagering",
            domains: ["fanduel.com"]
        ),
        ServiceCatalogItem(
            id: "stake",
            name: "Stake",
            category: .gambling,
            summary: "Online crypto casino and sportsbook",
            domains: ["stake.com", "stake.us"]
        ),
        ServiceCatalogItem(
            id: "pokerstars",
            name: "PokerStars",
            category: .gambling,
            summary: "Online poker rooms and casino",
            domains: ["pokerstars.com"]
        ),
        ServiceCatalogItem(
            id: "betway",
            name: "Betway",
            category: .gambling,
            summary: "Sportsbook and online casino",
            domains: ["betway.com"]
        ),
        ServiceCatalogItem(
            id: "888casino",
            name: "888 Casino & Sport",
            category: .gambling,
            summary: "Online casino and sportsbook",
            domains: ["888casino.com", "888sport.com"]
        ),
        ServiceCatalogItem(
            id: "polymarket",
            name: "Polymarket",
            category: .gambling,
            summary: "Prediction market wagering",
            domains: ["polymarket.com"]
        ),

        // MARK: - AI Chatbots & Companions (8)
        ServiceCatalogItem(
            id: "character-ai",
            name: "Character.AI",
            category: .aiCompanions,
            summary: "AI character chat and roleplay",
            domains: ["character.ai", "c.ai"],
            legacyPack: .unmoderatedAITools
        ),
        ServiceCatalogItem(
            id: "janitorai",
            name: "JanitorAI",
            category: .aiCompanions,
            summary: "Unfiltered AI roleplay chatbots",
            domains: ["janitorai.com"],
            legacyPack: .unmoderatedAITools
        ),
        ServiceCatalogItem(
            id: "crushon-ai",
            name: "CrushOn.AI",
            category: .aiCompanions,
            summary: "Unmoderated AI companion chats",
            domains: ["crushon.ai"],
            legacyPack: .unmoderatedAITools
        ),
        ServiceCatalogItem(
            id: "candy-ai",
            name: "Candy.AI",
            category: .aiCompanions,
            summary: "AI companion chat and image generator",
            domains: ["candy.ai"],
            legacyPack: .unmoderatedAITools
        ),
        ServiceCatalogItem(
            id: "chai",
            name: "Chai",
            category: .aiCompanions,
            summary: "AI chatbot roleplay platform",
            domains: ["chai-research.com", "chai.ml"]
        ),
        ServiceCatalogItem(
            id: "spicychat",
            name: "SpicyChat",
            category: .aiCompanions,
            summary: "Unfiltered AI roleplay chat",
            domains: ["spicychat.ai"],
            legacyPack: .unmoderatedAITools
        ),
        ServiceCatalogItem(
            id: "replika",
            name: "Replika",
            category: .aiCompanions,
            summary: "AI companion service",
            domains: ["replika.com", "replika.ai"]
        ),
        ServiceCatalogItem(
            id: "civitai",
            name: "Civitai",
            category: .aiCompanions,
            summary: "Unmoderated AI image model hub",
            domains: ["civitai.com"],
            legacyPack: .unmoderatedAITools
        ),

        // MARK: - Dating (7)
        ServiceCatalogItem(
            id: "tinder",
            name: "Tinder",
            category: .dating,
            summary: "Tinder web dating client",
            domains: ["tinder.com"]
        ),
        ServiceCatalogItem(
            id: "bumble",
            name: "Bumble",
            category: .dating,
            summary: "Bumble dating platform",
            domains: ["bumble.com"]
        ),
        ServiceCatalogItem(
            id: "hinge",
            name: "Hinge",
            category: .dating,
            summary: "Hinge dating platform",
            domains: ["hinge.co"]
        ),
        ServiceCatalogItem(
            id: "okcupid",
            name: "OkCupid",
            category: .dating,
            summary: "OkCupid dating platform",
            domains: ["okcupid.com"]
        ),
        ServiceCatalogItem(
            id: "grindr",
            name: "Grindr",
            category: .dating,
            summary: "Grindr web dating client",
            domains: ["grindr.com"]
        ),
        ServiceCatalogItem(
            id: "badoo",
            name: "Badoo",
            category: .dating,
            summary: "Badoo dating platform",
            domains: ["badoo.com"]
        ),
        ServiceCatalogItem(
            id: "pof",
            name: "Plenty of Fish",
            category: .dating,
            summary: "Plenty of Fish dating platform",
            domains: ["pof.com"]
        ),

        // MARK: - News & Forums (8)
        ServiceCatalogItem(
            id: "hacker-news",
            name: "Hacker News",
            category: .newsForums,
            summary: "Y Combinator link aggregator",
            domains: ["news.ycombinator.com"]
        ),
        ServiceCatalogItem(
            id: "4chan",
            name: "4chan",
            category: .newsForums,
            summary: "Imageboard forums",
            domains: ["4chan.org", "4channel.org"],
            legacyPack: .adultAndMixed
        ),
        ServiceCatalogItem(
            id: "9gag",
            name: "9GAG",
            category: .newsForums,
            summary: "Meme and entertainment feed",
            domains: ["9gag.com"]
        ),
        ServiceCatalogItem(
            id: "quora",
            name: "Quora",
            category: .newsForums,
            summary: "Q&A social feed",
            domains: ["quora.com"]
        ),
        ServiceCatalogItem(
            id: "imgur",
            name: "Imgur",
            category: .newsForums,
            summary: "Image gallery and viral feed",
            domains: ["imgur.com"]
        ),
        ServiceCatalogItem(
            id: "buzzfeed",
            name: "BuzzFeed",
            category: .newsForums,
            summary: "BuzzFeed news and entertainment",
            domains: ["buzzfeed.com"]
        ),
        ServiceCatalogItem(
            id: "dailymail",
            name: "Daily Mail",
            category: .newsForums,
            summary: "Daily Mail news feed",
            domains: ["dailymail.co.uk"]
        ),
        ServiceCatalogItem(
            id: "substack",
            name: "Substack",
            category: .newsForums,
            summary: "Newsletters and Substack Notes feed",
            domains: ["substack.com"]
        ),

        // MARK: - VPNs, Proxies & Adult Hubs (10)
        ServiceCatalogItem(
            id: "nordvpn",
            name: "NordVPN",
            category: .vpnsProxiesAdult,
            summary: "NordVPN portal and macOS app",
            domains: ["nordvpn.com"],
            appTokens: ["NordVPN"],
            legacyPack: .vpnAndProxies
        ),
        ServiceCatalogItem(
            id: "expressvpn",
            name: "ExpressVPN",
            category: .vpnsProxiesAdult,
            summary: "ExpressVPN portal and macOS app",
            domains: ["expressvpn.com"],
            appTokens: ["ExpressVPN"],
            legacyPack: .vpnAndProxies
        ),
        ServiceCatalogItem(
            id: "protonvpn",
            name: "ProtonVPN",
            category: .vpnsProxiesAdult,
            summary: "ProtonVPN portal and macOS app",
            domains: ["protonvpn.com"],
            appTokens: ["ProtonVPN"],
            legacyPack: .vpnAndProxies
        ),
        ServiceCatalogItem(
            id: "mullvad-vpn",
            name: "Mullvad VPN",
            category: .vpnsProxiesAdult,
            summary: "Mullvad VPN portal and macOS app",
            domains: ["mullvad.net"],
            appTokens: ["Mullvad VPN"],
            legacyPack: .vpnAndProxies
        ),
        ServiceCatalogItem(
            id: "surfshark",
            name: "Surfshark",
            category: .vpnsProxiesAdult,
            summary: "Surfshark VPN portal and macOS app",
            domains: ["surfshark.com"],
            appTokens: ["Surfshark"]
        ),
        ServiceCatalogItem(
            id: "web-proxies",
            name: "Web Proxy Unblockers",
            category: .vpnsProxiesAdult,
            summary: "CroxyProxy, ProxySite, hide.me, HideMyAss, BlockAway, PlainProxies, KProxy",
            domains: [
                "croxyproxy.com", "proxysite.com", "hide.me", "hidemyass.com",
                "blockaway.net", "plainproxies.com", "kproxy.com", "hidester.com",
                "4everproxy.com", "proxyium.com", "megaproxy.com",
                "picuki.com", "sotwe.com", "twuko.com", "urlebird.com",
            ],
            legacyPack: .vpnAndProxies
        ),
        ServiceCatalogItem(
            id: "tor-project",
            name: "Tor Project",
            category: .vpnsProxiesAdult,
            summary: "torproject.org and Tor Browser",
            domains: ["torproject.org"],
            appTokens: ["Tor Browser", "org.torproject.torbrowser"]
        ),
        ServiceCatalogItem(
            id: "onlyfans",
            name: "OnlyFans",
            category: .vpnsProxiesAdult,
            summary: "Adult creator subscription platform",
            domains: ["onlyfans.com"],
            legacyPack: .adultAndMixed
        ),
        ServiceCatalogItem(
            id: "fansly",
            name: "Fansly",
            category: .vpnsProxiesAdult,
            summary: "Adult creator subscription platform",
            domains: ["fansly.com"],
            legacyPack: .adultAndMixed
        ),
        ServiceCatalogItem(
            id: "adult-hubs",
            name: "Adult Hubs & Cam Sites",
            category: .vpnsProxiesAdult,
            summary: "High-risk cam and adult imageboard platforms from the Adult & Mixed pack",
            domains: ["chaturbate.com", "stripchat.com", "rule34.xxx"],
            legacyPack: .adultAndMixed
        ),
    ]

    private static let byID: [String: ServiceCatalogItem] = Dictionary(
        uniqueKeysWithValues: allServices.map { ($0.id, $0) }
    )

    public static func service(id: String) -> ServiceCatalogItem? {
        byID[id.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()]
    }

    public static func services(in category: ServiceCategory) -> [ServiceCatalogItem] {
        allServices.filter { $0.category == category }
    }

    public static func search(_ query: String, category: ServiceCategory? = nil) -> [ServiceCatalogItem] {
        let base = category.map { services(in: $0) } ?? allServices
        let trimmed = query.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !trimmed.isEmpty else { return base }
        return base.filter { item in
            item.name.lowercased().contains(trimmed)
                || item.summary.lowercased().contains(trimmed)
                || item.category.displayName.lowercased().contains(trimmed)
                || item.domains.contains(where: { $0.lowercased().contains(trimmed) })
                || item.id.contains(trimmed)
        }
    }

    /// Returns all catalog services linked to a legacy `BlocklistCategoryPack`.
    public static func services(forLegacyPack pack: BlocklistCategoryPack) -> [ServiceCatalogItem] {
        allServices.filter { $0.legacyPack == pack }
    }

    /// High-risk adult, bypass, and NSFW AI services enabled by one-click Recommended protection
    /// (intentionally excludes commercial VPNs such as NordVPN/ProtonVPN).
    public static let recommendedServiceIDs: [String] = [
        "adult-hubs",
        "onlyfans",
        "fansly",
        "web-proxies",
        "tor-project",
        "janitorai",
        "crushon-ai",
        "candy-ai",
        "spicychat",
        "civitai",
    ]
}
