import Foundation
import Testing
@testable import CodaCore

/// Phase 2 of the Crayon fusion work: MusicFree package synthesis (static
/// extraction, host allowlist, mf.* namespacing), search scope filtering,
/// and the ownOnly local-copy seal. Written on Linux, where Swift/iOS
/// cannot be compiled — these have NOT been run yet; first run is part of
/// the next macOS build. The shim JavaScript itself is exercised by
/// `fusion-research/phase2-harness/run.mjs` under node.
@Suite("MusicFree fusion")
struct MusicFreeFusionTests {

    private let bilibiliLike = """
    "use strict";
    const axios = require("axios");
    async function searchBase(keyword, page) {
        const params = { platform: "pc", keyword: keyword };
        return axios.get("https://api.bilibili.com/x/web-interface/search/type", { params });
    }
    async function getMediaSource(item, quality) {
        return axios.get("https://api.bilibili.com/x/player/playurl");
    }
    module.exports = {
        platform: "bilibili",
        version: "0.2.3",
        author: "猫头猫",
        srcUrl: "https://gitee.com/example/bilibili.js",
        supportedSearchType: ["music", "album", "artist"],
        async search(keyword, page, type) { return searchBase(keyword, page); },
        getMediaSource,
    };
    """

    @Test func extractsPlatformFromExportObjectNotRequestParams() throws {
        let metadata = try MusicFreePackage.extract(bilibiliLike)
        #expect(metadata.platform == "bilibili")
        #expect(metadata.version == "0.2.3")
        #expect(metadata.author == "猫头猫")
        #expect(metadata.methods == ["search", "getMediaSource"])
        #expect(metadata.hosts.contains("api.bilibili.com"))
        #expect(!metadata.hosts.contains("*"))
        #expect(metadata.plainHTTPHosts.isEmpty)
        #expect(metadata.userVariableKeys.isEmpty)
    }

    @Test func synthesisedPackageIsNamespacedAndAllowlisted() throws {
        let package = try MusicFreePackage.make(
            source: bilibiliLike, origin: "https://example.com/bilibili.js")
        #expect(package.manifest.id == "mf-bilibili")
        #expect(package.manifest.sources.map(\.id) == ["mf.bilibili"])
        #expect(package.manifest.sources.first?.requires == ["search@1", "playback.audio@1"])
        #expect(package.manifest.permissions == ["net"])
        #expect(package.manifest.hosts?.contains("api.bilibili.com") == true)
        #expect(package.manifest.hosts?.contains("*") == false)
        // The entry is shim + verbatim source inside the factory; approval
        // binds to this exact package through the ordinary digest.
        #expect(package.mainScript.contains("__mfDefine("))
        #expect(package.mainScript.contains("api.bilibili.com/x/player/playurl"))
        try package.manifest.validate()
    }

    @Test func identifierPlatformAndUserVariablesAreExtracted() throws {
        let source = """
        const PLATFORM = "风誰·QQ音乐";
        module.exports = {
          platform: PLATFORM,
          version: "0.9.3",
          userVariables: [
            { key: "dl74520_account", name: "账号" },
            { key: "dl74520_password", name: "密码", type: "password" },
          ],
          async search() {},
          async getMediaSource() {},
          async getLyric() {},
        };
        const api = "https://shc.y.qq.com/search";
        const parse = "https://dl.74520.xyz/parse";
        """
        let metadata = try MusicFreePackage.extract(source)
        #expect(metadata.platform == "风誰·QQ音乐")
        #expect(metadata.userVariableKeys == ["dl74520_account", "dl74520_password"])
        #expect(metadata.methods == ["search", "getMediaSource", "getLyric"])
        let package = try MusicFreePackage.make(source: source, origin: "https://example.com/qq.js")
        #expect(package.manifest.permissions == ["net", "storage"])
        #expect(package.manifest.sources.first?.id.hasPrefix("mf.qq-") == true)
        #expect(package.manifest.description?.localized.contains("dl74520_account") == true)
    }

    @Test func plainHTTPHostsAreFlagged() throws {
        let source = """
        module.exports = {
          platform: "Z·QQ音乐", version: "0.4.1",
          async search() {}, async getMediaSource() {},
        };
        const gateway = "http://ws.suol.cc/qq";
        const official = "https://y.qq.com/search";
        """
        let metadata = try MusicFreePackage.extract(source)
        #expect(metadata.plainHTTPHosts == ["ws.suol.cc"])
        #expect(metadata.hosts == ["ws.suol.cc", "y.qq.com"])
    }

    @Test func nonMusicFreeScriptIsRejectedWithoutRunningIt() {
        #expect(throws: MusicFreePackage.Failure.noPlatform) {
            try MusicFreePackage.extract("const x = 1;")
        }
        #expect(throws: MusicFreePackage.Failure.noCapabilities) {
            try MusicFreePackage.make(
                source: "module.exports = { platform: \"empty\", version: \"1.0.0\" };",
                origin: "https://example.com/empty.js")
        }
    }

    @Test func slugCollisionsAndNativeIdsAreAvoided() {
        #expect(MusicFreePackage.sourceID(platform: "bilibili") == "mf.bilibili")
        #expect(MusicFreePackage.sourceID(platform: "qq") == "mf.qq")
        #expect(MusicFreePackage.sourceID(platform: "Z·QQ音乐")
            != MusicFreePackage.sourceID(platform: "风誰·QQ音乐"))
        #expect(MusicProvider(rawValue: MusicFreePackage.sourceID(platform: "风誰·网易云")) != nil)
        #expect(MusicProvider(rawValue: "mf.bilibili")?.isMusicFree == true)
        #expect(MusicProvider.qq.isMusicFree == false)
    }

    // MARK: Search scope

    @Test func searchScopeFiltersByEcosystem() {
        let enabled: [MusicProvider] = [.netease, .qq, MusicProvider(rawValue: "mf.bilibili")!]
        #expect(SearchSession.Scope.all.providers(in: enabled) == enabled)
        #expect(SearchSession.Scope.codaOnly.providers(in: enabled) == [.netease, .qq])
        #expect(SearchSession.Scope.musicFreeOnly.providers(in: enabled)
            == [MusicProvider(rawValue: "mf.bilibili")!])
        #expect(SearchSession.Scope.platform(.qq).providers(in: enabled) == [.qq])
    }

    @Test func emptyScopeStaysEmpty() {
        // No MusicFree plugin enabled / the single platform disabled: the
        // scope names nothing and must not fall back to the aggregate.
        #expect(SearchSession.Scope.musicFreeOnly.providers(in: [.netease, .qq]).isEmpty)
        #expect(SearchSession.Scope.platform(MusicProvider(rawValue: "mf.bilibili")!)
            .providers(in: [.netease]).isEmpty)
    }

    @Test func searchScopePersistenceRoundTrips() {
        let scopes: [SearchSession.Scope] = [
            .all, .codaOnly, .musicFreeOnly, .platform(MusicProvider(rawValue: "mf.bilibili")!),
        ]
        for scope in scopes {
            #expect(SearchSession.Scope(storageValue: scope.storageValue) == scope)
        }
        #expect(SearchSession.Scope(storageValue: "bogus") == nil)
        #expect(SearchSession.Scope(storageValue: "platform:NOT VALID") == nil)
    }

    // MARK: ownOnly local copies

    private func cacheMetadata(source: AudioCacheSource, sourceID: String?) -> AudioCacheMetadata {
        AudioCacheMetadata(
            trackID: -1, requestedQuality: "exhigh", servedQuality: "exhigh",
            source: source, contentType: "audio/mp4", fileName: "x.m4s",
            byteCount: 1, completedAt: Date(), sourceID: sourceID)
    }

    @Test func ownOnlyCacheSeal() {
        let bilibili = MusicProvider(rawValue: "mf.bilibili")!
        // `.netease` is the own-platform marker, whichever platform it is.
        #expect(cacheMetadata(source: .netease, sourceID: nil).isOwnSource(provider: bilibili))
        #expect(!cacheMetadata(source: .external("QQ音乐"), sourceID: "qq")
            .isOwnSource(provider: bilibili))
        // Legacy external entries without a source id are foreign.
        #expect(!cacheMetadata(source: .external("QQ音乐"), sourceID: nil)
            .isOwnSource(provider: bilibili))
        #expect(cacheMetadata(source: .external("bilibili"), sourceID: "mf.bilibili")
            .isOwnSource(provider: bilibili))
    }

    @Test func ownOnlyDownloadSeal() {
        let bilibili = MusicProvider(rawValue: "mf.bilibili")!
        let custom = OfflineAudioIdentity(
            accountScope: "scope", trackID: -1, source: CustomSourceDownload.source,
            quality: "exhigh", format: .m4a, contentMD5: "")
        #expect(!custom.isOwnSource(provider: bilibili))
        let own = OfflineAudioIdentity(
            accountScope: "scope", trackID: 1, source: "netease",
            quality: "exhigh", format: .mp3, contentMD5: String(repeating: "a", count: 32))
        #expect(own.isOwnSource(provider: .netease))
        #expect(!own.isOwnSource(provider: bilibili))
    }

    @Test func ownOnlyModeShape() {
        #expect(PlaybackSourceMode.ownOnly.usesOfficial)
        #expect(!PlaybackSourceMode.ownOnly.usesCustom)
        #expect(PlaybackSourceMode(rawValue: "ownOnly") == .ownOnly)
    }
}
