import Foundation
import Testing
@testable import CodaCore

/// Phase 3 of the Crayon fusion work: local favorites, platform
/// write-back routing, and Bilibili-only rename. Written on Linux, where
/// Swift/iOS cannot be compiled — these have NOT been run yet; first run
/// is part of the next macOS build. The same rules are exercised locally
/// by `fusion-research/phase3-harness/logic_check.py`.
@MainActor
@Suite("Local library fusion")
struct LocalLibraryFusionTests {

    private func track(id: Int, name: String, artist: String = "某UP主",
                       reference: PlatformTrackReference) -> Track {
        let song = ProviderSong(id: id, name: name, artists: artist, album: "",
                                coverURL: nil, duration: 214, reference: reference)
        return Track(id: id, song: song,
                     artists: [ArtistRef(id: 0, name: artist)],
                     album: AlbumRef(id: 0, name: "", picUrl: nil))
    }

    private var bilibili: Track {
        track(id: -1, name: "【翻唱】某首歌 -UP主自制版 (完整版)",
              reference: .plugin(MusicProvider(rawValue: "mf.bilibili")!,
                                 [PluginData.handleKey: "BV1xx", "bvid": "BV1xx", "cid": 123]))
    }

    private var qq: Track {
        track(id: -2, name: "某首歌", artist: "原唱",
              reference: .qq(QQTrackReference(mid: "mid123")))
    }

    private func makeStore() -> (LocalLibraryStore, URL) {
        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("local-library-\(UUID().uuidString).json")
        return (LocalLibraryStore(url: url), url)
    }

    @Test func bilibiliFavoriteRenameSearchRestore() {
        let (store, _) = makeStore()
        // Directly by source + handle: no login, no cross-platform match.
        #expect(store.setFavorite(bilibili, on: true))
        #expect(store.isFavorite(bilibili))
        #expect(store.rename(bilibili, to: "某首歌"))
        #expect(store.displayTitle(for: bilibili) == "某首歌")
        #expect(store.record(for: bilibili)?.track.name.hasPrefix("【翻唱】") == true)
        // Findable by the new name, the original title and the artist.
        #expect(store.searchFavorites("某首歌").count == 1)
        #expect(store.searchFavorites("UP主自制").count == 1)
        #expect(store.searchFavorites("某UP").count == 1)
        // Restoring the original keeps the favorite.
        #expect(store.rename(bilibili, to: nil))
        #expect(store.displayTitle(for: bilibili) == bilibili.name)
        #expect(store.isFavorite(bilibili))
        // Unfavoriting keeps the rename for next time.
        #expect(store.rename(bilibili, to: "某首歌"))
        #expect(store.setFavorite(bilibili, on: false))
        #expect(store.favorites.isEmpty)
        #expect(store.displayTitle(for: bilibili) == "某首歌")
    }

    @Test func renameIsBilibiliMusicFreeOnly() {
        let (store, _) = makeStore()
        // QQ / NetEase (Coda sources): no rename, original always shown.
        #expect(!store.rename(qq, to: "新名"))
        #expect(store.displayTitle(for: qq) == "某首歌")
        let netease = track(id: 3, name: "网易云歌", reference: .netease)
        #expect(!store.rename(netease, to: "新名"))
        // Another MusicFree plugin is not Bilibili.
        let mfQQ = track(id: -4, name: "MF QQ歌",
                         reference: .plugin(MusicProvider(rawValue: "mf.qq")!,
                                            [PluginData.handleKey: "m1"]))
        #expect(!store.rename(mfQQ, to: "新名"))
        // A Coda-native Bilibili source is not the MusicFree one.
        let codaBilibili = track(id: -5, name: "Coda B站歌",
                                 reference: .plugin(MusicProvider(rawValue: "bilibili")!,
                                                    [PluginData.handleKey: "BV1xx"]))
        #expect(!store.rename(codaBilibili, to: "新名"))
        // Eligibility by platform name covers Bilibili plugins whose
        // declared platform is not the literal "bilibili".
        #expect(LocalLibraryStore.isRenamable(plugin: "mf.z-abc123", sourceName: "Z·哔哩哔哩 · MusicFree"))
        #expect(LocalLibraryStore.isRenamable(plugin: "mf.bilibili", sourceName: "bilibili · MusicFree"))
        #expect(!LocalLibraryStore.isRenamable(plugin: "mf.bilibili2", sourceName: "bilibili2 · MusicFree"))
        #expect(!LocalLibraryStore.isRenamable(plugin: "bilibili", sourceName: "哔哩哔哩"))
    }

    @Test func sameTitleDifferentSourcesDoNotCrossTalk() {
        let (store, _) = makeStore()
        store.setFavorite(bilibili, on: true)
        store.rename(bilibili, to: "B站版")
        store.setFavorite(qq, on: true)
        #expect(store.displayTitle(for: bilibili) == "B站版")
        #expect(store.displayTitle(for: qq) == "某首歌")
        #expect(store.favorites.count == 2)
        // Separator characters inside ids cannot collide.
        #expect(LocalLibraryStore.key(system: "coda", plugin: "a:b", handle: "c")
                != LocalLibraryStore.key(system: "coda", plugin: "a", handle: "b:c"))
    }

    @Test func favoriteRoutingFollowsSource() {
        let mf = MusicProvider(rawValue: "mf.bilibili")!
        // MusicFree: local only, even if it claimed favorite support.
        #expect(FavoriteActions.route(provider: mf, supportsFavoriteChanges: true,
                                      isLoggedIn: true) == .localOnly)
        // QQ/NetEase via Coda plugins: write back; pending while signed out.
        #expect(FavoriteActions.route(provider: .qq, supportsFavoriteChanges: true,
                                      isLoggedIn: true) == .writeBack(pendingLogin: false))
        #expect(FavoriteActions.route(provider: .qq, supportsFavoriteChanges: true,
                                      isLoggedIn: false) == .writeBack(pendingLogin: true))
        #expect(FavoriteActions.route(provider: .netease, supportsFavoriteChanges: true,
                                      isLoggedIn: false) == .writeBack(pendingLogin: true))
        // A Coda source without platform favorites falls back to local.
        #expect(FavoriteActions.route(provider: .qq, supportsFavoriteChanges: false,
                                      isLoggedIn: true) == .localOnly)
    }

    @Test func pendingWriteBackAndPersistence() {
        let (store, url) = makeStore()
        store.setFavorite(qq, on: true, pendingWriteBack: true)
        store.setFavorite(bilibili, on: true)
        store.rename(bilibili, to: "某首歌")
        #expect(store.pendingWriteBacks.map(\.plugin) == ["qq"])
        // Reload from the JSON file (simulated restart).
        let reloaded = LocalLibraryStore(url: url)
        #expect(reloaded.isFavorite(qq))
        #expect(reloaded.pendingWriteBacks.count == 1)
        #expect(reloaded.displayTitle(for: bilibili) == "某首歌")
        // Unfavoriting cancels the pending write-back.
        reloaded.setFavorite(qq, on: false)
        #expect(reloaded.pendingWriteBacks.isEmpty)
    }

    @Test func snapshotStripsCredentialShapedPluginData() {
        let dirty = track(id: -6, name: "脏数据歌",
                          reference: .plugin(MusicProvider(rawValue: "mf.bilibili")!,
                                             [PluginData.handleKey: "BV9",
                                              "access_token": "should-not-persist",
                                              "nested": .object(["cookie": "nope", "cid": 7])]))
        let cleaned = LocalLibraryStore.sanitized(dirty)
        let data = cleaned.platformSong?.reference.pluginData ?? [:]
        #expect(data["access_token"] == nil)
        #expect(data["nested"]?.object?["cookie"] == nil)
        #expect(data["nested"]?.object?["cid"]?.int == 7)
        #expect(data[PluginData.handleKey]?.string == "BV9")
    }
}
