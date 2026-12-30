import Combine
import CryptoKit
import Foundation

/// Phase 3 of the Crayon fusion work: local favorites + Bilibili rename.
///
/// One card per song, keyed by system + plugin + the plugin's own track
/// handle (JSON-array encoded, so separator characters inside an id can
/// never collide). The card carries the favorite flag, an optional custom
/// display title, and — for Coda sources that write back to a platform
/// account — whether that write-back is still pending a login.
///
/// Storage is a single JSON file in Application Support, deliberately
/// outside every sync channel: `SyncRepository.Domain` has no library
/// domain, the file is never published to the sync folder, and it is
/// marked excluded from device backup, so local favorites and renames
/// stay on this device only (Su's decision; phase 4 sync was cancelled).
///
/// Rename is Bilibili-only (Su's scoping): only songs from a MusicFree
/// Bilibili plugin may be renamed. QQ/NetEase and every other source keep
/// their platform title and get no rename entry point; the store refuses
/// a rename for them even if a caller asks.
struct LocalTrackRecord: Codable, Hashable {
    /// "coda" or "musicfree" — the isolation wall between the two systems.
    var system: String
    /// The source id, e.g. "qq", "netease", "mf.bilibili".
    var plugin: String
    /// The track's own handle on that source (BV id, QQ mid, NetEase id…).
    var handle: String
    /// The source's display name when the card was written, so Bilibili
    /// eligibility survives the plugin being uninstalled.
    var sourceName: String
    /// Full snapshot, so the favorites list can show and play the song
    /// without asking the platform (or matching it anywhere else).
    var track: Track
    var isFavorite: Bool
    var favoritedAt: Date?
    /// Custom display title; nil shows the original. Bilibili MF only.
    var customTitle: String?
    /// Favorited locally while signed out of a write-back platform;
    /// flushed to the platform account after the next login.
    var pendingWriteBack: Bool
    /// The account a pending write-back belongs to, when it was created
    /// while signed in (a failed write-back). Nil means it was created
    /// signed out and any later login on that platform may flush it
    /// (audit C-06).
    var pendingAccountKey: String? = nil

    var key: String { LocalLibraryStore.key(system: system, plugin: plugin, handle: handle) }
    var displayTitle: String {
        if let customTitle, !customTitle.isEmpty,
           LocalLibraryStore.isRenamable(plugin: plugin, sourceName: sourceName) {
            return customTitle
        }
        return track.name
    }
}

@MainActor
final class LocalLibraryStore: ObservableObject {
    static let shared = LocalLibraryStore(
        url: CodaPaths.applicationSupport.appendingPathComponent("local-library.json"))

    private struct File: Codable {
        var version: Int
        var records: [LocalTrackRecord]
    }

    private let url: URL
    @Published private(set) var recordsByKey: [String: LocalTrackRecord] = [:]
    /// Set when the file exists but cannot be read or moved aside:
    /// saves are refused rather than overwriting the user's favorites
    /// with an empty library (audit C-09).
    private(set) var isReadOnly = false
    static let maximumRecords = 20_000
    static let maximumFileBytes = 32 * 1024 * 1024

    init(url: URL) {
        self.url = url
        load()
    }

    // MARK: - Identity

    /// JSON-array encoding: `["coda","a:b","c"]` can never equal
    /// `["coda","a","b:c"]`, unlike a separator-joined string.
    nonisolated static func key(system: String, plugin: String, handle: String) -> String {
        let data = (try? JSONEncoder().encode([system, plugin, handle])) ?? Data()
        return String(decoding: data, as: UTF8.self)
    }

    nonisolated static func identity(of track: Track) -> (system: String, plugin: String, handle: String) {
        let provider = track.provider
        return (provider.isMusicFree ? "musicfree" : "coda",
                provider.rawValue,
                boundedHandle(track.platformSong?.platformHandle ?? String(track.id)))
    }

    /// One rule for lookup and storage (audit C-05): an over-long handle
    /// is hashed, never truncated, so distinct handles cannot collide
    /// and a stored card is always findable again.
    nonisolated static func boundedHandle(_ handle: String) -> String {
        guard handle.count > 512 else { return handle }
        let digest = SHA256.hash(data: Data(handle.utf8)).map { String(format: "%02x", $0) }.joined()
        return "sha256:" + digest
    }

    nonisolated static func key(of track: Track) -> String {
        let id = identity(of: track)
        return key(system: id.system, plugin: id.plugin, handle: id.handle)
    }

    /// Rename scope (Su): MusicFree Bilibili songs only. The official
    /// plugin declares platform "bilibili" → source `mf.bilibili`; other
    /// Bilibili plugins declare names like "Z·哔哩哔哩" → a hashed `mf.z-…`
    /// id, so the platform display name is checked too. A Coda-native
    /// Bilibili source (no `mf.` prefix) and every other MusicFree plugin
    /// are not renamable.
    nonisolated static func isRenamable(plugin: String, sourceName: String) -> Bool {
        guard plugin.hasPrefix("mf.") else { return false }
        if plugin == "mf.bilibili" || plugin.hasPrefix("mf.bilibili-") { return true }
        let name = sourceName.lowercased()
        // Word-boundary match, so a platform named e.g. "bilibili2"
        // does not count as Bilibili.
        return name.contains("哔哩哔哩")
            || name.range(of: "(^|[^a-z0-9])bilibili([^a-z0-9]|$)",
                          options: .regularExpression) != nil
    }

    nonisolated static func isRenamable(_ track: Track) -> Bool {
        isRenamable(plugin: track.provider.rawValue, sourceName: track.provider.name)
    }

    /// Live eligibility plus domain evidence (audit C-04): when the
    /// installed plugin's manifest is known, its declared hosts must
    /// include a bilibili domain — a self-declared platform name alone
    /// no longer earns rename. The card-based branch (plugin removed)
    /// is `canRename(_:)`.
    @MainActor static func isRenamableLive(_ track: Track) -> Bool {
        guard isRenamable(track) else { return false }
        guard let hosts = PluginManager.shared.manifestHosts(forSource: track.provider.rawValue)
        else { return true }
        return hosts.contains { pattern in
            let host = pattern.lowercased().hasPrefix("*.") ? String(pattern.dropFirst(2)) : pattern.lowercased()
            return host == "bilibili.com" || host.hasSuffix(".bilibili.com")
                || host == "bilibili.tv" || host.hasSuffix(".bilibili.tv")
                || host == "bilivideo.com" || host.hasSuffix(".bilivideo.com")
                || host == "hdslb.com" || host.hasSuffix(".hdslb.com")
        }
    }

    /// Rename entry points use this: live eligibility, or a card that
    /// was renamable when written (so restoring the original name stays
    /// possible after the plugin is removed, audit C-15).
    func canRename(_ track: Track) -> Bool {
        if Self.isRenamableLive(track) { return true }
        guard let record = record(for: track) else { return false }
        return Self.isRenamable(plugin: record.plugin, sourceName: record.sourceName)
    }

    // MARK: - Reads

    func record(for track: Track) -> LocalTrackRecord? { recordsByKey[Self.key(of: track)] }

    func isFavorite(_ track: Track) -> Bool { record(for: track)?.isFavorite == true }

    /// The title to show: the custom name for a renamed Bilibili song,
    /// the original everywhere else. Matching and stream fetching always
    /// keep using the original title.
    func displayTitle(for track: Track) -> String {
        guard let custom = customTitle(for: track), !custom.isEmpty else { return track.name }
        return custom
    }

    func customTitle(for track: Track) -> String? {
        // Eligibility is judged on the card's stored source name too, so
        // a renamed song keeps its name after the plugin is uninstalled
        // (when the live descriptor falls back to the raw source id).
        guard let record = record(for: track),
              Self.isRenamable(track)
                || Self.isRenamable(plugin: record.plugin, sourceName: record.sourceName)
        else { return nil }
        return record.customTitle
    }

    /// Local favorites, newest first.
    var favorites: [LocalTrackRecord] {
        recordsByKey.values.filter(\.isFavorite)
            .sorted { ($0.favoritedAt ?? .distantPast) > ($1.favoritedAt ?? .distantPast) }
    }

    var pendingWriteBacks: [LocalTrackRecord] {
        recordsByKey.values.filter { $0.isFavorite && $0.pendingWriteBack }
    }

    /// Local search over favorites: the custom name, the original title,
    /// the artist and the album all match, so a renamed Bilibili song is
    /// findable by either name.
    func searchFavorites(_ query: String) -> [LocalTrackRecord] {
        let query = query.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !query.isEmpty else { return favorites }
        return favorites.filter {
            $0.displayTitle.localizedCaseInsensitiveContains(query)
                || $0.track.name.localizedCaseInsensitiveContains(query)
                || $0.track.artistNames.localizedCaseInsensitiveContains(query)
                || $0.track.album.name.localizedCaseInsensitiveContains(query)
        }
    }

    /// Whether a track row matches a local filter query by either name.
    func matches(_ track: Track, query: String) -> Bool {
        let query = query.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !query.isEmpty else { return true }
        return displayTitle(for: track).localizedCaseInsensitiveContains(query)
            || track.name.localizedCaseInsensitiveContains(query)
            || track.artistNames.localizedCaseInsensitiveContains(query)
            || track.album.name.localizedCaseInsensitiveContains(query)
    }

    // MARK: - Writes

    /// Sets the local favorite flag. Unfavoriting keeps any rename;
    /// a card with neither favorite nor rename is removed outright
    /// (no sync, so no tombstone is needed to stop a resurrection).
    @discardableResult
    func setFavorite(_ track: Track, on: Bool, pendingWriteBack: Bool = false,
                     pendingAccountKey: String? = nil) -> Bool {
        var record = ensureRecord(for: track)
        record.isFavorite = on
        record.favoritedAt = on ? (record.favoritedAt ?? Date()) : nil
        record.pendingWriteBack = on && pendingWriteBack
        record.pendingAccountKey = on && pendingWriteBack ? pendingAccountKey : nil
        return commit(record)
    }

    @discardableResult
    func setPendingWriteBack(_ track: Track, pending: Bool, accountKey: String? = nil) -> Bool {
        guard var record = record(for: track) else { return false }
        if record.pendingWriteBack == pending, !pending || record.pendingAccountKey == accountKey {
            return true
        }
        record.pendingWriteBack = pending
        record.pendingAccountKey = pending ? accountKey : nil
        return commit(record)
    }

    /// Renames a Bilibili MusicFree song; nil/empty restores the original.
    /// Refused (returns false) for every other source. Independent of the
    /// favorite flag: renaming an unfavorited song keeps the name for when
    /// it is favorited later.
    @discardableResult
    func rename(_ track: Track, to customTitle: String?) -> Bool {
        guard canRename(track) else { return false }
        var record = ensureRecord(for: track)
        let trimmed = customTitle?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        record.customTitle = trimmed.isEmpty ? nil : String(trimmed.prefix(200))
        return commit(record)
    }

    private func ensureRecord(for track: Track) -> LocalTrackRecord {
        let id = Self.identity(of: track)
        if var existing = recordsByKey[Self.key(of: track)] {
            // Refresh the snapshot only when it is still recognizably
            // the same song: a plugin reusing a handle for a different
            // title must not silently replace a favorite (audit C-12).
            // The stored source name never changes, so rename
            // eligibility cannot be gained or lost by a refresh.
            if existing.track.name == track.name || existing.track.name.isEmpty {
                existing.track = Self.sanitized(track)
            }
            if existing.sourceName.isEmpty { existing.sourceName = track.provider.name }
            return existing
        }
        return LocalTrackRecord(
            system: id.system, plugin: id.plugin, handle: id.handle,
            sourceName: track.provider.name, track: Self.sanitized(track),
            isFavorite: false, favoritedAt: nil, customTitle: nil, pendingWriteBack: false)
    }

    /// Applies a card and persists. On a write failure the in-memory
    /// change is rolled back so the UI never claims a save that did not
    /// happen.
    @discardableResult
    private func commit(_ record: LocalTrackRecord) -> Bool {
        guard !isReadOnly else {
            RunLog.error(.library, "本地收藏文件不可读，已拒绝覆盖保存")
            return false
        }
        if recordsByKey[record.key] == nil, recordsByKey.count >= Self.maximumRecords,
           record.isFavorite || record.customTitle != nil {
            RunLog.error(.library, "本地收藏已达上限 \(Self.maximumRecords) 条")
            return false
        }
        let previous = recordsByKey
        if !record.isFavorite, record.customTitle == nil {
            recordsByKey[record.key] = nil
        } else {
            recordsByKey[record.key] = record
        }
        do {
            try save()
            return true
        } catch {
            recordsByKey = previous
            RunLog.error(.library, "本地收藏保存失败：\(RunLog.describe(error))")
            return false
        }
    }

    /// Plugin data is untrusted input handed back to the plugin later.
    /// The shared sanitizer strips credential-shaped keys and values
    /// (audit C-03); legacy references lose their signature field, and
    /// snapshot text fields are bounded so one song cannot bloat the
    /// file (C-08). The same treatment is applied before a track enters
    /// the platform catalog or the synced playback queue.
    nonisolated static func sanitized(_ track: Track) -> Track {
        guard let song = track.platformSong else { return track }
        var reference = song.reference
        switch reference {
        case .plugin(let source, let data):
            reference = .plugin(source, PluginDataSanitizer.cleaned(data))
        case .bodian(var bodian):
            bodian?.freeSign = nil
            reference = .bodian(bodian)
        default:
            break
        }
        let cover = song.coverURL.flatMap { url -> URL? in
            guard url.absoluteString.count <= 4096 else { return nil }
            return PluginDataSanitizer.cleanedURL(url)
        }
        let cleanedSong = ProviderSong(
            id: song.id, name: String(song.name.prefix(500)),
            artists: String(song.artists.prefix(500)), album: String(song.album.prefix(500)),
            coverURL: cover, duration: song.duration, reference: reference, fee: song.fee)
        let artists = track.artists.prefix(20).map {
            ArtistRef(id: $0.id, name: String($0.name.prefix(200)))
        }
        let album = AlbumRef(id: track.album.id, name: String(track.album.name.prefix(500)),
                             picUrl: track.album.picUrl.flatMap {
                                 $0.count <= 4096 ? PluginDataSanitizer.cleanedURLString($0) : nil
                             })
        return Track(id: track.id, song: cleanedSong, artists: Array(artists), album: album)
    }

    // MARK: - Persistence (this device only)

    private func load() {
        // The whole directory stays out of backups, so a freshly
        // written file is covered before its own mark lands (C-14).
        Self.excludeFromBackup(url.deletingLastPathComponent())
        let manager = FileManager.default
        guard manager.fileExists(atPath: url.path) else { return }
        let size = (try? url.resourceValues(forKeys: [.fileSizeKey]).fileSize) ?? 0
        let data: Data
        do {
            guard size <= Self.maximumFileBytes else { throw CocoaError(.fileReadTooLarge) }
            data = try Data(contentsOf: url)
        } catch {
            // Exists but unreadable: never start empty and overwrite.
            isReadOnly = true
            RunLog.error(.library, "本地收藏文件读失败，进入只读：\(RunLog.describe(error))")
            return
        }
        do {
            let file = try JSONDecoder().decode(File.self, from: data)
            guard file.version == 1 else { throw CocoaError(.fileReadCorruptFile) }
            var records: [String: LocalTrackRecord] = [:]
            for record in file.records.prefix(Self.maximumRecords) where Self.isConsistent(record) {
                if records[record.key] == nil { records[record.key] = record }
            }
            recordsByKey = records
        } catch {
            // Keep the unreadable file for inspection instead of silently
            // overwriting the user's favorites with an empty library.
            let aside = url.appendingPathExtension("corrupt-\(UUID().uuidString)")
            do {
                try manager.moveItem(at: url, to: aside)
                Self.excludeFromBackup(aside)
                Self.pruneCorruptFiles(beside: url)
                RunLog.error(.library, "本地收藏文件损坏，已移开：\(RunLog.describe(error))")
            } catch {
                isReadOnly = true
                RunLog.error(.library, "本地收藏文件损坏且无法移开，进入只读：\(RunLog.describe(error))")
            }
        }
    }

    /// Records that contradict themselves (tampered or from a future
    /// format) are dropped instead of trusted (audit C-09).
    nonisolated static func isConsistent(_ record: LocalTrackRecord) -> Bool {
        guard ["coda", "musicfree"].contains(record.system),
              !record.plugin.isEmpty, record.plugin.count <= 256,
              !record.handle.isEmpty, record.handle.count <= 512,
              record.sourceName.count <= 256 else { return false }
        if record.system == "musicfree" {
            guard record.plugin.hasPrefix("mf."), !record.pendingWriteBack else { return false }
        }
        if record.customTitle != nil {
            guard isRenamable(plugin: record.plugin, sourceName: record.sourceName) else { return false }
        }
        return true
    }

    private static func pruneCorruptFiles(beside url: URL) {
        let directory = url.deletingLastPathComponent()
        let prefix = url.lastPathComponent + ".corrupt-"
        let files = ((try? FileManager.default.contentsOfDirectory(
            at: directory, includingPropertiesForKeys: [.contentModificationDateKey])) ?? [])
            .filter { $0.lastPathComponent.hasPrefix(prefix) }
            .sorted {
                let a = (try? $0.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate) ?? .distantPast
                let b = (try? $1.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate) ?? .distantPast
                return a > b
            }
        for stale in files.dropFirst(3) { try? FileManager.default.removeItem(at: stale) }
    }

    @discardableResult
    static func excludeFromBackup(_ target: URL) -> Bool {
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        var mutable = target
        do { try mutable.setResourceValues(values); return true }
        catch {
            RunLog.warning(.library, "备份排除标记设置失败：\(target.lastPathComponent)")
            return false
        }
    }

    private func save() throws {
        let directory = url.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        Self.excludeFromBackup(directory)
        let file = File(version: 1, records: Array(recordsByKey.values))
        try JSONEncoder().encode(file).write(to: url, options: .atomic)
        // Local means local: keep the file out of device backups too, so
        // restoring a backup onto another device does not carry it over.
        Self.excludeFromBackup(url)
    }
}

// MARK: - Favorite routing (Su's decisions)

/// Where a favorite goes, decided by the song's own source — never by
/// matching the song on another platform:
/// - MusicFree sources (Bilibili): local only, no login, no matching.
/// - Coda sources with platform favorites (QQ/NetEase): written back to
///   the platform account's 「我喜欢」; signed out, the favorite is kept
///   locally as pending and flushed after the next login.
/// - Coda sources without platform favorites: local only.
@MainActor
enum FavoriteActions {
    enum Route: Equatable {
        case localOnly
        case writeBack(pendingLogin: Bool)
    }

    static func route(provider: MusicProvider, supportsFavoriteChanges: Bool,
                      isLoggedIn: Bool) -> Route {
        if provider.isMusicFree || !supportsFavoriteChanges { return .localOnly }
        return .writeBack(pendingLogin: !isLoggedIn)
    }

    static func route(for track: Track) -> Route {
        let provider = track.provider
        return route(provider: provider,
                     supportsFavoriteChanges: provider.supportsFavoriteChanges,
                     isLoggedIn: AccountStore.shared.isLoggedIn(on: provider))
    }

    /// Favorited anywhere the user can see: locally or on the song's
    /// own platform (never inferred from another platform's list).
    static func isFavorited(_ track: Track) -> Bool {
        LocalLibraryStore.shared.isFavorite(track)
            || AccountStore.shared.isLiked(track.id, on: track.provider)
    }

    /// Honest three-state status for the panel (audit C-13).
    enum Status: Equatable {
        case notFavorited
        case localOnly
        case pendingWriteBack
        case synced
    }

    static func status(of track: Track) -> Status {
        let store = LocalLibraryStore.shared
        let account = AccountStore.shared
        let record = store.record(for: track)
        if route(for: track) == .localOnly {
            return record?.isFavorite == true ? .localOnly : .notFavorited
        }
        if account.isLiked(track.id, on: track.provider) { return .synced }
        if record?.isFavorite == true {
            return record?.pendingWriteBack == true ? .pendingWriteBack : .localOnly
        }
        return .notFavorited
    }

    /// The one favorite toggle behind the star, the panel row and the
    /// lock-screen like command. Returns the resulting favorited state.
    /// Platform writes use set semantics bound to the song's own
    /// provider, serialized per song, so a quick cancel is never
    /// swallowed by an in-flight like (audit C-01/C-02).
    @discardableResult
    static func toggle(_ track: Track) async -> Bool {
        let store = LocalLibraryStore.shared
        let account = AccountStore.shared
        let provider = track.provider
        if isFavorited(track) {
            var saved = true
            if store.isFavorite(track) { saved = store.setFavorite(track, on: false) }
            if route(for: track) != .localOnly, account.isLoggedIn(on: provider) {
                _ = await account.setLike(trackID: track.id, liked: false, on: provider)
            }
            if !saved {
                ToastCenter.shared.show(String(localized: "取消本地收藏保存失败"))
            }
            NowPlayingManager.shared.refreshLikeState()
            return isFavorited(track)
        }
        switch route(for: track) {
        case .localOnly:
            guard store.setFavorite(track, on: true) else {
                ToastCenter.shared.show(String(localized: "本地收藏保存失败"))
                return false
            }
            ToastCenter.shared.show(String(localized: "已收藏到本地"))
        case .writeBack(let pendingLogin):
            guard store.setFavorite(track, on: true, pendingWriteBack: pendingLogin) else {
                ToastCenter.shared.show(String(localized: "本地收藏保存失败"))
                return false
            }
            if pendingLogin {
                if account.isDisabledWithAccount(provider) {
                    ToastCenter.shared.show(String(localized: "已先存到本地，启用\(provider.name)账号后会自动同步到「我喜欢」"))
                } else {
                    ToastCenter.shared.show(String(localized: "已先存到本地，登录\(provider.name)后会自动同步到「我喜欢」"))
                }
            } else if await account.setLike(trackID: track.id, liked: true, on: provider) {
                // The user may have cancelled while the write was in
                // flight; the queued cancel runs after this, and the
                // local card already reflects it.
                if store.isFavorite(track) {
                    ToastCenter.shared.show(String(localized: "已收藏到\(provider.name)「我喜欢」"))
                }
            } else if store.isFavorite(track) {
                // The platform refused (setLike already reported why);
                // keep the local copy bound to this account and retry.
                if store.setPendingWriteBack(track, pending: true,
                                             accountKey: account.pendingAccountKey(on: provider)) {
                    ToastCenter.shared.show(String(localized: "已先存到本地，稍后会自动同步到\(provider.name)「我喜欢」"))
                } else {
                    ToastCenter.shared.show(String(localized: "已存到本地，但待同步标记保存失败，之后可能不会自动同步"))
                }
            }
        }
        NowPlayingManager.shared.refreshLikeState()
        return isFavorited(track)
    }

    private static var isFlushing = false

    /// After a login (or a library refresh), sends pending favorites to
    /// their platform accounts. A song already liked on the platform
    /// just clears its pending flag — but only when the liked set was
    /// actually fetched, otherwise the like is sent (it is idempotent)
    /// rather than trusting a stale set (audit C-13). A pending entry
    /// bound to another account is kept, never sent to this one (C-06).
    /// Unfavoriting before login cancels the pending entry, and a
    /// cancel during the send is re-checked afterwards (C-02).
    static func flushPendingWriteBacks() async {
        guard !isFlushing else { return }
        let store = LocalLibraryStore.shared
        let account = AccountStore.shared
        let ready = store.pendingWriteBacks.filter { record in
            guard let provider = MusicProvider(rawValue: record.plugin) else { return false }
            guard !provider.isMusicFree, provider.supportsFavoriteChanges,
                  account.isLoggedIn(on: provider) else { return false }
            if let bound = record.pendingAccountKey {
                return bound == account.pendingAccountKey(on: provider)
            }
            return true
        }
        guard !ready.isEmpty else { return }
        isFlushing = true
        defer { isFlushing = false }
        var synced = 0
        var failed = 0
        for record in ready {
            guard let provider = MusicProvider(rawValue: record.plugin) else { continue }
            // The user may have unfavorited it while we were sending.
            guard store.isFavorite(record.track) else { continue }
            if account.likedLoaded(on: provider), account.isLiked(record.track.id, on: provider) {
                if store.setPendingWriteBack(record.track, pending: false) { synced += 1 }
                continue
            }
            let sent = await account.setLike(trackID: record.track.id, liked: true, on: provider)
            if !store.isFavorite(record.track) {
                // Cancelled mid-send: undo on the platform too.
                if sent { _ = await account.setLike(trackID: record.track.id, liked: false, on: provider) }
                continue
            }
            if sent {
                if store.setPendingWriteBack(record.track, pending: false) { synced += 1 }
                else { failed += 1 }
            } else {
                failed += 1
            }
        }
        if synced > 0 {
            ToastCenter.shared.show(String(localized: "已把 \(synced) 首本地收藏同步到平台「我喜欢」"))
        }
        if failed > 0 {
            RunLog.warning(.library, "本地收藏回写失败 \(failed) 首，保留待同步")
        }
        NowPlayingManager.shared.refreshLikeState()
    }
}

extension Track {
    /// The name to show in lists and the player: the custom name for a
    /// renamed Bilibili MusicFree song, the original title otherwise.
    /// Views showing it should also observe `LocalLibraryStore.shared`
    /// so a rename updates them live.
    @MainActor var displayTitle: String { LocalLibraryStore.shared.displayTitle(for: self) }
}
