import Foundation

/// A plugin as a stream source for tracks of other platforms
/// (`AudioSourceResolver`). A platform plugin finds the same recording with
/// `search@1.searchSongs` and plays it with `playback.audio@1.getAudioSource`;
/// a source-only plugin (`foreignSongs: true`) is handed the other platform's
/// song directly (docs/architecture/plugin-system.md §5.3).
struct ScriptAudioSource: AudioSource, @unchecked Sendable {
    enum Mode: Sendable { case platform, foreign }

    let runtime: PluginRuntime
    let sourceID: String
    let mode: Mode

    var id: AudioSourceID { AudioSourceID(rawValue: sourceID) }
    private var provider: MusicProvider { MusicProvider(rawValue: sourceID)! }

    func isAvailable() async -> Bool {
        guard runtime.sourceRegistrations[sourceID]?.has("playback.audio@1", "getAudioSource") == true else { return false }
        guard runtime.sourceRegistrations[sourceID]?.hasAvailability == true,
              let value = try? await runtime.invoke(source: sourceID, capability: "", member: "getAvailability", timeout: 5) else {
            return true
        }
        return value["configured"]?.bool ?? value.bool ?? true
    }

    func isSignedIn() async -> Bool {
        await MainActor.run { (provider.platform as? ScriptPlatform)?.hasSession ?? false }
    }

    func resolve(_ query: AudioSourceQuery, quality: AudioQuality) async throws -> AudioSourceStream? {
        let song: JSONValue
        switch mode {
        case .foreign: song = Self.foreignSong(query)
        case .platform:
            guard let match = try await match(query) else { return nil }
            song = PluginModels.json(match)
        }
        let value: JSONValue
        do {
            value = try await runtime.invoke(source: sourceID, capability: "playback.audio@1", member: "getAudioSource",
                                             [song, .string(quality.rawValue)], timeout: runtime.streamTimeout(source: sourceID))
        } catch let error as PluginError where ["not-found", "no-stream", "unavailable"].contains(error.code) {
            throw error.code == "not-found" ? AudioSourceMiss.noMatch : AudioSourceMiss.noStream(error.message)
        }
        guard let stream = Self.stream(value) else { return nil }
        let served = value["quality"]?.string.flatMap(AudioQuality.init(rawValue:))
        return AudioSourceStream(url: stream, quality: served, bitrate: value["bitrate"]?.int,
                                 title: value["title"]?.string ?? served.map { AudioQualityOption.unifiedTitle(quality: $0) },
                                 headers: Self.headers(value))
    }

    func qualityOptions(_ query: AudioSourceQuery) async throws -> [AudioQualityOption] {
        guard runtime.sourceRegistrations[sourceID]?.has("playback.audio@1", "qualityOptions") == true else {
            let listed = runtime.sourceRegistrations[sourceID]?.value("playback.audio@1", "qualities")?.array ?? []
            return listed.compactMap { $0.string.flatMap(AudioQuality.init(rawValue:)) }
                .map { AudioQualityOption(quality: $0, title: AudioQualityOption.unifiedTitle(quality: $0)) }
        }
        let song: JSONValue
        switch mode {
        case .foreign: song = Self.foreignSong(query)
        case .platform:
            guard let match = try await match(query) else { return [] }
            song = PluginModels.json(match)
        }
        let value = try await runtime.invoke(source: sourceID, capability: "playback.audio@1", member: "qualityOptions", [song])
        return Self.options(value)
    }

    private func match(_ query: AudioSourceQuery) async throws -> ProviderSong? {
        let runtime = runtime, sourceID = sourceID, provider = provider
        return try await AudioSourceMatchCache.shared.song(id, query) {
            let page = try await runtime.invoke(source: sourceID, capability: "search@1", member: "searchSongs",
                                                [.string(query.keyword), 10, 0])
            return PluginModels.songs(page, provider: provider)
        }
    }

    /// The other platform's song, as folia's `FoliumSourceForeignSong`.
    static func foreignSong(_ query: AudioSourceQuery) -> JSONValue {
        var object: [String: JSONValue] = [
            "source": .string(query.origin.rawValue), "title": .string(query.title),
            "artists": .array(query.artists.map { .string($0) }), "album": .string(query.album),
            "durationMs": .number(Double(query.durationMS)),
        ]
        if let id = query.platformSongID { object["songId"] = .number(Double(id)) }
        if let reference = query.reference {
            let song = ProviderSong(id: query.platformSongID ?? 0, name: query.title, artists: query.artists.joined(separator: " / "),
                                    album: query.album, coverURL: nil, duration: TimeInterval(query.durationMS) / 1000,
                                    reference: reference)
            object["id"] = .string(song.platformHandle)
            // Another plugin's data crosses here: credential-shaped
            // fields do not (audit B-13).
            object["data"] = .object(PluginDataSanitizer.cleaned(PluginModels.data(of: song)))
        }
        return .object(object)
    }

    /// The stream address, carrying the decryption key when the plugin
    /// declared the file encrypted (`ContentDecryption`).
    static func stream(_ value: JSONValue) -> URL? {
        // Plugin-chosen addresses must be public http(s): no file://, no
        // LAN/loopback SSRF (audit A-02/B-08). The encryption wrapper is
        // added by the host afterwards, so it is not affected.
        guard let address = value["url"]?.string, address.count <= 8192,
              let url = URL(string: address) ?? LXScriptRuntime.url(address),
              NetworkAddressGuard.isPublicHTTP(url) else { return nil }
        guard let encryption = value["encryption"], let name = encryption["scheme"]?.string else { return url }
        guard let scheme = ContentDecryption.AudioScheme(rawValue: name), let key = encryption["key"]?.string, !key.isEmpty else {
            return name == "qmc" ? ContentDecryption.carrying(.qmc, key: encryption["key"]?.string ?? "", url) : url
        }
        return ContentDecryption.carrying(scheme, key: key, url)
    }

    /// The request headers a `getAudioSource` answer carries: a `headers`
    /// object, plus the `userAgent` shorthand MusicFree-style plugins use.
    /// Sanitised here, at the trust boundary, so nothing downstream has to
    /// re-check plugin output (`StreamHeaders`).
    static func headers(_ value: JSONValue) -> [String: String] {
        var raw: [String: String] = [:]
        for (name, field) in (value["headers"]?.object ?? [:]).prefix(64) {
            if let text = field.string, text.count <= 4096 { raw[name] = text }
        }
        if let agent = value["userAgent"]?.string,
           !raw.keys.contains(where: { $0.lowercased() == "user-agent" }) {
            raw["User-Agent"] = agent
        }
        return StreamHeaders.sanitized(raw)
    }

    static func options(_ value: JSONValue) -> [AudioQualityOption] {
        PluginModels.items(value).compactMap { item in
            guard let quality = (item["quality"]?.string ?? item.string).flatMap(AudioQuality.init(rawValue:)) else { return nil }
            var option = AudioQualityOption(quality: quality, title: item["title"]?.string ?? AudioQualityOption.unifiedTitle(quality: quality))
            option.restriction = item["restriction"]?.string
            option.actual = item["actual"]?.string.flatMap(AudioQuality.init(rawValue:))
            return option
        }
    }
}
