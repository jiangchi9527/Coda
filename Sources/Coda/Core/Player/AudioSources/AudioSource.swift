import Foundation

/// Where a gray track's replacement audio can come from: the user's imported
/// custom sources, or a platform's own stream source other than the track's own.
struct AudioSourceID: RawRepresentable, Hashable, Sendable, CustomStringConvertible {
    let rawValue: String
    init(rawValue: String) { self.rawValue = rawValue }

    static let custom = AudioSourceID(rawValue: "custom")
    static let netease = AudioSourceID(rawValue: "netease")
    static let qq = AudioSourceID(rawValue: "qq")
    static let kugou = AudioSourceID(rawValue: "kugou")
    static let qishui = AudioSourceID(rawValue: "qishui")

    /// The platform's own source, when its descriptor offers one.
    init?(platform: MusicProvider) {
        guard platform.descriptor.audioSource != nil else { return nil }
        self.init(rawValue: platform.rawValue)
    }

    /// The platform behind the source; nil for imported scripts and for
    /// source-only plugins, which serve no platform of their own.
    var platform: MusicProvider? {
        guard self != .custom, let provider = MusicProvider(rawValue: rawValue), provider.isAvailable else { return nil }
        return provider
    }

    var displayName: String {
        if self == .custom { return "自定义音源" }
        return platform?.name ?? PluginSourceDirectory.name(rawValue) ?? rawValue
    }

    var description: String { rawValue }

    /// Imported sources: no account, tried before the platforms.
    var isImported: Bool { platform == nil }
}

/// Request headers a plugin may attach to a stream address (Bilibili's CDN
/// answers 403 without `Referer`). Plugin output is untrusted input crossing
/// into the host's HTTP stack, so this is an allowlist, not a denylist:
/// hop-by-hop and framing headers (`Host`, `Connection`, `Content-Length`,
/// `Transfer-Encoding`, `Range`…) would let a plugin spoof the target host,
/// desync framing, or fight the engine's own range requests, and credential
/// headers (`Authorization`, `Cookie`) would turn the player into a confused
/// deputy carrying secrets to an address the plugin picked. A plugin that
/// needs an authenticated API call uses `coda.net.fetch`, where the host is
/// checked against its declared `hosts`; a stream address is not.
/// Names are canonicalised so later merges cannot smuggle a second spelling
/// of the same header past a check.
enum StreamHeaders {
    /// Canonical spellings of the headers a stream may carry.
    private static let allowed: [String: String] = [
        "referer": "Referer", "user-agent": "User-Agent", "origin": "Origin",
        "accept": "Accept", "accept-language": "Accept-Language",
    ]
    /// `X-` headers some CDNs key on, minus the ones that assert network
    /// identity or carry credentials / routing overrides a plugin has no
    /// business claiming on a stream address it picked (audit A-04/B-07).
    /// Checked against the canonicalised name, so `X--Forwarded-For` and
    /// friends cannot spell their way past it.
    private static let deniedCustom: Set<String> = [
        "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "x-real-ip", "x-host",
        "x-original-host", "x-original-url", "x-rewrite-url", "x-http-host-override",
        "x-http-method-override", "x-method-override",
    ]
    private static let deniedFragments = [
        "authorization", "api-key", "apikey", "auth", "token", "cookie",
        "session", "secret", "password", "credential", "bearer", "signature",
    ]
    private static let maxCount = 16
    private static let maxValueLength = 2048

    /// Whether a header name is credential-shaped (used for redirect
    /// stripping as well as the stream allowlist).
    static func isCredentialField(_ name: String) -> Bool {
        let lower = name.lowercased()
        if ["cookie", "authorization", "proxy-authorization"].contains(lower) { return true }
        return deniedFragments.contains { lower.contains($0) }
    }

    /// The subset of `raw` a stream request may carry, canonicalised.
    /// Invalid entries are dropped, never repaired: a header the host cannot
    /// vouch for must not reach the wire in altered form either.
    static func sanitized(_ raw: [String: String]) -> [String: String] {
        var result: [String: String] = [:]
        // Sorted with the raw key as tie-breaker so duplicate spellings
        // resolve the same way every run (audit A-15).
        let ordered = raw.sorted {
            ($0.key.lowercased(), $0.key) < ($1.key.lowercased(), $1.key)
        }
        for (name, value) in ordered.prefix(64) {
            guard result.count < maxCount else { break }
            let lower = name.lowercased()
            let canonical: String
            if let known = allowed[lower] {
                canonical = known
            } else if lower.hasPrefix("x-") {
                // No empty segments: `x--forwarded-for`, `x-`, trailing `-`.
                let segments = lower.split(separator: "-", omittingEmptySubsequences: false)
                guard segments.count >= 2, segments.allSatisfy({ !$0.isEmpty }),
                      !deniedCustom.contains(lower),
                      !deniedFragments.contains(where: { lower.contains($0) }),
                      isValidField(name: name, value: value) else { continue }
                canonical = segments.map { $0.prefix(1).uppercased() + $0.dropFirst() }
                    .joined(separator: "-")
                // Re-check the canonical spelling against the deny list.
                guard !deniedCustom.contains(canonical.lowercased()) else { continue }
            } else {
                continue
            }
            guard isValidField(name: canonical, value: value) else { continue }
            var trimmed = value.trimmingCharacters(in: .whitespaces)
            if canonical == "Referer" || canonical == "Origin" {
                // A referer is an address, not free text: anything else is
                // either a plugin bug or an attempt to smuggle a payload.
                guard let url = URL(string: trimmed), ["http", "https"].contains(url.scheme?.lowercased() ?? ""),
                      url.host != nil, url.user == nil, url.password == nil else { continue }
                if canonical == "Origin" {
                    // A real Origin is scheme://host[:port] only (A-14):
                    // normalise away any path/query/fragment a plugin added.
                    guard let host = url.host else { continue }
                    trimmed = "\(url.scheme!.lowercased())://\(host.lowercased())"
                        + (url.port.map { ":\($0)" } ?? "")
                } else if url.fragment != nil, var parts = URLComponents(url: url, resolvingAgainstBaseURL: false) {
                    parts.fragment = nil
                    trimmed = parts.url?.absoluteString ?? trimmed
                }
            }
            result[canonical] = trimmed
        }
        return result
    }

    /// RFC 9110 field-name token and a value free of controls (CR/LF would
    /// split the request into a second one the host never approved).
    static func isValidField(name: String, value: String) -> Bool {
        guard !name.isEmpty, name.count <= 64, value.count <= maxValueLength,
              !value.trimmingCharacters(in: .whitespaces).isEmpty else { return false }
        let token = CharacterSet(charactersIn: "!#$%&'*+-.^_`|~0123456789"
            + "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
        guard name.unicodeScalars.allSatisfy(token.contains) else { return false }
        return value.unicodeScalars.allSatisfy { $0.value == 0x09 || (0x20...0x7E).contains($0.value) || $0.value >= 0x80 }
    }
}

/// Addresses a plugin (or a redirect) may make the host fetch. A stream
/// address is not checked against the plugin's `hosts` allowlist — CDNs are
/// dynamic — but it must never point at this device or the local network:
/// that turns playback into a blind SSRF oracle against routers and LAN
/// services (audit A-02/B-07/B-08). Literal private/loopback/link-local/
/// reserved IPs and `*.local`/`localhost` are refused; a public name that
/// *resolves* to a private address (DNS rebinding) cannot be seen at this
/// layer and stays a documented residual risk.
enum NetworkAddressGuard {
    #if DEBUG
    /// Exact loopback endpoints (`host:port`) a test fixture registered.
    /// DEBUG-only: release builds have no opt-in at all, and plugin JS has
    /// no bridge to this. Default is nil = refuse every private address.
    final class LoopbackFixtureEndpoints: @unchecked Sendable {
        private let lock = NSLock()
        private var endpoints: Set<String>
        init(_ endpoints: Set<String> = []) { self.endpoints = endpoints }
        func allow(host: String, port: Int) {
            lock.lock(); endpoints.insert("\(host.lowercased()):\(port)"); lock.unlock()
        }
        func allows(host: String, port: Int) -> Bool {
            lock.lock(); defer { lock.unlock() }
            return endpoints.contains("\(host.lowercased()):\(port)")
        }
    }
    @TaskLocal static var loopbackFixtureEndpoints: LoopbackFixtureEndpoints?
    #endif

    /// http/https, a real host, no userinfo, and not a private address.
    static func isPublicHTTP(_ url: URL) -> Bool {
        guard let scheme = url.scheme?.lowercased(), scheme == "http" || scheme == "https",
              let host = url.host, !host.isEmpty, url.user == nil, url.password == nil else { return false }
        #if DEBUG
        if let endpoints = loopbackFixtureEndpoints,
           endpoints.allows(host: host, port: url.port ?? (scheme == "https" ? 443 : 80)) {
            return true
        }
        #endif
        return !isPrivateHost(host)
    }


    static func isPrivateHost(_ rawHost: String) -> Bool {
        var host = rawHost.lowercased()
        if host.hasSuffix(".") { host = String(host.dropLast()) }
        if host == "localhost" || host.hasSuffix(".local") || host.hasSuffix(".localhost")
            || host.hasSuffix(".internal") || host.hasSuffix(".home.arpa") { return true }
        if host.hasPrefix("[") { host = String(host.dropFirst().dropLast()) }
        if host.contains(":") { return isPrivateIPv6(host) }
        // Dotted-quad and the inet_aton spellings (single number, hex, octal
        // parts) URLSession may still resolve to an address.
        if let value = ipv4Value(host) { return isPrivateIPv4(value) }
        return false
    }

    private static func isPrivateIPv4(_ value: UInt32) -> Bool {
        let a = value >> 24, b = (value >> 16) & 0xff
        switch a {
        case 0, 10, 127: return true                       // this-host, private, loopback
        case 100: return (64...127).contains(b)            // CGNAT 100.64/10
        case 169: return b == 254                          // link-local (cloud metadata)
        case 172: return (16...31).contains(b)             // private
        case 192: return b == 168 || b == 0 || b == 88     // private / special
        case 198: return b == 18 || b == 19 || b == 51     // benchmarking / TEST-NET-2
        case 203: return b == 0                            // TEST-NET-3
        default: return a >= 224                           // multicast + reserved
        }
    }

    private static func ipv4Value(_ host: String) -> UInt32? {
        let parts = host.split(separator: ".", omittingEmptySubsequences: false)
        guard (1...4).contains(parts.count) else { return nil }
        var numbers: [UInt64] = []
        for part in parts {
            guard !part.isEmpty else { return nil }
            let value: UInt64?
            if part.hasPrefix("0x") || part.hasPrefix("0X") {
                value = UInt64(part.dropFirst(2), radix: 16)
            } else if part.count > 1, part.hasPrefix("0") {
                value = UInt64(part, radix: 8)
            } else {
                value = UInt64(part, radix: 10)
            }
            guard let value else { return nil }
            numbers.append(value)
        }
        // A bare name like "123" is a host name, not an address claim,
        // unless it is a full 32-bit number.
        if numbers.count == 1 { return numbers[0] <= 0xffff_ffff && numbers[0] > 0xffff ? UInt32(numbers[0]) : nil }
        guard numbers.dropLast().allSatisfy({ $0 <= 255 }) else { return nil }
        let tailBits = UInt64(8 * (4 - (numbers.count - 1)))
        guard let last = numbers.last, last < (UInt64(1) << tailBits) else { return nil }
        var value: UInt64 = last
        for (index, part) in numbers.dropLast().enumerated() {
            value |= part << UInt64(24 - 8 * index)
        }
        return UInt32(value)
    }

    private static func isPrivateIPv6(_ host: String) -> Bool {
        let address = host.split(separator: "%").first.map(String.init) ?? host
        if address == "::" || address == "::1" { return true }
        let lower = address.lowercased()
        // Unique-local fc00::/7, link-local fe80::/10, site-local fec0::/10,
        // multicast ff00::/8, documentation 2001:db8::/32.
        if lower.hasPrefix("fc") || lower.hasPrefix("fd") || lower.hasPrefix("ff") { return true }
        if lower.hasPrefix("fe8") || lower.hasPrefix("fe9") || lower.hasPrefix("fea")
            || lower.hasPrefix("feb") || lower.hasPrefix("fec") || lower.hasPrefix("fed")
            || lower.hasPrefix("fee") || lower.hasPrefix("fef") { return true }
        if lower.hasPrefix("2001:db8:") || lower == "2001:db8::" { return true }
        // IPv4-mapped / compatible forms carry the v4 address in the tail.
        if lower.hasPrefix("::ffff:") || lower.hasPrefix("0:0:0:0:0:ffff:") {
            let tail = String(lower.split(separator: ":").last ?? "")
            if let value = ipv4Value(tail) { return isPrivateIPv4(value) }
            return true
        }
        return false
    }

    /// A redirect the host may follow for plugin-chosen addresses: public
    /// http(s), and never an https→http downgrade carrying headers.
    static func redirectAllowed(from: URL?, to: URL) -> Bool {
        // A redirect to a private/loopback address is refused even when a
        // test fixture registered that exact endpoint for direct fetches.
        guard let host = to.host, !isPrivateHost(host), isPublicHTTP(to) else { return false }
        if from?.scheme?.lowercased() == "https", to.scheme?.lowercased() == "http" { return false }
        return true
    }
}

/// A playable stream and the tier it actually serves, when known.
struct AudioSourceStream: Sendable, Equatable {
    let url: URL
    let quality: AudioQuality?
    /// Bits per second, when the source reports it.
    var bitrate: Int? = nil
    /// The unified quality title, with the reported or estimated bitrate.
    var title: String? = nil
    /// The script, platform and tier that gave the address, for a custom source.
    var pin: CustomSourcePin? = nil
    /// Sanitised request headers the address needs (`StreamHeaders`).
    var headers: [String: String] = [:]
}

struct ResolvedAudioSource: Sendable {
    let id: AudioSourceID
    var url: URL
    let quality: AudioQuality?
    /// Bits per second, when the source reports it.
    let bitrate: Int?
    /// The unified quality title, with the reported or estimated bitrate.
    let title: String?
    /// The script, platform and tier that gave the address, for a custom source.
    let pin: CustomSourcePin?
    /// Sanitised request headers the address needs (`StreamHeaders`).
    let headers: [String: String]

    var displayName: String { id.displayName }

    /// Prepares an encrypted stream for playback (`ContentDecryption`): both
    /// QMC and fast-start Qishui streams decrypt on the fly (non-fast-start
    /// Qishui falls back to a local decrypted copy).
    func playable() async throws -> ResolvedAudioSource {
        var copy = self
        copy.url = try await ContentDecryption.prepareForPlayback(url, headers: headers)
        return copy
    }

    init(id: AudioSourceID, stream: AudioSourceStream) {
        self.id = id
        url = stream.url
        quality = stream.quality
        bitrate = stream.bitrate
        title = stream.title
        pin = stream.pin
        headers = stream.headers
    }
}

/// The platform-neutral description of the song being looked for.
struct AudioSourceQuery: Sendable, Hashable {
    let origin: MusicProvider
    let title: String
    let artists: [String]
    let album: String
    let durationMS: Int
    /// The NetEase song ID when the track itself comes from NetEase.
    let neteaseID: Int?
    /// The track's own song ID and handles on its platform, for sources that take them directly.
    var platformSongID: Int? = nil
    var reference: PlatformTrackReference? = nil
    /// What a search hit is compared with (`AudioSourceTrackMatcher`).
    let target: RecordingTarget

    var qq: QQTrackReference? { if case .qq(let value) = reference { value } else { nil } }
    var kugou: KugouTrackReference? { if case .kugou(let value) = reference { value } else { nil } }
    var qishuiID: String? {
        switch reference {
        case .qishui(let value): value?.trackID
        case .plugin(.qishui, let data): data[PluginData.handleKey]?.string
        default: nil
        }
    }
    /// Bodian serves Kuwo's catalog under the same music IDs.
    var kuwoID: String? {
        switch reference {
        case .bodian(let value): value?.musicID
        case .plugin(.bodian, let data): data[PluginData.handleKey]?.string
        default: nil
        }
    }

    init(track: Track) {
        let platform = track.platformSong.map { MusicProvider(rawValue: $0.source.rawValue) ?? .netease } ?? .netease
        origin = platform
        title = track.name
        artists = track.artists.map(\.name).filter { !$0.isEmpty }
        album = track.album.name
        durationMS = track.durationMS
        neteaseID = platform == .netease && track.id > 0 ? track.id : nil
        target = RecordingTarget(track: track)
        if let song = track.platformSong {
            platformSongID = song.id
            reference = song.reference
        }
    }

    init(origin: MusicProvider, title: String, artists: [String], album: String, durationMS: Int, neteaseID: Int? = nil) {
        self.origin = origin
        self.title = title
        self.artists = artists
        self.album = album
        self.durationMS = durationMS
        self.neteaseID = neteaseID
        target = RecordingTarget(title: title, artists: artists, album: album, duration: TimeInterval(durationMS) / 1000)
    }

    var keyword: String {
        "\(title) \(artists.first ?? "")".trimmingCharacters(in: .whitespaces)
    }
}

/// One search hit on another platform, reduced to what matching needs.
struct AudioSourceCandidate<Payload> {
    let title: String
    let artist: String
    let album: String
    let durationMS: Int
    let payload: Payload
}

protocol AudioSource: Sendable {
    var id: AudioSourceID { get }
    /// Whether the source can be tried at all right now (e.g. has an account).
    func isAvailable() async -> Bool
    /// Whether a signed-in account backs this source; signed-in sources go first.
    func isSignedIn() async -> Bool
    /// A full-length stream of the same recording, or nil when there is none.
    func resolve(_ query: AudioSourceQuery, quality: AudioQuality) async throws -> AudioSourceStream?
    /// Every tier this source serves for the recording, titled like the platform menus.
    func qualityOptions(_ query: AudioSourceQuery) async throws -> [AudioQualityOption]
}
