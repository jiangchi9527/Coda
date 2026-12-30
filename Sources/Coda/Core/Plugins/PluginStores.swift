import Foundation
import Security

/// Where plugins live on disk: `Plugins/<id>/` holds the installed package,
/// `PluginData/<id>/` what the plugin keeps (storage, cookies). Uninstalling
/// removes both; "clear data" only the second.
enum PluginDirectories {
    static var packages: URL { CodaDirectories.applicationSupport("Plugins") }
    static var data: URL { CodaDirectories.applicationSupport("PluginData") }
    static var staging: URL { CodaDirectories.caches("PluginStaging") }

    static func package(_ id: String) -> URL { packages.appendingPathComponent(id, isDirectory: true) }

    static func data(_ id: String) -> URL {
        let url = data.appendingPathComponent(id, isDirectory: true)
        try? FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        return url
    }
}

/// `coda.storage`: a small JSON key-value store per plugin, written through.
final class PluginStorage: @unchecked Sendable {
    static let limit = 4 * 1024 * 1024
    private let file: URL
    private let lock = NSLock()
    private let writeQueue = DispatchQueue(label: "wow.caicai.coda.plugin.storage.write", qos: .utility)
    private var values: [String: JSONValue]
    private var size: Int
    private var writeGeneration: UInt64 = 0

    init(directory: URL) {
        file = directory.appendingPathComponent("storage.json")
        let data = (try? Data(contentsOf: file)) ?? Data()
        values = data.count <= Self.limit
            ? (try? JSONDecoder().decode([String: JSONValue].self, from: data)) ?? [:] : [:]
        size = data.count
    }

    func get(_ key: String) -> JSONValue? { lock.withLock { values[key] } }

    var keys: [String] { lock.withLock { values.keys.sorted() } }

    func set(_ key: String, _ value: JSONValue?) throws {
        let (data, gen): (Data, UInt64) = try lock.withLock {
            var next = values
            next[key] = value
            let data = try JSONEncoder().encode(next)
            guard data.count <= Self.limit else { throw PluginCrypto.Failure.failed("storage is full (4 MB)") }
            values = next
            size = data.count
            writeGeneration &+= 1
            return (data, writeGeneration)
        }
        let target = file
        writeQueue.async { [weak self] in
            guard let self, self.lock.withLock({ self.writeGeneration == gen }) else { return }
            try? data.write(to: target, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        }
    }

    func clear() {
        lock.withLock {
            values = [:]
            size = 0
            writeGeneration &+= 1
        }
        let target = file
        writeQueue.sync {
            try? FileManager.default.removeItem(at: target)
        }
    }
}

/// `coda.secrets`: the keychain slots a plugin declares in `secrets`, 64 KB each,
/// plus read access to the old platform's keychain items the user handed over.
final class PluginSecrets: @unchecked Sendable {
    static let slotLimit = 64 * 1024
    let pluginID: String
    private let slots: Set<String>
    /// Old keychain items this plugin may read, granted at enabling.
    private let legacyKeys: Set<String>
    private var service: String { CodaIdentity.keychainService("plugin." + pluginID) }

    init(pluginID: String, slots: [String], legacyKeys: Set<String>) {
        self.pluginID = pluginID
        self.slots = Set(slots)
        self.legacyKeys = legacyKeys
    }

    enum Failure: LocalizedError {
        case undeclared(String)
        case tooLarge
        case keychain(OSStatus)

        var errorDescription: String? {
            switch self {
            case .undeclared(let slot): "Secret slot \(slot) is not declared in plugin.json"
            case .tooLarge: "Secret is larger than 64 KB"
            case .keychain(let status): "Keychain error \(status)"
            }
        }
    }

    private func query(_ slot: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service, kSecAttrAccount as String: slot]
    }

    func get(_ slot: String) throws -> String? {
        guard slots.contains(slot) else { throw Failure.undeclared(slot) }
        var q = query(slot)
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(q as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess else { throw Failure.keychain(status) }
        return (result as? Data).flatMap { String(data: $0, encoding: .utf8) }
    }

    func set(_ slot: String, _ value: String?) throws {
        guard slots.contains(slot) else { throw Failure.undeclared(slot) }
        guard let value else {
            let status = SecItemDelete(query(slot) as CFDictionary)
            guard status == errSecSuccess || status == errSecItemNotFound else { throw Failure.keychain(status) }
            return
        }
        let data = Data(value.utf8)
        guard data.count <= Self.slotLimit else { throw Failure.tooLarge }
        var status = SecItemUpdate(query(slot) as CFDictionary, [kSecValueData as String: data] as CFDictionary)
        if status == errSecItemNotFound {
            var q = query(slot)
            q[kSecValueData as String] = data
            q[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            status = SecItemAdd(q as CFDictionary, nil)
        }
        guard status == errSecSuccess else { throw Failure.keychain(status) }
    }

    /// An old platform keychain item, when this plugin was handed it.
    func legacy(_ key: String) throws -> String? {
        // Even a grant recorded before key validation existed must not
        // reach host-owned items (audit B-02).
        guard legacyKeys.contains(key), !PluginManifest.reservedLegacyKeys.contains(key),
              !key.hasPrefix("music.") else { throw Failure.undeclared(key) }
        return ProviderCredentialDefaults.shared.string(forKey: key)
    }

    /// Removes every slot (clear data / uninstall). Old platform items stay.
    func clear() {
        SecItemDelete([kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service] as CFDictionary)
    }
}

/// `coda.net.cookies`: each plugin's own cookie jar, kept across launches.
///
/// The settled semantics (phase 1 of the fusion work; Bilibili's MusicFree
/// plugin is the case that forced them — it sends its anonymous `buvid`
/// cookies explicitly on search and relies on the host jar to replay them
/// on the stream lookup, which answers 412 without them):
/// - One jar per plugin, on disk under that plugin's data directory.
///   Nothing is shared with other plugins, the app, or the system store.
/// - `Set-Cookie` answers are stored (unless the call opted out with
///   `cookies: false`) and replayed on later requests to matching hosts.
/// - An explicit `Cookie` request header is *learned* the same way, as a
///   host-only cookie for the request's host, and merged over the jar for
///   that request (explicit wins per name; the rest of the jar still goes).
///   Learning is what makes search-then-fetch work; merging replaces the
///   old rule where an explicit header suppressed the whole jar.
/// - `cookies: false` opts out of both directions: no jar header is sent,
///   nothing is learned or stored. The explicit header still goes as-is.
/// - Matching is RFC 6265-shaped: a `Domain` cookie covers subdomains, a
///   host-only cookie covers exactly its host, `Secure` stays on https,
///   and the path must match on a segment boundary.
final class PluginCookieJar: @unchecked Sendable {
    /// Capacity bounds (audit A-09/B-16): a hostile server must not be
    /// able to grow the jar, its file, or every Cookie header without end.
    static let maxCookies = 256
    static let maxPerDomain = 64
    static let maxHeaderLength = 8192

    /// Common public suffixes a cookie domain may not be (A-06). This is
    /// deliberately a floor, not the full PSL: at least two labels are
    /// always required, which already refuses bare `com`.
    static let publicSuffixes: Set<String> = [
        "com", "net", "org", "edu", "gov", "mil", "int", "io", "co", "me", "tv",
        "cn", "com.cn", "net.cn", "org.cn", "gov.cn", "ac.cn",
        "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au",
        "co.jp", "or.jp", "ne.jp", "co.kr", "or.kr", "com.tw", "org.tw",
        "com.hk", "org.hk", "github.io", "gitlab.io", "workers.dev", "pages.dev",
        "appspot.com", "s3.amazonaws.com", "herokuapp.com", "netlify.app", "vercel.app",
    ]
    static func isPublicSuffix(_ domain: String) -> Bool {
        publicSuffixes.contains(domain.lowercased())
    }

    private let file: URL
    private let lock = NSLock()
    private var cookies: [HTTPCookie]

    init(directory: URL) {
        file = directory.appendingPathComponent("cookies.json")
        let saved = (try? Data(contentsOf: file)).flatMap { try? JSONSerialization.jsonObject(with: $0) as? [[String: Any]] } ?? []
        cookies = saved.compactMap { properties in
            var converted: [HTTPCookiePropertyKey: Any] = [:]
            for (key, value) in properties {
                if key == HTTPCookiePropertyKey.expires.rawValue, let seconds = value as? Double {
                    converted[.expires] = Date(timeIntervalSince1970: seconds)
                } else {
                    converted[HTTPCookiePropertyKey(key)] = value
                }
            }
            return HTTPCookie(properties: converted)
        }.filter { !Self.isExpired($0) }
        if cookies.count > Self.maxCookies { cookies = Array(cookies.suffix(Self.maxCookies)) }
    }

    /// Drops expired cookies and enforces the capacity bounds, evicting
    /// the soonest to expire first. Call with `lock` held.
    private func pruneLocked() {
        cookies.removeAll { Self.isExpired($0) }
        var perDomain: [String: Int] = [:]
        cookies = cookies.reversed().filter { cookie in
            let domain = cookie.domain.lowercased()
            perDomain[domain, default: 0] += 1
            return perDomain[domain]! <= Self.maxPerDomain
        }.reversed()
        if cookies.count > Self.maxCookies {
            cookies.sort { ($0.expiresDate ?? .distantFuture) < ($1.expiresDate ?? .distantFuture) }
            cookies = Array(cookies.suffix(Self.maxCookies))
        }
    }

    /// Inserts one cookie under the Secure-integrity rule: a non-Secure
    /// cookie never overwrites a Secure one of the same name/domain/path
    /// (A-07). Call with `lock` held. Returns whether it was stored.
    @discardableResult
    private func insertLocked(_ cookie: HTTPCookie) -> Bool {
        let same = cookies.filter {
            $0.name == cookie.name && $0.domain == cookie.domain && $0.path == cookie.path
        }
        if !cookie.isSecure, same.contains(where: \.isSecure) { return false }
        cookies.removeAll {
            $0.name == cookie.name && $0.domain == cookie.domain && $0.path == cookie.path
        }
        if !Self.isExpired(cookie) { cookies.append(cookie) }
        return true
    }

    private static func isExpired(_ cookie: HTTPCookie) -> Bool {
        (cookie.expiresDate.map { $0 < Date() }) ?? false
    }

    /// The `Cookie` header for a request to `url`.
    func header(for url: URL) -> String? {
        // Longest path first (RFC 6265 ordering), total length capped.
        let matching = lock.withLock {
            cookies.filter { Self.matches($0, url) && !Self.isExpired($0) }
                .sorted { $0.path.count > $1.path.count }
        }
        guard !matching.isEmpty else { return nil }
        var parts: [String] = []
        var length = 0
        for cookie in matching {
            let part = "\(cookie.name)=\(cookie.value)"
            if length + part.count + 2 > Self.maxHeaderLength { break }
            parts.append(part)
            length += part.count + 2
        }
        return parts.isEmpty ? nil : parts.joined(separator: "; ")
    }

    /// The header for a request that may carry an explicit `Cookie` field:
    /// the jar's matching cookies with the explicit pairs merged over them.
    func mergedHeader(for url: URL, explicit: String?) -> String? {
        // The explicit field goes as the plugin wrote it (already checked
        // for control characters by the caller); only jar cookies whose
        // names it does not already carry are appended.
        var seen = Set(Self.parse(explicit).map(\.0))
        let matching = lock.withLock { cookies.filter { Self.matches($0, url) && !Self.isExpired($0) } }
        var parts: [String] = []
        if let explicit {
            let base = explicit.trimmingCharacters(in: CharacterSet(charactersIn: " ;"))
            if !base.isEmpty { parts.append(base) }
        }
        var length = parts.first?.count ?? 0
        for cookie in matching.sorted(by: { $0.path.count > $1.path.count })
        where seen.insert(cookie.name).inserted {
            let part = "\(cookie.name)=\(cookie.value)"
            if length + part.count + 2 > Self.maxHeaderLength { break }
            parts.append(part)
            length += part.count + 2
        }
        guard !parts.isEmpty else { return nil }
        return parts.joined(separator: "; ")
    }

    /// Learns an explicit `Cookie` header as host-only cookies for `url`'s
    /// host, so a later request that does not repeat it still carries them.
    /// A cookie learned over https is marked Secure: replaying it over
    /// plain http would be a downgrade the plugin never asked for.
    func learn(explicit: String?, for url: URL) {
        guard let host = url.host, !host.isEmpty else { return }
        let secure = url.scheme?.lowercased() == "https"
        let learned = Self.parse(explicit).compactMap { name, value -> HTTPCookie? in
            // Prefix rules apply to learned cookies too (A-07): a
            // `__Secure-`/`__Host-` name over plain http is refused, not
            // silently stored without its meaning.
            if (name.hasPrefix("__Secure-") || name.hasPrefix("__Host-")), !secure { return nil }
            let field = "\(name)=\(value); Path=/\(secure ? "; Secure" : "")"
            return HTTPCookie.cookies(withResponseHeaderFields: ["Set-Cookie": field], for: url).first
        }
        guard !learned.isEmpty else { return }
        lock.withLock {
            for cookie in learned {
                // Keep an existing cookie's path/expiry/secure attributes;
                // learning only refreshes the value (A-13).
                if let existing = cookies.first(where: {
                    $0.name == cookie.name && $0.domain == cookie.domain
                }), existing.path != "/" || existing.expiresDate != nil {
                    var properties = existing.properties ?? [:]
                    properties[.value] = cookie.value
                    if secure { properties[.secure] = "TRUE" }
                    if let rebuilt = HTTPCookie(properties: properties) {
                        insertLocked(rebuilt)
                        continue
                    }
                }
                insertLocked(cookie)
            }
            pruneLocked()
        }
        save()
    }

    /// `name=value` pairs from a `Cookie` header. Anything that could break
    /// out of the header (controls, separators in names) is dropped.
    static func parse(_ header: String?) -> [(String, String)] {
        guard let header, header.count <= 8192 else { return [] }
        var pairs: [(String, String)] = []
        for part in header.split(separator: ";", omittingEmptySubsequences: true) {
            guard pairs.count < 32, let equal = part.firstIndex(of: "=") else { continue }
            let name = part[..<equal].trimmingCharacters(in: .whitespaces)
            var value = part[part.index(after: equal)...].trimmingCharacters(in: .whitespaces)
            if value.count >= 2, value.hasPrefix("\""), value.hasSuffix("\"") {
                value = String(value.dropFirst().dropLast())
            }
            guard isValidCookie(name: name, value: value) else { continue }
            pairs.append((name, value))
        }
        return pairs
    }

    static func isValidCookie(name: String, value: String) -> Bool {
        guard StreamHeaders.isValidField(name: name, value: value.isEmpty ? "x" : value),
              name.count <= 128, value.count <= 4096 else { return false }
        // Cookie-octets: printable ASCII minus the separators that would let
        // one pair forge another.
        return value.unicodeScalars.allSatisfy {
            (0x21...0x7E).contains($0.value) && !"\";,\\".unicodeScalars.contains($0)
        }
    }

    func store(from response: HTTPURLResponse, url: URL) {
        let fields = response.allHeaderFields.reduce(into: [String: String]()) { $0[String(describing: $1.key)] = String(describing: $1.value) }
        // A response may only set cookies for its own host or a parent of
        // it; anything else is cookie tossing and is dropped, whatever
        // Foundation's parser accepted.
        let received = HTTPCookie.cookies(withResponseHeaderFields: fields, for: url)
            .filter { Self.maySet($0, from: url) }
        guard !received.isEmpty else { return }
        lock.withLock {
            for cookie in received { insertLocked(cookie) }
            pruneLocked()
        }
        save()
    }

    /// Plain view for `coda.net.cookies.list(domain?)`.
    func list(domain: String?) -> [[String: Any]] {
        lock.withLock {
            cookies.filter { !Self.isExpired($0) }.filter { cookie in
                guard let domain = domain?.lowercased() else { return true }
                let own = cookie.domain.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "."))
                return own == domain || domain.hasSuffix("." + own) || own.hasSuffix("." + domain)
            }.map { cookie in
                var item: [String: Any] = ["name": cookie.name, "value": cookie.value, "domain": cookie.domain, "path": cookie.path]
                if let expires = cookie.expiresDate { item["expires"] = expires.timeIntervalSince1970 * 1000 }
                return item
            }
        }
    }

    @discardableResult
    func set(name: String, value: String, domain: String, path: String = "/",
             expires: Date? = nil, secure: Bool = false) -> Bool {
        guard Self.isValidCookie(name: name, value: value), Self.isValidDomain(domain),
              path.hasPrefix("/"), path.count <= 512,
              path.unicodeScalars.allSatisfy({ $0.value > 0x20 && $0.value != 0x7F }) else { return false }
        if (name.hasPrefix("__Secure-") || name.hasPrefix("__Host-")), !secure { return false }
        if name.hasPrefix("__Host-"), domain.hasPrefix(".") || path != "/" { return false }
        var properties: [HTTPCookiePropertyKey: Any] = [.name: name, .value: value, .domain: domain, .path: path]
        if let expires { properties[.expires] = expires }
        if secure { properties[.secure] = "TRUE" }
        guard let cookie = HTTPCookie(properties: properties) else { return false }
        let stored = lock.withLock { () -> Bool in
            let inserted = insertLocked(cookie)
            pruneLocked()
            return inserted
        }
        if stored { save() }
        return stored
    }

    func remove(name: String?, domain: String?) {
        func bare(_ value: String) -> String {
            var text = value.lowercased()
            if text.hasPrefix(".") { text = String(text.dropFirst()) }
            if text.hasSuffix(".") { text = String(text.dropLast()) }
            return text
        }
        lock.withLock {
            cookies.removeAll { cookie in
                (name == nil || cookie.name == name)
                    && (domain == nil || bare(cookie.domain) == bare(domain ?? ""))
            }
        }
        save()
    }

    func clear() {
        lock.withLock {
            cookies = []
            cookieSaveGeneration &+= 1
        }
        let target = file
        cookieWriteQueue.sync {
            try? FileManager.default.removeItem(at: target)
        }
    }

    private let cookieWriteQueue = DispatchQueue(label: "wow.caicai.coda.plugin.cookies.write", qos: .utility)
    private var cookieSaveGeneration: UInt64 = 0

    private static func matches(_ cookie: HTTPCookie, _ url: URL) -> Bool {
        guard let host = url.host?.lowercased() else { return false }
        let domain = cookie.domain.lowercased()
        let bare = domain.hasPrefix(".") ? String(domain.dropFirst()) : domain
        // A leading dot is how Foundation spells a Domain cookie; without
        // it the cookie is host-only and must not leak to subdomains.
        guard domain.hasPrefix(".") ? (host == bare || host.hasSuffix("." + bare)) : host == bare else { return false }
        if cookie.isSecure, url.scheme?.lowercased() != "https" { return false }
        let path = url.path.isEmpty ? "/" : url.path
        let cookiePath = cookie.path.isEmpty ? "/" : cookie.path
        return path == cookiePath || (path.hasPrefix(cookiePath)
            && (cookiePath.hasSuffix("/") || path.dropFirst(cookiePath.count).first == "/"))
    }

    /// Whether a response from `url` may set `cookie`: its domain must be
    /// the response host or a parent domain of it, and the `__Secure-` /
    /// `__Host-` name prefixes keep their RFC 6265bis meaning.
    static func maySet(_ cookie: HTTPCookie, from url: URL) -> Bool {
        guard let host = url.host?.lowercased(), isValidCookie(name: cookie.name, value: cookie.value) else { return false }
        let domain = cookie.domain.lowercased()
        let bare = domain.hasPrefix(".") ? String(domain.dropFirst()) : domain
        guard isValidDomain(bare), host == bare || host.hasSuffix("." + bare) else { return false }
        // An IP host may only set host-only cookies for itself: `Domain=0.1`
        // from 127.0.0.1 must not match 10.0.0.1 (A-06).
        if NetworkAddressGuard.isPrivateHost(host) || host.allSatisfy({ $0.isNumber || $0 == "." }) {
            guard bare == host else { return false }
        }
        // Secure and prefixed cookies may only be set over https (A-07).
        let https = url.scheme?.lowercased() == "https"
        if cookie.isSecure, !https { return false }
        if cookie.name.hasPrefix("__Secure-"), !cookie.isSecure || !https { return false }
        if cookie.name.hasPrefix("__Host-"),
           !cookie.isSecure || !https || cookie.path != "/" || domain.hasPrefix(".") || bare != host { return false }
        return true
    }

    static func isValidDomain(_ domain: String) -> Bool {
        let bare = domain.hasPrefix(".") ? String(domain.dropFirst()) : domain
        guard !bare.isEmpty, bare.count <= 253, !bare.hasPrefix("."), !bare.hasSuffix("."),
              !bare.contains(".."), !isPublicSuffix(bare) else { return false }
        // At least two labels (`Domain=com` is refused), unless the domain
        // is a full IP address used host-only.
        let labels = bare.split(separator: ".")
        let isIPv4 = labels.count == 4 && labels.allSatisfy { Int($0) != nil && (0...255).contains(Int($0)!) }
        guard labels.count >= 2 else { return false }
        if !isIPv4, labels.allSatisfy({ $0.allSatisfy(\.isNumber) }) { return false }
        return bare.unicodeScalars.allSatisfy {
            CharacterSet.alphanumerics.contains($0) || $0 == "-" || $0 == "."
        }
    }

    private func save() {
        let gen: UInt64 = lock.withLock {
            cookieSaveGeneration &+= 1
            return cookieSaveGeneration
        }
        let target = file
        cookieWriteQueue.async { [weak self] in
            guard let self else { return }
            let snapshot: [[String: Any]]? = self.lock.withLock {
                guard self.cookieSaveGeneration == gen else { return nil }
                return self.cookies.map { cookie -> [String: Any] in
                    var item: [String: Any] = [:]
                    for (key, value) in cookie.properties ?? [:] {
                        if let date = value as? Date { item[key.rawValue] = date.timeIntervalSince1970 }
                        else if JSONSerialization.isValidJSONObject([value]) { item[key.rawValue] = value }
                    }
                    return item
                }
            }
            if let snapshot, let data = try? JSONSerialization.data(withJSONObject: snapshot) {
                try? data.write(to: target, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
            }
        }
    }
}
