import CryptoKit
import Foundation

/// Turns one downloaded MusicFree single-file plugin into an ordinary Coda
/// plugin package (fusion phase 2): a synthesised `plugin.json` plus an
/// entry script that is `MusicFreeShim` followed by the MusicFree source
/// verbatim inside a CommonJS-shaped factory.
///
/// The source is untrusted and is **never executed here**: metadata and the
/// network allowlist come from static text extraction only, so the existing
/// install confirmation can show exactly which hosts the plugin may reach
/// and bind approval to the package digest before any of it runs. Hosts the
/// script builds dynamically are not in the allowlist and will be refused at
/// runtime (`permission-denied`) rather than silently granted — there is no
/// `hosts: ["*"]` fallback.
enum MusicFreePackage {
    /// MusicFree plugins are single files; anything near this is not one.
    static let sizeLimit = 4 * 1024 * 1024
    private static let hostLimit = 64

    enum Failure: LocalizedError, Equatable {
        case tooLarge
        case notText
        case noPlatform
        case noCapabilities
        case tooManyHosts(Int)

        var errorDescription: String? {
            switch self {
            case .tooLarge: String(localized: "MusicFree 插件文件超过 4 MB")
            case .notText: String(localized: "下载到的不是 MusicFree 插件脚本")
            case .noPlatform: String(localized: "没有在脚本里找到 MusicFree 的 platform 声明，无法确认这是 MusicFree 插件")
            case .noCapabilities: String(localized: "这个 MusicFree 插件没有搜索、播放或歌词功能")
            case .tooManyHosts(let count): String(localized: "这个插件声明要访问 \(count) 个域名，过多，已拒绝安装")
            }
        }
    }

    /// What static extraction could prove about a MusicFree script.
    struct Metadata: Equatable, Sendable {
        var platform: String
        var version: String?
        var author: String?
        var description: String?
        /// Exact hosts found in string literals, sorted. This becomes the
        /// manifest allowlist verbatim.
        var hosts: [String]
        /// Hosts only ever mentioned over plain http (shown as a warning).
        var plainHTTPHosts: [String]
        var userVariableKeys: [String]
        /// Subset of `search`, `getMediaSource`, `getLyric`.
        var methods: Set<String>
    }

    struct Package: Sendable {
        var manifest: PluginManifest
        var mainScript: String
        var metadata: Metadata
    }

    /// `mf.bilibili`; lossy slugs (non-ASCII platform names) gain a stable
    /// hash suffix so two different MusicFree platforms cannot collide, and
    /// no MusicFree source can ever take a Coda-native source id.
    static func sourceID(platform: String) -> String {
        "mf." + slug(platform)
    }

    static func pluginID(platform: String) -> String {
        "mf-" + slug(platform).replacingOccurrences(of: ".", with: "-")
    }

    private static func slug(_ platform: String) -> String {
        let lowered = platform.lowercased()
        var kept = ""
        var lossy = false
        for scalar in lowered.unicodeScalars {
            if ("a"..."z").contains(scalar) || ("0"..."9").contains(scalar)
                || scalar == "." || scalar == "_" || scalar == "-" {
                kept.unicodeScalars.append(scalar)
            } else {
                lossy = true
                if !kept.isEmpty, !kept.hasSuffix("-") { kept.append("-") }
            }
        }
        kept = kept.trimmingCharacters(in: CharacterSet(charactersIn: "-._"))
        while kept.contains("--") { kept = kept.replacingOccurrences(of: "--", with: "-") }
        if kept.isEmpty {
            return "x" + hashPrefix(platform, length: 8)
        }
        if lossy || kept.count > 48 {
            // Truncate the body first so the disambiguating hash suffix
            // can never be cut off (audit C-16).
            let suffix = "-" + hashPrefix(platform, length: 8)
            return String(kept.prefix(48 - suffix.count))
                .trimmingCharacters(in: CharacterSet(charactersIn: "-._")) + suffix
        }
        return String(kept.prefix(48)).trimmingCharacters(in: CharacterSet(charactersIn: "-._"))
    }

    private static func hashPrefix(_ text: String, length: Int) -> String {
        String(Data(SHA256.hash(data: Data(text.utf8))).hexString.prefix(length))
    }

    /// Builds the package for `source` downloaded from `origin`. Throws
    /// before anything is written when the script does not statically prove
    /// it is a MusicFree plugin with a usable capability.
    static func make(source: String, origin: String) throws -> Package {
        let metadata = try extract(source)
        var requires: [String] = []
        if metadata.methods.contains("search") { requires.append("search@1") }
        if metadata.methods.contains("getMediaSource") { requires.append("playback.audio@1") }
        if metadata.methods.contains("getLyric") { requires.append("lyrics@1") }
        guard !requires.isEmpty else { throw Failure.noCapabilities }

        let version = metadata.version.flatMap { SemanticVersion($0) != nil ? $0 : nil } ?? "0.0.1"
        // Warnings first, plugin's own description last and capped, so a
        // long self-description cannot bury them (audit B-09).
        var description = String(localized: "MusicFree 插件，经垫片在 Coda 内运行，只能访问下方列出的域名；与 Coda 原生来源相互独立。")
        if !metadata.plainHTTPHosts.isEmpty {
            description += "\n" + String(localized: "注意：它会通过未加密的 http 访问 \(metadata.plainHTTPHosts.joined(separator: "、"))，搜索词等内容可能被中间人看到。")
        }
        if !metadata.userVariableKeys.isEmpty {
            description += "\n" + String(localized: "它声明了用户变量（\(metadata.userVariableKeys.joined(separator: "、"))）；当前版本不提供填写入口，变量为空，也不会收集任何账号密码。")
        }
        if let own = metadata.description, !own.isEmpty {
            description += "\n" + String(own.prefix(500))
        }
        let shortName = metadata.platform.count <= 10
            ? metadata.platform : String(metadata.platform.prefix(10))
        let manifest = PluginManifest(
            coda: PluginManifest.formatVersion,
            id: pluginID(platform: metadata.platform),
            name: .init("\(metadata.platform) · MusicFree"),
            version: version,
            author: metadata.author,
            description: .init(description),
            main: "main.js",
            host: nil,
            locales: nil,
            assets: nil,
            permissions: metadata.userVariableKeys.isEmpty ? ["net"] : ["net", "storage"],
            hosts: metadata.hosts,
            plainHTTPHosts: metadata.plainHTTPHosts,
            secrets: nil,
            sources: [.init(
                id: sourceID(platform: metadata.platform),
                name: .init("\(metadata.platform) · MusicFree"),
                shortName: .init(shortName),
                mark: nil,
                requires: requires,
                enableNotice: .init(String(localized: "MusicFree 来源：没有登录与平台收藏回写，可在搜索页按范围与 Coda 来源分开使用。")))],
            legacy: nil,
            updateURL: nil,
            repository: nil,
            bugs: nil)
        try manifest.validate()

        let config: [String: Any] = [
            "sourceId": sourceID(platform: metadata.platform),
            "platform": metadata.platform,
            "userVariables": metadata.userVariableKeys,
            "origin": Self.sanitizedOrigin(origin),
        ]
        let configJSON = String(
            decoding: try JSONSerialization.data(withJSONObject: config, options: [.sortedKeys]),
            as: UTF8.self)
        // The MusicFree source rides verbatim as a function body: top-level
        // `return` stays legal, its `module`/`exports` are its own, and the
        // trailing newline keeps a final line comment from eating the brace.
        let mainScript = MusicFreeShim.script
            + "\n;__mfDefine(\(configJSON), function (require, __musicfree_require, module, exports, console, env, URL, process) {\n"
            + source
            + "\n});\n"
        return Package(manifest: manifest, mainScript: mainScript, metadata: metadata)
    }

    /// Static extraction only. The metadata fields are read from the export
    /// object (`module.exports = { … }`), because `platform:` also appears
    /// in request parameters earlier in real plugins.
    static func extract(_ source: String) throws -> Metadata {
        guard source.utf8.count <= sizeLimit else { throw Failure.tooLarge }
        guard !source.contains("\0") else { throw Failure.notText }
        // Extraction reads code, not comments: a commented-out fake
        // `module.exports` or a domain mentioned in a comment must not
        // shape the confirmation sheet or the allowlist (audit B-09).
        let code = strippingComments(source)
        let exports = exportsRegion(code)
        guard let platform = field("platform", in: exports, whole: code),
              !platform.isEmpty, platform.count <= 64 else {
            throw Failure.noPlatform
        }
        let hosts = extractHosts(code)
        guard hosts.all.count <= hostLimit else { throw Failure.tooManyHosts(hosts.all.count) }
        return Metadata(
            platform: platform,
            version: field("version", in: exports, whole: code).map { String($0.prefix(32)) },
            author: field("author", in: exports, whole: code).map { String($0.prefix(64)) },
            description: field("description", in: exports, whole: code).map { String($0.prefix(500)) },
            hosts: hosts.all,
            plainHTTPHosts: hosts.plainHTTP,
            userVariableKeys: Array(userVariableKeys(in: exports).prefix(16)),
            methods: methods(in: code))
    }

    /// An origin safe to persist and sync: no userinfo, query or fragment,
    /// where a pasted token would otherwise live forever (audit B-20).
    static func sanitizedOrigin(_ origin: String) -> String {
        guard var parts = URLComponents(string: origin), parts.scheme != nil,
              parts.host != nil else {
            return ""
        }
        parts.user = nil
        parts.password = nil
        parts.path = ""
        parts.query = nil
        parts.fragment = nil
        return parts.url?.absoluteString ?? ""
    }

    /// Removes `//` and `/* */` comments while respecting string and
    /// template literals. A `/` after an identifier, number, `)` or `]`
    /// is division (or a regex), not a comment start.
    static func strippingComments(_ source: String) -> String {
        var result = ""
        result.reserveCapacity(source.count)
        let chars = Array(source)
        var index = 0
        var lastSignificant: Character?
        while index < chars.count {
            let char = chars[index]
            if char == "\"" || char == "'" || char == "`" {
                // Copy the literal verbatim.
                result.append(char)
                index += 1
                while index < chars.count {
                    let inner = chars[index]
                    result.append(inner)
                    index += 1
                    if inner == "\\", index < chars.count {
                        result.append(chars[index])
                        index += 1
                    } else if inner == char {
                        break
                    } else if char != "`", inner == "\n" {
                        break
                    }
                }
                lastSignificant = char
                continue
            }
            if char == "/", index + 1 < chars.count,
               chars[index + 1] == "/" || chars[index + 1] == "*",
               !(lastSignificant.map { $0.isLetter || $0.isNumber || $0 == ")" || $0 == "]" || $0 == "_" || $0 == "$" } ?? false) {
                if chars[index + 1] == "/" {
                    while index < chars.count, chars[index] != "\n" { index += 1 }
                } else {
                    index += 2
                    while index + 1 < chars.count, !(chars[index] == "*" && chars[index + 1] == "/") {
                        if chars[index] == "\n" { result.append("\n") }
                        index += 1
                    }
                    index = min(index + 2, chars.count)
                }
                result.append(" ")
                continue
            }
            result.append(char)
            if !char.isWhitespace { lastSignificant = char }
            index += 1
        }
        return result
    }

    /// From the export assignment on; metadata lives at its head, so the
    /// window is generous but bounded (hints/userVariables included).
    private static func exportsRegion(_ source: String) -> String {
        let markers = ["module.exports", "exports.default"]
        var start: String.Index?
        for marker in markers {
            if let range = source.range(of: marker), start == nil || range.lowerBound < start! {
                start = range.lowerBound
            }
        }
        guard let start else { return source }
        return String(source[start...].prefix(12000))
    }

    /// `name: "literal"`, `name: 'literal'`, or `name: IDENTIFIER` resolved
    /// through a `const IDENTIFIER = "literal"` declaration.
    private static func field(_ name: String, in region: String, whole: String) -> String? {
        let pattern = #"\b"# + name + #"\s*:\s*(?:"([^"\n]*)"|'([^'\n]*)'|([A-Za-z_$][A-Za-z0-9_$]*))"#
        guard let match = firstMatch(pattern, in: region) else { return nil }
        if let literal = match[1] ?? match[2] { return literal }
        guard let identifier = match[3] else { return nil }
        let declaration = #"\b(?:const|let|var)\s+"# + identifier + #"\s*=\s*(?:"([^"\n]*)"|'([^'\n]*)')"#
        guard let declared = firstMatch(declaration, in: whole) else { return nil }
        return declared[1] ?? declared[2]
    }

    private static func userVariableKeys(in region: String) -> [String] {
        guard let range = region.range(of: "userVariables") else { return [] }
        let window = String(region[range.lowerBound...].prefix(3000))
        // Stop at the end of the array so later `key:` fields stay out.
        let body = window.range(of: "\n  ]").map { String(window[..<$0.lowerBound]) } ?? window
        return allMatches(#"\bkey\s*:\s*(?:"([^"\n]+)"|'([^'\n]+)')"#, in: body)
            .compactMap { $0[1] ?? $0[2] }
    }

    private static func methods(in source: String) -> Set<String> {
        var found: Set<String> = []
        for name in ["search", "getMediaSource", "getLyric"] {
            let patterns = [
                #"(?m)^\s*(?:async\s+)?"# + name + #"\s*\("#,
                #"\b"# + name + #"\s*:\s*(?:async\s+)?(?:function|\()"#,
                #"(?m)^\s*"# + name + #"\s*[,}]"#,
                #"\bfunction\s+"# + name + #"\s*\("#,
            ]
            if patterns.contains(where: { firstMatch($0, in: source) != nil }) {
                found.insert(name)
            }
        }
        return found
    }

    /// Every host named in an http(s) or protocol-relative literal. A host
    /// mentioned over https anywhere is not flagged plain-http.
    private static func extractHosts(_ source: String) -> (all: [String], plainHTTP: [String]) {
        var secure: Set<String> = []
        var plain: Set<String> = []
        for match in allMatches(#"(https?)://([A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)+)"#, in: source) {
            guard let scheme = match[1], let host = match[2]?.lowercased() else { continue }
            if scheme == "https" { secure.insert(host) } else { plain.insert(host) }
        }
        for match in allMatches(#"["'`]//([A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)+)"#, in: source) {
            if let host = match[1]?.lowercased() { secure.insert(host) }
        }
        let all = secure.union(plain)
        return (all.sorted(), plain.subtracting(secure).sorted())
    }

    private static func firstMatch(_ pattern: String, in text: String) -> [String?]? {
        allMatches(pattern, in: text, limit: 1).first
    }

    private static func allMatches(_ pattern: String, in text: String, limit: Int = .max) -> [[String?]] {
        guard let regex = try? NSRegularExpression(pattern: pattern) else { return [] }
        let range = NSRange(text.startIndex..., in: text)
        var results: [[String?]] = []
        regex.enumerateMatches(in: text, range: range) { match, _, stop in
            guard let match else { return }
            results.append((0..<match.numberOfRanges).map { index in
                Range(match.range(at: index), in: text).map { String(text[$0]) }
            })
            if results.count >= limit { stop.pointee = true }
        }
        return results
    }
}
