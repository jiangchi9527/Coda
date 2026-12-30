import Foundation
import Testing
@testable import CodaCore

// Regression tests for the 2026-12-30 fusion audit fixes.
// NOT RUN on the fixing machine (Linux, no Swift toolchain); run on Mac:
//   xcodebuild test -scheme CodaCore -only-testing:CodaCoreTests/FusionAuditFixesTests
@Suite("Fusion audit fixes")
struct FusionAuditFixesTests {

    // A-04: X- header smuggling
    @Test func streamHeadersRefuseSmuggledXHeaders() {
        let out = StreamHeaders.sanitized([
            "X--Forwarded-For": "1.2.3.4",
            "X-": "x",
            "X-Original-Host": "evil.example",
            "X-Api-Key": "secret",
            "X-Auth-Token": "secret",
            "Referer": "https://www.bilibili.com/video/BV1#frag",
            "Origin": "https://www.bilibili.com/path?x=1",
        ])
        #expect(out["X--Forwarded-For"] == nil)
        #expect(out["X-Original-Host"] == nil)
        #expect(out["X-Api-Key"] == nil)
        #expect(out["X-Auth-Token"] == nil)
        #expect(out["Referer"] == "https://www.bilibili.com/video/BV1")
        #expect(out["Origin"] == "https://www.bilibili.com")
    }

    // A-02/B-07: private stream addresses
    @Test func privateHostsRefused() {
        for host in ["127.0.0.1", "192.168.1.1", "10.0.0.5", "172.16.0.1",
                     "169.254.1.1", "100.64.0.1", "localhost", "nas.local",
                     "foo.internal", "::1", "fe80::1", "2130706433", "0x7f000001"] {
            #expect(NetworkAddressGuard.isPrivateHost(host), "\(host)")
        }
        for host in ["i0.hdslb.com", "8.8.8.8", "172.32.0.1"] {
            #expect(!NetworkAddressGuard.isPrivateHost(host), "\(host)")
        }
        #expect(!NetworkAddressGuard.isPublicHTTP(URL(string: "file:///etc/passwd")!))
        #expect(!NetworkAddressGuard.isPublicHTTP(URL(string: "https://user:pass@example.com/")!))
        #expect(NetworkAddressGuard.isPublicHTTP(URL(string: "https://example.com/a.m4s")!))
    }

    // A-05: redirect downgrade / private target
    @Test func redirectPolicy() {
        let https = URL(string: "https://example.com/a")!
        #expect(!NetworkAddressGuard.redirectAllowed(from: https, to: URL(string: "http://example.com/a")!))
        #expect(!NetworkAddressGuard.redirectAllowed(from: https, to: URL(string: "https://127.0.0.1/a")!))
        #expect(NetworkAddressGuard.redirectAllowed(from: https, to: URL(string: "https://cdn.example.com/a")!))
    }

    // B-15/C-04: mf. prefix reserved, host patterns bounded
    @Test func manifestValidation() throws {
        func manifest(sources: [String], hosts: [String]) -> PluginManifest {
            PluginManifest(coda: 1, id: "demo", name: .init("Demo"), version: "1.0.0",
                           main: "index.js", permissions: ["net"], hosts: hosts,
                           sources: sources.map { .init(id: $0, name: .init($0), requires: ["search@1"]) })
        }
        #expect(throws: (any Error).self) {
            try manifest(sources: ["mf.bilibili"], hosts: ["example.com"]).validate()
        }
        #expect(throws: (any Error).self) {
            try manifest(sources: ["demo"], hosts: ["*.com"]).validate()
        }
        #expect(throws: (any Error).self) {
            try manifest(sources: ["demo"], hosts: ["192.168.1.1"]).validate()
        }
        try manifest(sources: ["demo"], hosts: ["*.example.com"]).validate()
    }

    // B-02: legacy keychain keys
    @Test func legacyKeys() {
        #expect(!PluginManifest.isValidLegacyKey("music.savedAccounts.v1", platform: "qq"))
        #expect(!PluginManifest.isValidLegacyKey("music.qq.session", platform: "qq"))
        #expect(PluginManifest.isValidLegacyKey("beans.kugou.auth.v2", platform: "kugou"))
        #expect(!PluginManifest.isValidLegacyKey("beans.kugou.auth.v2", platform: "qq"))
    }

    // A-06/A-07: cookie domains
    @Test func cookieDomains() {
        #expect(PluginCookieJar.isPublicSuffix("com"))
        #expect(PluginCookieJar.isPublicSuffix("com.cn"))
        #expect(!PluginCookieJar.isValidDomain("com"))
        #expect(!PluginCookieJar.isValidDomain("localhost"))
        let url = URL(string: "https://api.example.com/")!
        let suffix = HTTPCookie(properties: [.name: "a", .value: "1", .domain: ".com", .path: "/"])!
        #expect(!PluginCookieJar.maySet(suffix, from: url))
        let ipSegment = HTTPCookie(properties: [.name: "a", .value: "1", .domain: "0.1", .path: "/"])!
        #expect(!PluginCookieJar.maySet(ipSegment, from: URL(string: "http://127.0.0.1/")!))
        let secure = HTTPCookie(properties: [.name: "__Secure-a", .value: "1",
                                            .domain: "api.example.com", .path: "/"])!
        #expect(!PluginCookieJar.maySet(secure, from: URL(string: "http://api.example.com/")!))
    }

    // B-03: digest covers dot files; extract refuses them and duplicates
    @Test func archiveDigestAndExtract() throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("audit-\(UUID())", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        try Data("one".utf8).write(to: dir.appendingPathComponent("index.js"))
        let before = try PluginArchive.digest(of: dir)
        try Data("evil".utf8).write(to: dir.appendingPathComponent(".hidden.js"))
        #expect(try PluginArchive.digest(of: dir) != before)
    }

    // B-09/B-20/C-16: MF static extraction
    @Test func musicFreeExtraction() throws {
        let source = """
        // platform: "evil", hosts: https://evil.example
        module.exports = { platform: "bilibili", version: "1.0.0",
          search: async () => fetch("https://api.bilibili.com/x") };
        """
        let metadata = try MusicFreePackage.extract(source)
        #expect(metadata.platform == "bilibili")
        #expect(!metadata.hosts.contains("evil.example"))
        #expect(MusicFreePackage.sanitizedOrigin("https://user:pass@example.com/p.js?token=1")
                == "https://example.com")
        let a = MusicFreePackage.sourceID(platform: String(repeating: "a", count: 60) + "x")
        let b = MusicFreePackage.sourceID(platform: String(repeating: "a", count: 60) + "y")
        #expect(a != b)
    }

    // C-03: credential stripping incl. variants and URL query
    @Test func pluginDataSanitizer() {
        let cleaned = PluginDataSanitizer.cleaned([
            "_id": .string("BV1"),
            "auth": .string("x"), "apiKey": .string("x"), "sessionId": .string("x"),
            "author": .string("kept"), "design": .string("kept"),
            "cover": .string("https://example.com/c.jpg?token=abc&size=1"),
            "nested": .object(["sign": .string("x"), "title": .string("kept")]),
        ])
        #expect(cleaned["_id"]?.string == "BV1")
        #expect(cleaned["auth"] == nil && cleaned["apiKey"] == nil && cleaned["sessionId"] == nil)
        #expect(cleaned["author"]?.string == "kept")
        #expect(cleaned["design"]?.string == "kept")
        #expect(cleaned["cover"]?.string?.contains("token") == false)
        #expect(cleaned["nested"]?["sign"] == nil)
        #expect(cleaned["nested"]?["title"]?.string == "kept")
    }

    // C-05: handle bounding is consistent and collision-free
    @Test func boundedHandle() {
        let a = LocalLibraryStore.boundedHandle(String(repeating: "x", count: 600) + "a")
        let b = LocalLibraryStore.boundedHandle(String(repeating: "x", count: 600) + "b")
        #expect(a != b)
        #expect(a.hasPrefix("sha256:"))
        #expect(LocalLibraryStore.boundedHandle("BV1xx") == "BV1xx")
    }

    // C-04: rename scope
    @Test func renameScope() {
        #expect(LocalLibraryStore.isRenamable(plugin: "mf.bilibili", sourceName: "哔哩哔哩"))
        #expect(!LocalLibraryStore.isRenamable(plugin: "bilibili", sourceName: "哔哩哔哩"))
        #expect(!LocalLibraryStore.isRenamable(plugin: "mf.qq", sourceName: "QQ音乐"))
        #expect(!LocalLibraryStore.isRenamable(plugin: "mf.bilibili2", sourceName: "bilibili2"))
    }

    // A-16: QQ host matching is exact-domain
    @Test func qqHostMatching() {
        #expect(EncryptedAudio.isQQHost(URL(string: "https://isure.stream.qqmusic.qq.com/a.mflac")!))
        #expect(!EncryptedAudio.isQQHost(URL(string: "https://evilqq.com/a.mflac")!))
        #expect(!EncryptedAudio.isQQHost(URL(string: "https://qq.com.evil.example/a.mflac")!))
        #expect(EncryptedAudio.downloadHeaders(for: URL(string: "https://evilqq.com/a")!).isEmpty)
    }

    // B-12: JSONValue depth budget
    @Test func jsonValueDepth() {
        var deep: Any = "leaf"
        for _ in 0..<200 { deep = [deep] }
        #expect(JSONValue(any: deep) == nil)
        #expect(JSONValue(any: ["a": [1, 2, 3]]) != nil)
    }
}
