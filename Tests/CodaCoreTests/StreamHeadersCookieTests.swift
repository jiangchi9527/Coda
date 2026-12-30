import Foundation
import Testing
@testable import CodaCore

/// Phase 1 of the Crayon fusion work: stream request headers and the
/// per-plugin cookie jar semantics. Written on Linux, where Swift/iOS
/// cannot be compiled — these have NOT been run yet; first run is part of
/// the next macOS build.
@Suite("Stream headers and plugin cookies")
struct StreamHeadersCookieTests {

    // MARK: StreamHeaders.sanitized

    @Test func bilibiliHeadersSurviveSanitising() {
        // The exact shape the official MusicFree Bilibili plugin returns:
        // Referer is required (403 without it), the hop-by-hop fields the
        // plugin echoes from its own request must be stripped.
        let cleaned = StreamHeaders.sanitized([
            "user-agent": "Mozilla/5.0",
            "accept": "*/*",
            "host": "upos-sz-mirrorcosov.bilivideo.com",
            "accept-encoding": "gzip",
            "connection": "keep-alive",
            "referer": "https://www.bilibili.com/video/BV1xx411c7mD",
        ])
        #expect(cleaned == [
            "User-Agent": "Mozilla/5.0",
            "Accept": "*/*",
            "Referer": "https://www.bilibili.com/video/BV1xx411c7mD",
        ])
    }

    @Test func credentialAndFramingHeadersAreDropped() {
        let cleaned = StreamHeaders.sanitized([
            "Authorization": "Bearer secret",
            "Cookie": "session=secret",
            "Host": "evil.example",
            "Content-Length": "0",
            "Transfer-Encoding": "chunked",
            "Range": "bytes=0-1",
            "Proxy-Authorization": "Basic secret",
            "X-Forwarded-For": "1.2.3.4",
            "X-Custom-Token": "kept",
        ])
        #expect(cleaned == ["X-Custom-Token": "kept"])
    }

    @Test func injectionAttemptsAreDropped() {
        let cleaned = StreamHeaders.sanitized([
            "Referer": "https://example.com/\r\nAuthorization: Bearer x",
            "User-Agent": "agent\nX-Injected: 1",
            "X-Ok": "fine",
            "Bad Name": "value",
            "X-Empty": "   ",
        ])
        #expect(cleaned == ["X-Ok": "fine"])
    }

    @Test func refererMustBeAnHttpAddress() {
        #expect(StreamHeaders.sanitized(["Referer": "javascript:alert(1)"]).isEmpty)
        #expect(StreamHeaders.sanitized(["Referer": "not a url"]).isEmpty)
        #expect(StreamHeaders.sanitized(["Referer": "https://user:pass@example.com/"]).isEmpty)
        #expect(StreamHeaders.sanitized(["Origin": "https://example.com"]) == ["Origin": "https://example.com"])
    }

    @Test func duplicateSpellingsResolveDeterministically() {
        let cleaned = StreamHeaders.sanitized(["referer": "https://a.example/", "Referer": "https://b.example/"])
        #expect(cleaned.count == 1)
        #expect(cleaned["Referer"] != nil)
    }

    @Test func pluginAnswerHeadersAndUserAgentShorthand() {
        let value: JSONValue = .object([
            "url": .string("https://cdn.example/song.m4s"),
            "headers": .object(["referer": .string("https://www.bilibili.com/"), "host": .string("cdn.example")]),
            "userAgent": .string("Agent/1.0"),
        ])
        #expect(ScriptAudioSource.headers(value) == [
            "Referer": "https://www.bilibili.com/",
            "User-Agent": "Agent/1.0",
        ])
        // An explicit User-Agent header beats the shorthand.
        let both: JSONValue = .object([
            "headers": .object(["User-Agent": .string("Header/2.0")]),
            "userAgent": .string("Agent/1.0"),
        ])
        #expect(ScriptAudioSource.headers(both) == ["User-Agent": "Header/2.0"])
    }

    // MARK: PluginCookieJar

    private func jar() throws -> PluginCookieJar {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("coda-cookie-test-\(UUID())", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        return PluginCookieJar(directory: root)
    }

    @Test func explicitCookieIsLearnedAndReplayed() throws {
        // The Bilibili flow: search carries buvid explicitly, the stream
        // lookup does not and must still send it (412 without).
        let jar = try jar()
        let search = URL(string: "https://api.bilibili.com/x/web-interface/search/type")!
        let view = URL(string: "https://api.bilibili.com/x/web-interface/view")!
        jar.learn(explicit: "buvid3=abc; buvid4=def", for: search)
        #expect(jar.header(for: view) == "buvid3=abc; buvid4=def")
        // Learned over https, so it stays off plain http…
        #expect(jar.header(for: URL(string: "http://api.bilibili.com/x")!) == nil)
        // …and host-only, so it does not leak to a sibling subdomain.
        #expect(jar.header(for: URL(string: "https://www.bilibili.com/")!) == nil)
    }

    @Test func explicitCookieMergesOverJar() throws {
        let jar = try jar()
        let url = URL(string: "https://api.example.com/search")!
        jar.learn(explicit: "a=1; b=2", for: url)
        #expect(jar.mergedHeader(for: url, explicit: "b=override; c=3") == "b=override; c=3; a=1")
        #expect(jar.mergedHeader(for: url, explicit: nil) == "a=1; b=2")
    }

    @Test func jarsDoNotShareCookies() throws {
        let first = try jar()
        let second = try jar()
        let url = URL(string: "https://api.example.com/")!
        first.learn(explicit: "session=only-first", for: url)
        #expect(first.header(for: url) == "session=only-first")
        #expect(second.header(for: url) == nil)
    }

    @Test func setCookieDomainRules() throws {
        let jar = try jar()
        let api = URL(string: "https://api.example.com/login")!
        func respond(_ field: String) -> HTTPURLResponse {
            HTTPURLResponse(url: api, statusCode: 200, httpVersion: nil,
                            headerFields: ["Set-Cookie": field])!
        }
        jar.store(from: respond("parent=1; Domain=example.com; Path=/"), url: api)
        jar.store(from: respond("tossed=1; Domain=other.example; Path=/"), url: api)
        jar.store(from: respond("child=1; Domain=sub.api.example.com; Path=/"), url: api)
        #expect(jar.header(for: URL(string: "https://www.example.com/")!) == "parent=1")
        #expect(jar.header(for: api)?.contains("tossed") == false)
        #expect(jar.header(for: api)?.contains("child") == false)
    }

    @Test func cookieParsingDropsForgedPairs() {
        #expect(PluginCookieJar.parse("a=1; b=two=2; bad name=x; c=").map { "\($0.0)=\($0.1)" }
            == ["a=1", "b=two=2", "c="])
        #expect(PluginCookieJar.parse("a=1\r\nSet-Cookie: evil=1").isEmpty
            || PluginCookieJar.parse("a=1\r\nSet-Cookie: evil=1").allSatisfy { $0.0 == "a" })
        #expect(!PluginCookieJar.isValidCookie(name: "a", value: "x;y"))
        #expect(!PluginCookieJar.isValidCookie(name: "a b", value: "x"))
    }

    @Test func pathMatchingRespectsSegments() throws {
        let jar = try jar()
        jar.set(name: "scoped", value: "1", domain: "api.example.com", path: "/music")
        #expect(jar.header(for: URL(string: "https://api.example.com/music/song")!) == "scoped=1")
        #expect(jar.header(for: URL(string: "https://api.example.com/musicbox")!) == nil)
    }
}
