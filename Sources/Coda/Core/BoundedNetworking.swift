import Foundation

/// Streaming, size-capped networking for plugin-chosen addresses and
/// responses (audit A-01/A-02/A-03/A-05/A-10, B-05). Nothing here reads a
/// whole response into memory before checking its size, follows a redirect
/// to a private address or an https→http downgrade, or touches the system
/// cookie store.
enum BoundedNetworking {
    enum Failure: LocalizedError {
        case tooLarge(Int)
        case refusedRedirect
        var errorDescription: String? {
            switch self {
            case .tooLarge(let limit): String(localized: "响应超过大小上限（\(limit / 1024 / 1024) MB），已取消")
            case .refusedRedirect: String(localized: "重定向到不允许的地址，已拒绝")
            }
        }
    }

    /// An ephemeral session that never reads or writes system cookies.
    static func session(timeout: TimeInterval = 30, resourceTimeout: TimeInterval? = nil) -> URLSession {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.httpCookieStorage = nil
        configuration.httpShouldSetCookies = false
        configuration.httpCookieAcceptPolicy = .never
        configuration.urlCache = nil
        configuration.timeoutIntervalForRequest = timeout
        if let resourceTimeout { configuration.timeoutIntervalForResource = resourceTimeout }
        return URLSession(configuration: configuration)
    }

    /// Decides a redirect. Return the request to follow, or nil to stop
    /// (the redirect response itself is then delivered).
    typealias RedirectHandler = @Sendable (HTTPURLResponse, URLRequest) -> URLRequest?

    /// The default policy for plugin-chosen stream/download addresses:
    /// public http(s) only, no downgrade, and credential-shaped or
    /// stream headers do not ride to a different host.
    static let publicRedirect: RedirectHandler = { response, request in
        guard let target = request.url,
              NetworkAddressGuard.redirectAllowed(from: response.url, to: target) else { return nil }
        var next = request
        if response.url?.host?.lowercased() != target.host?.lowercased() {
            for field in Array(next.allHTTPHeaderFields?.keys ?? [:].keys)
            where StreamHeaders.isCredentialField(field) || field.lowercased().hasPrefix("x-")
                || ["referer", "origin"].contains(field.lowercased()) {
                next.setValue(nil, forHTTPHeaderField: field)
            }
        }
        return next
    }

    /// Reads a response body with a hard cap, cancelling as soon as the
    /// cap is passed instead of after the whole body arrived.
    static func data(session: URLSession, request: URLRequest, limit: Int,
                     redirect: RedirectHandler? = publicRedirect) async throws -> (Data, URLResponse) {
        let delegate = BoundedDelegate(limit: limit, redirect: redirect)
        return try await delegate.run { session.dataTask(with: request) }
    }

    /// Uploads a file (or data) and reads the response with a hard cap,
    /// with the same redirect control as `data` (audit A-01).
    static func upload(session: URLSession, request: URLRequest, file: URL?, body: Data?,
                       limit: Int, redirect: RedirectHandler? = publicRedirect,
                       progress: (@Sendable (Int64, Int64) -> Void)? = nil) async throws -> (Data, URLResponse) {
        let delegate = BoundedDelegate(limit: limit, redirect: redirect, progress: progress)
        return try await delegate.run {
            if let file { return session.uploadTask(with: request, fromFile: file) }
            return session.uploadTask(with: request, from: body ?? Data())
        }
    }

    /// Downloads to a temporary file with a hard cap on bytes written.
    /// The caller owns (and should remove) the returned file.
    static func download(session: URLSession, request: URLRequest, limit: Int64,
                         redirect: RedirectHandler? = publicRedirect) async throws -> (URL, URLResponse) {
        let delegate = BoundedDownloadDelegate(limit: limit, redirect: redirect)
        return try await delegate.run { session.downloadTask(with: request) }
    }
}

/// Keeps delegates alive until their task finishes (task delegates are
/// not documented as retained for the whole task).
private enum DelegateRegistry {
    private static let lock = NSLock()
    nonisolated(unsafe) private static var live: [ObjectIdentifier: AnyObject] = [:]
    static func keep(_ object: AnyObject) { lock.withLock { live[ObjectIdentifier(object)] = object } }
    static func release(_ object: AnyObject) { lock.withLock { live[ObjectIdentifier(object)] = nil } }
}

private final class BoundedDelegate: NSObject, URLSessionDataDelegate, @unchecked Sendable {
    private let limit: Int
    private let redirect: BoundedNetworking.RedirectHandler?
    private let progress: (@Sendable (Int64, Int64) -> Void)?
    private var body = Data()
    private var response: URLResponse?
    private var failure: Error?
    private var continuation: CheckedContinuation<(Data, URLResponse), Error>?
    private var lastProgress = Date.distantPast
    private var task: URLSessionTask?
    /// Set when a redirect was refused, so callers can tell it apart.
    private(set) var refusedRedirect = false

    init(limit: Int, redirect: BoundedNetworking.RedirectHandler?,
         progress: (@Sendable (Int64, Int64) -> Void)? = nil) {
        self.limit = limit
        self.redirect = redirect
        self.progress = progress
    }

    func run(_ makeTask: () -> URLSessionTask) async throws -> (Data, URLResponse) {
        DelegateRegistry.keep(self)
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                self.continuation = continuation
                let task = makeTask()
                self.task = task
                task.delegate = self
                task.resume()
            }
        } onCancel: { self.task?.cancel() }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest,
                    completionHandler: @escaping (URLRequest?) -> Void) {
        guard let redirect else { completionHandler(request); return }
        let next = redirect(response, request)
        if next == nil { refusedRedirect = true }
        completionHandler(next)
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask,
                    didReceive response: URLResponse,
                    completionHandler: @escaping (URLSession.ResponseDisposition) -> Void) {
        self.response = response
        if response.expectedContentLength > Int64(limit) {
            failure = BoundedNetworking.Failure.tooLarge(limit)
            completionHandler(.cancel)
        } else {
            completionHandler(.allow)
        }
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        body.append(data)
        if body.count > limit {
            failure = BoundedNetworking.Failure.tooLarge(limit)
            dataTask.cancel()
        }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didSendBodyData bytesSent: Int64,
                    totalBytesSent: Int64, totalBytesExpectedToSend: Int64) {
        guard let progress,
              Date().timeIntervalSince(lastProgress) > 0.2 || totalBytesSent == totalBytesExpectedToSend
        else { return }
        lastProgress = Date()
        progress(totalBytesSent, totalBytesExpectedToSend)
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        defer { DelegateRegistry.release(self) }
        guard let continuation else { return }
        self.continuation = nil
        if let failure {
            continuation.resume(throwing: failure)
        } else if let error {
            continuation.resume(throwing: error)
        } else if let response {
            continuation.resume(returning: (body, response))
        } else {
            continuation.resume(throwing: URLError(.badServerResponse))
        }
    }
}

private final class BoundedDownloadDelegate: NSObject, URLSessionDownloadDelegate, @unchecked Sendable {
    private let limit: Int64
    private let redirect: BoundedNetworking.RedirectHandler?
    private var moved: URL?
    private var response: URLResponse?
    private var failure: Error?
    private var continuation: CheckedContinuation<(URL, URLResponse), Error>?
    private var task: URLSessionTask?

    init(limit: Int64, redirect: BoundedNetworking.RedirectHandler?) {
        self.limit = limit
        self.redirect = redirect
    }

    func run(_ makeTask: () -> URLSessionDownloadTask) async throws -> (URL, URLResponse) {
        DelegateRegistry.keep(self)
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                self.continuation = continuation
                let task = makeTask()
                self.task = task
                task.delegate = self
                task.resume()
            }
        } onCancel: { self.task?.cancel() }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest,
                    completionHandler: @escaping (URLRequest?) -> Void) {
        guard let redirect else { completionHandler(request); return }
        completionHandler(redirect(response, request))
    }

    func urlSession(_ session: URLSession, downloadTask: URLSessionDownloadTask,
                    didWriteData bytesWritten: Int64, totalBytesWritten: Int64,
                    totalBytesExpectedToWrite: Int64) {
        if totalBytesWritten > limit || totalBytesExpectedToWrite > limit {
            failure = BoundedNetworking.Failure.tooLarge(Int(min(limit, Int64(Int.max))))
            downloadTask.cancel()
        }
    }

    func urlSession(_ session: URLSession, downloadTask: URLSessionDownloadTask,
                    didFinishDownloadingTo location: URL) {
        response = downloadTask.response
        // The system deletes `location` when this returns; move it out.
        let target = FileManager.default.temporaryDirectory
            .appendingPathComponent("coda-download-\(UUID().uuidString)")
        do {
            try FileManager.default.moveItem(at: location, to: target)
            moved = target
        } catch {
            failure = error
        }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        defer { DelegateRegistry.release(self) }
        guard let continuation else { return }
        self.continuation = nil
        if let failure {
            if let moved { try? FileManager.default.removeItem(at: moved) }
            continuation.resume(throwing: failure)
        } else if let error {
            if let moved { try? FileManager.default.removeItem(at: moved) }
            continuation.resume(throwing: error)
        } else if let moved, let response {
            continuation.resume(returning: (moved, response))
        } else {
            continuation.resume(throwing: URLError(.badServerResponse))
        }
    }
}

/// A redirect-only delegate for sessions that keep their own data handling
/// (the streaming engine): public addresses only, no downgrade, and
/// stream/credential headers stripped across hosts.
final class PublicRedirectDelegate: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    func urlSession(_ session: URLSession, task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest,
                    completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(BoundedNetworking.publicRedirect(response, request))
    }
}

/// A counting gate for plugin network concurrency (audit B-04): at most
/// `limit` operations run at once, the rest wait in order.
final class AsyncGate: @unchecked Sendable {
    private let limit: Int
    private let lock = NSLock()
    private var running = 0
    private var waiters: [CheckedContinuation<Void, Never>] = []

    init(limit: Int) { self.limit = max(1, limit) }

    func acquire() async {
        await withCheckedContinuation { continuation in
            let go = lock.withLock { () -> Bool in
                if running < limit { running += 1; return true }
                waiters.append(continuation)
                return false
            }
            if go { continuation.resume() }
        }
    }

    func release() {
        let next = lock.withLock { () -> CheckedContinuation<Void, Never>? in
            if waiters.isEmpty { running = max(0, running - 1); return nil }
            return waiters.removeFirst()
        }
        next?.resume()
    }
}
