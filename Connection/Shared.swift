import Foundation
import Security
import CryptoKit
import Darwin

enum ConnectionFailure: Error, CustomStringConvertible {
    case message(String)
    case responseUnavailable(String)
    var description: String {
        switch self {
        case .message(let value), .responseUnavailable(let value): return value
        }
    }
}
func connectionFail(_ text: String) throws -> Never { throw ConnectionFailure.message(text) }
func encodedJSON(_ value: Any) throws -> Data { try JSONSerialization.data(withJSONObject: value, options: [.sortedKeys]) }
func sha256(_ data: Data) -> String { SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined() }

private func readConnectionFile<Value>(_ path: String, maximum: Int = 65536, requirePrivate: Bool,
                                       use: (Data, Int32, mode_t) throws -> Value) throws -> Value {
    let fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
    guard fd >= 0 else { try connectionFail("Cannot open private connection file: \(String(cString: strerror(errno)))") }
    defer { close(fd) }
    var info = stat()
    guard fstat(fd, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG, info.st_uid == getuid(),
          !requirePrivate || info.st_mode & 0o077 == 0,
          info.st_size > 0, info.st_size <= maximum else { try connectionFail("Connection files must belong to you, be mode 0600, and be at most \(maximum) bytes") }
    var data = Data(), buffer = [UInt8](repeating: 0, count: 8192)
    while true {
        let count = read(fd, &buffer, buffer.count)
        if count < 0 && errno == EINTR { continue }
        guard count >= 0 else { try connectionFail("Cannot read connection file") }
        if count == 0 { break }; data.append(contentsOf: buffer.prefix(count))
        guard data.count <= maximum else { try connectionFail("Connection file is too large") }
    }
    return try use(data, fd, info.st_mode)
}
func privateData(_ path: String, maximum: Int = 65536) throws -> Data {
    try readConnectionFile(path, maximum: maximum, requirePrivate: true) { data, _, _ in data }
}
func privateJSON(_ path: String) throws -> [String: Any] {
    guard let value = try JSONSerialization.jsonObject(with: privateData(path)) as? [String: Any] else { try connectionFail("JSON object required") }
    return value
}
struct ConnectionProfile {
    let endpoint: URL
    let token: String
    let certificate: SecCertificate
    let certificateSHA256: String
    let helperSHA256: String
    let name: String
    let profileID: String
    init(path: String) throws {
        self = try Self.read(path).profile
    }
    static func read(_ path: String, securingSource: Bool = false) throws -> (data: Data, profile: Self) {
        try readConnectionFile(path, requirePrivate: !securingSource) { data, fd, mode in
            let profile = try Self(data: data)
            if securingSource, mode & 0o7777 != 0o600, fchmod(fd, 0o600) != 0 {
                try connectionFail("Cannot make the selected connection file private")
            }
            return (data, profile)
        }
    }
    init(data: Data) throws {
        guard let value = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              value["version"] as? Int == 1, let text = value["endpoint"] as? String,
              let url = URL(string: text), let components = URLComponents(url: url, resolvingAgainstBaseURL: false),
              components.scheme == "https", components.host != nil, components.user == nil, components.password == nil,
              components.query == nil, components.fragment == nil, ["", "/"].contains(components.path),
              let token = value["ownerToken"] as? String, token.count == 64, token.allSatisfy({ $0.isHexDigit }),
              let certificateText = value["certificateDER"] as? String, let der = Data(base64Encoded: certificateText),
              let certificate = SecCertificateCreateWithData(nil, der as CFData), let fingerprint = value["certificateSHA256"] as? String,
              sha256(der) == fingerprint, let helper = value["helperSHA256"] as? String, helper.utf8.count == 64,
              helper.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil,
              let id = value["profileID"] as? String, UUID(uuidString: id) != nil else { try connectionFail("Invalid connection profile. Export a new one on the mini.") }
        endpoint = url; self.token = token; self.certificate = certificate; certificateSHA256 = fingerprint
        helperSHA256 = helper; name = value["name"] as? String ?? components.host!; profileID = id
    }
}

struct ConnectionCheck {
    let endpoint: URL
    let certificateSHA256: String
    let status: [String: Any]
    let requests: [[String: Any]]
    let requestCount: Int
    let before: String?
    let nextBefore: String?

    var snapshot: [String: Any] {
        var value: [String: Any] = ["status": status, "requests": requests]
        value["before"] = before
        value["nextBefore"] = nextBefore
        return value
    }

    var summary: [String: Any] {
        ["connected": true, "endpoint": endpoint.absoluteString, "certificateSHA256": certificateSHA256,
         "helper": status, "requestCount": requestCount]
    }
}

final class PinnedClient: NSObject, URLSessionDelegate, URLSessionTaskDelegate {
    static let resourceTimeout: TimeInterval = 10
    let profile: ConnectionProfile
    private let lifecycle = NSLock()
    private var closed = false
    private lazy var session: URLSession = {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.connectionProxyDictionary = [:]
        configuration.httpCookieStorage = nil; configuration.urlCache = nil
        configuration.timeoutIntervalForRequest = 7
        configuration.timeoutIntervalForResource = PinnedClient.resourceTimeout
        configuration.tlsMinimumSupportedProtocolVersion = .TLSv13
        return URLSession(configuration: configuration, delegate: self, delegateQueue: nil)
    }()
    init(profile: ConnectionProfile) { self.profile = profile }
    func close() {
        lifecycle.lock()
        if closed {
            lifecycle.unlock()
            return
        }
        closed = true
        let session = self.session
        lifecycle.unlock()
        session.invalidateAndCancel()
    }
    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              let trust = challenge.protectionSpace.serverTrust, let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate],
              let leaf = chain.first, sha256(SecCertificateCopyData(leaf) as Data) == profile.certificateSHA256,
              SecTrustSetPolicies(trust, SecPolicyCreateSSL(true, challenge.protectionSpace.host as CFString)) == errSecSuccess,
              SecTrustSetAnchorCertificates(trust, [profile.certificate] as CFArray) == errSecSuccess,
              SecTrustSetAnchorCertificatesOnly(trust, true) == errSecSuccess, SecTrustEvaluateWithError(trust, nil) else {
            completionHandler(.cancelAuthenticationChallenge, nil); return
        }
        completionHandler(.useCredential, URLCredential(trust: trust))
    }
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) { completionHandler(nil) }
    func call(_ method: String, _ path: String, body: [String: Any]? = nil,
              completion: @escaping (Result<[String: Any], Error>) -> Void) {
        guard path.hasPrefix("/v1/"), !path.contains("#"), !path.contains("\r"), !path.contains("\n"),
              let url = URL(string: profile.endpoint.absoluteString.trimmingCharacters(in: CharacterSet(charactersIn: "/")) + path),
              url.host == profile.endpoint.host, url.port == profile.endpoint.port, url.scheme == "https" else {
            completion(.failure(ConnectionFailure.message("Invalid API route"))); return
        }
        var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData)
        request.httpMethod = method; request.setValue("Bearer " + profile.token, forHTTPHeaderField: "Authorization")
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        if let body { do { request.httpBody = try encodedJSON(body) } catch { completion(.failure(error)); return } }
        lifecycle.lock()
        guard !closed else {
            lifecycle.unlock()
            completion(.failure(ConnectionFailure.message("The connection was closed.")))
            return
        }
        session.dataTask(with: request) { data, response, error in
            if let error { completion(.failure(ConnectionFailure.responseUnavailable("Connection failed: \(error.localizedDescription). Check Tailscale, the mini bridge, and the certificate profile."))); return }
            guard let response = response as? HTTPURLResponse, let data, data.count <= 8 * 1024 * 1024,
                  let value = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else { completion(.failure(ConnectionFailure.responseUnavailable("Invalid server response"))); return }
            guard response.statusCode == 200 else {
                let message = value["error"] as? String ?? "Request rejected, HTTP \(response.statusCode)"
                let error: ConnectionFailure = [502, 503, 504].contains(response.statusCode)
                    ? .responseUnavailable(message) : .message(message)
                completion(.failure(error)); return
            }
            if path == "/v1/status" {
                guard let helper = value["helper"] as? [String: Any], helper["sha256"] as? String == self.profile.helperSHA256 else {
                    completion(.failure(ConnectionFailure.message("The helper binary changed. Review the update and export a new connection file on the mini."))); return
                }
            }
            completion(.success(value))
        }.resume()
        lifecycle.unlock()
    }
    func check(before: String? = nil, completion: @escaping (Result<ConnectionCheck, Error>) -> Void) {
        let route: String
        if let before {
            guard let cursor = UUID(uuidString: before) else {
                completion(.failure(ConnectionFailure.message("Invalid request history cursor")))
                return
            }
            route = "/v1/requests?limit=20&before=" + cursor.uuidString.lowercased()
        } else {
            route = "/v1/requests?limit=20"
        }
        call("GET", "/v1/status") { result in
            switch result {
            case .failure(let error): completion(.failure(error))
            case .success(let status):
                self.call("GET", route) { owner in
                    switch owner {
                    case .failure(let error): completion(.failure(ConnectionFailure.message("Owner view unavailable: \(error). Export an owner connection file from the mini.")))
                    case .success(let ownerView):
                        guard let requests = ownerView["requests"] as? [[String: Any]] else {
                            completion(.failure(ConnectionFailure.message("The helper returned an invalid owner request list.")))
                            return
                        }
                        completion(.success(ConnectionCheck(endpoint: self.profile.endpoint,
                            certificateSHA256: self.profile.certificateSHA256, status: status, requests: requests,
                            requestCount: ownerView["requestCount"] as? Int ?? requests.count,
                            before: ownerView["before"] as? String, nextBefore: ownerView["nextBefore"] as? String)))
                    }
                }
            }
        }
    }
}
