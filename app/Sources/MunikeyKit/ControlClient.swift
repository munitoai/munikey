import Foundation

/// The app's way to the broker: typed calls on the control socket.
public struct ControlClient: Sendable {
    public let http: UnixHTTPClient

    public init(socketPath: String = ControlClient.defaultSocketPath) {
        http = UnixHTTPClient(socketPath: socketPath)
    }

    /// ~/.munikey, or $MUNIKEY_HOME, as the broker uses.
    public static var home: URL {
        if let dir = ProcessInfo.processInfo.environment["MUNIKEY_HOME"], !dir.isEmpty {
            return URL(fileURLWithPath: dir, isDirectory: true)
        }
        return FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".munikey", isDirectory: true)
    }

    public static var defaultSocketPath: String { home.appendingPathComponent("control.sock").path }

    /// ~/.config/munikey/munikey.toml, or $MUNIKEY_CONFIG.
    public static var defaultConfigPath: String {
        if let file = ProcessInfo.processInfo.environment["MUNIKEY_CONFIG"], !file.isEmpty { return file }
        return FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent(".config/munikey/munikey.toml").path
    }

    public func isRunning() async -> Bool {
        (try? await http.send(method: "GET", path: "/v1/health", timeout: 2).status) == 200
    }

    public func status() async throws -> BrokerStatus { try await get("/v1/status") }
    public func grants() async throws -> [Grant] { try await get("/v1/grants") }
    public func profiles() async throws -> [Profile] { try await get("/v1/profiles") }
    public func audit(limit: Int = 500) async throws -> [AuditEvent] { try await get("/v1/audit?n=\(limit)") }
    public func connections() async throws -> [ConnectionInfo] { try await get("/v1/connections") }
    /// Reads the repositories of the GitHub App from GitHub again, and gives the connections.
    public func refreshGitHub() async throws -> [ConnectionInfo] { try await call("POST", "/v1/connections/github/refresh") }
    public func flow(state: String) async throws -> ConnectFlow { try await get("/v1/connect/\(state)") }

    public func connect(_ request: ConnectRequest) async throws -> ConnectFlow {
        try await call("POST", "/v1/connect", body: try JSON.encoder.encode(request))
    }

    public func addKey(_ request: KeyRequest) async throws -> ConnectionInfo {
        try await call("POST", "/v1/keys", body: try JSON.encoder.encode(request))
    }

    public func profileFile() async throws -> ProfileFile { try await get("/v1/profiles/edit") }

    /// Saves a profile: a new one when `original` is nil.
    public func saveProfile(_ profile: ProfileEdit, original: String?) async throws -> ProfileFile {
        let body = try JSON.encoder.encode(profile)
        if let original {
            return try await call("PUT", "/v1/profiles/edit/\(original)", body: body)
        }
        return try await call("POST", "/v1/profiles/edit", body: body)
    }

    public func deleteProfile(_ name: String) async throws {
        let _: ProfileFile = try await call("DELETE", "/v1/profiles/edit/\(name)")
    }

    /// Makes sure the file of the profiles exists, and gives its path.
    public func profilesFilePath() async throws -> String {
        let answer: [String: String] = try await call("POST", "/v1/profiles/file")
        return answer["path"] ?? ""
    }

    /// Stops the service. It refuses while a grant is open.
    public func quit() async throws {
        let _: Empty = try await call("POST", "/v1/quit")
    }

    public func disconnect(service: String) async throws {
        let _: Empty = try await call("DELETE", "/v1/connections/\(service)")
    }

    public func startGrant(_ request: StartRequest) async throws -> Grant {
        try await call("POST", "/v1/grants", body: try JSON.encoder.encode(request))
    }

    public func revoke(grantID: String) async throws {
        let _: Empty = try await call("DELETE", "/v1/grants/\(grantID)")
    }

    public func answer(approvalID: String, approved: Bool) async throws {
        let body = try JSON.encoder.encode(["approved": approved])
        let _: Empty = try await call("POST", "/v1/approvals/\(approvalID)", body: body)
    }

    /// The broker's events, until the stream ends. The caller connects again.
    public func events() -> AsyncThrowingStream<BrokerEvent, Error> {
        let raw = http.events(path: "/v1/events")
        return AsyncThrowingStream { continuation in
            let task = Task {
                do {
                    for try await data in raw {
                        continuation.yield(Self.decodeEvent(data))
                    }
                    continuation.finish()
                } catch {
                    continuation.finish(throwing: error)
                }
            }
            continuation.onTermination = { _ in task.cancel() }
        }
    }

    static func decodeEvent(_ data: String) -> BrokerEvent {
        guard let wire = try? JSON.decoder.decode(WireEvent.self, from: Data(data.utf8)) else { return .unknown(data) }
        switch wire.type {
        case "approval": return wire.approval.map(BrokerEvent.approval) ?? .unknown(data)
        case "approval_closed": return .approvalClosed(wire.id ?? "")
        case "grants": return .grantsChanged
        case "connections": return .connectionsChanged
        case "profiles": return .profilesChanged
        default: return .unknown(wire.type)
        }
    }

    private struct Empty: Decodable {}
    private struct Problem: Decodable { var error: String }

    private func get<T: Decodable>(_ path: String) async throws -> T { try await call("GET", path) }

    private func call<T: Decodable>(_ method: String, _ path: String, body: Data? = nil) async throws -> T {
        let response = try await http.send(method: method, path: path, body: body)
        guard (200..<300).contains(response.status) else {
            let problem = try? JSON.decoder.decode(Problem.self, from: response.body)
            throw BrokerError(message: problem?.error ?? "The broker answered \(response.status).")
        }
        if T.self == Empty.self || response.body.isEmpty, let empty = Empty() as? T {
            return empty
        }
        return try JSON.decoder.decode(T.self, from: response.body)
    }
}
