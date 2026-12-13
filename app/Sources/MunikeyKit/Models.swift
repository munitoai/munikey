import Foundation

/// What the broker gives for one service of a profile.
public struct ServiceView: Codable, Sendable, Hashable {
    public var kind: String
    /// The name of an MCP server, such as linear.
    public var name: String?
    /// The site of the service, whose icon the app shows.
    public var host: String?
    public var title: String
    public var detail: String?
    public var rights: [String]?
    public var away: String?
    /// A static credential: a copy keeps all its rights until its owner changes it.
    public var weak: Bool?

    public init(kind: String, title: String, detail: String? = nil, rights: [String]? = nil, away: String? = nil, weak: Bool? = nil) {
        self.kind = kind
        self.title = title
        self.detail = detail
        self.rights = rights
        self.away = away
        self.weak = weak
    }

    public var isWeak: Bool { weak ?? false }
    public var isLease: Bool { away == "lease" }
}

public struct Attachment: Codable, Sendable, Hashable {
    public var target: String
    public var status: String

    public enum State: Sendable { case connected, connecting, waiting }

    public var state: State {
        switch status {
        case "connected": .connected
        case let s where s.hasPrefix("waiting"): .waiting
        default: .connecting
        }
    }

    /// Why the tunnel waits, without the word "waiting".
    public var reason: String? {
        guard status.hasPrefix("waiting: ") else { return nil }
        return String(status.dropFirst("waiting: ".count))
    }
}

public struct Grant: Codable, Sendable, Hashable, Identifiable {
    public var id: String
    public var profile: String
    public var target: String
    public var summary: String
    public var created: Date
    public var expires: Date
    public var attachments: [Attachment]

    public static let allTargets = "*"
    public var coversAllSandboxes: Bool { target == Self.allTargets }
}

public struct Profile: Codable, Sendable, Hashable, Identifiable {
    public var name: String
    public var maxSeconds: Int64
    public var defaultSeconds: Int64
    public var summary: String
    public var services: [ServiceView]

    public var id: String { name }
}

/// One question to the person: a grant to start, or a tool call that the profile asks about.
public struct Approval: Codable, Sendable, Hashable, Identifiable {
    public var id: String
    public var kind: String
    public var profile: String
    public var target: String
    public var all: Bool?
    public var seconds: Int64?
    public var services: [ServiceView]?
    public var tool: String?
    public var service: String?
    public var message: String
    public var expires: Date

    public var isGrant: Bool { kind == "grant" }
    public var coversAllSandboxes: Bool { all ?? false }
}

public struct BrokerStatus: Codable, Sendable, Hashable {
    public var version: String
    public var home: String
    public var configPath: String
    public var configError: String?
    public var app: Bool
    /// The program of the service, so the app can tell its own service from another one.
    public var executable: String?
}

public struct AuditEvent: Codable, Sendable, Hashable {
    public var time: Date
    public var event: String
    public var grant: String?
    public var profile: String?
    public var target: String?
    public var service: String?
    public var detail: String?
    public var outcome: String?
}

public struct StartRequest: Codable, Sendable, Hashable {
    public var profile: String
    public var target: String?
    public var all: Bool
    public var `for`: String?
    /// True when the app already asked the person, with Touch ID.
    public var approved: Bool

    public init(profile: String, target: String?, all: Bool, seconds: Int64?, approved: Bool) {
        self.profile = profile
        self.target = all ? nil : target
        self.all = all
        self.for = seconds.map { "\($0)s" }
        self.approved = approved
    }
}

/// An account that Munikey connected: a GitHub App of the person, or a Linear sign-in.
public struct ConnectionInfo: Codable, Sendable, Hashable, Identifiable {
    /// github, or the name of an MCP server.
    public var service: String
    /// github, mcp or key.
    public var kind: String
    public var url: String?
    /// The site of the service, whose icon the app shows.
    public var host: String?
    /// A key that is one click away while it is not connected, such as munito-login.
    public var suggestion: String?
    /// The repositories and permissions of a GitHub App, for the editor of profiles.
    public var repositories: [String]?
    public var permissions: [String: String]?
    public var all: Bool?
    public var title: String
    public var connected: Bool
    public var detail: String?
    /// The page where the person changes the repositories of the GitHub App.
    public var manage: String?
    public var since: Date?

    public var id: String { service }
}

/// An API key to keep. A preset, such as openai, names where the key goes.
public struct KeyRequest: Codable, Sendable, Hashable {
    public var preset: String?
    public var name: String?
    public var host: String?
    public var key: String
    /// munito-login: the service reads the key that `munito login` saved.
    public var from: String?

    public init(preset: String? = nil, name: String? = nil, host: String? = nil, key: String = "", from: String? = nil) {
        self.preset = preset
        self.name = name
        self.host = host
        self.key = key
        self.from = from
    }
}

/// One run of munikey connect, which ends in the browser.
public struct ConnectFlow: Codable, Sendable, Hashable {
    public var state: String
    public var service: String
    public var url: String?
    /// waiting, done or failed.
    public var status: String
    public var detail: String?
    public var error: String?

    public var isWaiting: Bool { status == "waiting" }
}

/// A profile as the app edits it. Custom names what the file sets beyond it, which the app keeps.
public struct ProfileEdit: Codable, Sendable, Hashable, Identifiable {
    public var name: String
    public var maxGrant: String?
    /// What the sandbox keeps while this Mac sleeps: "lease", each credential until it ends, or "tunnel", nothing.
    public var away: String
    public var egress: Bool
    public var github: GitHubEdit?
    public var mcp: [String: MCPEdit]?
    public var keys: [String]?
    public var custom: [String]?

    public var id: String { name }

    public init(name: String, maxGrant: String? = nil, away: String = "lease", egress: Bool = true, github: GitHubEdit? = nil,
                mcp: [String: MCPEdit]? = nil, keys: [String]? = nil) {
        self.name = name
        self.maxGrant = maxGrant
        self.away = away
        self.egress = egress
        self.github = github
        self.mcp = mcp
        self.keys = keys
    }
}

public struct GitHubEdit: Codable, Sendable, Hashable {
    /// No repository gives each repository of the installation.
    public var repositories: [String]?
    public var permissions: [String: String]?

    public init(repositories: [String]? = nil, permissions: [String: String]? = nil) {
        self.repositories = repositories
        self.permissions = permissions
    }
}

public struct MCPEdit: Codable, Sendable, Hashable {
    public var allowTools: [String]?
    public var denyTools: [String]?
    public var askTools: [String]?

    public init(allowTools: [String]? = nil, denyTools: [String]? = nil, askTools: [String]? = nil) {
        self.allowTools = allowTools
        self.denyTools = denyTools
        self.askTools = askTools
    }
}

/// The profiles as the file has them, or as the connections make them when there is no file.
public struct ProfileFile: Codable, Sendable, Hashable {
    public var path: String
    public var exists: Bool
    public var profiles: [ProfileEdit]
}

public struct ConnectRequest: Codable, Sendable, Hashable {
    public var service: String
    public var owner: String?
    public var url: String?
    public var name: String?

    public init(service: String, owner: String? = nil, url: String? = nil, name: String? = nil) {
        self.service = service
        self.owner = owner
        self.url = url
        self.name = name
    }
}

/// One event of the broker's stream.
public enum BrokerEvent: Sendable, Hashable {
    case approval(Approval)
    case approvalClosed(String)
    case grantsChanged
    case connectionsChanged
    case profilesChanged
    case unknown(String)
}

struct WireEvent: Decodable {
    var type: String
    var approval: Approval?
    var id: String?
}

public struct BrokerError: Error, LocalizedError, Sendable, Hashable {
    public var message: String
    /// The control socket did not take the connection: the broker does not run.
    public var isUnreachable = false

    public init(message: String, isUnreachable: Bool = false) {
        self.message = message
        self.isUnreachable = isUnreachable
    }

    public var errorDescription: String? { message }

    static func posix(_ call: String) -> BrokerError {
        BrokerError(message: "\(call): \(String(cString: strerror(errno)))")
    }

    static func unreachable(_ code: Int32) -> BrokerError {
        BrokerError(message: "The broker does not run: \(String(cString: strerror(code))).", isUnreachable: true)
    }
}

enum JSON {
    static let decoder: JSONDecoder = {
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        decoder.dateDecodingStrategy = .custom { decoder in
            let text = try decoder.singleValueContainer().decode(String.self)
            if let date = parseDate(text) { return date }
            throw DecodingError.dataCorrupted(.init(codingPath: decoder.codingPath, debugDescription: "Not a date: \(text)"))
        }
        return decoder
    }()

    static let encoder: JSONEncoder = {
        let encoder = JSONEncoder()
        encoder.keyEncodingStrategy = .convertToSnakeCase
        return encoder
    }()

    /// Go writes RFC 3339 times, with fractions of a second when it has them.
    static func parseDate(_ text: String) -> Date? {
        let fractional = ISO8601DateFormatter()
        fractional.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let date = fractional.date(from: text) { return date }
        let plain = ISO8601DateFormatter()
        plain.formatOptions = [.withInternetDateTime]
        return plain.date(from: text)
    }
}
