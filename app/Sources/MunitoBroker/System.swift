import AppKit
import BrokerKit
import LocalAuthentication
import ServiceManagement

/// Starts the broker that the app carries, when no broker runs.
struct DaemonLauncher: Sendable {
    /// The broker inside the app: Contents/Resources/bin/munito-broker.
    var bundledBroker: URL? {
        Bundle.main.url(forResource: "munito-broker", withExtension: nil, subdirectory: "bin")
    }

    func ensureRunning(_ client: ControlClient) async throws {
        if await client.isRunning() { return }
        guard let binary = bundledBroker else {
            throw BrokerError(message: String(localized: "The broker does not run. Start it with “munito-broker serve”."))
        }
        try launch(binary)
        for _ in 0..<50 {
            if await client.isRunning() { return }
            try await Task.sleep(for: .milliseconds(100))
        }
        throw BrokerError(message: String(localized: "The broker did not start. Its log is ~/.munito-broker/broker.log."))
    }

    private func launch(_ binary: URL) throws {
        let home = ControlClient.home
        let files = FileManager.default
        try files.createDirectory(at: home, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let logURL = home.appendingPathComponent("broker.log")
        if !files.fileExists(atPath: logURL.path) {
            files.createFile(atPath: logURL.path, contents: nil, attributes: [.posixPermissions: 0o600])
        }
        let log = try FileHandle(forWritingTo: logURL)
        try log.seekToEnd()
        let process = Process()
        process.executableURL = binary
        process.arguments = ["serve"]
        var environment = ProcessInfo.processInfo.environment
        // An app starts with a short PATH, and an SSH configuration often names a tool from Homebrew.
        let path = environment["PATH"] ?? "/usr/bin:/bin:/usr/sbin:/sbin"
        environment["PATH"] = [path, "/opt/homebrew/bin", "/usr/local/bin"].joined(separator: ":")
        process.environment = environment
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = log
        process.standardError = log
        try process.run()
    }
}

/// Asks the person to prove presence: Touch ID, or the password of the account.
enum Authenticator {
    static var hasTouchID: Bool {
        let context = LAContext()
        return context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil) && context.biometryType == .touchID
    }

    static var approveTitle: String {
        hasTouchID ? String(localized: "Approve with Touch ID") : String(localized: "Approve…")
    }

    static var approveSymbol: String { hasTouchID ? "touchid" : "lock" }

    /// The reason completes the system's sentence: "Munito Broker is trying to …".
    @MainActor
    static func confirm(reason: String) async -> Bool {
        let context = LAContext()
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: nil) else { return false }
        do {
            return try await context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason)
        } catch {
            return false
        }
    }
}

/// Opens the app at login, with the person's consent in System Settings.
@MainActor @Observable
final class LoginItem {
    static let shared = LoginItem()

    private(set) var status: SMAppService.Status = SMAppService.mainApp.status

    var isEnabled: Bool { status == .enabled }
    var needsApproval: Bool { status == .requiresApproval }

    func refresh() { status = SMAppService.mainApp.status }

    func set(_ enabled: Bool) throws {
        defer { refresh() }
        if enabled {
            try SMAppService.mainApp.register()
        } else {
            try SMAppService.mainApp.unregister()
        }
    }

    func openSystemSettings() { SMAppService.openSystemSettingsLoginItems() }
}

enum Files {
    static var configURL: URL { URL(fileURLWithPath: ControlClient.defaultConfigPath) }
    static var auditURL: URL { ControlClient.home.appendingPathComponent("audit.jsonl") }

    /// Opens the profiles. When the file does not exist, it starts from the example that the app carries.
    static func openConfig() throws {
        let url = configURL
        let files = FileManager.default
        if !files.fileExists(atPath: url.path) {
            try files.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true,
                                      attributes: [.posixPermissions: 0o700])
            if let example = Bundle.main.url(forResource: "broker", withExtension: "toml") {
                try files.copyItem(at: example, to: url)
            } else {
                files.createFile(atPath: url.path, contents: Data(), attributes: [.posixPermissions: 0o600])
            }
        }
        if !NSWorkspace.shared.open(url), let textEdit = NSWorkspace.shared.urlForApplication(withBundleIdentifier: "com.apple.TextEdit") {
            NSWorkspace.shared.open([url], withApplicationAt: textEdit, configuration: NSWorkspace.OpenConfiguration())
        }
    }

    static func reveal(_ url: URL) {
        NSWorkspace.shared.activateFileViewerSelecting([url])
    }

    /// The command that puts the broker's command line on the PATH.
    static var installCommand: String? {
        guard let broker = DaemonLauncher().bundledBroker else { return nil }
        return "sudo ln -sf '\(broker.path)' /usr/local/bin/munito-broker"
    }

    static func copy(_ text: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
    }
}
