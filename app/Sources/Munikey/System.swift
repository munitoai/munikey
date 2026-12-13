import AppKit
import MunikeyKit
import LocalAuthentication
import ServiceManagement

/// Starts the broker that the app carries, when no broker runs.
struct DaemonLauncher: Sendable {
    /// The broker inside the app: Contents/Resources/bin/munikey.
    var bundledBroker: URL? {
        Bundle.main.url(forResource: "munikey", withExtension: nil, subdirectory: "bin")
    }

    func ensureRunning(_ client: ControlClient) async throws {
        if await client.isRunning() {
            guard await replaceOtherService(client) else { return }
        }
        guard let binary = bundledBroker else {
            throw BrokerError(message: String(localized: "The Munikey service does not run. Start it with “munikey serve”."))
        }
        try launch(binary)
        for _ in 0..<50 {
            if await client.isRunning() { return }
            try await Task.sleep(for: .milliseconds(100))
        }
        throw BrokerError(message: String(localized: "The Munikey service did not start. Its log is ~/.munikey/munikey.log."))
    }

    /// A service of another program can run, such as the copy before a move to Applications or before an update. It
    /// stops when no grant is open, and returns true then, so the app starts its own. A service too old to name its
    /// program counts as another one.
    private func replaceOtherService(_ client: ControlClient) async -> Bool {
        guard let own = bundledBroker?.resolvingSymlinksInPath().standardizedFileURL,
              let status = try? await client.status() else { return false }
        if let running = status.executable,
           URL(fileURLWithPath: running).resolvingSymlinksInPath().standardizedFileURL == own { return false }
        guard (try? await client.quit()) != nil else { return false }
        for _ in 0..<50 {
            if await !client.isRunning() { return true }
            try? await Task.sleep(for: .milliseconds(100))
        }
        return false
    }

    private func launch(_ binary: URL) throws {
        let home = ControlClient.home
        let files = FileManager.default
        try files.createDirectory(at: home, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let logURL = home.appendingPathComponent("munikey.log")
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

    /// The reason completes the system's sentence: "Munikey is trying to …".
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
            if let example = Bundle.main.url(forResource: "munikey", withExtension: "toml") {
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

    static func copy(_ text: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
    }
}
