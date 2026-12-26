import AppKit
import MunikeyKit
import os

private let log = Logger(subsystem: "ai.munito.munikey", category: "install")

/// Installs the app at its first launch: it moves itself into Applications, then puts the munikey command on the
/// PATH of the person's shell and opens at login. The person types no command.
@MainActor
enum Installer {
    /// The person finished the welcome window.
    static let welcomedKey = "welcomed"

    static var bundleURL: URL { Bundle.main.bundleURL.resolvingSymlinksInPath().standardizedFileURL }

    /// A build that runs from its folder, such as `swift run`, is no app bundle, and stays where it is.
    static var isBundle: Bool { bundleURL.pathExtension == "app" }

    static var isInApplications: Bool {
        let parent = bundleURL.deletingLastPathComponent().path
        let home = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Applications").path
        return parent == "/Applications" || parent == home
    }

    static var needsWelcome: Bool { !UserDefaults.standard.bool(forKey: welcomedKey) }

    /// Asks once to move the app into Applications. Returns true when the app quits to start again from there.
    static func offerMove() async -> Bool {
        guard isBundle, !isInApplications, ProcessInfo.processInfo.environment["MUNIKEY_STAY"] == nil else { return false }
        NSApp.activate()
        let alert = NSAlert()
        alert.icon = NSApp.applicationIconImage
        alert.messageText = String(localized: "Install Munikey?")
        alert.informativeText = String(localized: "Munikey moves itself to the Applications folder, opens at login, and puts the munikey command on your PATH.")
        alert.addButton(withTitle: String(localized: "Install"))
        alert.addButton(withTitle: String(localized: "Not Now"))
        guard alert.runModal() == .alertFirstButtonReturn else { return false }
        do {
            let destination = try await moveToApplications()
            relaunch(at: destination)
            return true
        } catch {
            log.error("The move failed: \(error.localizedDescription, privacy: .public)")
            NSAlert(error: error).runModal()
            return false
        }
    }

    /// Copies the app into /Applications, or into ~/Applications when the person cannot write there, and puts the
    /// original copy in the Trash. A copy on a disk image stays where it is. The service of the old copy keeps
    /// running until the moved app starts its own.
    ///
    /// An app that the person opens from Downloads runs from a read-only copy at a random path (App Translocation).
    /// The move reads the original path from Security, and deletes the download mark of the new copy, so that the
    /// new copy runs from Applications.
    static func moveToApplications() async throws -> URL {
        let files = FileManager.default
        let running = bundleURL
        let source = AppBundle.originalURL(running)
        var folder = URL(fileURLWithPath: "/Applications")
        if !files.isWritableFile(atPath: folder.path) {
            folder = files.homeDirectoryForCurrentUser.appendingPathComponent("Applications")
            try files.createDirectory(at: folder, withIntermediateDirectories: true)
        }
        let destination = folder.appendingPathComponent(source.lastPathComponent)
        await quitOtherCopies()
        // A copy in Applications that keeps the download mark runs from a random path too. It only loses the mark.
        if destination.resolvingSymlinksInPath().path != source.resolvingSymlinksInPath().path {
            if files.fileExists(atPath: destination.path) {
                try files.trashItem(at: destination, resultingItemURL: nil)
            }
            try files.copyItem(at: running, to: destination)
            if files.isDeletableFile(atPath: source.path) {
                try? files.trashItem(at: source, resultingItemURL: nil)
            }
        }
        try AppBundle.clearQuarantine(destination)
        log.info("Moved the app to \(destination.path, privacy: .public)")
        return destination
    }

    /// Asks each other copy of Munikey to quit, and stops a copy that still runs after five seconds. An older copy
    /// can run from a random path (App Translocation), so its path does not show that it is the copy in Applications.
    /// A copy that keeps running starts its own service again, and the person sees two Munikey icons in the menu bar.
    static func quitOtherCopies() async {
        let me = ProcessInfo.processInfo.processIdentifier
        let others = NSRunningApplication.runningApplications(withBundleIdentifier: Bundle.main.bundleIdentifier ?? "")
            .filter { $0.processIdentifier != me }
        guard !others.isEmpty else { return }
        others.forEach { $0.terminate() }
        for _ in 0..<50 where others.contains(where: { !$0.isTerminated }) {
            try? await Task.sleep(for: .milliseconds(100))
        }
        for app in others where !app.isTerminated {
            log.error("Munikey \(app.processIdentifier) did not quit; it stops now")
            app.forceTerminate()
        }
    }

    /// Opens the moved app once this process has quit, so one copy runs at a time.
    static func relaunch(at url: URL) {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/sh")
        process.arguments = ["-c", "while kill -0 \"$1\" 2>/dev/null; do sleep 0.2; done; /usr/bin/open \"$2\"", "sh",
                             String(ProcessInfo.processInfo.processIdentifier), url.path]
        try? process.run()
        NSApp.terminate(nil)
    }
}

/// Puts the munikey command on the PATH of the person's shell: a link in a folder of that PATH that the person can
/// write, such as /opt/homebrew/bin, or else in /usr/local/bin with the password of an administrator.
@MainActor @Observable
final class CommandTool {
    static let shared = CommandTool()

    enum State: Equatable {
        case unknown
        case installing
        case installed(String)
        case failed(String)
    }

    private(set) var state = State.unknown

    var broker: URL? { DaemonLauncher().bundledBroker?.resolvingSymlinksInPath().standardizedFileURL }

    /// Finds a link that already points to this app, in the folders of the PATH of the person's shell.
    func refresh() async {
        guard let broker else { return }
        let folders = await Self.shellPath()
        if let link = CommandLink(target: broker).existing(in: folders + Self.knownFolders) {
            state = .installed(link)
        } else if case .installed = state {
            state = .unknown
        }
    }

    func install() async {
        guard let broker else {
            state = .failed(String(localized: "This build carries no munikey command."))
            return
        }
        state = .installing
        let folders = await Self.shellPath()
        let command = CommandLink(target: broker)
        if let link = command.existing(in: folders + Self.knownFolders) {
            state = .installed(link)
            return
        }
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        if let folder = command.folder(path: folders, preferred: ["/opt/homebrew/bin", "/usr/local/bin", home + "/.local/bin", home + "/bin"]) {
            do {
                state = .installed(try command.create(in: folder))
                return
            } catch {
                log.error("Could not link in \(folder, privacy: .public): \(error.localizedDescription, privacy: .public)")
            }
        }
        // macOS puts /usr/local/bin on each PATH, through /etc/paths, but only an administrator can write there.
        do {
            try Self.linkAsAdministrator(broker)
            state = .installed("/usr/local/bin/munikey")
        } catch {
            state = .failed(error.localizedDescription)
        }
    }

    private static func linkAsAdministrator(_ broker: URL) throws {
        let quoted = "'" + broker.path.replacingOccurrences(of: "'", with: "'\\''") + "'"
        let command = "/bin/mkdir -p /usr/local/bin && /bin/ln -sf \(quoted) /usr/local/bin/munikey"
        let source = "do shell script \"\(command.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\""))\" with prompt \"Munikey wants to put the munikey command in /usr/local/bin.\" with administrator privileges"
        var error: NSDictionary?
        NSAppleScript(source: source)?.executeAndReturnError(&error)
        if let error {
            throw BrokerError(message: (error[NSAppleScript.errorMessage] as? String) ?? String(localized: "The command was not installed."))
        }
    }

    nonisolated static let knownFolders = ["/opt/homebrew/bin", "/usr/local/bin"]

    /// The PATH of the person's login shell, which reads the files that set it, such as ~/.zprofile and ~/.zshrc.
    nonisolated static func shellPath() async -> [String] {
        let shell = ProcessInfo.processInfo.environment["SHELL"] ?? "/bin/zsh"
        let marker = "__MUNIKEY_PATH__"
        return await withCheckedContinuation { continuation in
            DispatchQueue.global().async {
                let process = Process()
                let output = Pipe()
                process.executableURL = URL(fileURLWithPath: shell)
                process.arguments = ["-ilc", "printf '\\n\(marker)%s\\n' \"$PATH\""]
                process.standardInput = FileHandle.nullDevice
                process.standardOutput = output
                process.standardError = FileHandle.nullDevice
                var folders: [String] = []
                if (try? process.run()) != nil {
                    let timer = DispatchWorkItem { process.terminate() }
                    DispatchQueue.global().asyncAfter(deadline: .now() + 5, execute: timer)
                    let data = output.fileHandleForReading.readDataToEndOfFile()
                    process.waitUntilExit()
                    timer.cancel()
                    let text = String(decoding: data, as: UTF8.self)
                    if let line = text.split(separator: "\n").last(where: { $0.hasPrefix(marker) }) {
                        folders = line.dropFirst(marker.count).split(separator: ":").map(String.init)
                    }
                }
                if folders.isEmpty {
                    folders = (ProcessInfo.processInfo.environment["PATH"] ?? "").split(separator: ":").map(String.init) + knownFolders
                }
                continuation.resume(returning: folders)
            }
        }
    }
}
