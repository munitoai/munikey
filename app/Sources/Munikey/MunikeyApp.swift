import AppKit
import MunikeyKit
import SwiftUI

enum WindowID {
    static let startGrant = "start-grant"
    static let welcome = "welcome"
    static let preview = "preview"
}

/// A menu bar app: it has no Dock icon, and its windows open from the menu bar item. At its first launch, the welcome
/// window installs it and connects the person's accounts.
@main
struct MunikeyApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    private let model = BrokerModel.shared
    private let loginItem = LoginItem.shared
    private let command = CommandTool.shared

    init() {
        // The preview windows open with the first scene, so the sample data comes before them.
        if Preview.kind != nil {
            BrokerModel.shared.loadPreview()
        }
    }

    var body: some Scene {
        MenuBarExtra {
            MenuContent()
                .environment(model)
        } label: {
            Image(systemName: model.grants.isEmpty ? "key.horizontal" : "key.horizontal.fill")
                .accessibilityLabel(Text("Munikey"))
        }
        .menuBarExtraStyle(.window)

        Window("Start Grant", id: WindowID.startGrant) {
            StartGrantView()
                .environment(model)
        }
        .windowResizability(.contentSize)
        .defaultPosition(.center)

        Window("Welcome to Munikey", id: WindowID.welcome) {
            WelcomeView()
                .environment(model)
                .environment(loginItem)
                .environment(command)
        }
        .windowStyle(.hiddenTitleBar)
        .windowResizability(.contentSize)
        .defaultPosition(.center)
        .defaultLaunchBehavior(Preview.kind == nil && Installer.needsWelcome ? .presented : .suppressed)

        Window("Munikey", id: WindowID.preview) {
            PreviewHost()
                .environment(model)
                .environment(loginItem)
                .environment(command)
        }
        .windowResizability(.contentSize)
        .defaultLaunchBehavior(Preview.kind == nil ? .suppressed : .presented)

        Settings {
            SettingsView()
                .environment(model)
                .environment(loginItem)
                .environment(command)
        }
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        MainActor.assumeIsolated {
            DockPresence.start()
            if Preview.kind != nil {
                Preview.applyAppearance()
                NSApp.activate()
                Task { @MainActor in
                    try? await Task.sleep(for: .seconds(2.5))
                    Preview.moveToSharpestScreen()
                }
                return
            }
            Task { @MainActor in
                // A person who finished the welcome window and opens a new copy from Downloads gets the modal.
                if !Installer.needsWelcome, await Installer.offerMove() { return }
                BrokerModel.shared.start()
                if Installer.needsWelcome { NSApp.activate() }
            }
        }
    }
}

/// Brings an app with no Dock icon to the front, so the window that it opens takes the keyboard.
@MainActor
func bringToFront() {
    NSApp.activate()
}
