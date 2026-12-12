import AppKit
import BrokerKit
import SwiftUI

enum WindowID {
    static let startGrant = "start-grant"
}

/// A menu bar app: it has no Dock icon, and its windows open from the menu bar item.
@main
struct MunitoBrokerApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    private let model = BrokerModel.shared
    private let loginItem = LoginItem.shared

    var body: some Scene {
        MenuBarExtra {
            MenuContent()
                .environment(model)
        } label: {
            Image(systemName: model.grants.isEmpty ? "key.horizontal" : "key.horizontal.fill")
                .accessibilityLabel(Text("Munito Broker"))
        }
        .menuBarExtraStyle(.window)

        Window("Start Grant", id: WindowID.startGrant) {
            StartGrantView()
                .environment(model)
        }
        .windowResizability(.contentSize)
        .defaultPosition(.center)

        Settings {
            SettingsView()
                .environment(model)
                .environment(loginItem)
        }
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        MainActor.assumeIsolated { BrokerModel.shared.start() }
    }
}

/// Brings an app with no Dock icon to the front, so the window that it opens takes the keyboard.
@MainActor
func bringToFront() {
    NSApp.activate()
}
