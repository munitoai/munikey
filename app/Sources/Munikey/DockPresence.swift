import AppKit

/// A menu bar app has no Dock icon, so its windows drop out of the app switcher. While a window of the app is open,
/// the app shows in the Dock and in Command-Tab, and it returns to the menu bar alone when its last window closes.
@MainActor
enum DockPresence {
    /// A window that a person works in: a titled window, such as Settings, the welcome window or Start Grant. The menu
    /// of the menu bar item and the floating approval panel do not count.
    static func isAppWindow(_ window: NSWindow) -> Bool {
        window.isVisible && window.styleMask.contains(.titled) && !(window is NSPanel)
    }

    static func start() {
        let center = NotificationCenter.default
        for name in [NSWindow.didBecomeKeyNotification, NSWindow.didBecomeMainNotification, NSWindow.willCloseNotification,
                     NSWindow.didMiniaturizeNotification, NSWindow.didDeminiaturizeNotification] {
            center.addObserver(forName: name, object: nil, queue: .main) { _ in
                // A closing window is still visible now, so the check waits for the next turn of the run loop.
                DispatchQueue.main.async { MainActor.assumeIsolated { update() } }
            }
        }
        update()
    }

    static func update() {
        let shown = NSApp.windows.contains(where: isAppWindow)
        let policy: NSApplication.ActivationPolicy = shown ? .regular : .accessory
        guard NSApp.activationPolicy() != policy else { return }
        NSApp.setActivationPolicy(policy)
        if shown { NSApp.activate() }
    }
}
