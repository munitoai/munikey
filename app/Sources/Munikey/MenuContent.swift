import AppKit
import MunikeyKit
import SwiftUI

/// The window of the menu bar item, laid out as the menus of macOS are: a title row, the open grants, and the commands,
/// each a full row that highlights under the pointer.
struct MenuContent: View {
    @Environment(BrokerModel.self) private var model
    @Environment(\.openWindow) private var openWindow
    @Environment(\.openSettings) private var openSettings
    @AppStorage("settingsTab") private var settingsTab = SettingsTab.connections

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            MenuTitleRow(status: status) { showWindows() }
            content
            MenuDivider()
            commands
        }
        .padding(6)
        .frame(width: 320)
        .task {
            await model.refresh()
            await model.loadConnections()
        }
    }

    /// Brings the open windows of the app to the front, or opens Settings when none is open.
    private func showWindows() {
        let windows = NSApp.windows.filter(DockPresence.isAppWindow)
        if windows.isEmpty {
            if model.isSetUp {
                openSettings()
            } else {
                openWindow(id: WindowID.welcome)
            }
        }
        NSApp.activate()
        windows.forEach { $0.makeKeyAndOrderFront(nil) }
    }

    @ViewBuilder
    private var status: some View {
        switch model.connection {
        case .connected:
            if !model.grants.isEmpty {
                Text("^[\(model.grants.count) open grant](inflect: true)")
                    .font(.callout)
                    .foregroundStyle(.secondary)
            }
        case .starting:
            ProgressView().controlSize(.mini)
        case .unavailable:
            Label("Not running", systemImage: "exclamationmark.triangle.fill")
                .font(.callout)
                .foregroundStyle(.orange)
        }
    }

    @ViewBuilder
    private var content: some View {
        switch model.connection {
        case .unavailable(let message):
            MenuNote(text: message)
            MenuItem(title: String(localized: "Start the Service Again")) { model.retry() }
        case .starting where model.grants.isEmpty:
            EmptyView()
        default:
            if model.grants.isEmpty {
                MenuNote(text: model.isSetUp
                         ? String(localized: "No open grants. A grant gives an agent in a sandbox the rights of a profile.")
                         : String(localized: "Connect GitHub, an MCP server or an API key to start."))
            } else {
                MenuSectionHeader(title: String(localized: "Open Grants"))
                ScrollView {
                    VStack(spacing: 0) {
                        ForEach(model.grants) { GrantMenuRow(grant: $0) }
                    }
                }
                .frame(maxHeight: 360)
                .fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    @ViewBuilder
    private var commands: some View {
        if model.isSetUp {
            MenuItem(title: String(localized: "Start Grant…"), shortcut: "N") {
                openWindow(id: WindowID.startGrant)
                bringToFront()
            }
            .disabled(model.connection != .connected)
        } else {
            MenuItem(title: String(localized: "Set Up Munikey…")) {
                openWindow(id: WindowID.welcome)
                bringToFront()
            }
        }
        if model.grants.count > 1 {
            MenuItem(title: String(localized: "Revoke All Grants")) {
                Task { await model.revokeAll() }
            }
        }
        MenuItem(title: String(localized: "Connections…")) {
            settingsTab = .connections
            openSettings()
            bringToFront()
        }
        MenuItem(title: String(localized: "Settings…"), shortcut: ",") {
            openSettings()
            bringToFront()
        }
        MenuDivider()
        MenuItem(title: String(localized: "Quit Munikey"), shortcut: "Q") {
            NSApp.terminate(nil)
        }
    }
}

/// The first row of the menu: the name of the app and its state. A click brings the windows of the app forward.
struct MenuTitleRow<Status: View>: View {
    let status: Status
    let action: () -> Void
    @ViewState private var hovering = false

    var body: some View {
        Button(action: action) {
            HStack(alignment: .firstTextBaseline) {
                Text("Munikey").font(.headline)
                Spacer()
                status
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 6)
            .contentShape(.rect)
            .background(hovering ? AnyShapeStyle(.fill.tertiary) : AnyShapeStyle(.clear), in: .rect(cornerRadius: 8, style: .continuous))
        }
        .buttonStyle(.plain)
        .onHover { hovering = $0 }
        .help(Text("Show Munikey"))
        .accessibilityLabel(Text("Show Munikey"))
    }
}

/// One open grant: a circle in the color of its tunnels, its profile, its sandboxes, and the time left. Under the
/// pointer, the time gives its place to a button that revokes the grant.
struct GrantMenuRow: View {
    @Environment(BrokerModel.self) private var model
    let grant: Grant
    @ViewState private var hovering = false

    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: "key.horizontal.fill")
                .font(.system(size: 11, weight: .semibold))
                .foregroundStyle(.white)
                .frame(width: 26, height: 26)
                .background(stateColor.gradient, in: .circle)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 1) {
                HStack(spacing: 6) {
                    Text(grant.profile)
                    if grant.coversAllSandboxes {
                        Badge(String(localized: "All Sandboxes"), color: .orange)
                    }
                }
                Text(sandboxes)
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
            }
            Spacer(minLength: 8)
            if hovering {
                Button {
                    Task { await model.revoke(grant) }
                } label: {
                    Image(systemName: "xmark.circle.fill")
                        .font(.title3)
                        .symbolRenderingMode(.hierarchical)
                        .foregroundStyle(.secondary)
                }
                .buttonStyle(.plain)
                .help(Text("Revoke"))
                .accessibilityLabel(Text("Revoke the grant of \(grant.profile)"))
            } else {
                Text(timerInterval: Date.now...max(grant.expires, .now), countsDown: true)
                    .font(.callout.monospacedDigit())
                    .foregroundStyle(.secondary)
                    .accessibilityLabel(Text("Ends \(grant.expires, format: .relative(presentation: .named))"))
            }
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 5)
        .background(hovering ? AnyShapeStyle(.fill.tertiary) : AnyShapeStyle(.clear), in: .rect(cornerRadius: 8, style: .continuous))
        .contentShape(.rect)
        .onHover { hovering = $0 }
        .contextMenu {
            Button("Revoke", systemImage: "xmark.circle") { Task { await model.revoke(grant) } }
            Button("Copy Grant ID", systemImage: "doc.on.doc") { Files.copy(grant.id) }
        }
    }

    private var sandboxes: String {
        let attachments = grant.attachments
        guard let first = attachments.first else {
            return grant.coversAllSandboxes ? String(localized: "No sandbox yet") : grant.target
        }
        var parts = [attachments.count == 1 ? first.target : String(localized: "\(attachments.count) sandboxes")]
        let waiting = attachments.filter { $0.state == .waiting }.count
        let connecting = attachments.filter { $0.state == .connecting }.count
        if waiting > 0 {
            parts.append(attachments.count == 1 ? String(localized: "reconnecting") : String(localized: "\(waiting) reconnecting"))
        } else if connecting > 0 {
            parts.append(String(localized: "connecting"))
        }
        return parts.joined(separator: " · ")
    }

    private var stateColor: Color {
        let states = grant.attachments.map(\.state)
        if states.contains(.waiting) { return .orange }
        if states.contains(.connecting) || states.isEmpty { return .gray }
        return .green
    }
}

/// A command of the menu: its title, and its keyboard shortcut on the trailing edge.
struct MenuItem: View {
    let title: String
    var shortcut: Character?
    let action: () -> Void
    @ViewState private var hovering = false
    @Environment(\.isEnabled) private var isEnabled

    var body: some View {
        Button(action: action) {
            HStack {
                Text(title)
                Spacer()
                if let shortcut {
                    Text("⌘\(String(shortcut))")
                        .foregroundStyle(.secondary)
                }
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 4)
            .frame(maxWidth: .infinity, alignment: .leading)
            .contentShape(.rect)
            .background(hovering && isEnabled ? AnyShapeStyle(.fill.tertiary) : AnyShapeStyle(.clear),
                        in: .rect(cornerRadius: 8, style: .continuous))
        }
        .buttonStyle(.plain)
        .opacity(isEnabled ? 1 : 0.4)
        .onHover { hovering = $0 }
        .modifier(MenuShortcut(key: shortcut))
    }
}

private struct MenuShortcut: ViewModifier {
    let key: Character?

    func body(content: Content) -> some View {
        if let key {
            content.keyboardShortcut(KeyEquivalent(Character(key.lowercased())), modifiers: .command)
        } else {
            content
        }
    }
}

struct MenuSectionHeader: View {
    let title: String

    var body: some View {
        Text(title)
            .font(.callout.weight(.semibold))
            .foregroundStyle(.secondary)
            .padding(.horizontal, 10)
            .padding(.top, 4)
            .padding(.bottom, 2)
    }
}

struct MenuNote: View {
    let text: String

    var body: some View {
        Text(text)
            .font(.callout)
            .foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
            .padding(.horizontal, 10)
            .padding(.vertical, 4)
    }
}

struct MenuDivider: View {
    var body: some View {
        Divider()
            .padding(.horizontal, 10)
            .padding(.vertical, 5)
    }
}

/// A short message in the middle of a window, with its symbol and an action.
struct EmptyState<Actions: View>: View {
    let symbol: String
    let color: Color
    let title: String
    let text: String
    @ViewBuilder let actions: Actions

    var body: some View {
        VStack(spacing: 8) {
            SymbolTile(symbol: symbol, color: color, size: 40)
                .padding(.bottom, 4)
            Text(title)
                .font(.headline)
                .multilineTextAlignment(.center)
            Text(text)
                .font(.callout)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .fixedSize(horizontal: false, vertical: true)
            actions
                .padding(.top, 4)
        }
        .frame(maxWidth: .infinity)
        .padding(.horizontal, 28)
        .padding(.vertical, 18)
    }
}
