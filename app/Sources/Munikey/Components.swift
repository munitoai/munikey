import MunikeyKit
import SwiftUI

/// One service of a profile: what the grant gives, and how.
struct ServiceRow: View {
    let service: ServiceView

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Image(systemName: Self.symbol(service.kind, name: service.name))
                .frame(width: 18)
                .foregroundStyle(.secondary)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Text(service.title).fontWeight(.medium)
                    if service.isWeak {
                        Badge(String(localized: "Static"), color: .yellow)
                            .help(Text("A copy of a static credential keeps all its rights until you change it."))
                    }
                    if service.isLease {
                        Badge(String(localized: "Lease"), color: .blue)
                            .help(Text("While your Mac sleeps, the sandbox keeps a short credential until it ends."))
                    }
                }
                if let detail = service.detail, !detail.isEmpty {
                    Text(detail)
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)
                }
                if let rights = service.rights, !rights.isEmpty {
                    Text(rights.joined(separator: " · "))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
        }
        .accessibilityElement(children: .combine)
    }

    static func symbol(_ kind: String, name: String? = nil) -> String {
        switch (kind, name) {
        case ("github", _): "arrow.triangle.branch"
        case ("mcp", "linear"), ("linear", _): "checklist"
        case ("mcp", _): "puzzlepiece.extension"
        case ("secrets", _), ("key", _): "key"
        case ("egress", _): "network"
        default: "circle"
        }
    }
}

struct Badge: View {
    let text: String
    let color: Color

    init(_ text: String, color: Color) {
        self.text = text
        self.color = color
    }

    var body: some View {
        Text(text)
            .font(.caption2.weight(.semibold))
            .padding(.horizontal, 6)
            .padding(.vertical, 1)
            .foregroundStyle(color)
            .background(color.opacity(0.16), in: .capsule)
    }
}

/// The state of a tunnel, as a colored dot.
struct StatusDot: View {
    let state: Attachment.State?

    var body: some View {
        Circle()
            .fill(color)
            .frame(width: 8, height: 8)
            .accessibilityLabel(Text(label))
    }

    private var color: Color {
        switch state {
        case .connected: .green
        case .connecting: .yellow
        case .waiting: .orange
        case nil: .secondary
        }
    }

    private var label: String {
        switch state {
        case .connected: String(localized: "Connected")
        case .connecting: String(localized: "Connecting")
        case .waiting: String(localized: "Waiting to reconnect")
        case nil: String(localized: "No sandbox")
        }
    }
}

/// A full-width row of the menu bar window, highlighted under the pointer as a menu item is.
struct MenuRowStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        MenuRow(configuration: configuration)
    }

    private struct MenuRow: View {
        let configuration: ButtonStyleConfiguration
        @ViewState private var hovering = false
        @Environment(\.isEnabled) private var isEnabled

        var body: some View {
            configuration.label
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.horizontal, 8)
                .padding(.vertical, 4)
                .contentShape(.rect)
                .foregroundStyle(hovering && isEnabled ? Color.white : Color.primary)
                .background(hovering && isEnabled ? Color.accentColor : .clear, in: .rect(cornerRadius: 5))
                .opacity(isEnabled ? 1 : 0.4)
                .onHover { hovering = $0 }
        }
    }
}
