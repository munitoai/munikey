import MunikeyKit
import SwiftUI

/// One service of a profile: what the grant gives, and how.
struct ServiceRow: View {
    let service: ServiceView

    var body: some View {
        IconRow(title: service.title, subtitle: service.detail) {
            ServiceIcon(kind: service.kind, name: service.name, host: service.host)
        } accessory: {
            HStack(spacing: 4) {
                if service.isLease {
                    Badge(String(localized: "Lease"), color: .blue)
                        .help(Text("While your Mac sleeps, the sandbox keeps this credential in memory until the credential or the grant ends."))
                }
                if service.isWeak {
                    Badge(String(localized: "Static"), color: .orange)
                        .help(Text("A copy of a static credential keeps all its rights until you change it."))
                }
            }
        }
        .help(service.rights.map { Text($0.joined(separator: " · ")) } ?? Text(service.title))
    }
}

/// One row of a list: an icon, a title, a short subtitle, and an accessory at the trailing edge. Each list of the app
/// uses it, so icons, text and controls line up from row to row.
struct IconRow<Icon: View, Accessory: View>: View {
    let title: String
    var subtitle: String?
    @ViewBuilder let icon: Icon
    @ViewBuilder let accessory: Accessory

    var body: some View {
        HStack(spacing: 12) {
            icon
            VStack(alignment: .leading, spacing: 1) {
                Text(title)
                if let subtitle, !subtitle.isEmpty {
                    Text(subtitle)
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
            }
            Spacer(minLength: 12)
            accessory
        }
        .frame(minHeight: 34)
    }
}

/// The real logo of a service, from its site, or a symbol tile until the logo arrives and when it has none.
struct ServiceIcon: View {
    let kind: String
    var name: String?
    var host: String?
    var size: CGFloat = 28

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: size * 0.27, style: .continuous)
        if let logo = LogoStore.shared.logo(for: host ?? (kind == "github" ? "github.com" : nil)) {
            Image(nsImage: logo.image)
                .resizable()
                .interpolation(.high)
                .aspectRatio(contentMode: .fit)
                .padding(logo.opaque ? 0 : size * 0.16)
                .frame(width: size, height: size)
                .background(logo.opaque ? Color.clear : Color.white, in: shape)
                .clipShape(shape)
                .overlay(shape.strokeBorder(.separator, lineWidth: 0.5))
                .accessibilityHidden(true)
        } else {
            SymbolTile(kind: kind, name: name, size: size)
        }
    }
}

/// The symbol of a service on a tile of its color, as System Settings shows its panes.
struct SymbolTile: View {
    let symbol: String
    let color: Color
    var size: CGFloat = 28

    init(symbol: String, color: Color, size: CGFloat = 28) {
        self.symbol = symbol
        self.color = color
        self.size = size
    }

    init(kind: String, name: String? = nil, size: CGFloat = 28) {
        self.init(symbol: Self.symbol(kind, name: name), color: Self.color(kind, name: name), size: size)
    }

    var body: some View {
        Image(systemName: symbol)
            .font(.system(size: size * 0.48, weight: .semibold))
            .foregroundStyle(.white)
            .frame(width: size, height: size)
            .background(color.gradient, in: .rect(cornerRadius: size * 0.27, style: .continuous))
            .accessibilityHidden(true)
    }

    static func symbol(_ kind: String, name: String? = nil) -> String {
        switch (kind, name) {
        case ("github", _): "arrow.triangle.branch"
        case ("mcp", "linear"): "checklist"
        case ("mcp", _): "puzzlepiece.extension.fill"
        case ("key", _): "key.horizontal.fill"
        case ("secrets", _): "key.fill"
        case ("egress", _): "network"
        default: "circle.fill"
        }
    }

    static func color(_ kind: String, name: String? = nil) -> Color {
        switch (kind, name) {
        case ("github", _): Color(white: 0.2)
        case ("mcp", "linear"): .indigo
        case ("mcp", _): .purple
        case ("key", _): .orange
        case ("secrets", _): .yellow
        case ("egress", _): .blue
        default: .gray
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
            .font(.caption.weight(.medium))
            .padding(.horizontal, 7)
            .padding(.vertical, 2)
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

