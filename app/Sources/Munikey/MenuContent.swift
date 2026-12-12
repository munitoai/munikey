import AppKit
import MunikeyKit
import SwiftUI

/// The window of the menu bar item: the open grants, and the commands of the app.
struct MenuContent: View {
    @Environment(BrokerModel.self) private var model
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            header
                .padding(.horizontal, 14)
                .padding(.top, 12)
                .padding(.bottom, 8)
            Divider()
            content
                .padding(.vertical, 6)
            Divider()
            commands
                .padding(6)
        }
        .frame(width: 340)
        .task { await model.refresh() }
    }

    private var header: some View {
        HStack {
            Text("Munikey").font(.headline)
            Spacer()
            switch model.connection {
            case .connected:
                if !model.grants.isEmpty {
                    Text("^[\(model.grants.count) open grant](inflect: true)")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
            case .starting:
                ProgressView().controlSize(.small)
            case .unavailable:
                Image(systemName: "exclamationmark.triangle.fill")
                    .foregroundStyle(.yellow)
                    .accessibilityLabel(Text("The Munikey service does not run"))
            }
        }
    }

    @ViewBuilder
    private var content: some View {
        switch model.connection {
        case .unavailable(let message):
            VStack(alignment: .leading, spacing: 8) {
                Text("The Munikey service does not run").font(.headline)
                Text(message)
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                Button("Try Again") { model.retry() }
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 6)
        case .starting where model.grants.isEmpty:
            Text("Connecting to the Munikey service…")
                .foregroundStyle(.secondary)
                .frame(maxWidth: .infinity)
                .padding(20)
        default:
            if model.grants.isEmpty {
                VStack(spacing: 6) {
                    Image(systemName: "key.horizontal")
                        .font(.system(size: 28))
                        .foregroundStyle(.tertiary)
                        .accessibilityHidden(true)
                    Text("No Open Grants").font(.headline)
                    Text("Start a grant to give an agent in a sandbox the rights of one profile.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .frame(maxWidth: .infinity)
                .padding(.horizontal, 24)
                .padding(.vertical, 18)
            } else {
                ScrollView {
                    VStack(spacing: 2) {
                        ForEach(model.grants) { GrantRow(grant: $0) }
                    }
                }
                .frame(maxHeight: 360)
                .fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    private var commands: some View {
        VStack(spacing: 0) {
            Button {
                openWindow(id: WindowID.startGrant)
                bringToFront()
            } label: {
                Label("Start Grant…", systemImage: "plus")
            }
            .disabled(model.connection != .connected)
            if model.grants.count > 1 {
                Button {
                    Task { await model.revokeAll() }
                } label: {
                    Label("Revoke All Grants", systemImage: "xmark.circle")
                }
            }
            SettingsLink {
                Label("Settings…", systemImage: "gearshape")
            }
            .simultaneousGesture(TapGesture().onEnded { bringToFront() })
            Divider().padding(.vertical, 4)
            Button {
                NSApp.terminate(nil)
            } label: {
                Label("Quit Munikey", systemImage: "power")
            }
            .keyboardShortcut("q")
        }
        .buttonStyle(MenuRowStyle())
        .labelStyle(.titleAndIcon)
    }
}

/// One open grant: its profile, its sandboxes, the time left, and a way to revoke it.
struct GrantRow: View {
    @Environment(BrokerModel.self) private var model
    let grant: Grant
    @ViewState private var hovering = false

    var body: some View {
        HStack(alignment: .top, spacing: 10) {
            StatusDot(state: worstState)
                .padding(.top, 5)
            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 6) {
                    Text(grant.profile).fontWeight(.semibold)
                    if grant.coversAllSandboxes {
                        Badge(String(localized: "All Sandboxes"), color: .orange)
                    }
                    Spacer(minLength: 4)
                    Text(timerInterval: Date.now...max(grant.expires, .now), countsDown: true)
                        .font(.callout)
                        .monospacedDigit()
                        .foregroundStyle(.secondary)
                        .accessibilityLabel(Text("Ends \(grant.expires, format: .relative(presentation: .named))"))
                }
                if grant.coversAllSandboxes && grant.attachments.isEmpty {
                    Text("No sandbox is attached yet")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                ForEach(grant.attachments, id: \.target) { attachment in
                    AttachmentLine(attachment: attachment)
                }
            }
            Button {
                Task { await model.revoke(grant) }
            } label: {
                Image(systemName: "xmark.circle.fill")
                    .symbolRenderingMode(.hierarchical)
            }
            .buttonStyle(.borderless)
            .help(Text("Revoke"))
            .accessibilityLabel(Text("Revoke the grant of \(grant.profile)"))
            .opacity(hovering ? 1 : 0.45)
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 7)
        .background(hovering ? Color.primary.opacity(0.06) : .clear, in: .rect(cornerRadius: 6))
        .onHover { hovering = $0 }
        .padding(.horizontal, 6)
        .contextMenu {
            Button("Revoke") { Task { await model.revoke(grant) } }
            Button("Copy Grant ID") { Files.copy(grant.id) }
        }
    }

    private var worstState: Attachment.State? {
        let states = grant.attachments.map(\.state)
        if states.contains(.waiting) { return .waiting }
        if states.contains(.connecting) { return .connecting }
        return states.isEmpty ? nil : .connected
    }
}

struct AttachmentLine: View {
    let attachment: Attachment

    var body: some View {
        HStack(spacing: 5) {
            Image(systemName: "server.rack")
                .font(.caption)
                .foregroundStyle(.secondary)
                .accessibilityHidden(true)
            Text(attachment.target)
                .font(.callout)
                .lineLimit(1)
                .truncationMode(.middle)
            switch attachment.state {
            case .connected:
                EmptyView()
            case .connecting:
                Text("connecting").font(.caption).foregroundStyle(.secondary)
            case .waiting:
                Text("reconnecting").font(.caption).foregroundStyle(.orange)
            }
        }
        .help(attachment.reason.map { Text($0) } ?? Text(attachment.target))
    }
}
