import BrokerKit
import SwiftUI

struct SettingsView: View {
    var body: some View {
        TabView {
            GeneralSettings()
                .tabItem { Label("General", systemImage: "gearshape") }
            ProfilesSettings()
                .tabItem { Label("Profiles", systemImage: "person.2") }
            ActivitySettings()
                .tabItem { Label("Activity", systemImage: "list.bullet.rectangle") }
        }
        .frame(width: 640, height: 460)
    }
}

private struct GeneralSettings: View {
    @Environment(BrokerModel.self) private var model
    @Environment(LoginItem.self) private var loginItem
    @ViewState private var loginError: String?

    var body: some View {
        Form {
            Section("Broker") {
                LabeledContent("Status") {
                    HStack(spacing: 6) {
                        StatusDot(state: model.connection == .connected ? .connected : .waiting)
                        Text(statusText)
                    }
                }
                if let status = model.status {
                    LabeledContent("Version", value: status.version)
                    LabeledContent("Approvals", value: status.app
                        ? String(localized: "In this app, with \(Authenticator.hasTouchID ? "Touch ID" : "your password")")
                        : String(localized: "In a dialog"))
                    if let error = status.configError {
                        LabeledContent("Profiles") {
                            Text(error).foregroundStyle(.red).textSelection(.enabled)
                        }
                    }
                }
            }
            Section("Startup") {
                Toggle("Open at Login", isOn: Binding(
                    get: { loginItem.isEnabled || loginItem.needsApproval },
                    set: { enabled in
                        do {
                            try loginItem.set(enabled)
                            loginError = nil
                        } catch {
                            loginError = error.localizedDescription
                        }
                    }))
                if loginItem.needsApproval {
                    LabeledContent("Allow Munito Broker in Login Items to finish.") {
                        Button("Open System Settings") { loginItem.openSystemSettings() }
                    }
                }
                if let loginError {
                    Text(loginError).foregroundStyle(.red).font(.callout)
                }
            }
            Section("Files") {
                LabeledContent("Profiles") {
                    PathActions(url: Files.configURL) { try? Files.openConfig() }
                }
                LabeledContent("Activity Log") {
                    PathActions(url: Files.auditURL, open: nil)
                }
            }
            Section {
                if let command = Files.installCommand {
                    LabeledContent("Command-Line Tool") {
                        Button("Copy Install Command") { Files.copy(command) }
                    }
                }
            } footer: {
                Text("Paste the command in Terminal to put munito-broker on your PATH. It uses the broker inside this app.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
        .formStyle(.grouped)
        .onAppear { loginItem.refresh() }
        .task { await model.refresh() }
    }

    private var statusText: String {
        switch model.connection {
        case .connected: String(localized: "Running")
        case .starting: String(localized: "Starting")
        case .unavailable(let message): message
        }
    }
}

private struct PathActions: View {
    let url: URL
    let open: (() -> Void)?

    var body: some View {
        HStack {
            Text(url.path(percentEncoded: false).replacingOccurrences(of: NSHomeDirectory(), with: "~"))
                .foregroundStyle(.secondary)
                .lineLimit(1)
                .truncationMode(.middle)
                .textSelection(.enabled)
            if let open {
                Button("Open", action: open)
            }
            Button {
                Files.reveal(url)
            } label: {
                Image(systemName: "folder")
            }
            .help(Text("Show in Finder"))
            .accessibilityLabel(Text("Show in Finder"))
        }
    }
}

private struct ProfilesSettings: View {
    @Environment(BrokerModel.self) private var model

    var body: some View {
        VStack(spacing: 0) {
            if let error = model.profilesError {
                ContentUnavailableView {
                    Label("The Profiles Have a Problem", systemImage: "exclamationmark.triangle")
                } description: {
                    Text(error).textSelection(.enabled)
                }
            } else if model.profiles.isEmpty {
                ContentUnavailableView("No Profiles", systemImage: "person.badge.key",
                                       description: Text("A profile names the rights that a grant gives."))
            } else {
                List {
                    ForEach(model.profiles) { profile in
                        Section {
                            ForEach(profile.services, id: \.self) { ServiceRow(service: $0).padding(.vertical, 2) }
                        } header: {
                            HStack {
                                Text(profile.name).font(.headline)
                                Spacer()
                                Text("Grants of up to \(Format.length(seconds: profile.maxSeconds))")
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                }
                .listStyle(.inset(alternatesRowBackgrounds: false))
            }
            Divider()
            HStack {
                Text("The broker reads the file again for each grant.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Spacer()
                Button("Reload") { Task { await model.loadProfiles() } }
                Button("Edit Profiles…") { try? Files.openConfig() }
            }
            .padding(12)
        }
        .task { await model.loadProfiles() }
    }
}

private struct ActivitySettings: View {
    @Environment(BrokerModel.self) private var model

    private struct Row: Identifiable {
        let id: Int
        let event: AuditEvent
    }

    var body: some View {
        VStack(spacing: 0) {
            if model.audit.isEmpty {
                ContentUnavailableView("No Activity", systemImage: "list.bullet.rectangle",
                                       description: Text("Each grant, credential and tool call appears here."))
            } else {
                Table(model.audit.enumerated().map { Row(id: $0.offset, event: $0.element) }) {
                    TableColumn("Time") { Text($0.event.time, format: .dateTime.month(.abbreviated).day().hour().minute().second()) }
                        .width(min: 150, ideal: 170)
                    TableColumn("Event") { Text($0.event.event) }.width(min: 50, ideal: 60)
                    TableColumn("Sandbox") { Text(Format.target($0.event.target ?? "")) }
                    TableColumn("Service") { Text($0.event.service ?? "") }.width(min: 50, ideal: 60)
                    TableColumn("Detail") { Text($0.event.detail ?? "").help($0.event.detail ?? "") }
                    TableColumn("Outcome") { row in
                        Text(row.event.outcome ?? "")
                            .foregroundStyle(row.event.outcome == "refused" || row.event.outcome == "denied" || row.event.outcome == "failed" ? .red : .primary)
                    }
                    .width(min: 60, ideal: 70)
                }
            }
            Divider()
            HStack {
                Text("The activity stays on this Mac, and holds no credential.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Spacer()
                Button("Refresh") { Task { await model.loadAudit() } }
            }
            .padding(12)
        }
        .task { await model.loadAudit() }
    }
}
