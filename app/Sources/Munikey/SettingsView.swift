import MunikeyKit
import SwiftUI

struct SettingsView: View {
    var body: some View {
        TabView {
            GeneralSettings()
                .tabItem { Label("General", systemImage: "gearshape") }
            ConnectionsSettings()
                .tabItem { Label("Connections", systemImage: "link") }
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
            Section("Service") {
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
                    LabeledContent("Allow Munikey in Login Items to finish.") {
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
                Text("Paste the command in Terminal to put munikey on your PATH. It uses the munikey command inside this app.")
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

private struct ConnectionsSettings: View {
    @Environment(BrokerModel.self) private var model
    @AppStorage("githubOrganization") private var organization = ""
    @ViewState private var serverURL = ""

    var body: some View {
        Form {
            Section {
                ForEach(model.connections) { connection in
                    ConnectionRow(connection: connection, organization: connection.kind == "github" ? $organization : nil)
                }
            } footer: {
                Text("Munikey makes a GitHub App of your own and keeps its key in your Keychain. An MCP server needs no app: you sign in once.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Section("Add an MCP Server") {
                HStack {
                    TextField("Address", text: $serverURL, prompt: Text("https://mcp.example.com/mcp"))
                        .textFieldStyle(.roundedBorder)
                        .onSubmit(addServer)
                    Button("Connect…", action: addServer)
                        .disabled(URL(string: serverURL)?.host() == nil || model.connecting != nil)
                }
                if !model.connections.contains(where: { $0.service == "linear" }) {
                    LabeledContent("Linear") {
                        Button("Connect…") { Task { await model.connect(ConnectRequest(service: "linear", name: "linear")) } }
                            .disabled(model.connecting != nil)
                    }
                }
            }
            AddKeySection()
            if let error = model.connectError {
                Section {
                    Label(error, systemImage: "exclamationmark.triangle")
                        .foregroundStyle(.red)
                        .textSelection(.enabled)
                }
            }
        }
        .formStyle(.grouped)
        .task { await model.loadConnections() }
    }

    private func addServer() {
        let address = serverURL.trimmingCharacters(in: .whitespaces)
        guard URL(string: address)?.host() != nil else { return }
        Task {
            await model.connect(ConnectRequest(service: "mcp", url: address))
            if model.connectError == nil { serverURL = "" }
        }
    }
}

private struct AddKeySection: View {
    @Environment(BrokerModel.self) private var model
    @ViewState private var preset = "openai"
    @ViewState private var name = ""
    @ViewState private var host = ""
    @ViewState private var key = ""

    private static let presets = [("openai", "OpenAI"), ("anthropic", "Anthropic"), ("gemini", "Gemini"), ("munito", "Munito"), ("", "Other")]

    var body: some View {
        Section {
            Picker("API", selection: $preset) {
                ForEach(Self.presets, id: \.0) { Text($0.1).tag($0.0) }
            }
            if preset.isEmpty {
                TextField("Variable", text: $name, prompt: Text("ACME_API_KEY"))
                TextField("Host", text: $host, prompt: Text("api.acme.com"))
            }
            HStack {
                SecureField("Key", text: $key)
                Button("Add") {
                    let request = preset.isEmpty
                        ? KeyRequest(name: name, host: host, key: key)
                        : KeyRequest(preset: preset, key: key)
                    Task {
                        if await model.addKey(request) {
                            key = ""
                        }
                    }
                }
                .disabled(key.isEmpty || (preset.isEmpty && (name.isEmpty || host.isEmpty)))
            }
        } header: {
            Text("Add an API Key")
        } footer: {
            Text("The key stays in your Keychain. The sandbox gets a placeholder, and the proxy puts the key in each request to the host.")
                .font(.caption)
                .foregroundStyle(.secondary)
        }
    }
}

private struct ConnectionRow: View {
    @Environment(BrokerModel.self) private var model
    let connection: ConnectionInfo
    let organization: Binding<String>?

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .firstTextBaseline) {
                Image(systemName: ServiceRow.symbol(connection.kind, name: connection.service))
                    .foregroundStyle(.secondary)
                    .frame(width: 20)
                VStack(alignment: .leading, spacing: 2) {
                    Text(connection.title).font(.headline)
                    Text(connection.connected ? (connection.detail ?? "") : String(localized: "Not connected"))
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Spacer()
                if model.connecting == connection.service {
                    ProgressView().controlSize(.small)
                    Text("Finish in your browser…").font(.callout).foregroundStyle(.secondary)
                } else {
                    if connection.connected {
                        if let manage = connection.manage.flatMap(URL.init(string:)) {
                            Button("Repositories…") { NSWorkspace.shared.open(manage) }
                        }
                        Button("Disconnect", role: .destructive) {
                            Task { await model.disconnect(service: connection.service) }
                        }
                    }
                    if connection.kind != "key" {
                        Button(connection.connected ? "Connect Again…" : "Connect…") { Task { await model.connect(request) } }
                            .buttonStyle(.borderedProminent)
                            .disabled(model.connecting != nil)
                    }
                }
            }
            if let organization, !connection.connected {
                TextField("Organization", text: organization, prompt: Text("Your own account"))
                    .textFieldStyle(.roundedBorder)
                    .frame(maxWidth: 260)
                    .padding(.leading, 28)
            }
        }
        .padding(.vertical, 4)
    }

    private var request: ConnectRequest {
        if connection.kind == "github" {
            let owner = organization?.wrappedValue.trimmingCharacters(in: .whitespaces) ?? ""
            return ConnectRequest(service: "github", owner: owner.isEmpty ? nil : owner)
        }
        return ConnectRequest(service: "mcp", url: connection.url, name: connection.service)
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
                                       description: Text("Connect GitHub or an MCP server, and Munikey makes a profile for them."))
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
                Text("Munikey reads the file again for each grant.")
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
