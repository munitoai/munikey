import MunikeyKit
import SwiftUI

struct SettingsView: View {
    @AppStorage("settingsTab") private var tab = SettingsTab.connections

    var body: some View {
        TabView(selection: $tab) {
            Tab("General", systemImage: "gearshape", value: SettingsTab.general) { GeneralSettings() }
            Tab("Connections", systemImage: "link", value: SettingsTab.connections) { ConnectionsSettings() }
            Tab("Profiles", systemImage: "person.2", value: SettingsTab.profiles) { ProfilesSettings() }
            Tab("Activity", systemImage: "list.bullet.rectangle", value: SettingsTab.activity) { ActivitySettings() }
        }
        .frame(width: 660, height: 520)
    }
}

enum SettingsTab: String {
    case general, connections, profiles, activity
}

struct GeneralSettings: View {
    @Environment(BrokerModel.self) private var model
    @Environment(CommandTool.self) private var command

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
            Section("This Mac") {
                LoginItemRow()
                CommandToolRow()
            }
            Section("Files") {
                LabeledContent("Profiles") {
                    PathActions(url: Files.configURL) { Task { await model.openProfilesFile() } }
                }
                LabeledContent("Activity Log") {
                    PathActions(url: Files.auditURL, open: nil)
                }
            }
        }
        .formStyle(.grouped)
        .task {
            await model.refresh()
            await command.refresh()
        }
    }

    private var statusText: String {
        switch model.connection {
        case .connected: String(localized: "Running")
        case .starting: String(localized: "Starting")
        case .unavailable(let message): message
        }
    }
}

/// Where the munikey command is, and a button that puts it on the PATH.
struct CommandToolRow: View {
    @Environment(CommandTool.self) private var command

    var body: some View {
        IconRow(title: String(localized: "Command Line Tool"), subtitle: subtitle) {
            SymbolTile(symbol: "terminal.fill", color: Color(white: 0.25))
        } accessory: {
            switch command.state {
            case .installed:
                Text("Installed").foregroundStyle(.secondary)
            case .installing:
                ProgressView().controlSize(.small)
            case .unknown, .failed:
                Button("Install") { Task { await command.install() } }
                    .buttonStyle(.glass)
            }
        }
    }

    private var subtitle: String {
        switch command.state {
        case .installed(let path): path.replacingOccurrences(of: NSHomeDirectory(), with: "~")
        case .failed(let message): message
        default: String(localized: "munikey, for a terminal or a script")
        }
    }
}

/// Opens the app at login.
struct LoginItemRow: View {
    @Environment(LoginItem.self) private var loginItem

    var body: some View {
        IconRow(title: String(localized: "Open at Login"),
                subtitle: loginItem.needsApproval ? String(localized: "Allow Munikey in System Settings, under Login Items") : nil) {
            SymbolTile(symbol: "power", color: .green)
        } accessory: {
            Toggle("Open at Login", isOn: Binding(get: { loginItem.isEnabled || loginItem.needsApproval },
                                                  set: { try? loginItem.set($0) }))
                .toggleStyle(.switch)
                .labelsHidden()
        }
        .onAppear { loginItem.refresh() }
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
                    .buttonStyle(.glass)
            }
            Button {
                Files.reveal(url)
            } label: {
                Image(systemName: "folder")
            }
            .buttonStyle(.glass)
            .buttonBorderShape(.circle)
            .help(Text("Show in Finder"))
            .accessibilityLabel(Text("Show in Finder"))
        }
    }
}

struct ConnectionsSettings: View {
    @Environment(BrokerModel.self) private var model

    var body: some View {
        Form {
            ConnectionsSections()
        }
        .formStyle(.grouped)
        .task { await model.loadConnections() }
    }
}

/// The connected accounts, and the ways to add one: in Settings and in the welcome window.
struct ConnectionsSections: View {
    @Environment(BrokerModel.self) private var model
    /// The welcome window shows GitHub and Linear only.
    var compact = false
    @ViewState private var addingServer = false
    @ViewState private var addingKey = false

    var body: some View {
        Section {
            ForEach(shown) { ConnectionRow(connection: $0) }
            if !model.connections.contains(where: { $0.service == "linear" }) {
                IconRow(title: "Linear", subtitle: String(localized: "Not connected")) {
                    ServiceIcon(kind: "mcp", name: "linear", host: "mcp.linear.app")
                } accessory: {
                    ConnectButton(service: "linear") {
                        Task { await model.connect(ConnectRequest(service: "linear", name: "linear")) }
                    }
                }
            }
        } header: {
            Text("Accounts")
        } footer: {
            if !compact {
                Text("Your keys stay in your Keychain. GitHub gets an app of your own, and an MCP server needs only your sign-in.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
            }
        }
        if !compact {
            Section("Add") {
                IconRow(title: String(localized: "MCP Server"), subtitle: String(localized: "Any remote server with an OAuth sign-in")) {
                    SymbolTile(kind: "mcp")
                } accessory: {
                    Button("Add…") { addingServer = true }
                        .buttonStyle(.glass)
                }
                IconRow(title: String(localized: "API Key"), subtitle: String(localized: "OpenAI, Anthropic, Gemini, Munito, or any host")) {
                    SymbolTile(kind: "key")
                } accessory: {
                    Button("Add…") { addingKey = true }
                        .buttonStyle(.glass)
                }
            }
        }
        if let error = model.connectError {
            Section {
                Label(error, systemImage: "exclamationmark.triangle.fill")
                    .foregroundStyle(.red)
                    .textSelection(.enabled)
            }
        }
        EmptyView()
            .sheet(isPresented: $addingServer) { AddServerSheet() }
            .sheet(isPresented: $addingKey) { AddKeySheet() }
    }

    private var shown: [ConnectionInfo] {
        compact ? model.connections.filter { $0.kind == "github" || $0.service == "linear" } : model.connections
    }
}

/// The button of a service that is not connected: Connect, or a spinner while the browser has the flow.
private struct ConnectButton: View {
    @Environment(BrokerModel.self) private var model
    let service: String
    let action: () -> Void

    var body: some View {
        if model.connecting == service {
            ProgressView().controlSize(.small)
                .help(Text("Finish in your browser"))
        } else {
            Button("Connect…", action: action)
                .buttonStyle(.glass)
                .disabled(model.connecting != nil)
        }
    }
}

struct ConnectionRow: View {
    @Environment(BrokerModel.self) private var model
    let connection: ConnectionInfo
    @AppStorage("githubOrganization") private var organization = ""
    @ViewState private var choosingOwner = false
    @ViewState private var askingOrganization = false
    /// The person opened the repositories of the GitHub App at GitHub, so the row reads them again on the return.
    @ViewState private var choosingRepositories = false

    var body: some View {
        IconRow(title: connection.title,
                subtitle: connection.connected || connection.suggestion != nil ? connection.detail : String(localized: "Not connected")) {
            ServiceIcon(kind: connection.kind, name: connection.service, host: connection.host)
        } accessory: {
            if connection.connected {
                HStack(spacing: 10) {
                    ConnectedMark(text: connection.kind == "key" ? String(localized: "Saved") : String(localized: "Connected"))
                    actions
                }
            } else if let suggestion = connection.suggestion {
                Button("Add") {
                    Task { _ = await model.addKey(KeyRequest(preset: "munito", from: suggestion)) }
                }
                .buttonStyle(.glass)
            } else {
                ConnectButton(service: connection.service) {
                    if connection.kind == "github" {
                        choosingOwner = true
                    } else {
                        Task { await model.connect(request(owner: nil)) }
                    }
                }
            }
        }
        .confirmationDialog("Where should the GitHub App live?", isPresented: $choosingOwner) {
            Button("My Account") { Task { await model.connect(request(owner: nil)) } }
            Button("An Organization…") { askingOrganization = true }
        } message: {
            Text("Munikey makes a private GitHub App there. You then choose its repositories.")
        }
        .alert("GitHub Organization", isPresented: $askingOrganization) {
            TextField("Organization", text: $organization)
            Button("Connect") { Task { await model.connect(request(owner: organization)) } }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("The name of the organization, as in github.com/NAME. Only an owner or an app manager of the organization can make the app there.")
        }
    }

    private var actions: some View {
        Menu {
            if let manage = connection.manage.flatMap(URL.init(string:)) {
                Button("Choose Repositories…", systemImage: "folder.badge.gearshape") {
                    NSWorkspace.shared.open(manage)
                    choosingRepositories = true
                }
            }
            if connection.kind == "mcp" {
                Button("Sign In Again…", systemImage: "arrow.clockwise") { Task { await model.connect(request(owner: nil)) } }
            }
            Divider()
            Button("Disconnect", systemImage: "xmark.circle", role: .destructive) {
                Task { await model.disconnect(service: connection.service) }
            }
        } label: {
            Image(systemName: "ellipsis")
                .accessibilityLabel(Text("Actions of \(connection.title)"))
        }
        .menuIndicator(.hidden)
        .buttonStyle(.glass)
        .buttonBorderShape(.circle)
        .fixedSize()
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
            guard choosingRepositories else { return }
            choosingRepositories = false
            Task { await model.refreshGitHub() }
        }
    }

    private func request(owner: String?) -> ConnectRequest {
        if connection.kind == "github" {
            let owner = owner?.trimmingCharacters(in: .whitespaces) ?? ""
            return ConnectRequest(service: "github", owner: owner.isEmpty ? nil : owner)
        }
        return ConnectRequest(service: "mcp", url: connection.url, name: connection.service)
    }
}

/// The state of a connected account: a green check and a word, so it reads at a glance.
struct ConnectedMark: View {
    let text: String

    var body: some View {
        Label(text, systemImage: "checkmark.circle.fill")
            .labelStyle(.titleAndIcon)
            .font(.callout.weight(.medium))
            .foregroundStyle(.green)
            .symbolRenderingMode(.hierarchical)
    }
}

/// Connects a remote MCP server from its address.
private struct AddServerSheet: View {
    @Environment(BrokerModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @ViewState private var address = ""

    var body: some View {
        SheetLayout(title: String(localized: "Add an MCP Server"),
                    text: String(localized: "Munikey registers itself at the server, and you sign in once in your browser.")) {
            TextField("Address", text: $address, prompt: Text(verbatim: "https://mcp.notion.com/mcp"))
                .textFieldStyle(.roundedBorder)
                .onSubmit(connect)
        } actions: {
            Button("Cancel", role: .cancel) { dismiss() }
                .buttonStyle(.glass)
            Button("Connect…", action: connect)
                .buttonStyle(.glassProminent)
                .keyboardShortcut(.defaultAction)
                .disabled(URL(string: address)?.host() == nil)
        }
    }

    private func connect() {
        let url = address.trimmingCharacters(in: .whitespaces)
        guard URL(string: url)?.host() != nil else { return }
        dismiss()
        Task { await model.connect(ConnectRequest(service: "mcp", url: url)) }
    }
}

/// Keeps an API key in the Keychain, with the host whose requests get it.
struct AddKeySheet: View {
    @Environment(BrokerModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @ViewState private var preset: String
    /// Hears the name of the variable of the key that the sheet added.
    var onAdd: (String) -> Void = { _ in }

    init(preset: String = "openai", onAdd: @escaping (String) -> Void = { _ in }) {
        _preset = ViewState(wrappedValue: preset)
        self.onAdd = onAdd
    }
    @ViewState private var name = ""
    @ViewState private var host = ""
    @ViewState private var key = ""

    static let presets = [("munito", "Munito"), ("openai", "OpenAI"), ("anthropic", "Anthropic"), ("gemini", "Gemini"), ("", "Other")]
    /// The variable and the host of each preset, as the service knows them.
    static let presetKeys = ["munito": ("MUNITO_API_KEY", "api.munito.ai"), "openai": ("OPENAI_API_KEY", "api.openai.com"),
                             "anthropic": ("ANTHROPIC_API_KEY", "api.anthropic.com"),
                             "gemini": ("GEMINI_API_KEY", "generativelanguage.googleapis.com")]

    var body: some View {
        SheetLayout(title: String(localized: "Add an API Key"),
                    text: String(localized: "The key stays in your Keychain. The sandbox gets a placeholder, and the proxy puts the key in each request to the host.")) {
            Form {
                Picker("Service", selection: $preset) {
                    ForEach(Self.presets, id: \.0) { Text($0.1).tag($0.0) }
                }
                if preset.isEmpty {
                    TextField("Variable", text: $name, prompt: Text(verbatim: "ACME_API_KEY"))
                    TextField("Host", text: $host, prompt: Text(verbatim: "api.acme.com"))
                }
                SecureField("Key", text: $key, prompt: Text("Paste the key"))
            }
            .formStyle(.grouped)
            .scrollDisabled(true)
            .fixedSize(horizontal: false, vertical: true)
            .padding(.horizontal, -20)
        } actions: {
            Button("Cancel", role: .cancel) { dismiss() }
                .buttonStyle(.glass)
            Button("Add") {
                let request = preset.isEmpty ? KeyRequest(name: name, host: host, key: key) : KeyRequest(preset: preset, key: key)
                Task {
                    if await model.addKey(request) {
                        onAdd(preset.isEmpty ? name : (Self.presetKeys[preset]?.0 ?? name))
                        dismiss()
                    }
                }
            }
            .buttonStyle(.glassProminent)
            .keyboardShortcut(.defaultAction)
            .disabled(key.isEmpty || (preset.isEmpty && (name.isEmpty || host.isEmpty)))
        }
    }
}

/// The layout of each sheet: a title, a short text, the fields, and the buttons on the trailing edge.
struct SheetLayout<Content: View, Actions: View>: View {
    let title: String
    let text: String
    @ViewBuilder let content: Content
    @ViewBuilder let actions: Actions

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text(title).font(.title3.weight(.semibold))
            Text(text)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            content
            HStack(spacing: 8) {
                Spacer()
                actions
            }
            .controlSize(.large)
            .padding(.top, 4)
        }
        .padding(24)
        .frame(width: 440)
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
                    .buttonStyle(.glass)
            }
            .padding(12)
        }
        .task { await model.loadAudit() }
    }
}
