import MunikeyKit
import SwiftUI

/// The profiles as cards: what each one gives, and a button that edits it in the app. The file stays one click away.
struct ProfilesSettings: View {
    @Environment(BrokerModel.self) private var model
    @ViewState private var editing: ProfileEdit?
    @ViewState private var creating = false

    var body: some View {
        VStack(spacing: 0) {
            ScrollView {
                VStack(spacing: 14) {
                    if let error = model.profilesError {
                        Label(error, systemImage: "exclamationmark.triangle.fill")
                            .foregroundStyle(.red)
                            .textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                    if model.profiles.isEmpty && model.profilesError == nil {
                        EmptyState(symbol: "person.2.fill", color: .accentColor, title: String(localized: "No Profiles"),
                                   text: String(localized: "Connect an account, and Munikey makes the profile dev for it.")) {
                            EmptyView()
                        }
                    }
                    ForEach(model.profiles) { profile in
                        ProfileCard(profile: profile) {
                            editing = model.profileEdits.first { $0.name == profile.name }
                        }
                    }
                }
                .padding(20)
            }
            .scrollEdgeEffectStyle(.soft, for: .bottom)
            HStack(spacing: 8) {
                Button("Open the File") { Task { await model.openProfilesFile() } }
                    .buttonStyle(.glass)
                Spacer()
                Button {
                    creating = true
                } label: {
                    Label("New Profile", systemImage: "plus")
                }
                .buttonStyle(.glassProminent)
            }
            .controlSize(.large)
            .padding(.horizontal, 20)
            .padding(.vertical, 14)
        }
        .task { await model.loadProfiles() }
        .sheet(item: $editing) { ProfileEditor(original: $0) }
        .sheet(isPresented: $creating) { ProfileEditor(original: nil) }
    }
}

/// One profile: its name, its longest grant, and each service that it gives.
private struct ProfileCard: View {
    let profile: Profile
    let edit: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(alignment: .center, spacing: 10) {
                VStack(alignment: .leading, spacing: 2) {
                    Text(profile.name).font(.title3.weight(.semibold))
                    Text("Grants of up to \(Format.length(seconds: profile.maxSeconds))")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button("Edit…", action: edit)
                    .buttonStyle(.glass)
            }
            Divider()
            VStack(alignment: .leading, spacing: 10) {
                ForEach(profile.services, id: \.self) { ServiceRow(service: $0) }
            }
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.fill.quinary, in: .rect(cornerRadius: 20, style: .continuous))
    }
}

/// Edits one profile, or makes a new one: its name, its longest grant, and what it gives of each connected account.
struct ProfileEditor: View {
    @Environment(BrokerModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    let original: ProfileEdit?

    @ViewState private var name = ""
    @ViewState private var maxSeconds: Int64 = 86_400
    @ViewState private var github = false
    @ViewState private var allRepositories = true
    @ViewState private var repositories: Set<String> = []
    @ViewState private var permissions: [String: String] = [:]
    @ViewState private var lease = true
    @ViewState private var servers: [String: MCPEdit] = [:]
    @ViewState private var keys: Set<String> = []
    @ViewState private var egress = true
    @ViewState private var search = ""
    @ViewState private var addingKey: String?
    @ViewState private var failure: String?
    @ViewState private var confirmingDelete = false
    @ViewState private var loaded = false

    private static let lengths: [Int64] = [3_600, 7_200, 14_400, 28_800, 86_400, 259_200, 604_800]
    private static let permissionNames = ["contents", "pull_requests", "issues", "workflows", "actions", "checks", "statuses"]

    private var app: ConnectionInfo? { model.connections.first { $0.kind == "github" && $0.connected } }
    private var mcpServers: [ConnectionInfo] { model.connections.filter { $0.kind == "mcp" && $0.connected } }
    private var connectedKeys: [ConnectionInfo] { model.connections.filter { $0.kind == "key" && $0.connected } }

    var body: some View {
        VStack(spacing: 0) {
            Form {
                Section {
                    TextField("Name", text: $name, prompt: Text(verbatim: "dev"))
                    Picker("Longest Grant", selection: $maxSeconds) {
                        ForEach(Self.lengths, id: \.self) { Text(Format.length(seconds: $0)).tag($0) }
                    }
                }
                Section {
                    Picker("While Your Mac Sleeps", selection: $lease) {
                        Text("Keep Working").tag(true)
                        Text("Stop").tag(false)
                    }
                } footer: {
                    Text(lease
                         ? "The sandbox keeps each credential in memory until it ends: a GitHub token for up to an hour, an MCP sign-in until its token ends, and an API key until the grant ends."
                         : "Each credential stays on this Mac. Agents stop while it sleeps, and a revoke ends each credential at once.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
                if let app {
                    githubSection(app)
                }
                if !mcpServers.isEmpty {
                    Section("MCP Servers") {
                        ForEach(mcpServers) { serverRows($0) }
                    }
                }
                keysSection
                Section {
                    IconRow(title: String(localized: "Add Credentials to Requests"),
                            subtitle: String(localized: "The proxy in the sandbox puts each token and key into the requests to its host")) {
                        SymbolTile(kind: "egress")
                    } accessory: {
                        Toggle("Add Credentials to Requests", isOn: keys.isEmpty ? $egress : .constant(true))
                            .labelsHidden()
                            .disabled(!keys.isEmpty)
                    }
                } footer: {
                    if let custom = original?.custom, !custom.isEmpty {
                        Text("The file also sets \(custom.joined(separator: ", ")). Munikey keeps them.")
                            .font(.callout)
                            .foregroundStyle(.secondary)
                    }
                }
                if let failure {
                    Section {
                        Label(failure, systemImage: "exclamationmark.triangle.fill")
                            .foregroundStyle(.red)
                            .textSelection(.enabled)
                    }
                }
            }
            .formStyle(.grouped)
            HStack(spacing: 8) {
                if original != nil {
                    Button("Delete…", role: .destructive) { confirmingDelete = true }
                        .buttonStyle(.glass)
                }
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }
                    .buttonStyle(.glass)
                    .keyboardShortcut(.cancelAction)
                Button("Save") { Task { await save() } }
                    .buttonStyle(.glassProminent)
                    .keyboardShortcut(.defaultAction)
                    .disabled(name.trimmingCharacters(in: .whitespaces).isEmpty)
            }
            .controlSize(.large)
            .padding(16)
        }
        .frame(width: 560, height: 640)
        .onAppear(perform: load)
        .sheet(item: Binding(get: { addingKey.map(PresetChoice.init) }, set: { addingKey = $0?.id })) { choice in
            AddKeySheet(preset: choice.id) { keys.insert($0) }
        }
        .confirmationDialog("Delete the profile \(original?.name ?? "")?", isPresented: $confirmingDelete) {
            Button("Delete", role: .destructive) {
                Task {
                    if let name = original?.name {
                        failure = await model.deleteProfile(name)
                        if failure == nil { dismiss() }
                    }
                }
            }
        } message: {
            Text("An open grant of this profile keeps its rights until it ends.")
        }
    }

    // MARK: GitHub

    @ViewBuilder
    private func githubSection(_ app: ConnectionInfo) -> some View {
        Section("GitHub") {
            IconRow(title: "GitHub", subtitle: app.detail) {
                ServiceIcon(kind: "github", host: "github.com")
            } accessory: {
                Toggle("GitHub", isOn: $github).labelsHidden()
            }
            if github {
                Picker("Repositories", selection: $allRepositories) {
                    Text(app.all == true ? "All of \(owner(app))" : "All of the Installation").tag(true)
                    Text("Only These").tag(false)
                }
                if !allRepositories {
                    TextField("Search", text: $search, prompt: Text("Search the repositories"))
                    ForEach(filtered(app), id: \.self) { repository in
                        Toggle(repository, isOn: Binding(
                            get: { repositories.contains(repository) },
                            set: { if $0 { repositories.insert(repository) } else { repositories.remove(repository) } }))
                            .toggleStyle(.checkbox)
                    }
                }
                ForEach(Self.permissionNames.filter { app.permissions?[$0] != nil }, id: \.self) { permission in
                    Picker(title(of: permission), selection: Binding(
                        get: { permissions[permission] ?? "" },
                        set: { permissions[permission] = $0.isEmpty ? nil : $0 })) {
                        Text("No Access").tag("")
                        Text("Read").tag("read")
                        if app.permissions?[permission] == "write" {
                            Text("Write").tag("write")
                        }
                    }
                }
            }
        }
    }

    private func owner(_ app: ConnectionInfo) -> String {
        app.detail?.components(separatedBy: " · ").first ?? "the Account"
    }

    private func filtered(_ app: ConnectionInfo) -> [String] {
        let all = app.repositories ?? []
        let query = search.trimmingCharacters(in: .whitespaces).lowercased()
        let matches = query.isEmpty ? all : all.filter { $0.lowercased().contains(query) }
        // The chosen ones first, so a long list keeps them in sight.
        return Array((matches.filter(repositories.contains) + matches.filter { !repositories.contains($0) }).prefix(60))
    }

    private func title(of permission: String) -> String {
        switch permission {
        case "contents": String(localized: "Code")
        case "pull_requests": String(localized: "Pull Requests")
        case "issues": String(localized: "Issues")
        case "workflows": String(localized: "Workflows")
        case "actions": String(localized: "Actions")
        case "checks": String(localized: "Checks")
        case "statuses": String(localized: "Statuses")
        default: permission
        }
    }

    // MARK: MCP servers

    @ViewBuilder
    private func serverRows(_ server: ConnectionInfo) -> some View {
        let included = Binding(
            get: { servers[server.service] != nil },
            set: { servers[server.service] = $0 ? (servers[server.service] ?? MCPEdit()) : nil })
        IconRow(title: server.title, subtitle: server.detail) {
            ServiceIcon(kind: "mcp", name: server.service, host: server.host)
        } accessory: {
            Toggle(server.title, isOn: included).labelsHidden()
        }
        if let edit = servers[server.service] {
            TextField("Hide the Tools", text: patterns(server.service, \.denyTools), prompt: Text(verbatim: "delete_*"))
            TextField("Ask Before", text: patterns(server.service, \.askTools), prompt: Text(verbatim: "update_*"))
        }
    }

    private func patterns(_ server: String, _ path: WritableKeyPath<MCPEdit, [String]?>) -> Binding<String> {
        Binding(
            get: { servers[server]?[keyPath: path]?.joined(separator: ", ") ?? "" },
            set: { text in
                let list = text.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
                servers[server]?[keyPath: path] = list.isEmpty ? nil : list
            })
    }

    // MARK: Keys

    private var keysSection: some View {
        Section("API Keys") {
            ForEach(connectedKeys) { key in
                IconRow(title: key.title, subtitle: key.service) {
                    ServiceIcon(kind: "key", name: key.service, host: key.host)
                } accessory: {
                    Toggle(key.title, isOn: Binding(
                        get: { keys.contains(key.service) },
                        set: { if $0 { keys.insert(key.service) } else { keys.remove(key.service) } }))
                        .labelsHidden()
                }
            }
            ForEach(missingPresets, id: \.preset) { missing in
                IconRow(title: missing.title, subtitle: missing.suggestion == nil ? String(localized: "Not added") : String(localized: "The key of munito login")) {
                    ServiceIcon(kind: "key", host: missing.host)
                } accessory: {
                    if let suggestion = missing.suggestion {
                        Button("Add") {
                            Task {
                                if await model.addKey(KeyRequest(preset: missing.preset, from: suggestion)) {
                                    keys.insert(missing.name)
                                }
                            }
                        }
                        .buttonStyle(.glass)
                    } else {
                        Button("Add…") { addingKey = missing.preset }
                            .buttonStyle(.glass)
                    }
                }
            }
        }
    }

    private struct Missing {
        let preset, name, title, host: String
        let suggestion: String?
    }

    /// The known APIs whose key is not connected yet, Munito first.
    private var missingPresets: [Missing] {
        AddKeySheet.presets.compactMap { preset, title in
            guard let (name, host) = AddKeySheet.presetKeys[preset], !connectedKeys.contains(where: { $0.service == name }) else { return nil }
            let suggestion = model.connections.first { $0.service == name && !$0.connected }?.suggestion
            return Missing(preset: preset, name: name, title: title, host: host, suggestion: suggestion)
        }
    }

    // MARK: Load and save

    private func load() {
        guard !loaded else { return }
        loaded = true
        guard let original else {
            // A new profile gives each connected account, as the profile dev does.
            github = app != nil
            servers = Dictionary(uniqueKeysWithValues: mcpServers.map { ($0.service, MCPEdit()) })
            keys = Set(connectedKeys.map(\.service))
            permissions = defaultPermissions()
            maxSeconds = 28_800
            return
        }
        name = original.name
        maxSeconds = original.maxGrant.flatMap(Self.seconds) ?? 86_400
        if let edit = original.github {
            github = true
            allRepositories = (edit.repositories ?? []).isEmpty
            repositories = Set(edit.repositories ?? [])
            permissions = edit.permissions ?? defaultPermissions()
        }
        lease = original.away != "tunnel"
        servers = original.mcp ?? [:]
        keys = Set(original.keys ?? [])
        egress = original.egress
    }

    /// The rights to write code, pull requests and issues, as far as the app has them.
    private func defaultPermissions() -> [String: String] {
        var result: [String: String] = [:]
        for name in ["contents", "pull_requests", "issues"] {
            if let level = app?.permissions?[name] { result[name] = level }
        }
        return result
    }

    private func save() async {
        let edit = ProfileEdit(
            name: name.trimmingCharacters(in: .whitespaces).lowercased(),
            maxGrant: "\(maxSeconds)s",
            away: lease ? "lease" : "tunnel",
            egress: egress || !keys.isEmpty,
            github: github ? GitHubEdit(repositories: allRepositories ? nil : repositories.sorted(),
                                        permissions: permissions.isEmpty ? nil : permissions) : nil,
            mcp: servers.isEmpty ? nil : servers,
            keys: keys.isEmpty ? nil : keys.sorted())
        failure = await model.saveProfile(edit, original: original?.name)
        if failure == nil { dismiss() }
    }

    /// Reads a duration of Go, such as 24h0m0s or 90m.
    static func seconds(_ text: String) -> Int64? {
        var total: Double = 0, number = ""
        for character in text {
            if character.isNumber || character == "." {
                number.append(character)
                continue
            }
            guard let value = Double(number) else { return nil }
            switch character {
            case "h": total += value * 3600
            case "m": total += value * 60
            case "s": total += value
            default: return nil
            }
            number = ""
        }
        return total > 0 ? Int64(total) : nil
    }
}

private struct PresetChoice: Identifiable {
    let id: String
}
