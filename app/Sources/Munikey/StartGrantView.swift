import MunikeyKit
import SwiftUI

/// The window that starts a grant: a profile, one sandbox or all of them, and a length.
struct StartGrantView: View {
    @Environment(BrokerModel.self) private var model
    @Environment(\.dismissWindow) private var dismissWindow
    @Environment(\.openWindow) private var openWindow

    private enum Scope: Hashable { case one, all }

    @ViewState private var profileName = ""
    @ViewState private var scope = Scope.one
    @ViewState private var target = ""
    @ViewState private var seconds: Int64 = 28_800
    @ViewState private var working = false
    @ViewState private var failure: String?

    private var profile: Profile? { model.profiles.first { $0.name == profileName } }

    private var canStart: Bool {
        profile != nil && !working && (scope == .all || !target.trimmingCharacters(in: .whitespaces).isEmpty)
    }

    var body: some View {
        Group {
            if let error = model.profilesError {
                ContentUnavailableView {
                    Label("The Profiles Have a Problem", systemImage: "exclamationmark.triangle")
                } description: {
                    Text(error)
                } actions: {
                    Button("Open the File") { Task { await model.openProfilesFile() } }
                        .buttonStyle(.glass)
                }
            } else if model.profiles.isEmpty {
                EmptyState(symbol: "link", color: .accentColor, title: String(localized: "Connect Your Accounts"),
                           text: String(localized: "Connect GitHub, an MCP server or an API key, and Munikey makes a profile for them.")) {
                    Button("Set Up Munikey…") {
                        dismissWindow(id: WindowID.startGrant)
                        openWindow(id: WindowID.welcome)
                    }
                    .buttonStyle(.glassProminent)
                }
                .padding(.vertical, 24)
            } else {
                form
            }
        }
        .frame(width: 480)
        .task {
            await model.loadProfiles()
            if profile == nil, let first = model.profiles.first {
                profileName = first.name
                seconds = first.defaultSeconds
            }
        }
        .onChange(of: profileName) {
            if let profile { seconds = profile.defaultSeconds }
        }
    }

    private var form: some View {
        Form {
            Section {
                Picker("Profile", selection: $profileName) {
                    ForEach(model.profiles) { Text($0.name).tag($0.name) }
                }
                Picker("Give To", selection: $scope) {
                    Text("One Sandbox").tag(Scope.one)
                    Text("All Sandboxes").tag(Scope.all)
                }
                .pickerStyle(.segmented)
                if scope == .one {
                    TextField("SSH Destination", text: $target, prompt: Text("host, or user@host"))
                        .textContentType(.URL)
                        .autocorrectionDisabled()
                }
                Picker("For", selection: $seconds) {
                    ForEach(Format.lengths(maxSeconds: profile?.maxSeconds ?? 28_800), id: \.self) {
                        Text(Format.length(seconds: $0)).tag($0)
                    }
                }
            } footer: {
                if scope == .one {
                    Text("The destination is what you give to ssh: a host, user@host, or a host of your SSH configuration.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
            if scope == .all {
                Section {
                    Label("Each sandbox that you attach later gets these rights with no prompt.", systemImage: "exclamationmark.triangle.fill")
                        .foregroundStyle(.orange)
                }
            }
            if let profile {
                Section("Rights") {
                    ForEach(profile.services, id: \.self) { ServiceRow(service: $0) }
                }
            }
            if let failure {
                Section {
                    Label(failure, systemImage: "exclamationmark.circle")
                        .foregroundStyle(.red)
                        .textSelection(.enabled)
                }
            }
        }
        .formStyle(.grouped)
        .scrollDisabled(true)
        .fixedSize(horizontal: false, vertical: true)
        .safeAreaInset(edge: .bottom) {
            HStack {
                if working {
                    ProgressView().controlSize(.small)
                    Text(scope == .one ? "Connecting to the sandbox…" : "Starting…")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                GlassEffectContainer(spacing: 8) {
                    HStack(spacing: 8) {
                        Button("Cancel") { dismissWindow(id: WindowID.startGrant) }
                            .buttonStyle(.glass)
                            .keyboardShortcut(.cancelAction)
                        Button("Start Grant") { start() }
                            .buttonStyle(.glassProminent)
                            .keyboardShortcut(.defaultAction)
                            .disabled(!canStart)
                    }
                    .controlSize(.large)
                }
            }
            .padding(.horizontal, 20)
            .padding(.bottom, 16)
        }
    }

    private func start() {
        guard let profile else { return }
        working = true
        failure = nil
        Task {
            defer { working = false }
            do {
                let destination = target.trimmingCharacters(in: .whitespaces)
                if try await model.startGrant(profile: profile, target: destination, all: scope == .all, seconds: seconds) != nil {
                    dismissWindow(id: WindowID.startGrant)
                }
            } catch {
                failure = error.localizedDescription
            }
        }
    }
}
