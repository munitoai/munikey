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
    /// The Touch ID check after a click on Start Grant. The form waits while it runs.
    @ViewState private var check: TouchIDCheck?
    /// A preview starts a grant for all sandboxes at once, as a click on Start Grant does.
    var startNow = false
    @Environment(\.controlActiveState) private var windowState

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
            if startNow {
                scope = .all
                start()
            }
        }
        .onChange(of: profileName) {
            if let profile { seconds = profile.defaultSeconds }
        }
        .onDisappear { check?.stop() }
    }

    private var form: some View {
        Form {
            Group {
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
                        TextField("SSH Destination", text: $target, prompt: Text("host, user@host, or sbx_…"))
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
                        Text("The destination is what you give to ssh: a host, user@host, or a host of your SSH configuration. The ID of a Munito sandbox works too, with munito login.")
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
            }
            .disabled(check != nil)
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
            HStack(spacing: 12) {
                if let check {
                    TouchIDGlyph(check: check)
                    Text(check.title(armed: String(localized: "Touch ID to Start"), passed: progress, windowKey: windowState == .key))
                        .font(.headline)
                        .fixedSize(horizontal: false, vertical: true)
                } else if working {
                    ProgressView().controlSize(.small)
                    Text(progress)
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                GlassEffectContainer(spacing: 8) {
                    HStack(spacing: 8) {
                        Button("Cancel") { cancel() }
                            .buttonStyle(.glass)
                            .keyboardShortcut(.cancelAction)
                        if let check {
                            TouchIDFallbackButton(check: check, retry: { runCheck(check) }, usePassword: usePassword)
                        } else {
                            Button("Start Grant") { start() }
                                .buttonStyle(.glassProminent)
                                .keyboardShortcut(.defaultAction)
                                .disabled(!canStart)
                        }
                    }
                    .controlSize(.large)
                }
            }
            .padding(.horizontal, 20)
            .padding(.bottom, 16)
        }
    }

    private var progress: String {
        scope == .one ? String(localized: "Connecting to the sandbox…") : String(localized: "Starting…")
    }

    private var destination: String { target.trimmingCharacters(in: .whitespaces) }

    private var reason: String? {
        guard let profile else { return nil }
        return BrokerModel.reason(profile: profile, target: destination, all: scope == .all, seconds: seconds)
    }

    /// Asks for Touch ID in the bar of the window, or for the password in the system window on a Mac with no Touch ID.
    private func start() {
        failure = nil
        if TouchIDCheck.isAvailable {
            let check = TouchIDCheck()
            self.check = check
            runCheck(check)
        } else {
            usePassword()
        }
    }

    private func runCheck(_ check: TouchIDCheck) {
        guard let reason else { return }
        Task {
            if await check.run(reason: reason) { await send() }
        }
    }

    private func usePassword() {
        guard let reason else { return }
        Task {
            if await Authenticator.confirm(reason: reason) { await send() }
        }
    }

    /// Esc stops the Touch ID check first, and closes the window after that.
    private func cancel() {
        if let check {
            check.stop()
            self.check = nil
        } else {
            dismissWindow(id: WindowID.startGrant)
        }
    }

    private func send() async {
        guard let profile else { return }
        working = true
        defer { working = false }
        do {
            try await model.startGrant(profile: profile, target: destination, all: scope == .all, seconds: seconds)
            dismissWindow(id: WindowID.startGrant)
        } catch {
            failure = error.localizedDescription
            check = nil
        }
    }
}
