import AppKit
import MunikeyKit
import SwiftUI

/// The first window: it installs Munikey, then connects the person's accounts.
struct WelcomeView: View {
    @Environment(BrokerModel.self) private var model
    @Environment(LoginItem.self) private var loginItem
    @Environment(CommandTool.self) private var command
    @Environment(\.dismissWindow) private var dismissWindow
    @ViewState private var installing = false
    @ViewState private var failure: String?
    /// The preview shows either step with no install.
    var installed = Installer.isInApplications || !Installer.isBundle

    var body: some View {
        VStack(spacing: 0) {
            hero
                .padding(.top, 40)
                .padding(.horizontal, 44)
            if installed {
                setup
            } else {
                install
            }
        }
        .frame(width: 600)
        // Once Munikey is installed, a closed welcome window counts as done, so it does not come back at each login.
        .onDisappear {
            if installed, !model.isPreview {
                UserDefaults.standard.set(true, forKey: Installer.welcomedKey)
            }
        }
        .task {
            guard installed, !model.isPreview else { return }
            await finishInstall()
            await model.loadConnections()
        }
    }

    private var hero: some View {
        VStack(spacing: 10) {
            Image(nsImage: NSApp.applicationIconImage)
                .resizable()
                .frame(width: 96, height: 96)
                .accessibilityHidden(true)
            Text(installed ? "Connect Your Accounts" : "Welcome to Munikey")
                .font(.largeTitle.weight(.bold))
            Text(installed
                 ? "Agents get short, narrow access to these, after your approval."
                 : "Just-in-time access for agents. Your keys stay on this Mac.")
                .font(.title3)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    // MARK: Install

    private var install: some View {
        VStack(spacing: 22) {
            VStack(alignment: .leading, spacing: 16) {
                InstallStep(symbol: "folder.fill", color: .blue, title: "Moves to Applications",
                            detail: "Munikey runs from your Applications folder.")
                InstallStep(symbol: "power", color: .green, title: "Opens at login",
                            detail: "It waits in the menu bar, so agents can ask for access.")
                InstallStep(symbol: "terminal.fill", color: Color(white: 0.25), title: "Adds the munikey command",
                            detail: "For grants from a terminal or a script.")
            }
            .padding(20)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(.fill.quinary, in: .rect(cornerRadius: 22, style: .continuous))
            if let failure {
                Label(failure, systemImage: "exclamationmark.triangle.fill")
                    .foregroundStyle(.red)
                    .font(.callout)
            }
            GlassEffectContainer(spacing: 10) {
                HStack(spacing: 10) {
                    Button("Not Now") { dismissWindow(id: WindowID.welcome) }
                        .buttonStyle(.glass)
                    Button {
                        Task { await moveAndRelaunch() }
                    } label: {
                        Text(installing ? "Installing…" : "Install Munikey")
                    }
                    .buttonStyle(.glassProminent)
                    .keyboardShortcut(.defaultAction)
                    .disabled(installing)
                }
                .controlSize(.large)
            }
        }
        .padding(.horizontal, 44)
        .padding(.top, 28)
        .padding(.bottom, 32)
    }

    private func moveAndRelaunch() async {
        installing = true
        defer { installing = false }
        do {
            let destination = try await Installer.moveToApplications()
            Installer.relaunch(at: destination)
        } catch {
            failure = error.localizedDescription
        }
    }

    // MARK: Setup

    private var setup: some View {
        VStack(spacing: 0) {
            Form {
                ConnectionsSections(compact: true)
                Section("This Mac") {
                    LoginItemRow()
                    CommandToolRow()
                }
            }
            .formStyle(.grouped)
            .scrollDisabled(true)
            .scrollContentBackground(.hidden)
            .fixedSize(horizontal: false, vertical: true)
            .padding(.horizontal, 16)
            HStack {
                Text("More services and API keys are in Settings.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                Spacer()
                Button("Done") {
                    UserDefaults.standard.set(true, forKey: Installer.welcomedKey)
                    dismissWindow(id: WindowID.welcome)
                }
                .buttonStyle(.glassProminent)
                .controlSize(.large)
                .keyboardShortcut(.defaultAction)
            }
            .padding(.horizontal, 36)
            .padding(.bottom, 28)
        }
        .padding(.top, 8)
    }

    /// Puts the command on the PATH and opens the app at login, once, after the move.
    private func finishInstall() async {
        await command.refresh()
        if case .installed = command.state {} else {
            await command.install()
        }
        let defaults = UserDefaults.standard
        if !defaults.bool(forKey: "loginItemOffered") {
            defaults.set(true, forKey: "loginItemOffered")
            try? loginItem.set(true)
        }
    }
}

private struct InstallStep: View {
    let symbol: String
    let color: Color
    let title: LocalizedStringKey
    let detail: LocalizedStringKey

    var body: some View {
        HStack(spacing: 14) {
            SymbolTile(symbol: symbol, color: color, size: 34)
            VStack(alignment: .leading, spacing: 2) {
                Text(title).font(.headline)
                Text(detail).font(.callout).foregroundStyle(.secondary)
            }
        }
    }
}

