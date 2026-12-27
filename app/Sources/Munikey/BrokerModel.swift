import AppKit
import MunikeyKit
import Observation
import os

private let log = Logger(subsystem: "ai.munito.munikey", category: "broker")

/// The state of the app: the broker's grants and profiles, and the questions that wait for the person.
@MainActor @Observable
final class BrokerModel {
    static let shared = BrokerModel()

    enum Connection: Equatable {
        case starting
        case connected
        case unavailable(String)
    }

    private(set) var connection: Connection = .starting
    private(set) var status: BrokerStatus?
    private(set) var grants: [Grant] = []
    private(set) var profiles: [Profile] = []
    private(set) var profilesError: String?
    private(set) var audit: [AuditEvent] = []
    private(set) var connections: [ConnectionInfo] = []
    /// The profiles in the form that the editor edits.
    private(set) var profileEdits: [ProfileEdit] = []
    /// The service whose flow waits for the browser.
    private(set) var connecting: String?
    var connectError: String?
    /// The preview shows sample data, and never reaches a service.
    private(set) var isPreview = false

    /// The person connected an account, or wrote a profile.
    var isSetUp: Bool { !profiles.isEmpty || connections.contains { $0.connected } }
    /// The open questions, oldest first. The panel shows the first one.
    private(set) var approvals: [Approval] = []
    var lastError: String?

    @ObservationIgnored let client = ControlClient()
    @ObservationIgnored let launcher = DaemonLauncher()
    @ObservationIgnored private lazy var panel = ApprovalPanelController(model: self)
    @ObservationIgnored private var events: Task<Void, Never>?

    func start() {
        guard events == nil else { return }
        events = Task { [weak self] in await self?.followEvents() }
    }

    /// Connects again at once, for example after the person starts the broker by hand.
    func retry() {
        events?.cancel()
        events = nil
        connection = .starting
        start()
    }

    private func followEvents() async {
        var pause = Duration.seconds(1)
        while !Task.isCancelled {
            do {
                try await launcher.ensureRunning(client)
                for try await event in client.events() {
                    connection = .connected
                    pause = .seconds(1)
                    await handle(event)
                }
            } catch is CancellationError {
                return
            } catch {
                log.error("The event stream ended: \(error.localizedDescription, privacy: .public)")
                connection = .unavailable(error.localizedDescription)
            }
            // The broker forgets a question when its app leaves, so the app forgets it too.
            approvals.removeAll()
            panel.update()
            try? await Task.sleep(for: pause)
            pause = min(pause * 2, .seconds(10))
        }
    }

    private func handle(_ event: BrokerEvent) async {
        switch event {
        case .grantsChanged:
            await refresh()
        case .connectionsChanged:
            await loadConnections()
            await loadProfiles()
        case .profilesChanged:
            await loadProfiles()
        case .approval(let approval):
            log.info("Got the question \(approval.id, privacy: .public)")
            if !approvals.contains(where: { $0.id == approval.id }) {
                approvals.append(approval)
            }
            panel.update()
        case .approvalClosed(let id):
            approvals.removeAll { $0.id == id }
            panel.update()
        case .unknown:
            break
        }
    }

    func refresh() async {
        guard !isPreview else { return }
        do {
            grants = try await client.grants().sorted { $0.expires < $1.expires }
            status = try await client.status()
        } catch {
            lastError = error.localizedDescription
        }
    }

    func loadProfiles() async {
        guard !isPreview else { return }
        profileEdits = (try? await client.profileFile().profiles) ?? []
        do {
            profiles = try await client.profiles()
            profilesError = nil
        } catch {
            profiles = []
            profilesError = error.localizedDescription
        }
    }

    /// Reads the repositories of the GitHub App again, after the person chose them at GitHub.
    func refreshGitHub() async {
        guard !isPreview else { return }
        do {
            connections = try await client.refreshGitHub()
        } catch {
            connectError = error.localizedDescription
        }
        await loadProfiles()
    }

    func loadConnections() async {
        guard !isPreview else { return }
        connections = (try? await client.connections()) ?? []
    }

    /// Starts a flow, opens its page in the browser, and waits until the person finishes it there.
    func connect(_ request: ConnectRequest) async {
        connectError = nil
        connecting = request.name ?? request.service
        defer { connecting = nil }
        do {
            var flow = try await client.connect(request)
            if let url = flow.url.flatMap(URL.init(string:)) {
                NSWorkspace.shared.open(url)
            }
            while flow.isWaiting {
                try await Task.sleep(for: .seconds(1))
                flow = try await client.flow(state: flow.state)
            }
            if let error = flow.error {
                connectError = error
            }
        } catch is CancellationError {
            return
        } catch {
            connectError = error.localizedDescription
        }
        await loadConnections()
        await loadProfiles()
    }

    /// Keeps an API key in the Keychain. Returns false when the broker refused it.
    func addKey(_ request: KeyRequest) async -> Bool {
        connectError = nil
        do {
            _ = try await client.addKey(request)
        } catch {
            connectError = error.localizedDescription
            return false
        }
        await loadConnections()
        await loadProfiles()
        return true
    }

    /// Saves a profile, and returns a message when the service refused it.
    func saveProfile(_ profile: ProfileEdit, original: String?) async -> String? {
        do {
            _ = try await client.saveProfile(profile, original: original)
            await loadProfiles()
            return nil
        } catch {
            return error.localizedDescription
        }
    }

    func deleteProfile(_ name: String) async -> String? {
        do {
            try await client.deleteProfile(name)
            await loadProfiles()
            return nil
        } catch {
            return error.localizedDescription
        }
    }

    /// Opens the file of the profiles, which the service writes first when the profiles come from the connections.
    func openProfilesFile() async {
        do {
            let path = try await client.profilesFilePath()
            Files.open(URL(fileURLWithPath: path))
        } catch {
            lastError = error.localizedDescription
        }
    }

    func disconnect(service: String) async {
        do {
            try await client.disconnect(service: service)
        } catch {
            connectError = error.localizedDescription
        }
        await loadConnections()
        await loadProfiles()
    }

    func loadAudit() async {
        guard !isPreview else { return }
        audit = ((try? await client.audit()) ?? []).reversed()
    }

    func revoke(_ grant: Grant) async {
        do {
            try await client.revoke(grantID: grant.id)
        } catch {
            lastError = error.localizedDescription
        }
        await refresh()
    }

    func revokeAll() async {
        for grant in grants {
            try? await client.revoke(grantID: grant.id)
        }
        await refresh()
    }

    /// Asks for Touch ID, then answers yes. Returns a message when the answer did not reach the broker.
    /// Approves after a check in the system window, which also takes the password.
    func approve(_ approval: Approval) async -> String? {
        guard await Authenticator.confirm(reason: Self.reason(for: approval)) else { return nil }
        return await approveChecked(approval)
    }

    /// Approves after the person passed a check of Touch ID in the panel.
    func approveChecked(_ approval: Approval) async -> String? {
        guard !isPreview else { return nil }
        do {
            try await client.answer(approvalID: approval.id, approved: true)
            return nil
        } catch {
            return error.localizedDescription
        }
    }

    func deny(_ approval: Approval) async {
        try? await client.answer(approvalID: approval.id, approved: false)
        approvals.removeAll { $0.id == approval.id }
        panel.update()
    }

    /// Starts a grant that the person asked for in this app, and confirmed already, so the broker does not ask again.
    func startGrant(profile: Profile, target: String, all: Bool, seconds: Int64) async throws {
        guard !isPreview else { return }
        _ = try await client.startGrant(StartRequest(profile: profile.name, target: target, all: all, seconds: seconds, approved: true))
        await refresh()
    }

    /// The reason of the check before a grant that the person starts in this app.
    static func reason(profile: Profile, target: String, all: Bool, seconds: Int64) -> String {
        let length = Format.length(seconds: seconds)
        return all
            ? String(localized: "give the profile “\(profile.name)” to all sandboxes for \(length)")
            : String(localized: "give the profile “\(profile.name)” to \(target) for \(length)")
    }

    static func reason(for approval: Approval) -> String {
        if !approval.isGrant {
            return String(localized: "let the agent in \(approval.target) call the tool \(approval.tool ?? "")")
        }
        let length = Format.length(seconds: approval.seconds ?? 0)
        return approval.coversAllSandboxes
            ? String(localized: "give the profile “\(approval.profile)” to all sandboxes for \(length)")
            : String(localized: "give the profile “\(approval.profile)” to \(approval.target) for \(length)")
    }

    /// Fills the model with sample data for the preview of the design.
    func loadPreview() {
        isPreview = true
        connection = .connected
        let sample = PreviewData()
        status = sample.status
        grants = sample.grants
        profiles = sample.profiles
        connections = sample.connections
        approvals = sample.approvals
        profileEdits = sample.profileEdits
        // This preview shows the first question in the real panel, as a question of the service does. The panel
        // comes after the preview moves to the sharpest screen, because a move stops the Touch ID check.
        if Preview.kind == "approval-panel" {
            Task { @MainActor in
                try? await Task.sleep(for: .seconds(3.5))
                panel.update()
            }
        }
    }
}
