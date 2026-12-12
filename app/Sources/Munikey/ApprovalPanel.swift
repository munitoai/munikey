import AppKit
import MunikeyKit
import os
import SwiftUI

private let log = Logger(subsystem: "ai.munito.munikey", category: "approval")

/// Shows the first open question in a floating panel, above other apps and on each Space, until it gets an answer.
@MainActor
final class ApprovalPanelController: NSObject, NSWindowDelegate {
    private unowned let model: BrokerModel
    private var panel: NSPanel?
    private var shownID: String?

    init(model: BrokerModel) {
        self.model = model
    }

    func update() {
        guard let approval = model.approvals.first else {
            close()
            return
        }
        if approval.id == shownID, panel?.isVisible == true { return }
        show(approval)
    }

    private func show(_ approval: Approval) {
        let hosting = NSHostingController(rootView: ApprovalView(approval: approval).environment(model))
        hosting.sizingOptions = [.preferredContentSize]
        let panel = self.panel ?? makePanel()
        panel.contentViewController = hosting
        panel.title = approval.isGrant ? String(localized: "Approve Grant") : String(localized: "Allow Tool Call")
        shownID = approval.id
        // Size the panel to its content first: centered at a width of zero, it would grow to the right.
        hosting.view.layoutSubtreeIfNeeded()
        panel.setContentSize(hosting.view.fittingSize)
        panel.center()
        // The app is usually not active, and only this call brings a window of an inactive app to the front.
        panel.orderFrontRegardless()
        panel.makeKey()
        log.info("Shows the question \(approval.id, privacy: .public) of kind \(approval.kind, privacy: .public)")
    }

    private func makePanel() -> NSPanel {
        // A panel that does not activate the app takes the keyboard at once, so Return and Esc answer the question
        // even while another app is in front.
        let panel = NSPanel(contentRect: NSRect(x: 0, y: 0, width: 460, height: 320),
                            styleMask: [.titled, .closable, .fullSizeContentView, .nonactivatingPanel],
                            backing: .buffered, defer: false)
        panel.becomesKeyOnlyIfNeeded = false
        panel.standardWindowButton(.miniaturizeButton)?.isHidden = true
        panel.standardWindowButton(.zoomButton)?.isHidden = true
        panel.titlebarAppearsTransparent = true
        panel.titleVisibility = .hidden
        panel.isMovableByWindowBackground = true
        panel.isFloatingPanel = true
        panel.level = .floating
        panel.hidesOnDeactivate = false
        panel.isReleasedWhenClosed = false
        panel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
        panel.delegate = self
        self.panel = panel
        return panel
    }

    private func close() {
        panel?.orderOut(nil)
        shownID = nil
    }

    /// Closing the panel denies its question.
    func windowShouldClose(_ sender: NSWindow) -> Bool {
        if let approval = model.approvals.first(where: { $0.id == shownID }) {
            Task { await model.deny(approval) }
        }
        return true
    }
}

struct ApprovalView: View {
    @Environment(BrokerModel.self) private var model
    let approval: Approval
    @ViewState private var working = false
    @ViewState private var failure: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack(alignment: .top, spacing: 14) {
                Image(nsImage: NSApp.applicationIconImage)
                    .resizable()
                    .frame(width: 56, height: 56)
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 4) {
                    Text(title)
                        .font(.title3.weight(.semibold))
                    Text(subtitle)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                        .textSelection(.enabled)
                }
            }
            if approval.coversAllSandboxes {
                Label("This grant covers all sandboxes. Each sandbox that you attach gets these rights with no prompt.",
                      systemImage: "exclamationmark.triangle.fill")
                    .font(.callout)
                    .foregroundStyle(.orange)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(10)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color.orange.opacity(0.1), in: .rect(cornerRadius: 8))
            }
            if let services = approval.services, !services.isEmpty {
                VStack(alignment: .leading, spacing: 10) {
                    ForEach(services, id: \.self) { ServiceRow(service: $0) }
                }
                .padding(12)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(.quaternary.opacity(0.5), in: .rect(cornerRadius: 8))
            }
            if let failure {
                Label(failure, systemImage: "exclamationmark.circle")
                    .font(.callout)
                    .foregroundStyle(.red)
            }
            HStack(spacing: 10) {
                TimelineView(.periodic(from: .now, by: 1)) { context in
                    Text(countdown(at: context.date))
                        .font(.callout)
                        .monospacedDigit()
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button("Deny", role: .cancel) {
                    Task { await model.deny(approval) }
                }
                .keyboardShortcut(.cancelAction)
                .disabled(working)
                Button {
                    Task {
                        working = true
                        failure = await model.approve(approval)
                        working = false
                    }
                } label: {
                    Label(Authenticator.approveTitle, systemImage: Authenticator.approveSymbol)
                }
                .keyboardShortcut(.defaultAction)
                .buttonStyle(.borderedProminent)
                .disabled(working)
            }
        }
        .padding(20)
        .padding(.top, 8)
        .frame(width: 460)
    }

    private var title: String {
        approval.isGrant ? String(localized: "Approve this grant?") : String(localized: "Allow this tool call?")
    }

    private var subtitle: String {
        guard approval.isGrant else {
            return String(localized: "The agent in \(approval.target) asks to call the tool “\(approval.tool ?? "")” in \(approval.service?.capitalized ?? "a service").")
        }
        let length = Format.length(seconds: approval.seconds ?? 0)
        return approval.coversAllSandboxes
            ? String(localized: "The profile “\(approval.profile)” goes to all sandboxes for \(length).")
            : String(localized: "The profile “\(approval.profile)” goes to \(approval.target) for \(length).")
    }

    private func countdown(at now: Date) -> String {
        let left = max(0, Int(approval.expires.timeIntervalSince(now).rounded()))
        return String(localized: "Denies in \(left / 60):\(String(format: "%02d", left % 60))")
    }
}
