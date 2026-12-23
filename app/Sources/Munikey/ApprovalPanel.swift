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
    /// The app that had the keyboard before the panel. It gets the keyboard back after the answer.
    private var previous: NSRunningApplication?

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
        let view = ApprovalView(approval: approval)
            .environment(model)
            .onGeometryChange(for: CGSize.self, of: { $0.size }) { [weak self] size in self?.resize(to: size) }
        let hosting = NSHostingController(rootView: view)
        // The panel takes its size from the layout of SwiftUI, by hand. With sizingOptions, the Touch ID glyph changes
        // the constraints of the window on each layout, and AppKit stops the app after too many passes.
        hosting.sizingOptions = []
        let panel = self.panel ?? makePanel()
        panel.contentViewController = hosting
        panel.title = approval.isGrant ? String(localized: "Approve Grant") : String(localized: "Allow Tool Call")
        shownID = approval.id
        // Size the panel to its content first: centered at a width of zero, it would grow to the right.
        hosting.view.layoutSubtreeIfNeeded()
        panel.setContentSize(hosting.view.fittingSize)
        panel.center()
        // The Touch ID glyph waits for a touch only while the app is active: macOS pauses the sensor for an app in
        // the background, so that no hidden app collects a touch. The app is usually not active.
        if previous == nil, let front = NSWorkspace.shared.frontmostApplication, front != .current {
            previous = front
        }
        // macOS 26 declines the cooperative NSApp.activate() of an app in the background, and accepts this older
        // call. A question for Touch ID comes to the front, as the system window of Touch ID does.
        NSApp.activate(ignoringOtherApps: true)
        panel.makeKeyAndOrderFront(nil)
        // Only this call brings a window of an inactive app to the front, when macOS declines the activation.
        panel.orderFrontRegardless()
        log.info("Shows the question \(approval.id, privacy: .public) of kind \(approval.kind, privacy: .public)")
    }

    /// Keeps the top edge of the panel in place when its content grows or shrinks.
    private func resize(to size: CGSize) {
        guard let panel, size.width > 0, size.height > 0, panel.contentLayoutRect.size != size else { return }
        let target = panel.frameRect(forContentRect: NSRect(origin: .zero, size: size))
        var frame = panel.frame
        frame.origin.y += frame.height - target.height
        frame.size = target.size
        panel.setFrame(frame, display: true)
    }

    private func makePanel() -> NSPanel {
        // A click on the panel activates the app, so the Touch ID glyph works again after the person clicked away.
        let panel = NSPanel(contentRect: NSRect(x: 0, y: 0, width: 460, height: 320),
                            styleMask: [.titled, .closable, .fullSizeContentView],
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
        // A hidden panel keeps its view, and the view keeps its Touch ID check. Without the view, the check stops.
        panel?.contentViewController = nil
        shownID = nil
        // The keyboard goes back to the app that had it, unless the person moved to another app or to a window of
        // Munikey.
        if let previous, NSApp.isActive, !NSApp.windows.contains(where: { DockPresence.isAppWindow($0) && $0.isVisible }) {
            NSApp.yieldActivation(to: previous)
            previous.activate(from: .current, options: [])
        }
        previous = nil
    }

    /// Closing the panel denies its question.
    func windowShouldClose(_ sender: NSWindow) -> Bool {
        if let approval = model.approvals.first(where: { $0.id == shownID }) {
            Task { await model.deny(approval) }
        }
        return true
    }
}

/// The question in the panel. On a Mac with Touch ID, the sensor waits for a touch as soon as the panel shows, and a
/// touch approves with no system window. Other Macs approve with a button and the system window.
struct ApprovalView: View {
    @Environment(BrokerModel.self) private var model
    let approval: Approval
    @ViewState private var check: TouchIDCheck
    @ViewState private var working = false
    @ViewState private var failure: String?
    /// macOS pauses the sensor while the panel is not the key window of the active app.
    @Environment(\.controlActiveState) private var windowState

    /// The inset of the service rows in their box, which the row of Touch ID keeps too.
    static let inset: CGFloat = 14

    init(approval: Approval, check: TouchIDCheck = TouchIDCheck()) {
        self.approval = approval
        _check = ViewState(wrappedValue: check)
    }

    var body: some View {
        VStack(spacing: 18) {
            VStack(spacing: 8) {
                Image(nsImage: NSApp.applicationIconImage)
                    .resizable()
                    .frame(width: 64, height: 64)
                    .accessibilityHidden(true)
                Text(title)
                    .font(.title2.weight(.bold))
                    .multilineTextAlignment(.center)
                Text(subtitle)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .fixedSize(horizontal: false, vertical: true)
                    .textSelection(.enabled)
            }
            if approval.coversAllSandboxes {
                Label("Each sandbox that you attach gets these rights with no prompt.", systemImage: "exclamationmark.triangle.fill")
                    .font(.callout)
                    .foregroundStyle(.orange)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(12)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(.orange.opacity(0.12), in: .rect(cornerRadius: 14, style: .continuous))
            }
            if let services = approval.services, !services.isEmpty {
                VStack(alignment: .leading, spacing: 12) {
                    ForEach(services, id: \.self) { ServiceRow(service: $0) }
                }
                .padding(ApprovalView.inset)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(.fill.quinary, in: .rect(cornerRadius: 18, style: .continuous))
            }
            if let failure {
                Label(failure, systemImage: "exclamationmark.circle.fill")
                    .font(.callout)
                    .foregroundStyle(.red)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if TouchIDCheck.isAvailable {
                touchActions
            } else {
                buttonActions
            }
        }
        .padding(.horizontal, 24)
        .padding(.top, 30)
        .padding(.bottom, 18)
        .frame(width: 420)
        .task {
            // A preview can start in another state, to show it.
            // A preview moves to the sharpest screen first, and a move stops a Touch ID check.
            if model.isPreview { try? await Task.sleep(for: .seconds(3)) }
            if TouchIDCheck.isAvailable, check.state == .idle { await checkTouchID() }
        }
        .onDisappear { check.stop() }
    }

    /// The glyph of the sensor, what a touch does, and Deny. A second button shows when the sensor stops. The row
    /// has the grid of the service rows above it: the glyph under their icons, the title under their titles, and Deny
    /// under their badges.
    private var touchActions: some View {
        HStack(spacing: 12) {
            TouchIDGlyph(check: check)
            VStack(alignment: .leading, spacing: 1) {
                Text(touchTitle)
                    .font(.headline)
                Countdown(expires: approval.expires)
                    .font(.callout.monospacedDigit())
                    .foregroundStyle(.secondary)
            }
            .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 8)
            GlassEffectContainer(spacing: 8) {
                HStack(spacing: 8) {
                    Button(role: .cancel) {
                        Task { await model.deny(approval) }
                    } label: {
                        Text("Deny")
                    }
                    .buttonStyle(.glass)
                    .keyboardShortcut(.cancelAction)
                    TouchIDFallbackButton(check: check, retry: { Task { await checkTouchID() } }, usePassword: approveWithPassword)
                }
                .controlSize(.large)
            }
        }
        .padding(.horizontal, ApprovalView.inset)
        .disabled(working)
    }

    /// Deny, and Approve with the system window, which asks for the password or the Apple Watch.
    private var buttonActions: some View {
        VStack(spacing: 10) {
            GlassEffectContainer(spacing: 10) {
                HStack(spacing: 10) {
                    Button(role: .cancel) {
                        Task { await model.deny(approval) }
                    } label: {
                        Text("Deny").frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.glass)
                    .keyboardShortcut(.cancelAction)
                    Button {
                        approveWithPassword()
                    } label: {
                        Label("Approve…", systemImage: "lock")
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.glassProminent)
                    .keyboardShortcut(.defaultAction)
                }
                .controlSize(.large)
                .disabled(working)
            }
            Countdown(expires: approval.expires)
                .font(.caption.monospacedDigit())
                .foregroundStyle(.tertiary)
        }
    }

    private var touchTitle: String {
        let key = windowState == .key
        return approval.isGrant
            ? check.title(armed: String(localized: "Touch ID to Approve"), passed: String(localized: "Approved"), windowKey: key)
            : check.title(armed: String(localized: "Touch ID to Allow"), passed: String(localized: "Allowed"), windowKey: key)
    }

    /// Arms the sensor, and approves when the finger matches.
    private func checkTouchID() async {
        guard await check.run(reason: BrokerModel.reason(for: approval)) else { return }
        working = true
        failure = await model.approveChecked(approval)
        working = false
    }

    private func approveWithPassword() {
        Task {
            working = true
            failure = await model.approve(approval)
            working = false
        }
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

}

/// The time until the broker denies the question, counted down each second.
private struct Countdown: View {
    let expires: Date

    var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { context in
            Text(text(at: context.date))
        }
    }

    private func text(at now: Date) -> String {
        let left = max(0, Int(expires.timeIntervalSince(now).rounded()))
        return String(localized: "Denies in \(left / 60):\(String(format: "%02d", left % 60))")
    }
}
