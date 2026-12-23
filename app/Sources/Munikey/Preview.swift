import AppKit
import Foundation
import MunikeyKit
import SwiftUI

/// The preview of the design: MUNIKEY_PREVIEW names one surface, which opens in a window with sample data.
/// MUNIKEY_APPEARANCE, light or dark, draws it in that appearance, for screenshots.
enum Preview {
    static let kind = ProcessInfo.processInfo.environment["MUNIKEY_PREVIEW"]

    @MainActor
    static func applyAppearance() {
        switch ProcessInfo.processInfo.environment["MUNIKEY_APPEARANCE"] {
        case "light": NSApp.appearance = NSAppearance(named: .aqua)
        case "dark": NSApp.appearance = NSAppearance(named: .darkAqua)
        default: break
        }
    }

    /// Moves each window of the preview to the screen with the most pixels per point, so a capture is sharp.
    @MainActor
    static func moveToSharpestScreen() {
        guard let screen = NSScreen.screens.max(by: { $0.backingScaleFactor < $1.backingScaleFactor }) else { return }
        for window in NSApp.windows where window.isVisible && window.screen != screen {
            let area = screen.visibleFrame
            window.setFrameOrigin(NSPoint(x: area.midX - window.frame.width / 2, y: area.midY - window.frame.height / 2))
        }
    }
}

struct PreviewHost: View {
    @Environment(BrokerModel.self) private var model

    var body: some View {
        // An app that starts in the background stays inactive, so the preview draws its controls as active.
        surface.environment(\.controlActiveState, .key)
    }

    @ViewBuilder
    private var surface: some View {
        switch Preview.kind {
        case "menu":
            MenuContent()
        case "approval":
            if let approval = model.approvals.first { ApprovalView(approval: approval) }
        case "approval-panel":
            Text("The question shows in its own panel.").padding()
        case "approval-all":
            if let approval = model.approvals.last { ApprovalView(approval: approval) }
        case "approval-taken":
            if let approval = model.approvals.first { ApprovalView(approval: approval, check: TouchIDCheck(state: .taken)) }
        case "approval-passed":
            if let approval = model.approvals.first { ApprovalView(approval: approval, check: TouchIDCheck(state: .passed)) }
        case "approval-locked":
            if let approval = model.approvals.first { ApprovalView(approval: approval, check: TouchIDCheck(state: .lockedOut)) }
        case "start":
            StartGrantView()
        case "start-touch":
            StartGrantView(startNow: true)
        case "general":
            GeneralSettings().frame(width: 660, height: 520)
        case "connections":
            ConnectionsSettings().frame(width: 660, height: 560)
        case "setup-empty":
            WelcomeView(installed: true)
        case "profiles":
            ProfilesSettings().frame(width: 660, height: 620)
        case "editor":
            ProfileEditor(original: model.profileEdits.first)
        case "welcome":
            WelcomeView(installed: false)
        case "setup":
            WelcomeView(installed: true)
        default:
            SettingsView()
        }
    }
}

/// Sample data in the form that the service sends, so the preview decodes it as the app does.
struct PreviewData {
    let status: BrokerStatus
    let grants: [Grant]
    let profiles: [Profile]
    let connections: [ConnectionInfo]
    let approvals: [Approval]
    let profileEdits: [ProfileEdit]

    init() {
        let services = """
        [{"kind":"github","title":"GitHub","host":"github.com","detail":"acme/api, acme/web","rights":["contents: write","pull requests: write"],"away":"lease"},
         {"kind":"mcp","name":"linear","title":"Linear","host":"mcp.linear.app","detail":"as you","rights":["read","write","no tools delete_*"],"away":"lease"},
         {"kind":"key","name":"OPENAI_API_KEY","title":"OpenAI","host":"api.openai.com","detail":"OPENAI_API_KEY","away":"lease","weak":true},
         {"kind":"egress","title":"Egress","detail":"api.github.com, github.com, api.openai.com","rights":["adds the credential to each request to these hosts"]}]
        """
        let soon = Self.date(Date.now.addingTimeInterval(5 * 3600 + 42 * 60))
        let later = Self.date(Date.now.addingTimeInterval(23 * 3600))
        let question = Self.date(Date.now.addingTimeInterval(118))
        status = Self.decode(#"{"version":"0.3.0","home":"~/.munikey","config_path":"~/.config/munikey/munikey.toml","app":true}"#)
        grants = Self.decode("""
        [{"id":"g_8d2kq1aa","profile":"dev","target":"sbx-api","summary":"","created":"\(soon)","expires":"\(soon)",
          "attachments":[{"target":"sbx-api","status":"connected"}]},
         {"id":"g_7cm0w3bb","profile":"review","target":"*","summary":"","created":"\(later)","expires":"\(later)",
          "attachments":[{"target":"orca-feature-auth","status":"connected"},{"target":"orca-fix-billing","status":"waiting: the tunnel ended"}]}]
        """)
        profiles = Self.decode("""
        [{"name":"dev","max_seconds":86400,"default_seconds":28800,"summary":"","services":\(services)}]
        """)
        connections = Self.decode("""
        [{"service":"github","kind":"github","host":"github.com","title":"GitHub","connected":true,"detail":"acme · 12 repositories",
          "repositories":["acme/api","acme/web","acme/infra","acme/docs"],"permissions":{"contents":"write","pull_requests":"write","issues":"write","workflows":"write","actions":"read","metadata":"read"},
          "manage":"https://github.com/apps/munikey-acme/installations/new","since":"\(soon)"},
         {"service":"linear","kind":"mcp","url":"https://mcp.linear.app/mcp","host":"mcp.linear.app","title":"Linear","connected":true,
          "detail":"mcp.linear.app","since":"\(soon)"},
         {"service":"notion","kind":"mcp","url":"https://mcp.notion.com/mcp","host":"mcp.notion.com","title":"Notion","connected":true,
          "detail":"mcp.notion.com","since":"\(soon)"},
         {"service":"OPENAI_API_KEY","kind":"key","host":"api.openai.com","title":"OpenAI","connected":true,"detail":"api.openai.com · OPENAI_API_KEY","since":"\(soon)"},
         {"service":"MUNITO_API_KEY","kind":"key","host":"api.munito.ai","title":"Munito","connected":false,"detail":"the key of munito login","suggestion":"munito-login"}]
        """)
        profileEdits = Self.decode(#"[{"name":"dev","max_grant":"24h0m0s","away":"lease","egress":true,"github":{"repositories":["acme/api","acme/web"],"permissions":{"contents":"write","pull_requests":"write"}},"mcp":{"linear":{"deny_tools":["delete_*"]}},"keys":["OPENAI_API_KEY"]}]"#)
        approvals = Self.decode("""
        [{"id":"q1","kind":"grant","profile":"dev","target":"sbx-api","seconds":28800,"services":\(services),
          "message":"","expires":"\(question)"},
         {"id":"q2","kind":"grant","profile":"review","target":"*","all":true,"seconds":86400,"services":\(services),
          "message":"","expires":"\(question)"}]
        """)
    }

    private static func date(_ date: Date) -> String { ISO8601DateFormatter().string(from: date) }

    private static func decode<T: Decodable>(_ text: String) -> T {
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        decoder.dateDecodingStrategy = .iso8601
        do {
            return try decoder.decode(T.self, from: Data(text.utf8))
        } catch {
            fatalError("The preview data does not decode: \(error)")
        }
    }
}
