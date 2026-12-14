import AppKit
import LocalAuthentication
import SwiftUI

/// A Touch ID check inside a window of the app, with no system window: a touch on the sensor answers it. macOS draws
/// the glyph of the sensor in `TouchIDGlyph`, and makes sure that no other window covers it. The glyph has no text, so
/// the view around it must say what a touch approves.
@MainActor @Observable
final class TouchIDCheck {
    enum State: Equatable {
        case idle
        /// The sensor waits for a touch.
        case armed
        /// The sensor waits again, after a finger that it did not recognize.
        case retry
        /// A check of another app took the sensor. Only one check can wait for a touch at a time.
        case taken
        /// Too many wrong fingers. The password unlocks Touch ID again.
        case lockedOut
        /// Touch ID cannot check a finger now, for example when the lid of the Mac is closed.
        case unavailable
        case passed
    }

    /// True when the Mac can check a finger with Touch ID now.
    static var isAvailable: Bool { Authenticator.hasTouchID }

    /// The context that the glyph shows. It stops for good when the view goes away.
    let context = LAContext()
    private(set) var state: State

    init(state: State = .idle) {
        self.state = state
    }

    /// True while the sensor waits for a touch.
    var isWaiting: Bool { state == .armed || state == .retry }

    /// Arms the sensor and waits for a touch. A wrong finger arms it again, for at most five rounds. macOS usually
    /// locks Touch ID before that.
    /// - Parameter reason: what a touch approves. The glyph does not show it, but macOS needs it.
    /// - Returns: true when the finger matches.
    func run(reason: String) async -> Bool {
        guard !isWaiting, state != .passed else { return false }
        state = .armed
        for _ in 0..<5 {
            do {
                try await evaluate(reason: reason)
                state = .passed
                return true
            } catch let error as LAError where error.code == .authenticationFailed {
                state = .retry
            } catch let error as LAError {
                state = switch error.code {
                case .systemCancel: .taken
                case .biometryLockout: .lockedOut
                case .appCancel, .userCancel: .idle
                default: .unavailable
                }
                return false
            } catch {
                state = .unavailable
                return false
            }
        }
        state = .lockedOut
        return false
    }

    /// What the row of the check says: the action while the sensor waits, and the problem when the sensor stopped.
    /// macOS pauses the sensor while the app is not active, and a click on its window activates it.
    func title(armed: String, passed: String, appActive: Bool) -> String {
        if isWaiting, !appActive {
            return String(localized: "Click Here to Use Touch ID")
        }
        return switch state {
        case .idle, .armed: armed
        case .retry: String(localized: "Not Recognized. Touch Again.")
        case .taken: String(localized: "Another App Uses Touch ID")
        case .lockedOut: String(localized: "Touch ID Is Locked")
        case .unavailable: String(localized: "Touch ID Is Not Available")
        case .passed: passed
        }
    }

    /// Stops the check. The context cannot run again after this.
    func stop() {
        context.invalidate()
    }

    private func evaluate(reason: String) async throws {
        try await withCheckedThrowingContinuation { (done: CheckedContinuation<Void, Error>) in
            context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason) { passed, error in
                if passed {
                    done.resume()
                } else {
                    done.resume(throwing: error ?? LAError(.authenticationFailed))
                }
            }
        }
    }
}

/// The glyph of a Touch ID check. macOS draws it while the sensor waits for a touch, and the app draws a still glyph
/// at other times. Each window can show only one of them.
struct TouchIDGlyph: View {
    let check: TouchIDCheck

    var body: some View {
        ZStack {
            LocalAuthenticationView(context: check.context) { EmptyView() }
                .controlSize(.small)
                .opacity(check.isWaiting ? 1 : 0)
            if !check.isWaiting {
                Image(systemName: check.state == .passed ? "checkmark.circle.fill" : "touchid")
                    .font(.system(size: 26, weight: .light))
                    .foregroundStyle(check.state == .passed ? AnyShapeStyle(.green) : AnyShapeStyle(.secondary))
                    .contentTransition(.symbolEffect(.replace))
            }
        }
        .frame(width: 32, height: 32)
        .accessibilityElement()
        .accessibilityLabel(Text("Touch ID"))
    }
}

/// The second button of a Touch ID check that stopped: Try Again when another app took the sensor, and Use Password
/// when Touch ID cannot check a finger. The password goes through the system window.
struct TouchIDFallbackButton: View {
    let check: TouchIDCheck
    let retry: () -> Void
    let usePassword: () -> Void

    var body: some View {
        switch check.state {
        case .taken:
            Button("Try Again", action: retry)
                .buttonStyle(.glassProminent)
                .keyboardShortcut(.defaultAction)
        case .lockedOut, .unavailable:
            Button("Use Password…", action: usePassword)
                .buttonStyle(.glassProminent)
                .keyboardShortcut(.defaultAction)
        default:
            EmptyView()
        }
    }
}

extension View {
    /// Keeps a binding equal to the active state of the app, which the sensor of a Touch ID check needs.
    func trackingAppActivity(_ active: Binding<Bool>) -> some View {
        onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in active.wrappedValue = true }
            .onReceive(NotificationCenter.default.publisher(for: NSApplication.didResignActiveNotification)) { _ in active.wrappedValue = false }
    }
}
