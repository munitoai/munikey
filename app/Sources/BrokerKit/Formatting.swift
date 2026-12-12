import Foundation

public enum Format {
    /// "8 hours", "90 minutes", "1 day".
    public static func length(seconds: Int64) -> String {
        let formatter = DateComponentsFormatter()
        formatter.unitsStyle = .full
        formatter.allowedUnits = seconds >= 86_400 && seconds % 3_600 == 0 ? [.day, .hour] : [.hour, .minute]
        formatter.maximumUnitCount = 2
        return formatter.string(from: TimeInterval(seconds)) ?? "\(seconds) s"
    }

    /// The name of a target as a person reads it.
    public static func target(_ target: String) -> String {
        target == Grant.allTargets ? String(localized: "All sandboxes") : target
    }

    /// The lengths that the app offers for a grant, up to the profile's longest.
    public static func lengths(maxSeconds: Int64) -> [Int64] {
        let choices: [Int64] = [3_600, 2 * 3_600, 4 * 3_600, 8 * 3_600, 12 * 3_600, 24 * 3_600, 7 * 24 * 3_600]
        let fitting = choices.filter { $0 <= maxSeconds }
        return fitting.isEmpty || fitting.last != maxSeconds ? fitting + [maxSeconds] : fitting
    }
}
