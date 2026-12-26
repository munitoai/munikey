import Darwin
import Foundation

/// The location of an app bundle on disk, and the download mark on it.
public enum AppBundle {
    /// The path of a bundle before App Translocation. macOS runs a quarantined app that the person did not move with
    /// Finder from a read-only copy at a random path, and only Security knows the original path. Each other path
    /// comes back unchanged.
    public static func originalURL(_ url: URL) -> URL {
        guard let isTranslocated = symbol("SecTranslocateIsTranslocatedURL", as: IsTranslocated.self),
              let originalPath = symbol("SecTranslocateCreateOriginalPathForURL", as: OriginalPath.self)
        else { return url }
        var translocated = false
        guard isTranslocated(url as CFURL, &translocated, nil).boolValue, translocated,
              let original = originalPath(url as CFURL, nil)?.takeRetainedValue()
        else { return url }
        return (original as URL).standardizedFileURL
    }

    /// Deletes the download mark from a bundle and from each file in it. A copy that keeps the mark runs from a
    /// random read-only path again, so the copy must lose it. The person already opened this same signed bundle.
    public static func clearQuarantine(_ url: URL) throws {
        var paths = [url.path]
        if let items = FileManager.default.enumerator(atPath: url.path) {
            for case let item as String in items { paths.append(url.path + "/" + item) }
        }
        for path in paths where removexattr(path, quarantine, XATTR_NOFOLLOW) != 0 && errno != ENOATTR {
            throw BrokerError(message: "Could not clear the download mark of \(path): \(String(cString: strerror(errno)))")
        }
    }

    static let quarantine = "com.apple.quarantine"

    private typealias IsTranslocated = @convention(c) (CFURL, UnsafeMutablePointer<Bool>, UnsafeMutablePointer<Unmanaged<CFError>?>?) -> DarwinBoolean
    private typealias OriginalPath = @convention(c) (CFURL, UnsafeMutablePointer<Unmanaged<CFError>?>?) -> Unmanaged<CFURL>?

    /// Security exports the two functions of App Translocation, but the SDK has no header for them.
    private static func symbol<T>(_ name: String, as type: T.Type) -> T? {
        guard let handle = dlopen("/System/Library/Frameworks/Security.framework/Security", RTLD_LAZY),
              let pointer = dlsym(handle, name)
        else { return nil }
        return unsafeBitCast(pointer, to: type)
    }
}
