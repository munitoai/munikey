import Foundation

/// The link that puts the munikey command of the app on the PATH. The app finds a link that already points to it,
/// or makes one in the first preferred folder of the PATH that the person can write.
public struct CommandLink: Sendable {
    public let target: URL
    public let name: String

    public init(target: URL, name: String = "munikey") {
        self.target = target.resolvingSymlinksInPath().standardizedFileURL
        self.name = name
    }

    /// The link in one of the folders that points to the target already.
    public func existing(in folders: [String]) -> String? {
        for folder in folders {
            let link = folder + "/" + name
            guard let destination = try? FileManager.default.destinationOfSymbolicLink(atPath: link) else { continue }
            let resolved = URL(fileURLWithPath: destination, relativeTo: URL(fileURLWithPath: folder, isDirectory: true))
                .resolvingSymlinksInPath().standardizedFileURL
            if resolved.path == target.path { return link }
        }
        return nil
    }

    /// The first preferred folder that is on the PATH and that the person can write.
    public func folder(path: [String], preferred: [String]) -> String? {
        preferred.first { path.contains($0) && FileManager.default.isWritableFile(atPath: $0) }
    }

    /// Makes the link in a folder. It replaces an older link of the same name, and never a file of another program.
    @discardableResult
    public func create(in folder: String) throws -> String {
        let link = folder + "/" + name
        let files = FileManager.default
        if (try? files.destinationOfSymbolicLink(atPath: link)) != nil {
            try files.removeItem(atPath: link)
        } else if files.fileExists(atPath: link) {
            throw BrokerError(message: "\(link) is a file of another program.")
        }
        try files.createSymbolicLink(atPath: link, withDestinationPath: target.path)
        return link
    }
}
