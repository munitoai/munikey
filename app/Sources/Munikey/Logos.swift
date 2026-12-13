import AppKit
import Observation
import os

private let log = Logger(subsystem: "ai.munito.munikey", category: "logos")

/// The real logo of each service: the icon of its site, as the site publishes it for home screens and tabs. The app
/// fetches it once and keeps it in its cache folder, so the repository carries no logo of another company.
@MainActor @Observable
final class LogoStore {
    static let shared = LogoStore()

    struct Logo {
        let image: NSImage
        /// An icon for home screens fills its square. A favicon often has a clear background, and needs a tile.
        let opaque: Bool
    }

    private var images: [String: Logo] = [:]
    @ObservationIgnored private var asked: Set<String> = []

    /// The logo of the site of a host, or nil while the store fetches it, and when the site has none.
    func logo(for host: String?) -> Logo? {
        guard let host, let site = Self.site(of: host) else { return nil }
        if let image = images[site] { return image }
        if !asked.contains(site) {
            asked.insert(site)
            Task { await load(site) }
        }
        return nil
    }

    /// The site whose icon stands for a host: linear.app for mcp.linear.app, and openai.com for api.openai.com.
    nonisolated static func site(of host: String) -> String? {
        let host = host.lowercased()
        if let known = known[host] { return known }
        var labels = host.split(separator: ".").map(String.init)
        guard labels.count >= 2, labels.allSatisfy({ !$0.isEmpty }), Int(labels.last ?? "") == nil else { return nil }
        while labels.count > 2, ["mcp", "api", "www", "app", "server", "remote", "uploads"].contains(labels[0]) {
            labels.removeFirst()
        }
        return labels.joined(separator: ".")
    }

    private nonisolated static let known = [
        "generativelanguage.googleapis.com": "gemini.google.com",
        "api.githubcopilot.com": "github.com",
    ]

    private func load(_ site: String) async {
        let file = Self.cacheFolder.appendingPathComponent(site + ".png")
        if let image = NSImage(contentsOf: file) {
            images[site] = Logo(image: image, opaque: Self.opaque(image))
            return
        }
        guard let image = await Self.fetch(site) else {
            log.info("No icon for \(site, privacy: .public)")
            return
        }
        images[site] = Logo(image: image, opaque: Self.opaque(image))
        if let tiff = image.tiffRepresentation, let png = NSBitmapImageRep(data: tiff)?.representation(using: .png, properties: [:]) {
            try? FileManager.default.createDirectory(at: Self.cacheFolder, withIntermediateDirectories: true)
            try? png.write(to: file)
        }
    }

    /// Whether the corners of the image are filled.
    private nonisolated static func opaque(_ image: NSImage) -> Bool {
        guard let cg = image.cgImage(forProposedRect: nil, context: nil, hints: nil) else { return false }
        let rep = NSBitmapImageRep(cgImage: cg)
        let corners = [(1, 1), (rep.pixelsWide - 2, 1), (1, rep.pixelsHigh - 2), (rep.pixelsWide - 2, rep.pixelsHigh - 2)]
        return corners.allSatisfy { (rep.colorAt(x: $0.0, y: $0.1)?.alphaComponent ?? 0) > 0.9 }
    }

    private nonisolated static var cacheFolder: URL {
        FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("ai.munito.munikey/logos", isDirectory: true)
    }

    /// The icon for home screens first, which is square and sharp, then the icon that the page names, then favicon.ico.
    private nonisolated static func fetch(_ site: String) async -> NSImage? {
        guard let base = URL(string: "https://\(site)/") else { return nil }
        if let image = await image(at: base.appendingPathComponent("apple-touch-icon.png")) { return image }
        for link in await iconLinks(on: base) {
            if let image = await image(at: link) { return image }
        }
        return await image(at: base.appendingPathComponent("favicon.ico"))
    }

    private nonisolated static let session: URLSession = {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.timeoutIntervalForRequest = 8
        configuration.httpAdditionalHeaders = ["User-Agent": "Munikey"]
        return URLSession(configuration: configuration)
    }()

    private nonisolated static func image(at url: URL) async -> NSImage? {
        guard let (data, response) = try? await session.data(from: url),
              (response as? HTTPURLResponse)?.statusCode == 200, data.count < 2 << 20,
              let image = NSImage(data: data), image.isValid, image.size.width >= 16 else { return nil }
        return image
    }

    /// The icons that the home page names, the icons for home screens first.
    private nonisolated static func iconLinks(on page: URL) async -> [URL] {
        guard let (data, _) = try? await session.data(from: page), data.count < 2 << 20 else { return [] }
        let html = String(decoding: data, as: UTF8.self)
        guard let pattern = try? NSRegularExpression(pattern: "<link\\b[^>]*>", options: [.caseInsensitive]) else { return [] }
        var touch: [URL] = [], icons: [URL] = []
        for match in pattern.matches(in: html, range: NSRange(html.startIndex..., in: html)) {
            guard let range = Range(match.range, in: html) else { continue }
            let tag = String(html[range])
            guard let rel = attribute("rel", in: tag)?.lowercased(), let href = attribute("href", in: tag),
                  let url = URL(string: href, relativeTo: page)?.absoluteURL, url.scheme == "https" else { continue }
            if rel.contains("apple-touch-icon") {
                touch.append(url)
            } else if rel.split(separator: " ").contains("icon") {
                icons.append(url)
            }
        }
        return touch + icons
    }

    private nonisolated static func attribute(_ name: String, in tag: String) -> String? {
        guard let pattern = try? NSRegularExpression(pattern: "\\b\(name)\\s*=\\s*[\"']([^\"']+)[\"']", options: [.caseInsensitive]),
              let match = pattern.firstMatch(in: tag, range: NSRange(tag.startIndex..., in: tag)),
              let range = Range(match.range(at: 1), in: tag) else { return nil }
        return String(tag[range])
    }
}
