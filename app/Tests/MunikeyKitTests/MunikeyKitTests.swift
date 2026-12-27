import Foundation
import Testing
@testable import MunikeyKit

@Suite struct HTTPReaderTests {
    @Test func aChunkedAnswerReadsWholeAcrossSplitPieces() throws {
        let answer = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n7\r\n, world\r\n0\r\n\r\n"
        let bytes = Data(answer.utf8)
        // Pieces that cut lines and chunks in the middle, as a socket can.
        let pieces = stride(from: 0, to: bytes.count, by: 7).map { bytes[$0..<min($0 + 7, bytes.count)] }.map { Data($0) }
        let reader = HTTPReader(pieces: pieces)
        let head = try reader.readHead()
        #expect(head.status == 200)
        #expect(head.headers["content-type"] == "application/json")
        #expect(String(decoding: try reader.readBody(head: head), as: UTF8.self) == "hello, world")
    }

    @Test func anAnswerWithALengthOrWithNeitherReadsWhole() throws {
        let sized = HTTPReader(pieces: [Data("HTTP/1.1 404 Not Found\r\nContent-Length: 4\r\n\r\nnope".utf8)])
        let head = try sized.readHead()
        #expect(head.status == 404)
        #expect(try sized.readBody(head: head) == Data("nope".utf8))

        let open = HTTPReader(pieces: [Data("HTTP/1.1 200 OK\r\n\r\npart one, ".utf8), Data("part two".utf8)])
        #expect(String(decoding: try open.readBody(head: try open.readHead()), as: UTF8.self) == "part one, part two")
    }

    @Test func aBrokenAnswerFailsWithAMessage() {
        #expect(throws: BrokerError.self) {
            let reader = HTTPReader(pieces: [Data("SSH-2.0-OpenSSH\r\n\r\n".utf8)])
            _ = try reader.readHead()
        }
        #expect(throws: BrokerError.self) {
            let reader = HTTPReader(pieces: [Data("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort".utf8)])
            _ = try reader.readBody(head: try reader.readHead())
        }
    }
}

@Suite struct EventStreamTests {
    @Test func theParserYieldsEachEventAndSkipsKeepAlives() {
        var parser = EventStreamParser()
        #expect(parser.feed(Data("data: {\"type\":\"gra".utf8)).isEmpty)
        #expect(parser.feed(Data("nts\"}\n\n: keep-alive\n\n".utf8)) == ["{\"type\":\"grants\"}"])
        #expect(parser.feed(Data("data:one\r\ndata: two\r\n\r\n".utf8)) == ["one\ntwo"])
    }

    @Test func eventsDecodeAsTheBrokerWritesThem() {
        let approval = """
        {"type":"approval","approval":{"id":"q_abc","kind":"grant","profile":"dev","target":"*","all":true,"seconds":28800,\
        "services":[{"kind":"github","title":"GitHub","detail":"acme/app","rights":["contents: write"],"away":"tunnel"},\
        {"kind":"secrets","title":"Secrets","detail":"FOO","rights":["one command at a time"],"weak":true}],\
        "message":"Give the profile...","expires":"2026-12-12T20:30:01.123456789-08:00"}}
        """
        guard case .approval(let a) = ControlClient.decodeEvent(approval) else {
            Issue.record("not an approval")
            return
        }
        #expect(a.id == "q_abc" && a.isGrant && a.coversAllSandboxes && a.seconds == 28800)
        #expect(a.services?.map(\.kind) == ["github", "secrets"])
        #expect(a.services?.last?.isWeak == true && a.services?.first?.isWeak == false)
        #expect(abs(a.expires.timeIntervalSince1970 - 1_797_136_201.123) < 0.01)
        #expect(ControlClient.decodeEvent("{\"type\":\"approval_closed\",\"id\":\"q_abc\"}") == .approvalClosed("q_abc"))
        #expect(ControlClient.decodeEvent("{\"type\":\"grants\"}") == .grantsChanged)
        #expect(ControlClient.decodeEvent("not json") == .unknown("not json"))
    }
}

@Suite struct ModelTests {
    @Test func grantsAndStatusDecodeFromGo() throws {
        let grants = """
        [{"id":"g_1","profile":"dev","target":"sbx-1","summary":"GitHub acme/app","created":"2026-12-12T12:08:47.5Z",\
        "expires":"2026-12-12T20:08:47Z","attachments":[{"target":"sbx-1","status":"waiting: ssh tunnel to sbx-1: exit 255"}]}]
        """
        let decoded = try JSON.decoder.decode([Grant].self, from: Data(grants.utf8))
        #expect(decoded.first?.attachments.first?.state == .waiting)
        #expect(decoded.first?.attachments.first?.reason == "ssh tunnel to sbx-1: exit 255")
        #expect(decoded.first?.coversAllSandboxes == false)
        let status = try JSON.decoder.decode(BrokerStatus.self, from: Data(
            #"{"version":"0.1.0","home":"/h","config_path":"/c","config_error":"no profiles","app":true}"#.utf8))
        #expect(status.configPath == "/c" && status.configError == "no profiles" && status.app)
        let profiles = try JSON.decoder.decode([Profile].self, from: Data(
            #"[{"name":"dev","max_seconds":86400,"default_seconds":28800,"summary":"s","services":[]}]"#.utf8))
        #expect(profiles.first?.maxSeconds == 86400 && profiles.first?.defaultSeconds == 28800)
    }

    @Test func connectionsAndFlowsDecodeFromGo() throws {
        let connections = try JSON.decoder.decode([ConnectionInfo].self, from: Data("""
        [{"service":"github","kind":"github","title":"GitHub","connected":true,"detail":"The app munikey-acme on acme, 2 repositories",
          "manage":"https://github.com/apps/munikey-acme/installations/new","since":"2026-12-12T20:41:03.123456-08:00"},
         {"service":"linear","kind":"mcp","url":"https://mcp.linear.app/mcp","title":"Linear","connected":false}]
        """.utf8))
        #expect(connections.map(\.id) == ["github", "linear"])
        #expect(connections[0].connected && connections[0].since != nil && connections[1].since == nil)
        let flow = try JSON.decoder.decode(ConnectFlow.self, from: Data(#"{"state":"abc","service":"linear","url":"https://mcp.linear.app/authorize?x=1","status":"waiting"}"#.utf8))
        #expect(flow.isWaiting && flow.url?.hasPrefix("https://") == true)
        #expect(ControlClient.decodeEvent(#"{"type":"connections"}"#) == .connectionsChanged)
        let request = String(decoding: try JSON.encoder.encode(ConnectRequest(service: "github", owner: "acme")), as: UTF8.self)
        #expect(request.contains(#""owner":"acme""#) && request.contains(#""service":"github""#))
        #expect(connections[1].kind == "mcp" && connections[1].url == "https://mcp.linear.app/mcp")
        let server = String(decoding: try JSON.encoder.encode(ConnectRequest(service: "mcp", url: "https://mcp.notion.com/mcp", name: "notion")), as: UTF8.self)
        #expect(server.contains(#""url":"https:\/\/mcp.notion.com\/mcp""#) && server.contains(#""name":"notion""#))
    }

    @Test func aStartRequestEncodesAsTheBrokerReadsIt() throws {
        let one = try JSONSerialization.jsonObject(with: JSON.encoder.encode(
            StartRequest(profile: "dev", target: "sbx-1", all: false, seconds: 3600, approved: true))) as? [String: Any]
        #expect(one?["profile"] as? String == "dev" && one?["target"] as? String == "sbx-1")
        #expect(one?["for"] as? String == "3600s" && one?["approved"] as? Bool == true && one?["all"] as? Bool == false)
        let all = try JSONSerialization.jsonObject(with: JSON.encoder.encode(
            StartRequest(profile: "dev", target: "ignored", all: true, seconds: nil, approved: true))) as? [String: Any]
        #expect(all?["target"] == nil && all?["for"] == nil && all?["all"] as? Bool == true)
    }

    @Test func lengthsStopAtTheLongestThatTheProfileAllows() {
        #expect(Format.lengths(maxSeconds: 86_400) == [3_600, 7_200, 14_400, 28_800, 43_200, 86_400])
        #expect(Format.lengths(maxSeconds: 5_400) == [3_600, 5_400])
        #expect(Format.lengths(maxSeconds: 1_800) == [1_800])
        #expect(Format.target(Grant.allTargets) != Grant.allTargets)
    }
}

func sized(status: String, body: String) -> String {
    "HTTP/1.1 \(status)\r\nContent-Type: application/json\r\nContent-Length: \(body.utf8.count)\r\n\r\n\(body)"
}

func chunk(_ text: String) -> String {
    String(text.utf8.count, radix: 16) + "\r\n" + text + "\r\n"
}

/// A tiny HTTP server on a Unix socket, so the client is tested over a real socket.
final class TestServer: @unchecked Sendable {
    let path: String
    private let fd: Int32
    private let answer: @Sendable (String) -> String

    init(answer: @escaping @Sendable (String) -> String) throws {
        path = "/tmp/bk-\(UUID().uuidString.prefix(8)).sock"
        self.answer = answer
        fd = socket(AF_UNIX, SOCK_STREAM, 0)
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        withUnsafeMutableBytes(of: &address.sun_path) { raw in
            raw.copyBytes(from: path.utf8)
            raw[path.utf8.count] = 0
        }
        let bound = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
        }
        guard bound == 0, listen(fd, 8) == 0 else { throw BrokerError(message: "bind") }
        let thread = Thread { [self] in serve() }
        thread.start()
    }

    private func serve() {
        while true {
            let client = accept(fd, nil, nil)
            if client < 0 { return }
            var buffer = [UInt8](repeating: 0, count: 65_536)
            let n = read(client, &buffer, buffer.count)
            let request = String(decoding: buffer[0..<max(n, 0)], as: UTF8.self)
            let reply = Array(answer(request).utf8)
            _ = reply.withUnsafeBytes { write(client, $0.baseAddress, $0.count) }
            close(client)
        }
    }

    func stop() {
        shutdown(fd, SHUT_RDWR)
        close(fd)
        unlink(path)
    }
}

@Suite struct SocketTests {
    @Test func theClientCallsTheBrokerOverAUnixSocket() async throws {
        let server = try TestServer { request in
            if request.hasPrefix("POST ") && !request.hasPrefix("POST /v1/connections/github/refresh ") {
                return sized(status: "400 Bad Request", body: #"{"error":"an unexpected path"}"#)
            }
            if request.hasPrefix("DELETE /v1/grants/g_1 ") {
                return sized(status: "404 Not Found", body: #"{"error":"no grant g_1"}"#)
            }
            if request.hasPrefix("GET /v1/events ") {
                // One event, cut across two chunks, as Go flushes it.
                return "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n" +
                    chunk(#"data: {"type":"grants"#) + chunk("\"}\n\n") + "0\r\n\r\n"
            }
            return sized(status: "200 OK", body: "[]")
        }
        defer { server.stop() }
        let client = ControlClient(socketPath: server.path)
        #expect(try await client.grants().isEmpty)
        #expect(try await client.refreshGitHub().isEmpty)
        await #expect(throws: BrokerError(message: "no grant g_1")) {
            try await client.revoke(grantID: "g_1")
        }
        var received: [BrokerEvent] = []
        for try await event in client.events() { received.append(event) }
        #expect(received == [.grantsChanged])
    }

    @Test func aMissingBrokerReadsAsUnreachable() async {
        let client = ControlClient(socketPath: "/tmp/bk-none-\(UUID().uuidString.prefix(6)).sock")
        #expect(await client.isRunning() == false)
        do {
            _ = try await client.status()
            Issue.record("no error")
        } catch let error as BrokerError {
            #expect(error.isUnreachable)
        } catch {
            Issue.record("\(error)")
        }
    }
}

@Suite struct CommandLinkTests {
    @Test func theLinkGoesToTheFirstWritableFolderOfThePathAndFindsItselfAgain() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let app = root.appendingPathComponent("Munikey.app/Contents/Resources/bin")
        let brew = root.appendingPathComponent("brew/bin").path
        let local = root.appendingPathComponent("local/bin").path
        for folder in [app.path, brew, local] {
            try FileManager.default.createDirectory(atPath: folder, withIntermediateDirectories: true)
        }
        let broker = app.appendingPathComponent("munikey")
        FileManager.default.createFile(atPath: broker.path, contents: Data("#!/bin/sh\n".utf8))
        let command = CommandLink(target: broker)

        // A preferred folder that is not on the PATH does not count.
        #expect(command.folder(path: [local], preferred: [brew, local]) == local)
        #expect(command.existing(in: [brew, local]) == nil)
        let link = try command.create(in: local)
        #expect(command.existing(in: [brew, local]) == link)

        // An older link of the same name moves to the new app; a file of another program stays.
        try FileManager.default.removeItem(atPath: link)
        try FileManager.default.createSymbolicLink(atPath: link, withDestinationPath: "/Applications/Old.app/munikey")
        try command.create(in: local)
        #expect(command.existing(in: [local]) == link)
        FileManager.default.createFile(atPath: brew + "/munikey", contents: Data("other".utf8))
        #expect(throws: BrokerError.self) { try command.create(in: brew) }
    }
}

@Suite struct AppBundleTests {
    @Test func aCopyLosesTheDownloadMarkOnEachFileAndKeepsItsLinks() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let app = root.appendingPathComponent("Munikey.app")
        let bin = app.appendingPathComponent("Contents/Resources/bin")
        try FileManager.default.createDirectory(at: bin, withIntermediateDirectories: true)
        let broker = bin.appendingPathComponent("munikey")
        FileManager.default.createFile(atPath: broker.path, contents: Data("#!/bin/sh\n".utf8))
        // A link that points nowhere must not stop the clear, and the clear must not follow it.
        let link = app.appendingPathComponent("Contents/Current").path
        try FileManager.default.createSymbolicLink(atPath: link, withDestinationPath: "Missing")
        let mark = Array("0081;6b2f9ced;Safari;".utf8)
        for path in [app.path, bin.path, broker.path] {
            #expect(setxattr(path, AppBundle.quarantine, mark, mark.count, 0, XATTR_NOFOLLOW) == 0)
        }
        #expect(setxattr(link, AppBundle.quarantine, mark, mark.count, 0, XATTR_NOFOLLOW) == 0)

        try AppBundle.clearQuarantine(app)

        for path in [app.path, bin.path, broker.path, link] {
            #expect(getxattr(path, AppBundle.quarantine, nil, 0, 0, XATTR_NOFOLLOW) == -1)
        }
        #expect(try FileManager.default.destinationOfSymbolicLink(atPath: link) == "Missing")
        // A second clear finds no mark, and that is no error.
        try AppBundle.clearQuarantine(app)
    }

    @Test func aBundleThatRunsFromItsOwnPathKeepsThatPath() {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("Munikey.app")
        #expect(AppBundle.originalURL(url) == url)
    }
}
