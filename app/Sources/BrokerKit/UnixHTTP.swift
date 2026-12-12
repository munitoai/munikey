import Foundation

/// An HTTP/1.1 client for the broker's control socket. The socket is a Unix domain socket that only the person's
/// account can open, and URLSession cannot reach one, so this client speaks the small part of HTTP that it needs.
public struct UnixHTTPClient: Sendable {
    public let socketPath: String

    public init(socketPath: String) {
        self.socketPath = socketPath
    }

    public struct Response: Sendable {
        public let status: Int
        public let headers: [String: String]
        public let body: Data
    }

    /// Sends one request, and reads the whole answer.
    public func send(method: String, path: String, body: Data? = nil, timeout: TimeInterval = 120) async throws -> Response {
        let socketPath = self.socketPath
        return try await withCheckedThrowingContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                do {
                    let connection = try SocketConnection(path: socketPath, timeout: timeout)
                    defer { connection.close() }
                    try connection.write(Self.request(method: method, path: path, body: body))
                    let reader = HTTPReader(connection: connection)
                    let head = try reader.readHead()
                    let data = try reader.readBody(head: head)
                    continuation.resume(returning: Response(status: head.status, headers: head.headers, body: data))
                } catch {
                    continuation.resume(throwing: error)
                }
            }
        }
    }

    /// Opens a stream of server-sent events, and yields the data of each event until the stream ends.
    public func events(path: String) -> AsyncThrowingStream<String, Error> {
        let socketPath = self.socketPath
        return AsyncThrowingStream { continuation in
            let box = ConnectionBox()
            let thread = Thread {
                do {
                    // The broker sends a keep-alive every 20 seconds, so a silence of 60 means that it is gone.
                    let connection = try SocketConnection(path: socketPath, timeout: 60)
                    box.set(connection)
                    defer { connection.close() }
                    try connection.write(Self.request(method: "GET", path: path, body: nil, accept: "text/event-stream"))
                    let reader = HTTPReader(connection: connection)
                    let head = try reader.readHead()
                    guard head.status == 200 else {
                        throw BrokerError(message: "The broker answered \(head.status) to the event stream.")
                    }
                    var parser = EventStreamParser()
                    try reader.streamBody(head: head) { chunk in
                        for event in parser.feed(chunk) {
                            continuation.yield(event)
                        }
                    }
                    continuation.finish()
                } catch {
                    continuation.finish(throwing: box.cancelled ? CancellationError() : error)
                }
            }
            thread.name = "Munito Broker events"
            continuation.onTermination = { _ in box.cancel() }
            thread.start()
        }
    }

    static func request(method: String, path: String, body: Data?, accept: String = "application/json") -> Data {
        var head = "\(method) \(path) HTTP/1.1\r\nHost: broker\r\nAccept: \(accept)\r\nConnection: close\r\n"
        if let body {
            head += "Content-Type: application/json\r\nContent-Length: \(body.count)\r\n"
        } else if method == "POST" || method == "PUT" {
            head += "Content-Length: 0\r\n"
        }
        head += "\r\n"
        var data = Data(head.utf8)
        if let body { data.append(body) }
        return data
    }
}

/// Lets the stream's termination close the socket that its thread reads.
private final class ConnectionBox: @unchecked Sendable {
    private let lock = NSLock()
    private var connection: SocketConnection?
    private(set) var cancelled = false

    func set(_ c: SocketConnection) {
        lock.lock()
        defer { lock.unlock() }
        if cancelled { c.shutdown() } else { connection = c }
    }

    func cancel() {
        lock.lock()
        defer { lock.unlock() }
        cancelled = true
        connection?.shutdown()
    }
}

/// One blocking connection to a Unix domain socket.
final class SocketConnection: @unchecked Sendable {
    private let fd: Int32

    init(path: String, timeout: TimeInterval) throws {
        fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw BrokerError.posix("socket") }
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        let capacity = MemoryLayout.size(ofValue: address.sun_path)
        guard path.utf8.count < capacity else {
            Darwin.close(fd)
            throw BrokerError(message: "The socket path is too long: \(path)")
        }
        withUnsafeMutableBytes(of: &address.sun_path) { raw in
            raw.copyBytes(from: path.utf8)
            raw[path.utf8.count] = 0
        }
        var on: Int32 = 1
        // A write to a closed socket must fail, and not end the app with SIGPIPE.
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size))
        var wait = timeval(tv_sec: Int(timeout), tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &wait, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &wait, socklen_t(MemoryLayout<timeval>.size))
        let result = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard result == 0 else {
            let error = BrokerError.unreachable(errno)
            Darwin.close(fd)
            throw error
        }
    }

    func write(_ data: Data) throws {
        try data.withUnsafeBytes { raw in
            var offset = 0
            while offset < raw.count {
                let n = Darwin.write(fd, raw.baseAddress! + offset, raw.count - offset)
                guard n > 0 else { throw BrokerError.posix("write") }
                offset += n
            }
        }
    }

    /// Reads up to 64 KiB. An empty answer is the end of the stream.
    func read() throws -> Data {
        var buffer = [UInt8](repeating: 0, count: 64 << 10)
        let n = Darwin.read(fd, &buffer, buffer.count)
        if n < 0 {
            if errno == EAGAIN || errno == EWOULDBLOCK {
                throw BrokerError(message: "The broker did not answer in time.")
            }
            throw BrokerError.posix("read")
        }
        return Data(buffer[0..<n])
    }

    func shutdown() { Darwin.shutdown(fd, SHUT_RDWR) }
    func close() { Darwin.close(fd) }
}

/// Reads an HTTP/1.1 answer: its head, then a body with a length, in chunks, or to the end of the connection.
final class HTTPReader {
    struct Head {
        let status: Int
        let headers: [String: String]
    }

    private let source: () throws -> Data
    private var buffer = Data()

    init(connection: SocketConnection) {
        source = { try connection.read() }
    }

    /// For tests: reads from a list of pieces.
    init(pieces: [Data]) {
        var rest = pieces
        source = { rest.isEmpty ? Data() : rest.removeFirst() }
    }

    private func fill() throws -> Bool {
        let more = try source()
        if more.isEmpty { return false }
        buffer.append(more)
        return true
    }

    private func line() throws -> String {
        while true {
            if let end = buffer.firstRange(of: Data("\r\n".utf8)) {
                let text = String(decoding: buffer[buffer.startIndex..<end.lowerBound], as: UTF8.self)
                buffer.removeSubrange(buffer.startIndex..<end.upperBound)
                return text
            }
            guard try fill() else { throw BrokerError(message: "The broker closed the connection in the middle of an answer.") }
        }
    }

    func readHead() throws -> Head {
        let statusLine = try line()
        let parts = statusLine.split(separator: " ", maxSplits: 2)
        guard parts.count >= 2, parts[0].hasPrefix("HTTP/1."), let status = Int(parts[1]) else {
            throw BrokerError(message: "The broker gave an answer that is not HTTP: \(statusLine)")
        }
        var headers: [String: String] = [:]
        while true {
            let header = try line()
            if header.isEmpty { break }
            if let colon = header.firstIndex(of: ":") {
                let name = header[..<colon].trimmingCharacters(in: .whitespaces).lowercased()
                headers[name] = header[header.index(after: colon)...].trimmingCharacters(in: .whitespaces)
            }
        }
        return Head(status: status, headers: headers)
    }

    func readBody(head: Head) throws -> Data {
        var body = Data()
        try streamBody(head: head) { body.append($0) }
        return body
    }

    func streamBody(head: Head, _ chunk: (Data) -> Void) throws {
        if head.headers["transfer-encoding"]?.lowercased().contains("chunked") == true {
            while true {
                let sizeLine = try line()
                let hex = sizeLine.split(separator: ";").first.map(String.init) ?? ""
                guard let size = Int(hex.trimmingCharacters(in: .whitespaces), radix: 16) else {
                    throw BrokerError(message: "The broker sent a bad chunk size: \(sizeLine)")
                }
                if size == 0 {
                    while try !line().isEmpty {}
                    return
                }
                while buffer.count < size + 2 {
                    guard try fill() else { throw BrokerError(message: "The broker closed the connection in the middle of a chunk.") }
                }
                chunk(Data(buffer.prefix(size)))
                buffer.removeFirst(size + 2)
            }
        } else if let length = head.headers["content-length"].flatMap(Int.init) {
            while buffer.count < length {
                guard try fill() else { throw BrokerError(message: "The broker sent a short answer.") }
            }
            chunk(Data(buffer.prefix(length)))
            buffer.removeFirst(length)
        } else {
            if !buffer.isEmpty { chunk(buffer) }
            buffer.removeAll()
            while true {
                let more = try source()
                if more.isEmpty { return }
                chunk(more)
            }
        }
    }
}

/// Splits a stream of server-sent events into the data of each event. It works on bytes: as a String, "\r\n" is one
/// Character, and a search for "\n" in it finds nothing.
struct EventStreamParser {
    private var pending: [UInt8] = []
    private var data: [String] = []

    mutating func feed(_ chunk: Data) -> [String] {
        pending.append(contentsOf: chunk)
        var events: [String] = []
        while let newline = pending.firstIndex(of: UInt8(ascii: "\n")) {
            var line = Array(pending[..<newline])
            pending.removeSubrange(...newline)
            if line.last == UInt8(ascii: "\r") { line.removeLast() }
            if line.isEmpty {
                if !data.isEmpty {
                    events.append(data.joined(separator: "\n"))
                    data.removeAll()
                }
            } else if line.starts(with: Array("data:".utf8)) {
                var value = line.dropFirst(5)
                if value.first == UInt8(ascii: " ") { value = value.dropFirst() }
                data.append(String(decoding: value, as: UTF8.self))
            }
        }
        return events
    }
}
