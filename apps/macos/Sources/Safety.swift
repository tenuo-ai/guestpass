import Foundation
import CryptoKit
import Darwin

struct AppFailure: LocalizedError {
    let message: String
    var errorDescription: String? { message }
}

func parseCommand(_ input: String) throws -> [String] {
    var args: [String] = [], word = ""
    var token = false, single = false, double = false
    var chars = input.makeIterator()
    while let c = chars.next() {
        if single {
            if c == "'" { single = false } else { word.append(c) }
        } else if double {
            if c == "\"" { double = false }
            else if c == "\\" {
                guard let next = chars.next() else { throw AppFailure(message: "Trailing backslash in command") }
                if !["\"", "\\", "$", "`"].contains(next) { word.append("\\") }
                word.append(next)
            } else { word.append(c) }
        } else if c.isWhitespace {
            if token { args.append(word); word = ""; token = false }
        } else if c == "'" { single = true; token = true }
        else if c == "\"" { double = true; token = true }
        else if c == "\\" {
            guard let next = chars.next() else { throw AppFailure(message: "Trailing backslash in command") }
            word.append(next); token = true
        } else if "|;&<>`$".contains(c) {
            throw AppFailure(message: "Commands run without a shell; quote literal operators")
        } else { word.append(c); token = true }
    }
    guard !single && !double else { throw AppFailure(message: "Unclosed quote in command") }
    if token { args.append(word) }
    return args
}

func validatePresetName(_ name: String) throws {
    guard !name.isEmpty, name != ".", name != "..", name.utf8.count <= 64,
          name.utf8.allSatisfy({ (48...57).contains($0) || (65...90).contains($0) || (97...122).contains($0) || [45, 95, 46].contains($0) }) else {
        throw AppFailure(message: "Preset names must be 1–64 ASCII letters, digits, '.', '_' or '-', excluding '.' and '..'")
    }
}

func upstreamKey(source: String, name: String) -> String {
    let digest = SHA256.hash(data: Data((source + "\u{0}" + name).utf8)).map { String(format: "%02x", $0) }.joined()
    return String(digest.prefix(56)) // mcp- prefix stays below the CLI's 64-byte limit
}

func selectedToolNames(_ tools: [McpToolChoice], manual: [String]) throws -> [String] {
    let selected = tools.isEmpty ? manual : tools.filter(\.enabled).map(\.name)
    guard tools.isEmpty || !selected.isEmpty else {
        throw AppFailure(message: "Select at least one tool before saving")
    }
    return Array(Set(selected)).sorted()
}

/// Same create-new lock protocol as sharing/presets.rs; hold across reading and replacement.
func withPresetLock<T>(directory: URL, _ body: () throws -> T) throws -> T {
    let path = directory.appendingPathComponent("presets.lock").path
    let deadline = Date().addingTimeInterval(10)
    while true {
        let fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0o600)
        if fd >= 0 { close(fd); break }
        guard errno == EEXIST, Date() < deadline else {
            throw AppFailure(message: "Could not lock presets; another command may be updating them")
        }
        Thread.sleep(forTimeInterval: 0.01)
    }
    defer { unlink(path) }
    return try body()
}

func writePrivateAtomically(_ data: Data, to url: URL) throws {
    let tmp = url.deletingLastPathComponent().appendingPathComponent(".\(url.lastPathComponent).\(UUID().uuidString).tmp")
    defer { try? FileManager.default.removeItem(at: tmp) }
    guard FileManager.default.createFile(atPath: tmp.path, contents: data, attributes: [.posixPermissions: 0o600]) else {
        throw AppFailure(message: "Could not create private temporary file")
    }
    // POSIX rename atomically creates or replaces the destination.
    guard rename(tmp.path, url.path) == 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
}

/// Bounded stdio JSON-RPC probe. poll() bounds even a silent server's reads;
/// stderr goes to /dev/null, and the child is stopped and reaped on every exit.
func probeTools(command: String, args: [String], environment: [String: String], timeout: TimeInterval = 6) throws -> [[String: Any]] {
    let proc = Process(), input = Pipe(), output = Pipe()
    proc.executableURL = URL(fileURLWithPath: "/usr/bin/env")
    proc.arguments = [command] + args
    proc.environment = environment
    proc.standardInput = input; proc.standardOutput = output; proc.standardError = FileHandle.nullDevice
    try proc.run()
    defer {
        try? input.fileHandleForWriting.close()
        if proc.isRunning { kill(proc.processIdentifier, SIGKILL) }
        proc.waitUntilExit()
        try? output.fileHandleForReading.close()
    }
    func send(_ object: [String: Any]) throws {
        var data = try JSONSerialization.data(withJSONObject: object); data.append(10)
        try input.fileHandleForWriting.write(contentsOf: data)
    }
    try send(["jsonrpc": "2.0", "id": 1, "method": "initialize", "params": ["protocolVersion": "2024-11-05", "capabilities": [:], "clientInfo": ["name": "guestpass-mac", "version": "0.1"]]])
    let deadline = ProcessInfo.processInfo.systemUptime + timeout
    var buffer = Data(), initialized = false
    while ProcessInfo.processInfo.systemUptime < deadline {
        var fd = pollfd(fd: output.fileHandleForReading.fileDescriptor, events: Int16(POLLIN), revents: 0)
        let remaining = deadline - ProcessInfo.processInfo.systemUptime
        let ready = poll(&fd, 1, Int32(max(1, remaining * 1000)))
        if ready < 0 && errno == EINTR { continue }
        guard ready > 0 else { throw AppFailure(message: "Tool probe timed out") }
        var bytes = [UInt8](repeating: 0, count: 8192)
        let n = read(fd.fd, &bytes, bytes.count)
        guard n > 0 else { throw AppFailure(message: "MCP server closed before listing tools") }
        buffer.append(contentsOf: bytes.prefix(n))
        guard buffer.count <= 1_048_576 else { throw AppFailure(message: "MCP response too large") }
        while let end = buffer.firstIndex(of: 10) {
            let line = buffer.prefix(upTo: end); buffer.removeSubrange(...end)
            guard let obj = try JSONSerialization.jsonObject(with: line) as? [String: Any] else { continue }
            let id = obj["id"] as? Int
            if id == 1 && !initialized {
                guard obj["error"] == nil, obj["result"] is [String: Any] else { throw AppFailure(message: "MCP initialization failed") }
                initialized = true
                try send(["jsonrpc": "2.0", "method": "notifications/initialized"])
                try send(["jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": [:]])
            } else if id == 2 && initialized {
                guard let result = obj["result"] as? [String: Any], let tools = result["tools"] as? [[String: Any]] else { throw AppFailure(message: "MCP tool listing failed") }
                return tools
            }
        }
    }
    throw AppFailure(message: "Tool probe timed out")
}

/// Bounded output shared by pipe callbacks and process termination callbacks.
final class LockedOutput: @unchecked Sendable {
    private let lock = NSLock()
    private var data = Data()
    func append(_ chunk: Data) {
        lock.lock(); defer { lock.unlock() }
        data.append(chunk)
        if data.count > 65536 { data = data.suffix(65536) }
    }
    var text: String {
        lock.lock(); defer { lock.unlock() }
        return String(decoding: data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
    }
}

/// Only complete protocol display lines count. Peer labels and partial pipe reads
/// must never provide (or truncate) the words the user compares.
func pairingConfirmationWords(in text: String) -> String? {
    let prefix = "Confirm code: "
    let hint = "  (verify this matches on the host)"
    for line in text.split(separator: "\n", omittingEmptySubsequences: false).dropLast() {
        guard line.hasPrefix(prefix) else { continue }
        var words = String(line.dropFirst(prefix.count))
        if words.hasSuffix(hint) { words.removeLast(hint.count) }
        let parts = words.split(separator: "-", omittingEmptySubsequences: false)
        guard parts.count == 3, parts.allSatisfy({ !$0.isEmpty && $0.utf8.allSatisfy { (97...122).contains($0) } }) else { continue }
        return words
    }
    return nil
}
