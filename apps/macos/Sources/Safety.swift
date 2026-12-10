import Foundation
import CryptoKit
import Darwin

struct AppFailure: LocalizedError {
    let message: String
    var errorDescription: String? { message }
}

/// Editable quoting that round-trips literal whitespace and shell characters.
func editableCommand(_ argv: [String]) -> String {
    argv.map { "'" + $0.replacingOccurrences(of: "'", with: "'\\''") + "'" }.joined(separator: " ")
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

/// Keep store operations relative to a validated directory descriptor, so replacing
/// a pathname after validation cannot redirect a read, lock, or replacement.
final class PrivateStoreDirectory {
    let fd: Int32

    init(_ url: URL) throws {
        let opened = open(url.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard opened >= 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
        var info = stat()
        guard fstat(opened, &info) == 0, info.st_uid == geteuid(), info.st_mode & 0o022 == 0 else {
            close(opened)
            throw AppFailure(message: "Store directory must be owned by you and not writable by other users")
        }
        fd = opened
    }

    deinit { close(fd) }

    func readPresetData() throws -> Data? {
        let file = openat(fd, "presets.json", O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        if file < 0 {
            if errno == ENOENT { return nil }
            throw AppFailure(message: "Cannot open presets.json; it must not be a symlink")
        }
        defer { close(file) }
        var info = stat()
        guard fstat(file, &info) == 0,
              info.st_mode & mode_t(S_IFMT) == mode_t(S_IFREG),
              info.st_mode & 0o077 == 0, info.st_uid == geteuid(),
              info.st_size <= 256 * 1024 else {
            throw AppFailure(message: "presets.json must be a private regular file owned by you (chmod 600), at most 256 KiB")
        }
        var result = Data(), bytes = [UInt8](repeating: 0, count: 8192)
        while true {
            let n = read(file, &bytes, bytes.count)
            if n < 0 && errno == EINTR { continue }
            guard n >= 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
            if n == 0 { return result }
            result.append(contentsOf: bytes.prefix(n))
            guard result.count <= 256 * 1024 else { throw AppFailure(message: "Preset store exceeds 256 KiB") }
        }
    }

    func writePresetData(_ data: Data) throws {
        guard data.count <= 256 * 1024 else { throw AppFailure(message: "Preset store exceeds 256 KiB") }
        let name = ".presets.\(UUID().uuidString).tmp"
        let file = openat(fd, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard file >= 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
        defer { close(file); unlinkat(fd, name, 0) }
        try data.withUnsafeBytes { bytes in
            var offset = 0
            while offset < bytes.count {
                let n = write(file, bytes.baseAddress!.advanced(by: offset), bytes.count - offset)
                if n < 0 && errno == EINTR { continue }
                guard n > 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
                offset += n
            }
        }
        guard fsync(file) == 0, renameat(fd, name, fd, "presets.json") == 0 else {
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }
    }
}

func readPrivatePresetStore(directory: URL) throws -> Data? {
    do { return try PrivateStoreDirectory(directory).readPresetData() }
    catch let error as POSIXError where error.code == .ENOENT { return nil }
}

/// Same create-new lock protocol as sharing/presets.rs; hold across reading and replacement.
func withPresetLock<T>(directory: URL, _ body: (PrivateStoreDirectory) throws -> T) throws -> T {
    let store = try PrivateStoreDirectory(directory)
    let deadline = Date().addingTimeInterval(10)
    while true {
        let lock = openat(store.fd, "presets.lock", O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        if lock >= 0 { close(lock); break }
        guard errno == EEXIST, Date() < deadline else {
            throw AppFailure(message: "Could not lock presets; another command may be updating them")
        }
        Thread.sleep(forTimeInterval: 0.01)
    }
    defer { unlinkat(store.fd, "presets.lock", 0) }
    return try body(store)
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

/// Reads a regular file without following a leaf symlink, blocking on a FIFO,
/// or reading past `maxBytes`. Used for checkout-controlled `.mcp.json` files.
func readBoundedRegularFile(at url: URL, maxBytes: Int = 256 * 1024) -> Data? {
    let fd = open(url.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
    guard fd >= 0 else { return nil }
    defer { close(fd) }
    var info = stat()
    guard fstat(fd, &info) == 0,
          info.st_mode & mode_t(S_IFMT) == mode_t(S_IFREG),
          info.st_size <= maxBytes
    else { return nil }
    var result = Data(), bytes = [UInt8](repeating: 0, count: 8192)
    while true {
        let n = Darwin.read(fd, &bytes, bytes.count)
        if n < 0 && errno == EINTR { continue }
        guard n >= 0 else { return nil }
        if n == 0 { return result }
        result.append(contentsOf: bytes.prefix(n))
        guard result.count <= maxBytes else { return nil }
    }
}

/// Bounded stdio JSON-RPC probe. poll() bounds even a silent server's reads;
/// stderr goes to /dev/null, and the child is stopped and reaped on every exit.
func probeTools(command: String, args: [String], environment: [String: String], timeout: TimeInterval = 6, workingDirectory: String? = nil) throws -> [[String: Any]] {
    let proc = Process(), input = Pipe(), output = Pipe()
    if let workingDirectory { proc.currentDirectoryURL = URL(fileURLWithPath: workingDirectory) }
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

/// A session descriptor the CLI wrote under `~/.guestpass/sessions`.
struct SessionDescriptorFile {
    let name: String
    let data: Data
    let modified: Int
}

/// `~/.guestpass/sessions`, opened without following a symlink at either
/// level, owned by you and closed to other users. Descriptors are read and
/// removed relative to it, so a link cannot point the app elsewhere.
final class PrivateSessionsDirectory {
    let fd: Int32

    init(guestpassDirectory: URL) throws {
        let store = try PrivateStoreDirectory(guestpassDirectory)
        let opened = openat(store.fd, "sessions", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard opened >= 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
        var info = stat()
        guard fstat(opened, &info) == 0, info.st_uid == geteuid(), info.st_mode & 0o077 == 0 else {
            close(opened)
            throw AppFailure(message: "The sessions directory must be owned by you and private (chmod 700)")
        }
        fd = opened
    }

    deinit { close(fd) }

    /// Private regular `*.json` files of at most 64 KiB; anything else is skipped.
    func descriptors() -> [SessionDescriptorFile] {
        let listing = dup(fd)
        guard listing >= 0 else { return [] }
        guard let dir = fdopendir(listing) else {
            close(listing)
            return []
        }
        defer { closedir(dir) }
        rewinddir(dir)
        var found: [SessionDescriptorFile] = []
        while let entry = readdir(dir) {
            var raw = entry.pointee.d_name
            let capacity = MemoryLayout.size(ofValue: raw)
            let name = withUnsafePointer(to: &raw) {
                $0.withMemoryRebound(to: CChar.self, capacity: capacity) { String(cString: $0) }
            }
            guard !name.hasPrefix("."), name.hasSuffix(".json"), let file = read(name) else { continue }
            found.append(file)
        }
        return found
    }

    func remove(_ name: String) {
        unlinkat(fd, name, 0)
    }

    private func read(_ name: String) -> SessionDescriptorFile? {
        let file = openat(fd, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard file >= 0 else { return nil }
        defer { close(file) }
        var info = stat()
        guard fstat(file, &info) == 0,
              info.st_mode & mode_t(S_IFMT) == mode_t(S_IFREG),
              info.st_mode & 0o077 == 0, info.st_uid == geteuid(),
              info.st_size <= 64 * 1024 else { return nil }
        var result = Data(), bytes = [UInt8](repeating: 0, count: 8192)
        while true {
            let n = Darwin.read(file, &bytes, bytes.count)
            if n < 0 && errno == EINTR { continue }
            guard n >= 0 else { return nil }
            if n == 0 { break }
            result.append(contentsOf: bytes.prefix(n))
            guard result.count <= 64 * 1024 else { return nil }
        }
        return SessionDescriptorFile(name: name, data: result, modified: Int(info.st_mtimespec.tv_sec))
    }
}

/// For older descriptors without a PID, wait for the host address lock to go.
func externalSessionHasEnded(pid: Int32, addressLock: URL) -> Bool {
    if pid > 0 {
        if kill(pid, 0) == 0 { return false }
        return errno == ESRCH
    }
    var info = stat()
    return lstat(addressLock.path, &info) != 0 && errno == ENOENT
}

/// Preserve existing paths verbatim when the comma-separated field is unchanged.
func editedReadPaths(_ text: String, original: [String]?) -> [String] {
    if let original, text == original.joined(separator: ", ") { return original }
    return text.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
}
