import AppKit
import Foundation
import LocalAuthentication
import UserNotifications

enum PairState: Equatable {
    case idle
    case starting
    case waiting(codeOrToken: String, isDirect: Bool)
    case dockerPairing(containerName: String)
    case confirming(guestName: String, guestKey: String, confirmWords: String)
    case paired(guestName: String)
    case error(String)
}

enum ClientFlag: String, CaseIterable, Identifiable {
    case claude = "--claude"
    case cursor = "--cursor"
    case mcpJson = "--mcp-json"

    var id: String { rawValue }
    var title: String {
        switch self {
        case .claude: return "Claude Code"
        case .cursor: return "Cursor"
        case .mcpJson: return ".mcp.json"
        }
    }
}

@MainActor
final class GuestpassController: ObservableObject {
    @Published var binaryPath: String?
    @Published var binaryVersion: String = "checking..."
    @Published var presets: [PresetItem] = []
    @Published var trustedGuests: [TrustedGuest] = []
    @Published var discoveredMcpServers: [DiscoveredMcpServer] = []
    @Published var dockerContainers: [LocalDockerContainer] = []

    // Active sharing session
    @Published var activePresetId: String?
    @Published var attachedExternalPid: Int32?
    @Published var attachedSessionTitle: String?
    @Published var isStartingSession: Bool = false
    @Published var sessionState: SessionState?
    @Published var sessionError: String?
    @Published var countdownText: String = ""
    @Published var sharedWebLink: String?
    @Published var lastReceiptPath: String?
    @Published var lastRootKey: String?
    @Published var receiptVerificationOutput: String?

    // Deep-linked web request (`guestpass://answer?link=https://guest.tenuo.ai/r/...`)
    @Published var incomingWebRequestLink: String?

    // Pairing flow
    @Published var pairState: PairState = .idle
    @Published var useDirectPairing: Bool = false // 6-digit code via https://guest.tenuo.ai
    @Published var selectedClient: ClientFlag = .claude

    // Local MCP tool probe state
    @Published var probingMcpServerId: String?
    @Published var probedTools: [McpToolChoice] = []
    @Published var mcpProbeNote: String?

    // Global hotkey focus pulse
    @Published var hotkeyFocusTick: Int = 0

    // Preferences
    @Published var requireTouchID: Bool = false

    private var exposeProcess: Process?
    private var controlFilePath: String?
    private var controlDescriptor: ControlDescriptor?
    private var pollTimer: Timer?
    private var countdownTimer: Timer?
    private var sessionDiscoveryTimer: Timer?
    private var sessionGeneration: Int = 0
    private var externalSessionMisses: Int = 0
    private var autoInviteWebGuest: Bool = false

    private var pairProcess: Process?
    private var pairStdin: FileHandle?
    private var pairStderrPipe: Pipe?
    private var pairGeneration: Int = 0
    private var pairStderrBuffer: String = ""
    private var exposeStderrBuffer: String = ""
    private var pendingDockerAutoJoinContainer: String?

    private var notifiedRequestHolder: String?
    private var notifiedPendingIds: Set<String> = []
    private var notifiedAskingIds: Set<String> = []

    private let homeURL = FileManager.default.homeDirectoryForCurrentUser

    init() {
        resolveBinary()
        reloadDiskState()
        requestNotificationPermission()
        startExternalSessionWatcher()
    }

    // MARK: - Derived Menu Bar State

    var pendingApprovalCount: Int {
        guard let state = sessionState else { return 0 }
        let reqCount = (state.request?.isWaiting == true) ? 1 : 0
        return reqCount + state.pending.count + state.asking.count
    }

    var blockedCallCount: Int {
        guard let state = sessionState else { return 0 }
        return state.events.filter { $0.event.kind == "denied" }.count
    }

    var isSharing: Bool {
        (activePresetId != nil || attachedExternalPid != nil) && (sessionState?.closed != true)
    }

    var menuBarLabelText: String? {
        if pendingApprovalCount > 0 {
            return "\(pendingApprovalCount)"
        }
        if isSharing && !countdownText.isEmpty {
            return countdownText
        }
        return nil
    }

    // MARK: - Environment & Binary Discovery

    func enrichedEnvironment() -> [String: String] {
        var env = ProcessInfo.processInfo.environment
        var extra: [String] = []
        if let resURL = Bundle.main.resourceURL {
            extra.append(resURL.path)
        }
        extra.append(contentsOf: [
            homeURL.appendingPathComponent(".cargo/bin").path,
            "/opt/homebrew/bin",
            "/usr/local/bin",
            "/usr/bin",
            "/bin",
            "/usr/sbin",
            "/sbin",
        ])
        let existing = env["PATH"]?.split(separator: ":").map(String.init) ?? []
        var merged: [String] = []
        for p in extra + existing where !p.isEmpty && !merged.contains(p) {
            merged.append(p)
        }
        env["PATH"] = merged.joined(separator: ":")
        return env
    }

    func resolveBinary() {
        var candidates: [String] = []
        if let custom = ProcessInfo.processInfo.environment["GUESTPASS_BIN"], !custom.isEmpty {
            candidates.append(custom)
        }
        if let resURL = Bundle.main.resourceURL {
            candidates.append(resURL.appendingPathComponent("guestpass").path)
        }
        candidates.append(contentsOf: [
            homeURL.appendingPathComponent(".cargo/bin/guestpass").path,
            "/opt/homebrew/bin/guestpass",
            "/usr/local/bin/guestpass",
        ])
        for path in candidates where FileManager.default.isExecutableFile(atPath: path) {
            binaryPath = path
            break
        }
        if binaryPath == nil {
            let which = runCapture("/usr/bin/which", args: ["guestpass"])
            if which.code == 0 {
                let p = which.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
                if !p.isEmpty { binaryPath = p }
            }
        }
        if let bin = binaryPath {
            let ver = runCapture(bin, args: ["--version"])
            let first = ver.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
            binaryVersion = first.isEmpty ? "guestpass" : first
        } else {
            binaryVersion = "CLI not found"
        }
    }

    func reloadDiskState() {
        loadPresets()
        loadTrustedGuests()
        discoverLocalMcpServers()
        refreshDockerContainers()
        Task {
            await discoverExternalSessions()
        }
    }

    private var guestpassDir: URL {
        homeURL.appendingPathComponent(".guestpass", isDirectory: true)
    }

    private var presetsURL: URL {
        guestpassDir.appendingPathComponent("presets.json")
    }

    private var knownGuestsURL: URL {
        guestpassDir.appendingPathComponent("known-guests")
    }

    private var upstreamsDir: URL {
        guestpassDir.appendingPathComponent("upstreams", isDirectory: true)
    }

    private var sessionsDir: URL {
        guestpassDir.appendingPathComponent("sessions", isDirectory: true)
    }

    // MARK: - Presets

    func loadPresets() {
        guard let data = try? Data(contentsOf: presetsURL),
              let store = try? JSONDecoder().decode(PresetStore.self, from: data)
        else {
            presets = []
            return
        }
        var items: [PresetItem] = []
        for (name, spec) in store.named.sorted(by: { $0.key < $1.key }) {
            items.append(PresetItem(
                id: "named:\(name)",
                displayName: "@\(name)",
                subtitle: "Named preset",
                isNamed: true,
                key: name,
                spec: spec
            ))
        }
        for (path, spec) in store.projects.sorted(by: { $0.key < $1.key }) {
            let url = URL(fileURLWithPath: path)
            let shortPath = path.replacingOccurrences(of: homeURL.path, with: "~")
            items.append(PresetItem(
                id: "project:\(path)",
                displayName: url.lastPathComponent,
                subtitle: shortPath,
                isNamed: false,
                key: path,
                spec: spec
            ))
        }
        presets = items
    }

    func saveNewPreset(
        projectPath: String,
        named: String?,
        reads: [String],
        listRoot: Bool,
        envInfo: Bool,
        commandText: String,
        githubRepo: String,
        githubPR: String,
        allowComments: Bool,
        upstreamsPath: String? = nil
    ) {
        do {
            try ensurePrivateDir(guestpassDir)
            var store: PresetStore
            if let data = try? Data(contentsOf: presetsURL),
               let decoded = try? JSONDecoder().decode(PresetStore.self, from: data)
            {
                store = decoded
            } else {
                store = PresetStore()
            }

            let cmdParts = commandText
                .split(whereSeparator: { $0.isWhitespace })
                .map(String.init)
            let gh = githubRepo.trimmingCharacters(in: .whitespacesAndNewlines)
            let prNum = UInt64(githubPR.trimmingCharacters(in: .whitespacesAndNewlines))

            let spec = PresetSpec(
                reads: reads.isEmpty ? nil : reads,
                readDirs: nil,
                lists: listRoot ? ["."] : nil,
                envInfo: envInfo ? true : nil,
                runs: nil,
                command: cmdParts.isEmpty ? nil : cmdParts,
                noAuto: nil,
                upstreams: upstreamsPath,
                controlFile: nil,
                github: gh.isEmpty ? nil : gh,
                pr: (!gh.isEmpty && prNum != nil) ? prNum : nil,
                allowComments: (!gh.isEmpty && allowComments) ? true : nil,
                listen: true,
                telegram: nil,
                seconds: nil
            )

            let cleanName = named?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            if !cleanName.isEmpty {
                store.named[cleanName] = spec
            } else {
                let canon = URL(fileURLWithPath: projectPath).standardizedFileURL.resolvingSymlinksInPath().path
                store.projects[canon] = spec
            }

            let encoder = JSONEncoder()
            encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
            var encoded = try encoder.encode(store)
            encoded.append(0x0A)
            try atomicPrivateWrite(encoded, to: presetsURL)
            loadPresets()
            sessionError = nil
        } catch {
            sessionError = "Could not save preset: \(error.localizedDescription)"
        }
    }

    func removePreset(_ item: PresetItem) {
        if activePresetId == item.id {
            stopSession()
        }
        guard let bin = binaryPath else { return }
        _ = runCapture(bin, args: ["preset", "remove", item.key])
        loadPresets()
    }

    // MARK: - Trusted Guests

    func loadTrustedGuests() {
        guard let raw = try? String(contentsOf: knownGuestsURL, encoding: .utf8) else {
            trustedGuests = []
            return
        }
        var out: [TrustedGuest] = []
        for line in raw.split(separator: "\n") {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.isEmpty || trimmed.hasPrefix("#") { continue }
            let parts = trimmed.split(maxSplits: 1, whereSeparator: { $0.isWhitespace })
            if parts.count == 2 {
                out.append(TrustedGuest(
                    label: String(parts[1]).trimmingCharacters(in: .whitespaces),
                    pubkey: String(parts[0])
                ))
            }
        }
        trustedGuests = out
    }

    func removeTrustedGuest(_ guest: TrustedGuest) {
        guard let bin = binaryPath else { return }
        _ = runCapture(bin, args: ["trust", "remove", guest.pubkey])
        loadTrustedGuests()
    }

    // MARK: - Local Docker Discovery & 1-Click Auto-Pair

    func refreshDockerContainers() {
        let env = enrichedEnvironment()
        DispatchQueue.global(qos: .utility).async { [weak self] in
            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: "/usr/bin/env")
            proc.arguments = ["docker", "ps", "--format", "{{.Names}}\t{{.Image}}\t{{.Status}}"]
            proc.environment = env
            let outPipe = Pipe()
            proc.standardOutput = outPipe
            proc.standardError = Pipe()
            var containers: [LocalDockerContainer] = []
            if (try? proc.run()) != nil {
                proc.waitUntilExit()
                if proc.terminationStatus == 0 {
                    let out = String(data: outPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
                    for line in out.split(separator: "\n") {
                        let cols = line.split(separator: "\t", maxSplits: 2)
                        if cols.count >= 2 {
                            containers.append(LocalDockerContainer(
                                name: String(cols[0]),
                                image: String(cols[1]),
                                status: cols.count >= 3 ? String(cols[2]) : "running"
                            ))
                        }
                    }
                }
            }
            Task { @MainActor [weak self] in
                self?.dockerContainers = containers
            }
        }
    }

    /// Zero-copy-paste pairing for a running local Docker container:
    /// opens a direct pairing channel and executes `guestpass join` inside the container.
    func pairDockerContainer(_ container: LocalDockerContainer) {
        stopPairProcessSync()
        guard binaryPath != nil else {
            pairState = .error("guestpass CLI binary not found")
            return
        }
        if isSharing {
            pairState = .error("End the active pass before pairing a new container.")
            return
        }
        pendingDockerAutoJoinContainer = container.name
        useDirectPairing = true
        startPairing(overrideState: .dockerPairing(containerName: container.name))
    }

    private func triggerDockerAutoJoin(containerName: String, token: String) {
        let env = enrichedEnvironment()
        let clientFlag = selectedClient.rawValue
        let gen = pairGeneration
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: "/usr/bin/env")
            proc.arguments = [
                "docker", "exec", containerName,
                "guestpass", "join", token, "--name", containerName, clientFlag,
            ]
            proc.environment = env
            let errPipe = Pipe()
            proc.standardOutput = Pipe()
            proc.standardError = errPipe
            do {
                try proc.run()
                proc.waitUntilExit()
                if proc.terminationStatus != 0 {
                    let errText = String(data: errPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
                    let clean: String
                    if errText.contains("executable file not found") || errText.contains("not found") {
                        clean = "Install guestpass inside \(containerName) first: npm install -g @tenuo/guestpass"
                    } else {
                        clean = errText.split(separator: "\n").last.map(String.init) ?? "docker exec failed"
                    }
                    Task { @MainActor [weak self] in
                        guard let self, self.pairGeneration == gen else { return }
                        self.stopPairProcessSync()
                        self.pairState = .error(clean)
                    }
                }
            } catch {
                Task { @MainActor [weak self] in
                    guard let self, self.pairGeneration == gen else { return }
                    self.stopPairProcessSync()
                    self.pairState = .error("Could not run docker exec: \(error.localizedDescription)")
                }
            }
        }
    }

    // MARK: - Local MCP Server Discovery, Live Tool Probe & 1-Click Share

    func discoverLocalMcpServers() {
        var found: [DiscoveredMcpServer] = []
        let sources: [(String, URL)] = [
            ("Claude Code", homeURL.appendingPathComponent(".claude.json")),
            ("Cursor", homeURL.appendingPathComponent(".cursor/mcp.json")),
        ]
        for (source, url) in sources {
            guard let data = try? Data(contentsOf: url),
                  let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let servers = obj["mcpServers"] as? [String: [String: Any]]
            else { continue }
            for (name, cfg) in servers.sorted(by: { $0.key < $1.key }) {
                if name == "guestpass" { continue }
                let command = cfg["command"] as? String
                let args = (cfg["args"] as? [String]) ?? []
                let envMap = (cfg["env"] as? [String: String]) ?? [:]
                let serverUrl = cfg["url"] as? String
                let headers = (cfg["headers"] as? [String: String]) ?? [:]
                if command == nil && serverUrl == nil { continue }
                found.append(DiscoveredMcpServer(
                    name: name,
                    source: source,
                    command: command,
                    args: args,
                    env: envMap,
                    url: serverUrl,
                    headers: headers
                ))
            }
        }
        discoveredMcpServers = found
    }

    /// Probes a local stdio MCP server with a short 1-shot `initialize` + `tools/list`
    /// JSON-RPC exchange so the user can check off exact tools and per-call Touch ID gates.
    func probeMcpTools(for server: DiscoveredMcpServer) {
        probingMcpServerId = server.id
        probedTools = []
        mcpProbeNote = nil

        guard let cmd = server.command else {
            probingMcpServerId = nil
            mcpProbeNote = "HTTP MCP server: leave tools empty to offer all tools, or add tool names below."
            return
        }

        var env = enrichedEnvironment()
        for (k, v) in server.env {
            env[k] = v
        }

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: "/usr/bin/env")
            proc.arguments = [cmd] + server.args
            proc.environment = env

            let inPipe = Pipe()
            let outPipe = Pipe()
            proc.standardInput = inPipe
            proc.standardOutput = outPipe
            proc.standardError = Pipe()

            var choices: [McpToolChoice] = []
            var note: String?

            do {
                try proc.run()
                let initMsg = #"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"guestpass-mac","version":"0.1"}}}"# + "\n"
                let notifMsg = #"{"jsonrpc":"2.0","method":"notifications/initialized"}"# + "\n"
                let listMsg = #"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"# + "\n"
                if let d = (initMsg + notifMsg + listMsg).data(using: .utf8) {
                    try? inPipe.fileHandleForWriting.write(contentsOf: d)
                }

                let deadline = Date().addingTimeInterval(6.0)
                var buffer = Data()
                let handle = outPipe.fileHandleForReading
                var foundList = false
                while Date() < deadline && !foundList {
                    let chunk = handle.availableData
                    if chunk.isEmpty { break }
                    buffer.append(chunk)
                    if let text = String(data: buffer, encoding: .utf8) {
                        for line in text.split(separator: "\n") {
                            let s = line.trimmingCharacters(in: .whitespaces)
                            guard s.hasPrefix("{"),
                                  let ld = s.data(using: .utf8),
                                  let json = try? JSONSerialization.jsonObject(with: ld) as? [String: Any],
                                  (json["id"] as? Int) == 2,
                                  let result = json["result"] as? [String: Any],
                                  let tools = result["tools"] as? [[String: Any]]
                            else { continue }
                            for t in tools {
                                if let name = t["name"] as? String {
                                    let desc = (t["description"] as? String) ?? ""
                                    let looksMutating = ["write", "create", "delete", "update", "post", "send", "exec", "run", "drop", "insert", "comment", "merge"]
                                        .contains(where: { name.lowercased().contains($0) })
                                    choices.append(McpToolChoice(
                                        name: name,
                                        description: desc,
                                        enabled: true,
                                        requireApproval: looksMutating
                                    ))
                                }
                            }
                            foundList = true
                            break
                        }
                    }
                }
                if proc.isRunning {
                    proc.terminate()
                }
                if choices.isEmpty {
                    note = "Could not auto-list tools within 6s. You can still share all tools or enter tool names manually."
                }
            } catch {
                note = "Probe failed: \(error.localizedDescription)"
            }

            Task { @MainActor [weak self] in
                guard let self, self.probingMcpServerId == server.id else { return }
                self.probingMcpServerId = nil
                self.probedTools = choices
                self.mcpProbeNote = note
            }
        }
    }

    /// Writes a strict `0600` Guestpass upstreams JSON file (stripping unknown fields)
    /// into `~/.guestpass/upstreams/<name>.json` and saves a named preset referencing it.
    func saveMcpUpstreamPreset(server: DiscoveredMcpServer, tools: [McpToolChoice], manualTools: [String], manualAsk: [String]) {
        do {
            try ensurePrivateDir(guestpassDir)
            try ensurePrivateDir(upstreamsDir)

            let sanitized = server.name
                .map { ($0.isASCII && ($0.isLetter || $0.isNumber || $0 == "_" || $0 == "-")) ? $0 : "_" }
            let serverKey = String(sanitized.isEmpty ? Array("mcp_server") : sanitized)

            var entry: [String: Any] = [:]
            if let cmd = server.command {
                entry["command"] = cmd
                if !server.args.isEmpty { entry["args"] = server.args }
                if !server.env.isEmpty { entry["env"] = server.env }
            } else if let url = server.url {
                entry["url"] = url
                if !server.headers.isEmpty { entry["headers"] = server.headers }
            }

            let selectedTools = tools.filter { $0.enabled }.map { $0.name } + manualTools
            if !selectedTools.isEmpty {
                entry["tools"] = Array(NSOrderedSet(array: selectedTools)) as? [String] ?? selectedTools
            }
            let askTools = tools.filter { $0.enabled && $0.requireApproval }.map { $0.name } + manualAsk
            if !askTools.isEmpty {
                entry["ask"] = Array(NSOrderedSet(array: askTools)) as? [String] ?? askTools
            }

            let doc: [String: Any] = ["mcpServers": [serverKey: entry]]
            let data = try JSONSerialization.data(withJSONObject: doc, options: [.prettyPrinted, .sortedKeys])
            let fileURL = upstreamsDir.appendingPathComponent("\(serverKey).json")
            try atomicPrivateWrite(data, to: fileURL)

            saveNewPreset(
                projectPath: homeURL.path,
                named: "mcp-\(serverKey)",
                reads: [],
                listRoot: false,
                envInfo: false,
                commandText: "",
                githubRepo: "",
                githubPR: "",
                allowComments: false,
                upstreamsPath: fileURL.path
            )
        } catch {
            sessionError = "Could not save MCP preset: \(error.localizedDescription)"
        }
    }

    // MARK: - Pairing (`guestpass pair`)

    func startPairing(overrideState: PairState? = nil) {
        stopPairProcessSync()
        guard let bin = binaryPath else {
            pairState = .error("guestpass CLI binary not found")
            return
        }
        if isSharing {
            pairState = .error("End the active pass before pairing a new device.")
            return
        }

        pairGeneration += 1
        let gen = pairGeneration
        pairState = overrideState ?? .starting
        pairStderrBuffer = ""

        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: bin)
        proc.environment = enrichedEnvironment()
        var args = ["pair"]
        if useDirectPairing {
            args.append("--direct")
        }
        proc.arguments = args

        let stdinPipe = Pipe()
        let stderrPipe = Pipe()
        let stdoutPipe = Pipe()
        proc.standardInput = stdinPipe
        proc.standardError = stderrPipe
        proc.standardOutput = stdoutPipe

        pairProcess = proc
        pairStdin = stdinPipe.fileHandleForWriting
        pairStderrPipe = stderrPipe

        stderrPipe.fileHandleForReading.readabilityHandler = { [weak self] handle in
            let data = handle.availableData
            if data.isEmpty {
                handle.readabilityHandler = nil
                return
            }
            guard let chunk = String(data: data, encoding: .utf8) else { return }
            Task { @MainActor [weak self] in
                guard let self, self.pairGeneration == gen else { return }
                self.handlePairOutput(chunk)
            }
        }

        proc.terminationHandler = { [weak self] finished in
            stderrPipe.fileHandleForReading.readabilityHandler = nil
            Task { @MainActor [weak self] in
                guard let self, self.pairGeneration == gen else { return }
                self.pairProcess = nil
                self.pairStdin = nil
                self.pairStderrPipe = nil
                self.pendingDockerAutoJoinContainer = nil
                if finished.terminationStatus == 0 {
                    self.loadTrustedGuests()
                    if case .confirming(let guestName, _, _) = self.pairState {
                        self.pairState = .paired(guestName: guestName)
                    } else if case .waiting = self.pairState {
                        self.pairState = .paired(guestName: "agent")
                    }
                } else if case .idle = self.pairState {
                    // User cancelled
                } else {
                    let msg = self.pairStderrBuffer
                        .split(separator: "\n")
                        .last
                        .map(String.init) ?? "Pairing ended (exit \(finished.terminationStatus))"
                    self.pairState = .error(msg)
                }
            }
        }

        do {
            try proc.run()
        } catch {
            pairState = .error("Failed to launch guestpass pair: \(error.localizedDescription)")
        }
    }

    private func stopPairProcessSync() {
        pairGeneration += 1
        pendingDockerAutoJoinContainer = nil
        pairStderrPipe?.fileHandleForReading.readabilityHandler = nil
        pairStderrPipe = nil
        if let stdin = pairStdin {
            try? stdin.close()
        }
        pairStdin = nil
        if let proc = pairProcess {
            if proc.isRunning {
                proc.interrupt()
                proc.terminate()
                proc.waitUntilExit()
            }
        }
        pairProcess = nil
    }

    private func handlePairOutput(_ chunk: String) {
        pairStderrBuffer += chunk
        let text = pairStderrBuffer

        // 1. Confirmation prompt (3-word commit-reveal SAS)
        if let guestName = firstMatch(in: text, pattern: #"Pairing request from:\s*(.+)"#),
           let guestKey = firstMatch(in: text, pattern: #"Guest key:\s*(\S+)"#),
           let confirm = firstMatch(in: text, pattern: #"Confirm code:\s*([a-z]+(?:-[a-z]+)+)"#)
        {
            pairState = .confirming(
                guestName: guestName.trimmingCharacters(in: .whitespaces),
                guestKey: guestKey.trimmingCharacters(in: .whitespaces),
                confirmWords: confirm.trimmingCharacters(in: .whitespaces)
            )
            sendNotification(
                title: "Pairing request from \(guestName)",
                body: "Confirm code: \(confirm). Click Guestpass to trust."
            )
            return
        }

        // 2. Direct token (also powers 1-click Docker auto-pair!)
        if let token = firstMatch(in: text, pattern: #"guestpass join (pair:[0-9a-f]{64}:\d{3}-\d{3})"#) {
            if let containerName = pendingDockerAutoJoinContainer {
                pendingDockerAutoJoinContainer = nil
                pairState = .dockerPairing(containerName: containerName)
                triggerDockerAutoJoin(containerName: containerName, token: token)
            } else {
                pairState = .waiting(codeOrToken: token, isDirect: true)
            }
            return
        }

        // 3. 6-digit bridge code
        if let code = firstMatch(in: text, pattern: #"Pairing code:\s*(\d{3}-\d{3})"#) {
            pairState = .waiting(codeOrToken: code, isDirect: false)
        }
    }

    func confirmPairing(accept: Bool) {
        guard let stdin = pairStdin else { return }
        let reply = accept ? "y\n" : "n\n"
        if let data = reply.data(using: .utf8) {
            try? stdin.write(contentsOf: data)
            try? stdin.close()
        }
        if !accept {
            pairState = .idle
        }
    }

    func cancelPairing() {
        stopPairProcessSync()
        pairState = .idle
    }

    func joinCommand(for codeOrToken: String) -> String {
        "guestpass join \(codeOrToken) \(selectedClient.rawValue)"
    }

    func copyToClipboard(_ text: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
    }

    // MARK: - Web App Unification (`guestpass://` + 1-Click Share Web Link)

    func handleDeepLink(_ url: URL) {
        guard url.scheme == "guestpass" else { return }
        NSApp.activate(ignoringOtherApps: true)
        hotkeyFocusTick += 1
        if url.host == "pair" {
            startPairing()
        } else if url.host == "answer",
                  let comps = URLComponents(url: url, resolvingAgainstBaseURL: false),
                  let link = comps.queryItems?.first(where: { $0.name == "link" })?.value,
                  let parsed = URL(string: link),
                  parsed.scheme == "https",
                  parsed.path.hasPrefix("/r/")
        {
            incomingWebRequestLink = link
        }
    }

    /// Answers a teammate's web request link (`https://guest.tenuo.ai/r/CODE`)
    /// by opening the local Guestpass dashboard for the chosen project folder.
    func answerWebRequest(projectPath: String) {
        guard let bin = binaryPath, let link = incomingWebRequestLink else { return }
        incomingWebRequestLink = nil

        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: bin)
        proc.environment = enrichedEnvironment()
        proc.currentDirectoryURL = URL(fileURLWithPath: projectPath)
        proc.arguments = ["expose", projectPath, "--for", link, "--open"]
        proc.standardOutput = Pipe()
        proc.standardError = Pipe()
        do {
            try proc.run()
        } catch {
            sessionError = "Could not answer web request: \(error.localizedDescription)"
        }
    }

    /// Starts a preset with `--via https://guest.tenuo.ai` and copies a ready-to-send
    /// 15-minute browser link directly to the clipboard.
    func sharePresetViaWeb(_ item: PresetItem) {
        startSession(preset: item, viaWebBridge: true)
    }

    // MARK: - Live Session (`guestpass expose --preset --listen --control-file`)

    func togglePreset(_ item: PresetItem) {
        if activePresetId == item.id {
            stopSession()
        } else {
            startSession(preset: item, viaWebBridge: false)
        }
    }

    func startSession(preset: PresetItem, viaWebBridge: Bool) {
        stopSession()
        cancelPairing()

        guard let bin = binaryPath else {
            sessionError = "guestpass CLI binary not found"
            return
        }

        isStartingSession = true
        sessionError = nil
        sharedWebLink = nil
        autoInviteWebGuest = viaWebBridge
        receiptVerificationOutput = nil
        notifiedPendingIds.removeAll()
        notifiedAskingIds.removeAll()

        let ctlPath = "/tmp/guestpass-mac-ctl-\(ProcessInfo.processInfo.processIdentifier)-\(UUID().uuidString.prefix(8)).json"
        let receiptsDir = guestpassDir.appendingPathComponent("receipts", isDirectory: true)
        try? ensurePrivateDir(receiptsDir)
        let stamp = Int(Date().timeIntervalSince1970)
        let evPath = receiptsDir.appendingPathComponent("session-\(stamp).json").path

        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: bin)
        proc.environment = enrichedEnvironment()
        proc.currentDirectoryURL = URL(fileURLWithPath: preset.isNamed ? homeURL.path : preset.key)

        var args = ["expose"]
        if preset.isNamed {
            args.append(contentsOf: ["--preset", preset.key])
        } else {
            args.append(contentsOf: [preset.key, "--preset"])
        }
        args.append(contentsOf: [
            "--listen",
            "--control-file", ctlPath,
            "--evidence", evPath,
        ])
        if viaWebBridge {
            args.append(contentsOf: ["--via", "https://guest.tenuo.ai"])
        }
        proc.arguments = args

        let stderrPipe = Pipe()
        proc.standardError = stderrPipe
        proc.standardOutput = Pipe()

        exposeStderrBuffer = ""
        stderrPipe.fileHandleForReading.readabilityHandler = { [weak self] handle in
            let d = handle.availableData
            if d.isEmpty {
                handle.readabilityHandler = nil
                return
            }
            if let s = String(data: d, encoding: .utf8) {
                Task { @MainActor [weak self] in
                    self?.exposeStderrBuffer += s
                }
            }
        }

        proc.terminationHandler = { [weak self] finished in
            stderrPipe.fileHandleForReading.readabilityHandler = nil
            Task { @MainActor [weak self] in
                guard let self, self.exposeProcess === finished else { return }
                self.sessionGeneration += 1
                self.pollTimer?.invalidate()
                self.countdownTimer?.invalidate()
                self.activePresetId = nil
                self.isStartingSession = false
                self.exposeProcess = nil
                self.controlDescriptor = nil
                self.countdownText = ""
                if finished.terminationStatus != 0 && self.sessionState?.closed != true {
                    let line = self.exposeStderrBuffer.split(separator: "\n").last.map(String.init) ?? "Session exited"
                    self.sessionError = line
                }
                self.sessionState = nil
            }
        }

        do {
            try proc.run()
            sessionGeneration += 1
            let gen = sessionGeneration
            exposeProcess = proc
            activePresetId = preset.id
            controlFilePath = ctlPath
            lastReceiptPath = evPath
            notifiedRequestHolder = nil
            startPollingControlFile(path: ctlPath, generation: gen)
        } catch {
            isStartingSession = false
            sessionError = "Failed to start guestpass expose: \(error.localizedDescription)"
        }
    }

    private var recentlyStoppedExternalPids: [Int32: Date] = [:]
    private var attachedSessionCwd: String?
    private var attachedEvidencePath: String?

    private func normalizedReceiptPath(_ path: String?) -> String? {
        guard let path, !path.isEmpty else { return attachedEvidencePath }
        let expanded = (path as NSString).expandingTildeInPath
        if expanded.hasPrefix("/") {
            return expanded
        }
        if let cwd = attachedSessionCwd, !cwd.isEmpty {
            return URL(fileURLWithPath: cwd).appendingPathComponent(expanded).standardizedFileURL.path
        }
        return attachedEvidencePath ?? expanded
    }

    private func startExternalSessionWatcher() {
        sessionDiscoveryTimer?.invalidate()
        sessionDiscoveryTimer = Timer.scheduledTimer(withTimeInterval: 2.0, repeats: true) { [weak self] _ in
            Task { @MainActor [weak self] in
                await self?.discoverExternalSessions()
            }
        }
    }

    private func isLoopbackURL(_ raw: String) -> URL? {
        guard let url = URL(string: raw),
              url.scheme == "http",
              let host = url.host?.lowercased(),
              host == "127.0.0.1" || host == "localhost" || host == "::1"
        else {
            return nil
        }
        return url
    }

    private func isProcessGone(_ pid: Int32) -> Bool {
        if kill(pid, 0) == 0 { return false }
        return errno == ESRCH
    }

    /// Scans `~/.guestpass/sessions/*.json` for live `guestpass expose` runs
    /// started from a terminal and attaches automatically so approvals and
    /// revocation work in the menu bar without opening a browser tab.
    func discoverExternalSessions() async {
        guard exposeProcess == nil, !isStartingSession, attachedExternalPid == nil else {
            return
        }
        let scanGeneration = sessionGeneration
        let fm = FileManager.default
        guard fm.fileExists(atPath: sessionsDir.path) else { return }
        if (try? sessionsDir.resourceValues(forKeys: [.isSymbolicLinkKey]).isSymbolicLink) == true {
            return
        }
        guard let entries = try? fm.contentsOfDirectory(
            at: sessionsDir,
            includingPropertiesForKeys: [.isSymbolicLinkKey, .contentModificationDateKey],
            options: [.skipsHiddenFiles]
        ) else {
            return
        }

        let now = Date()
        recentlyStoppedExternalPids = recentlyStoppedExternalPids.filter { now.timeIntervalSince($0.value) < 5.0 }

        let candidates = entries
            .filter { $0.pathExtension == "json" }
            .sorted { lhs, rhs in
                let ld = (try? lhs.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate) ?? .distantPast
                let rd = (try? rhs.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate) ?? .distantPast
                return ld > rd
            }

        for file in candidates {
            if (try? file.resourceValues(forKeys: [.isSymbolicLinkKey]).isSymbolicLink) == true {
                continue
            }
            guard let data = try? Data(contentsOf: file),
                  let reg = try? JSONDecoder().decode(RegisteredSession.self, from: data)
            else {
                continue
            }
            if let pid = reg.pid {
                if isProcessGone(pid) {
                    try? fm.removeItem(at: file)
                    continue
                }
                if recentlyStoppedExternalPids[pid] != nil {
                    continue
                }
            }
            guard let baseURL = isLoopbackURL(reg.url) else {
                continue
            }
            var req = URLRequest(url: baseURL.appendingPathComponent("state"))
            req.httpMethod = "GET"
            req.setValue("Bearer \(reg.token)", forHTTPHeaderField: "Authorization")
            req.timeoutInterval = 2

            guard let (respData, response) = try? await URLSession.shared.data(for: req),
                  let http = response as? HTTPURLResponse,
                  http.statusCode == 200,
                  let state = try? JSONDecoder().decode(SessionState.self, from: respData),
                  !state.closed
            else {
                continue
            }

            // Re-check we did not start or attach another session while probing.
            guard scanGeneration == sessionGeneration,
                  exposeProcess == nil,
                  !isStartingSession,
                  attachedExternalPid == nil
            else {
                return
            }

            sessionGeneration += 1
            let activeGen = sessionGeneration
            controlDescriptor = ControlDescriptor(url: reg.url, token: reg.token)
            controlFilePath = nil
            attachedExternalPid = reg.pid ?? -1
            attachedSessionCwd = reg.cwd
            attachedEvidencePath = reg.evidencePath.map { ($0 as NSString).expandingTildeInPath }
            let folderName = reg.root.map { URL(fileURLWithPath: $0).lastPathComponent } ?? ""
            attachedSessionTitle = folderName.isEmpty ? "Terminal session" : folderName
            sessionError = nil
            sharedWebLink = nil
            receiptVerificationOutput = nil
            externalSessionMisses = 0
            notifiedRequestHolder = nil
            notifiedPendingIds.removeAll()
            notifiedAskingIds.removeAll()
            sessionState = state
            lastRootKey = state.root
            if let ev = attachedEvidencePath ?? normalizedReceiptPath(state.evidencePath) {
                lastReceiptPath = ev
            }
            updateCountdown()
            checkAndNotify(state: state)
            startPollingControlFile(path: nil, generation: activeGen)
            return
        }
    }

    private func detachExternalSession(receiptPath: String?) {
        sessionGeneration += 1
        pollTimer?.invalidate()
        countdownTimer?.invalidate()
        if let ev = normalizedReceiptPath(receiptPath) {
            lastReceiptPath = ev
        }
        attachedExternalPid = nil
        attachedSessionTitle = nil
        attachedSessionCwd = nil
        attachedEvidencePath = nil
        controlDescriptor = nil
        controlFilePath = nil
        sessionState = nil
        countdownText = ""
        sharedWebLink = nil
        externalSessionMisses = 0
    }

    private func startPollingControlFile(path: String?, generation: Int) {
        pollTimer?.invalidate()
        pollTimer = Timer.scheduledTimer(withTimeInterval: 1.0, repeats: true) { [weak self] _ in
            Task { @MainActor [weak self] in
                await self?.pollOnce(controlPath: path, generation: generation)
            }
        }
        countdownTimer?.invalidate()
        countdownTimer = Timer.scheduledTimer(withTimeInterval: 1.0, repeats: true) { [weak self] _ in
            Task { @MainActor [weak self] in
                self?.updateCountdown()
            }
        }
    }

    private func pollOnce(controlPath: String?, generation: Int) async {
        guard generation == sessionGeneration else { return }

        if controlDescriptor == nil, let controlPath {
            guard let data = try? Data(contentsOf: URL(fileURLWithPath: controlPath)),
                  let desc = try? JSONDecoder().decode(ControlDescriptor.self, from: data)
            else {
                return
            }
            controlDescriptor = desc
            isStartingSession = false

            if autoInviteWebGuest {
                autoInviteWebGuest = false
                if let resp = await sendActionReturningJSON(desc, body: [
                    "op": "invite",
                    "name": "Web guest",
                    "all": true,
                    "seconds": 900,
                    "depth": 0,
                ]), let link = resp["link"] as? String {
                    guard generation == sessionGeneration else { return }
                    sharedWebLink = link
                    copyToClipboard(link)
                    sendNotification(
                        title: "Web guestpass link copied",
                        body: "Paste the link to your teammate. Approve them here when they open it."
                    )
                }
            }
        }
        guard generation == sessionGeneration,
              let desc = controlDescriptor,
              let url = URL(string: desc.url)?.appendingPathComponent("state")
        else { return }

        var req = URLRequest(url: url)
        req.httpMethod = "GET"
        req.setValue("Bearer \(desc.token)", forHTTPHeaderField: "Authorization")
        req.timeoutInterval = 3

        do {
            let (data, response) = try await URLSession.shared.data(for: req)
            guard generation == sessionGeneration else { return }
            guard let http = response as? HTTPURLResponse, http.statusCode == 200 else {
                if attachedExternalPid != nil {
                    externalSessionMisses += 1
                    if externalSessionMisses >= 2 {
                        detachExternalSession(receiptPath: sessionState?.evidencePath)
                    }
                }
                return
            }
            let state = try JSONDecoder().decode(SessionState.self, from: data)
            guard generation == sessionGeneration else { return }
            externalSessionMisses = 0
            sessionState = state
            lastRootKey = state.root
            if let ev = normalizedReceiptPath(state.evidencePath) {
                lastReceiptPath = ev
            }
            if attachedExternalPid != nil && state.closed {
                detachExternalSession(receiptPath: state.evidencePath)
                return
            }
            updateCountdown()
            checkAndNotify(state: state)
        } catch {
            guard generation == sessionGeneration else { return }
            if let pid = attachedExternalPid {
                externalSessionMisses += 1
                if (pid > 0 && isProcessGone(pid)) || externalSessionMisses >= 2 {
                    detachExternalSession(receiptPath: sessionState?.evidencePath)
                }
            }
        }
    }

    private func checkAndNotify(state: SessionState) {
        if let req = state.request, req.isWaiting, notifiedRequestHolder != req.holder {
            notifiedRequestHolder = req.holder
            sendNotification(
                title: "Guestpass request from \(req.displayName)",
                body: "Key \(req.shortKey) is waiting. Press ⌃⌥⌘G to approve."
            )
        }
        for p in state.pending where !notifiedPendingIds.contains(p.id) {
            notifiedPendingIds.insert(p.id)
            sendNotification(
                title: "Guestpass request from \(p.displayName)",
                body: "Key \(p.shortKey) is waiting. Press ⌃⌥⌘G to approve."
            )
        }
        for c in state.asking where !notifiedAskingIds.contains(c.id) {
            notifiedAskingIds.insert(c.id)
            sendNotification(
                title: "Approval required: \(c.name)",
                body: "Tool #\(c.item) is paused. Press ⌃⌥⌘G to review."
            )
        }
    }

    private func updateCountdown() {
        guard let state = sessionState, !state.closed else {
            countdownText = ""
            return
        }
        let activeExpiries = state.grants.filter { $0.active }.map { $0.grant.expires }
        let target = activeExpiries.min() ?? state.deadline
        let now = UInt64(Date().timeIntervalSince1970)
        if target <= now {
            countdownText = "00:00"
            return
        }
        let rem = target - now
        countdownText = String(format: "%d:%02d", rem / 60, rem % 60)
    }

    func fulfilRequest(_ request: IncomingRequest) {
        guard let named = request.namedItems, !named.isEmpty else {
            openLocalDashboard()
            return
        }
        let gen = sessionGeneration
        Task {
            if requireTouchID {
                let ok = await authenticateUser(reason: "Approve guestpass request for \(request.displayName)")
                if !ok { return }
            }
            guard gen == sessionGeneration,
                  sessionState?.request?.holder == request.holder
            else { return }
            await sendAction(["op": "fulfil", "items": named, "seconds": 900], expectedGeneration: gen)
        }
    }

    func denyRequest() {
        stopSession()
    }

    func openLocalDashboard() {
        guard let desc = controlDescriptor,
              let url = URL(string: "\(desc.url)#\(desc.token)")
        else { return }
        NSWorkspace.shared.open(url)
    }

    func approvePending(_ guest: PendingGuest) {
        let gen = sessionGeneration
        Task {
            if requireTouchID {
                let ok = await authenticateUser(reason: "Approve guestpass access for \(guest.displayName)")
                if !ok { return }
            }
            guard gen == sessionGeneration,
                  sessionState?.pending.contains(where: { $0.id == guest.id && $0.holder == guest.holder }) == true
            else { return }
            await sendAction(["op": "approve", "id": guest.id, "holder": guest.holder], expectedGeneration: gen)
        }
    }

    func denyPending(_ guest: PendingGuest) {
        let gen = sessionGeneration
        Task {
            await sendAction(["op": "deny", "id": guest.id], expectedGeneration: gen)
        }
    }

    func approveCall(_ call: AskingCall) {
        let gen = sessionGeneration
        Task {
            if requireTouchID {
                let ok = await authenticateUser(reason: "Approve tool call from \(call.name)")
                if !ok { return }
            }
            guard gen == sessionGeneration,
                  sessionState?.asking.contains(where: { $0.id == call.id }) == true
            else { return }
            await sendAction(["op": "approve_call", "id": call.id], expectedGeneration: gen)
        }
    }

    func denyCall(_ call: AskingCall) {
        let gen = sessionGeneration
        Task {
            await sendAction(["op": "deny_call", "id": call.id], expectedGeneration: gen)
        }
    }

    func revokeGrant(_ grant: ActiveGrant) {
        let gen = sessionGeneration
        Task {
            await sendAction(["op": "revoke", "id": grant.id], expectedGeneration: gen)
        }
    }

    func stopSession() {
        sessionGeneration += 1
        pollTimer?.invalidate()
        countdownTimer?.invalidate()
        let desc = controlDescriptor
        let proc = exposeProcess
        let ctl = controlFilePath
        if let extPid = attachedExternalPid, extPid > 0 {
            recentlyStoppedExternalPids[extPid] = Date()
        }

        activePresetId = nil
        attachedExternalPid = nil
        attachedSessionTitle = nil
        attachedSessionCwd = nil
        attachedEvidencePath = nil
        externalSessionMisses = 0
        isStartingSession = false
        sharedWebLink = nil
        autoInviteWebGuest = false
        controlDescriptor = nil
        controlFilePath = nil
        exposeProcess = nil
        sessionState = nil
        countdownText = ""

        Task {
            if let desc {
                _ = await sendActionReturningJSON(desc, body: ["op": "close"])
                _ = await sendActionReturningJSON(desc, body: ["op": "stop"])
            }
            if let proc, proc.isRunning {
                proc.interrupt()
                try? await Task.sleep(nanoseconds: 400_000_000)
                if proc.isRunning {
                    proc.terminate()
                }
            }
            if let ctl {
                try? FileManager.default.removeItem(atPath: ctl)
            }
        }
    }

    func verifyLastReceipt() {
        guard let bin = binaryPath, let path = lastReceiptPath, let root = lastRootKey else { return }
        let res = runCapture(bin, args: ["verify-session", path, "--root", root])
        if res.code == 0 {
            receiptVerificationOutput = res.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        } else {
            receiptVerificationOutput = "Verification failed: \(res.stderr.trimmingCharacters(in: .whitespacesAndNewlines))"
        }
    }

    func revealLastReceipt() {
        guard let path = lastReceiptPath else { return }
        NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: path)])
    }

    func cleanupBeforeQuit() {
        sessionDiscoveryTimer?.invalidate()
        pollTimer?.invalidate()
        countdownTimer?.invalidate()
        stopPairProcessSync()
        if let proc = exposeProcess, proc.isRunning {
            proc.interrupt()
            proc.terminate()
        }
        if let ctl = controlFilePath {
            try? FileManager.default.removeItem(atPath: ctl)
        }
    }

    // MARK: - Helpers

    private func sendAction(_ body: [String: Any], expectedGeneration: Int? = nil) async {
        if let expectedGeneration, expectedGeneration != sessionGeneration {
            return
        }
        guard let desc = controlDescriptor else { return }
        let gen = sessionGeneration
        _ = await sendActionReturningJSON(desc, body: body)
        guard gen == sessionGeneration else { return }
        await pollOnce(controlPath: controlFilePath, generation: gen)
    }

    private func sendActionReturningJSON(_ desc: ControlDescriptor, body: [String: Any]) async -> [String: Any]? {
        guard let url = URL(string: desc.url)?.appendingPathComponent("action"),
              let data = try? JSONSerialization.data(withJSONObject: body)
        else { return nil }
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("Bearer \(desc.token)", forHTTPHeaderField: "Authorization")
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = data
        req.timeoutInterval = 8
        guard let (respData, _) = try? await URLSession.shared.data(for: req),
              let obj = try? JSONSerialization.jsonObject(with: respData) as? [String: Any]
        else { return nil }
        return obj
    }

    private func authenticateUser(reason: String) async -> Bool {
        let ctx = LAContext()
        var error: NSError?
        guard ctx.canEvaluatePolicy(.deviceOwnerAuthentication, error: &error) else {
            return true
        }
        return await withCheckedContinuation { cont in
            ctx.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { success, _ in
                cont.resume(returning: success)
            }
        }
    }

    private func requestNotificationPermission() {
        guard Bundle.main.bundleIdentifier != nil else { return }
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { _, _ in }
    }

    private func sendNotification(title: String, body: String) {
        guard Bundle.main.bundleIdentifier != nil else { return }
        let content = UNMutableNotificationContent()
        content.title = title
        content.body = body
        content.sound = .default
        let req = UNNotificationRequest(identifier: UUID().uuidString, content: content, trigger: nil)
        UNUserNotificationCenter.current().add(req)
    }

    private func ensurePrivateDir(_ url: URL) throws {
        if !FileManager.default.fileExists(atPath: url.path) {
            try FileManager.default.createDirectory(
                at: url,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700]
            )
        }
    }

    private func atomicPrivateWrite(_ data: Data, to url: URL) throws {
        let tmp = url.deletingLastPathComponent()
            .appendingPathComponent(".\(url.lastPathComponent).\(UUID().uuidString).tmp")
        FileManager.default.createFile(
            atPath: tmp.path,
            contents: data,
            attributes: [.posixPermissions: 0o600]
        )
        _ = try FileManager.default.replaceItemAt(url, withItemAt: tmp)
    }

    private func runCapture(_ executable: String, args: [String]) -> (code: Int32, stdout: String, stderr: String) {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: executable)
        proc.arguments = args
        proc.environment = enrichedEnvironment()
        let outPipe = Pipe()
        let errPipe = Pipe()
        proc.standardOutput = outPipe
        proc.standardError = errPipe
        do {
            try proc.run()
            proc.waitUntilExit()
            let out = String(data: outPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
            let err = String(data: errPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
            return (proc.terminationStatus, out, err)
        } catch {
            return (-1, "", error.localizedDescription)
        }
    }

    private func firstMatch(in text: String, pattern: String) -> String? {
        guard let regex = try? NSRegularExpression(pattern: pattern) else { return nil }
        let range = NSRange(text.startIndex..., in: text)
        guard let match = regex.firstMatch(in: text, range: range),
              match.numberOfRanges > 1,
              let r = Range(match.range(at: 1), in: text)
        else { return nil }
        return String(text[r])
    }
}

