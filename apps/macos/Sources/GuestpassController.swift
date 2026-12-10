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
    case confirmingHost(container: String, words: String)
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
    @Published var isCreatingWebLinkForPresetId: String?
    @Published var copiedWebLinkPresetId: String?
    @Published var lastReceiptPath: String?
    @Published var lastRootKey: String?
    @Published var lastSessionActivity: [ActivityEntry] = []
    @Published var lastSessionLabel: String?
    @Published var receiptVerificationOutput: String?
    /// What `guestpass verify-session` printed, under Details.
    @Published var receiptVerificationDetails: String?

    // Deep-linked web request (`guestpass://answer?link=https://guest.tenuo.ai/r/...`)
    @Published var incomingWebRequestLink: String?

    // Pairing flow
    @Published var isWaitingToPair = false
    private var pairingRetry: (target: String?, forceDirect: Bool)?
    @Published var pairState: PairState = .idle
    @Published var useDirectPairing: Bool = false // 6-digit code via https://guest.tenuo.ai
    @Published var selectedClient: ClientFlag = .claude
    @Published var dockerConfirmWords: String?
    private var hostPromptConsumed = false
    private var hostDecisionSent = false

    var canConfirmPairing: Bool {
        guard !hostDecisionSent, case .confirming(_, _, let words) = pairState else { return false }
        return dockerContainer == nil || dockerConfirmWords == words
    }

    // Local MCP tool probe state
    @Published var probingMcpServerId: String?
    @Published var probedTools: [McpToolChoice] = []
    @Published var mcpProbeNote: String?

    // Global hotkey focus pulse & shared navigation tab
    @Published var selectedTab: AppTab = .passes
    @Published var hotkeyFocusTick: Int = 0

    // Terminal CLI PATH installation status
    @Published var cliPathLocation: String?
    @Published var cliInstallMessage: String?

    // Preferences
    @Published var requireTouchID: Bool = UserDefaults.standard.bool(forKey: "requireTouchID") {
        didSet { UserDefaults.standard.set(requireTouchID, forKey: "requireTouchID") }
    }

    private var sessionGeneration = 0
    private var shutdownTask: Task<Void, Never>?
    private var stoppingProcesses: [ObjectIdentifier: Process] = [:]
    private var stoppingControlFiles: Set<String> = []
    private var answerProcesses: [UUID: Process] = [:]
    private var exposeProcess: Process?
    private var controlFilePath: String?
    private var controlDescriptor: ControlDescriptor?
    private var pollTimer: Timer?
    private var countdownTimer: Timer?
    private var sessionDiscoveryTimer: Timer?
    private var externalSessionMisses: Int = 0
    private var autoInviteWebGuest: Bool = false
    private var sessionUsesWebBridge: Bool = false
    private var activeSessionPresetSpec: PresetSpec?
    private var activeSessionProjectPath: String?
    private var activeSessionUpstreamsData: Data?
    private var activeSessionInitialItemIds: [UInt32]?
    private var copiedFeedbackTask: Task<Void, Never>?

    private var pairProcess: Process?
    private var pairStdin: FileHandle?
    private var pairStderrPipe: Pipe?
    private var pairGeneration: Int = 0
    private var pairStderrBuffer: String = ""
    private var exposeStderrBuffer: String = ""
    private var pendingDockerAutoJoinContainer: String?
    private var dockerContainer: String?
    private var dockerJoinProcess: Process?
    private var dockerJoinInput: FileHandle?
    private var dockerJoinOutput = ""

    private var notifiedRequestHolder: String?
    private var notifiedPendingIds: Set<String> = []
    private var notifiedAskingIds: Set<String> = []

    private let homeURL: URL
    private let dockerCommand: [String]

    init(homeURL: URL = FileManager.default.homeDirectoryForCurrentUser, loadSystemState: Bool = true, dockerCommand: [String] = ["docker"]) {
        self.homeURL = homeURL
        self.dockerCommand = dockerCommand
        guard loadSystemState else { return }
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
        refreshCliPathStatus()
    }

    var bundledBinaryPath: String? {
        guard let resURL = Bundle.main.resourceURL else { return nil }
        let path = resURL.appendingPathComponent("guestpass").path
        return FileManager.default.isExecutableFile(atPath: path) ? path : nil
    }

    var standardShellCliPaths: [String] {
        [
            "/opt/homebrew/bin/guestpass",
            "/usr/local/bin/guestpass",
            homeURL.appendingPathComponent(".local/bin/guestpass").path,
            homeURL.appendingPathComponent(".cargo/bin/guestpass").path,
        ]
    }

    var cliPathStatus: String {
        if let loc = cliPathLocation {
            return loc.replacingOccurrences(of: homeURL.path, with: "~")
        }
        return bundledBinaryPath != nil ? "Bundled in app only" : "Not found"
    }

    func refreshCliPathStatus(searchPaths: [String]? = nil) {
        let paths = searchPaths ?? standardShellCliPaths
        cliPathLocation = paths.first { FileManager.default.isExecutableFile(atPath: $0) }
    }

    static func shellQuote(_ value: String) -> String {
        "'" + value.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    /// Symlinks the bundled `guestpass` CLI into a writable shell PATH directory
    /// (`/usr/local/bin` if writable, otherwise `~/.local/bin`). Never overwrites
    /// an existing non-Guestpass executable or symlink.
    @discardableResult
    func installCliToPath(
        bundledPath: String? = nil,
        candidateDirs: [String]? = nil,
        existingSearchPaths: [String]? = nil
    ) -> Bool {
        let source = bundledPath ?? bundledBinaryPath
        guard let source, FileManager.default.isExecutableFile(atPath: source) else {
            cliInstallMessage = "Bundled guestpass CLI not found inside Guestpass.app."
            return false
        }
        let search = existingSearchPaths ?? standardShellCliPaths
        if let existing = search.first(where: { FileManager.default.isExecutableFile(atPath: $0) }) {
            cliPathLocation = existing
            cliInstallMessage = "Already on PATH at \(existing.replacingOccurrences(of: homeURL.path, with: "~"))."
            return true
        }
        let dirs = candidateDirs ?? [
            "/usr/local/bin",
            homeURL.appendingPathComponent(".local/bin").path,
        ]
        let fm = FileManager.default
        for dir in dirs {
            var isDir: ObjCBool = false
            let exists = fm.fileExists(atPath: dir, isDirectory: &isDir)
            if exists && !isDir.boolValue { continue }
            if !exists {
                let isInsideHome = dir == homeURL.path || dir.hasPrefix(homeURL.path + "/")
                guard isInsideHome else { continue }
                do {
                    try fm.createDirectory(atPath: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o755])
                } catch {
                    continue
                }
            }
            guard access(dir, W_OK) == 0 else { continue }
            let target = URL(fileURLWithPath: dir, isDirectory: true).appendingPathComponent("guestpass").path
            var st = stat()
            // Never unlink a path after inspecting it: another installer may
            // have replaced it in between. Creation below also fails atomically
            // if a target appears after this check.
            if lstat(target, &st) == 0 { continue }
            do {
                try fm.createSymbolicLink(atPath: target, withDestinationPath: source)
                cliPathLocation = target
                let displayTarget = target.replacingOccurrences(of: homeURL.path, with: "~")
                let envPath = (ProcessInfo.processInfo.environment["PATH"] ?? "").split(separator: ":").map(String.init)
                if dir == "/usr/local/bin" || envPath.contains(dir) {
                    cliInstallMessage = "Installed at \(displayTarget)."
                } else {
                    cliInstallMessage = "Installed at \(displayTarget). Add ~/.local/bin to your shell PATH if needed."
                }
                return true
            } catch {
                continue
            }
        }
        cliInstallMessage = "Could not install without replacing an existing file or link, or the folders are not writable. Existing targets were left unchanged. Repair obsolete links manually, or run: sudo ln -s \(Self.shellQuote(source)) /usr/local/bin/guestpass"
        return false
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

    // MARK: - Presets

    func loadPresets() {
        guard let data = try? readPrivatePresetStore(directory: guestpassDir),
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

    @discardableResult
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
        upstreamsPath: String? = nil,
        replacing: PresetItem? = nil
    ) -> Bool {
        do {
            if let replacing, activePresetId == replacing.id {
                throw AppFailure(message: "Stop sharing this project before editing it")
            }
            let trimmedPath = projectPath.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmedPath.isEmpty else {
                throw AppFailure(message: "Choose a project folder")
            }
            try ensurePrivateDir(guestpassDir)
            let cmdParts = try parseCommand(commandText)
            let gh = githubRepo.trimmingCharacters(in: .whitespacesAndNewlines)
            let rawPR = githubPR.trimmingCharacters(in: .whitespacesAndNewlines)
            let strippedPR = rawPR.hasPrefix("#") ? String(rawPR.dropFirst()).trimmingCharacters(in: .whitespacesAndNewlines) : rawPR
            var prNum: UInt64?
            if !gh.isEmpty && !rawPR.isEmpty {
                guard let parsed = UInt64(strippedPR), parsed > 0 else {
                    throw AppFailure(message: "Pull request number must be a positive integer")
                }
                prNum = parsed
            }

            let base = replacing?.spec
            var spec = PresetSpec(
                reads: reads.isEmpty ? nil : reads,
                readDirs: base?.readDirs,
                lists: listRoot ? (base?.lists?.isEmpty == false ? base?.lists : ["."]) : nil,
                envInfo: envInfo ? true : nil,
                runs: base?.runs,
                command: cmdParts.isEmpty ? nil : cmdParts,
                noAuto: base?.noAuto,
                upstreams: upstreamsPath ?? base?.upstreams,
                controlFile: base?.controlFile,
                github: gh.isEmpty ? nil : gh,
                pr: (!gh.isEmpty && prNum != nil) ? prNum : nil,
                allowComments: (!gh.isEmpty && allowComments) ? true : nil,
                listen: replacing == nil ? true : base?.listen,
                telegram: base?.telegram,
                seconds: base?.seconds,
                projectPath: nil,
                gateway: base?.gateway,
                githubTokenFile: base?.githubTokenFile,
                githubApiUrl: base?.githubApiUrl
            )

            let cleanName = named?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            if !cleanName.isEmpty { try validatePresetName(cleanName) }
            let canon = URL(fileURLWithPath: trimmedPath).standardizedFileURL.resolvingSymlinksInPath().path
            spec.projectPath = canon
            try withPresetLock(directory: guestpassDir) { directory in
                var document: [String: Any] = ["version": 1, "projects": [:], "named": [:]]
                if let data = try directory.readPresetData() {
                    guard data.count <= 256 * 1024,
                          let existing = try JSONSerialization.jsonObject(with: data) as? [String: Any],
                          existing["version"] as? Int == 1 else { throw AppFailure(message: "Invalid preset store") }
                    document = existing
                }
                let section = cleanName.isEmpty ? "projects" : "named"
                let newKey = cleanName.isEmpty ? canon : cleanName
                var saved = try JSONSerialization.jsonObject(with: JSONEncoder().encode(spec)) as! [String: Any]
                if let old = replacing {
                    let oldSection = old.isNamed ? "named" : "projects"
                    let oldRecord = (document[oldSection] as? [String: [String: Any]])?[old.key]
                    guard var preserved = oldRecord else {
                        throw AppFailure(message: "This preset was removed; reopen the project form")
                    }
                    // Change only fields the form edits; preserve CLI and future fields.
                    for key in ["reads", "lists", "env_info", "command", "github", "pr", "allow_comments", "project_path"] {
                        preserved[key] = saved[key]
                    }
                    if upstreamsPath != nil { preserved["upstreams"] = saved["upstreams"] }
                    saved = preserved
                    if oldSection != section || old.key != newKey {
                        guard (document[section] as? [String: Any])?[newKey] == nil else {
                            throw AppFailure(message: "A preset with that name or project folder already exists")
                        }
                        var oldEntries = document[oldSection] as? [String: Any] ?? [:]
                        oldEntries.removeValue(forKey: old.key)
                        document[oldSection] = oldEntries
                    }
                }
                var entries = document[section] as? [String: Any] ?? [:]
                entries[newKey] = saved
                document[section] = entries
                let count = (document["projects"] as? [String: Any])?.count ?? 0
                let namedCount = (document["named"] as? [String: Any])?.count ?? 0
                guard count + namedCount <= 128 else { throw AppFailure(message: "Too many presets (limit 128)") }
                var encoded = try JSONSerialization.data(withJSONObject: document, options: [.prettyPrinted, .sortedKeys])
                encoded.append(10)
                guard encoded.count <= 256 * 1024 else { throw AppFailure(message: "Preset store exceeds 256 KiB") }
                try directory.writePresetData(encoded)
            }
            loadPresets()
            discoverLocalMcpServers()
            sessionError = nil
            return true
        } catch {
            sessionError = "Could not save preset: \(error.localizedDescription)"
            return false
        }
    }

    func removePreset(_ item: PresetItem) {
        if activePresetId == item.id {
            stopSession()
        }
        guard let bin = binaryPath else { return }
        _ = runCapture(bin, args: ["preset", "remove", item.key])
        loadPresets()
        discoverLocalMcpServers()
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

    /// Saving a kept key under a new name renames it.
    func renameTrustedGuest(_ guest: TrustedGuest, to name: String) {
        guard let bin = binaryPath else { return }
        let result = runCapture(bin, args: ["trust", "add", "--", name, guest.pubkey])
        if result.code != 0 {
            sessionError = result.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        loadTrustedGuests()
    }

    func removeTrustedGuest(_ guest: TrustedGuest) {
        guard let bin = binaryPath else { return }
        _ = runCapture(bin, args: ["trust", "remove", "--", guest.pubkey])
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
        guard !isWaitingToPair else { return }
        stopPairProcessSync()
        guard binaryPath != nil else {
            pairState = .error("guestpass CLI binary not found")
            return
        }
        if isSharing {
            pairState = .error("Stop sharing before pairing a new container.")
            return
        }
        let alert = NSAlert()
        alert.messageText = "Stop MCP clients in \(container.name)"
        alert.informativeText = "Keep clients that write the MCP configuration stopped until pairing and installation finish. You will confirm the code on both sides."
        alert.addButton(withTitle: "Clients are stopped")
        alert.addButton(withTitle: "Cancel")
        guard alert.runModal() == .alertFirstButtonReturn else { return }
        startPairing(overrideState: .dockerPairing(containerName: container.name), dockerTarget: container.name, forceDirect: true)
    }

    func stopSessionAndPairDockerContainer(_ container: LocalDockerContainer) {
        guard !isWaitingToPair else { return }
        guard binaryPath != nil else {
            pairState = .error("guestpass CLI binary not found")
            return
        }
        let alert = NSAlert()
        alert.messageText = "Stop sharing and pair \(container.name)?"
        alert.informativeText = "This stops the current sharing session first. Keep MCP clients inside \(container.name) stopped until pairing and installation finish."
        alert.addButton(withTitle: "Stop & Pair")
        alert.addButton(withTitle: "Cancel")
        guard alert.runModal() == .alertFirstButtonReturn else { return }

        stopSessionAndStartPairing(dockerTarget: container.name)
    }

    static func formatDockerJoinError(containerName: String, output: String) -> String {
        let trimmed = output.trimmingCharacters(in: .whitespacesAndNewlines)
        let lower = trimmed.lowercased()
        if lower.contains("executable file not found")
            || lower.contains("guestpass: not found")
            || lower.contains("no such file or directory")
        {
            return "guestpass is not installed inside \(containerName). Install it in the container (for example: npm i -g @tenuo/guestpass or cargo install guestpass), or use Pair a Remote VPS or Container above."
        }
        return trimmed.isEmpty ? "Container pairing failed." : "Container pairing failed: \(trimmed)"
    }

    private func triggerDockerAutoJoin(containerName: String, token: String) {
        let gen = pairGeneration
        let proc = Process(), input = Pipe(), errors = Pipe()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/env")
        proc.arguments = dockerCommand + ["exec", "-i", containerName, "guestpass", "join", token, "--name", containerName, selectedClient.rawValue, "--clients-stopped"]
        proc.environment = enrichedEnvironment()
        proc.standardInput = input; proc.standardOutput = FileHandle.nullDevice; proc.standardError = errors
        dockerJoinInput = input.fileHandleForWriting
        dockerJoinOutput = ""
        errors.fileHandleForReading.readabilityHandler = { [weak self] handle in
            let data = handle.availableData
            if data.isEmpty { handle.readabilityHandler = nil; return }
            let chunk = String(decoding: data, as: UTF8.self)
            Task { @MainActor [weak self] in
                guard let self, self.pairGeneration == gen, self.dockerJoinProcess === proc else { return }
                self.dockerJoinOutput += chunk
                if let words = pairingConfirmationWords(in: self.dockerJoinOutput) {
                    self.dockerConfirmWords = words
                }
                if self.dockerJoinInput != nil, self.hostDecisionSent, self.dockerJoinOutput.contains("Do they match?"),
                   let words = pairingConfirmationWords(in: self.dockerJoinOutput) {
                    self.pairState = .confirmingHost(container: containerName, words: words)
                }
            }
        }
        proc.terminationHandler = { [weak self] finished in
            errors.fileHandleForReading.readabilityHandler = nil
            Task { @MainActor [weak self] in
                guard let self, self.pairGeneration == gen, self.dockerJoinProcess === finished else { return }
                self.dockerJoinProcess = nil
                self.dockerJoinInput = nil
                if finished.terminationStatus == 0 {
                    self.dockerContainer = nil
                    self.pairState = .paired(guestName: containerName)
                } else {
                    let message = Self.formatDockerJoinError(containerName: containerName, output: self.dockerJoinOutput)
                    // Invalidate queued host output before removing Docker's code gate.
                    self.stopPairProcessSync()
                    self.pairState = .error(message)
                }
            }
        }
        do { try proc.run(); dockerJoinProcess = proc }
        catch { stopPairProcessSync(); pairState = .error(error.localizedDescription) }
    }

    func confirmDockerHost(accept: Bool) {
        try? dockerJoinInput?.write(contentsOf: Data((accept ? "yes\n" : "no\n").utf8))
        try? dockerJoinInput?.close()
        dockerJoinInput = nil
    }

    // MARK: - Local MCP Server Discovery, Live Tool Probe & 1-Click Share

    func discoverLocalMcpServers() {
        var found: [DiscoveredMcpServer] = []
        var sources: [(String, URL, Bool)] = [
            ("Claude Code", homeURL.appendingPathComponent(".claude.json"), false),
            ("Claude Desktop", homeURL.appendingPathComponent("Library/Application Support/Claude/claude_desktop_config.json"), false),
            ("Cursor", homeURL.appendingPathComponent(".cursor/mcp.json"), false),
        ]
        var seenProjects = Set<String>()
        for preset in presets {
            let rawPath = preset.isNamed ? (preset.spec.projectPath ?? "") : preset.key
            guard !rawPath.isEmpty else { continue }
            let canon = URL(fileURLWithPath: rawPath).standardizedFileURL.resolvingSymlinksInPath().path
            guard seenProjects.insert(canon).inserted else { continue }
            let folder = URL(fileURLWithPath: canon).lastPathComponent
            let label = folder.isEmpty ? "Project" : "Project (\(folder))"
            sources.append((label, URL(fileURLWithPath: canon, isDirectory: true).appendingPathComponent(".mcp.json"), true))
        }
        for (source, url, bounded) in sources {
            let data = bounded ? readBoundedRegularFile(at: url) : (try? Data(contentsOf: url))
            guard let data,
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
                    headers: headers,
                    projectPath: bounded ? url.deletingLastPathComponent().path : nil
                ))
            }
        }
        discoveredMcpServers = found
    }

    /// Probes a local stdio MCP server with a short 1-shot `initialize` + `tools/list`
    /// JSON-RPC exchange so the user can check off exact tools and per-call Touch ID gates.
    func probeMcpTools(for server: DiscoveredMcpServer, confirmProjectLaunch: ((String) -> Bool)? = nil) {
        probingMcpServerId = server.id
        probedTools = []
        mcpProbeNote = nil

        guard let cmd = server.command else {
            probingMcpServerId = nil
            mcpProbeNote = "HTTP MCP server: leave tools empty to offer all tools, or add tool names below."
            return
        }

        if let project = server.projectPath {
            let details = "Command: \(displayCommand([cmd] + server.args))\nProject directory: \(displayCommand([project]))\n\nThis runs code configured by the project with your account's permissions and environment to list its tools. Continue only if you trust this project."
            let approved: Bool
            if let confirmProjectLaunch {
                approved = confirmProjectLaunch(details)
            } else {
                let alert = NSAlert()
                alert.messageText = "Run this project's MCP server?"
                alert.informativeText = details
                alert.addButton(withTitle: "Run & List Tools")
                alert.addButton(withTitle: "Cancel")
                approved = alert.runModal() == .alertFirstButtonReturn
            }
            guard approved else {
                probingMcpServerId = nil
                mcpProbeNote = "Tool probe canceled; the project server was not started."
                return
            }
        }

        var env = enrichedEnvironment()
        for (k, v) in server.env {
            env[k] = v
        }

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            var choices: [McpToolChoice] = []
            var note: String?
            do {
                let tools = try probeTools(command: cmd, args: server.args, environment: env, workingDirectory: server.projectPath)
                choices = tools.compactMap { tool in
                    guard let name = tool["name"] as? String else { return nil }
                    let mutating = ["write", "create", "delete", "update", "post", "send", "exec", "run", "drop", "insert", "comment", "merge"].contains { name.lowercased().contains($0) }
                    return McpToolChoice(name: name, description: tool["description"] as? String ?? "", enabled: true, requireApproval: mutating)
                }
                if choices.isEmpty { note = "Server returned no tools. Enter tool names manually to continue." }
            } catch { note = "Probe failed: \(error.localizedDescription)" }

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
    @discardableResult
    func saveMcpUpstreamPreset(server: DiscoveredMcpServer, tools: [McpToolChoice], manualTools: [String], manualAsk: [String]) -> Bool {
        do {
            try ensurePrivateDir(guestpassDir)
            try ensurePrivateDir(upstreamsDir)

            let serverKey = upstreamKey(source: server.sourceIdentity, name: server.name)
            var entry: [String: Any] = [:]
            if let cmd = server.command {
                entry["command"] = cmd
                if !server.args.isEmpty { entry["args"] = server.args }
                if !server.env.isEmpty { entry["env"] = server.env }
            } else if let url = server.url {
                entry["url"] = url
                if !server.headers.isEmpty { entry["headers"] = server.headers }
            }

            let selectedTools = try selectedToolNames(tools, manual: manualTools)
            if !selectedTools.isEmpty {
                entry["tools"] = Array(NSOrderedSet(array: selectedTools)) as? [String] ?? selectedTools
            }
            let askTools = tools.isEmpty ? manualAsk : tools.filter { $0.enabled && $0.requireApproval }.map { $0.name }
            if !askTools.isEmpty {
                entry["ask"] = Array(NSOrderedSet(array: askTools)) as? [String] ?? askTools
            }

            let doc: [String: Any] = ["mcpServers": [serverKey: entry]]
            let data = try JSONSerialization.data(withJSONObject: doc, options: [.prettyPrinted, .sortedKeys])
            let fileURL = upstreamsDir.appendingPathComponent("\(serverKey).json")
            try atomicPrivateWrite(data, to: fileURL)

            return saveNewPreset(
                projectPath: server.projectPath ?? homeURL.path,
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
            return false
        }
    }

    // MARK: - Pairing (`guestpass pair`)

    func startPairing(overrideState: PairState? = nil, dockerTarget: String? = nil, forceDirect: Bool = false) {
        stopPairProcessSync()
        pairingRetry = (dockerTarget, forceDirect)
        guard binaryPath != nil else {
            pairState = .error("guestpass CLI binary not found")
            return
        }
        guard !isSharing else {
            pairState = .error("Stop sharing before pairing a new agent.")
            return
        }
        let pairingGeneration = pairGeneration
        let generation = sessionGeneration
        let shutdown = shutdownTask
        isWaitingToPair = true
        pairState = overrideState ?? .starting
        Task {
            // Every launch waits, even after a previous pairing was canceled.
            await shutdown?.value
            guard self.pairGeneration == pairingGeneration else { return }
            self.isWaitingToPair = false
            guard self.sessionGeneration == generation, !self.isSharing else {
                self.pairState = .idle
                return
            }
            self.launchPairing(overrideState: overrideState, dockerTarget: dockerTarget, forceDirect: forceDirect)
        }
    }

    private func launchPairing(overrideState: PairState?, dockerTarget: String?, forceDirect: Bool) {
        let target = dockerTarget
        pairingRetry = (target, forceDirect)
        stopPairProcessSync()
        dockerContainer = target
        pendingDockerAutoJoinContainer = target
        guard let bin = binaryPath else {
            pairState = .error("guestpass CLI binary not found")
            return
        }
        if isSharing {
            pairState = .error("Stop sharing before pairing a new agent.")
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
        if useDirectPairing || forceDirect {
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
                guard let self, self.pairGeneration == gen, self.pairProcess === proc else { return }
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
                    if self.dockerJoinProcess != nil { return }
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
        isWaitingToPair = false
        pairGeneration += 1
        pendingDockerAutoJoinContainer = nil
        dockerContainer = nil
        dockerConfirmWords = nil
        hostPromptConsumed = false
        hostDecisionSent = false
        try? dockerJoinInput?.close()
        dockerJoinInput = nil
        if let process = dockerJoinProcess, process.isRunning { process.terminate(); kill(process.processIdentifier, SIGKILL); process.waitUntilExit() }
        dockerJoinProcess = nil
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
        guard !hostDecisionSent else { return }

        // 1. Confirmation prompt (3-word commit-reveal SAS)
        if !hostPromptConsumed, let guestName = firstMatch(in: text, pattern: #"(?m)^Pairing request from: ([^\r\n]+)\n"#),
           let guestKey = firstMatch(in: text, pattern: #"(?m)^Guest key:[ \t]+(\S+)\n"#),
           let confirm = pairingConfirmationWords(in: text)
        {
            hostPromptConsumed = true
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

        guard !hostPromptConsumed else { return }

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
            if let container = pendingDockerAutoJoinContainer {
                pendingDockerAutoJoinContainer = nil
                triggerDockerAutoJoin(containerName: container, token: code)
                return
            }
            pairState = .waiting(codeOrToken: code, isDirect: false)
        }
    }

    func confirmPairing(accept: Bool) {
        guard !accept || canConfirmPairing else { return }
        guard let stdin = pairStdin else { return }
        hostDecisionSent = true
        let reply = accept ? "y\n" : "n\n"
        if let data = reply.data(using: .utf8) {
            try? stdin.write(contentsOf: data)
            try? stdin.close()
        }
        if !accept {
            pairState = .idle
        }
    }

    func retryPairing() {
        guard let retry = pairingRetry else { startPairing(); return }
        startPairing(overrideState: retry.target.map { .dockerPairing(containerName: $0) }, dockerTarget: retry.target, forceDirect: retry.forceDirect)
    }

    func cancelPairing() {
        pairingRetry = nil
        stopPairProcessSync()
        pairState = .idle
    }

    /// Stops the active session cleanly, waits for the host address lock to clear,
    /// and starts pairing.
    func stopSessionAndStartPairing(dockerTarget: String? = nil) {
        stopSession()
        startPairing(overrideState: dockerTarget.map { .dockerPairing(containerName: $0) }, dockerTarget: dockerTarget, forceDirect: dockerTarget != nil)
    }

    func joinCommand(for codeOrToken: String) -> String {
        "guestpass join \(codeOrToken) \(selectedClient.rawValue) --clients-stopped"
    }

    func copyToClipboard(_ text: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
    }

    // MARK: - Web App Unification (`guestpass://` + 1-Click Share Web Link)

    func handleDeepLink(_ url: URL) {
        guard url.scheme == "guestpass" else { return }
        NSApp?.activate(ignoringOtherApps: true)
        if url.host == "pair" {
            selectedTab = .devices
            startPairing()
        } else if url.host == "answer",
                  let comps = URLComponents(url: url, resolvingAgainstBaseURL: false),
                  let link = comps.queryItems?.first(where: { $0.name == "link" })?.value,
                  let parsed = URL(string: link),
                  parsed.scheme == "https",
                  parsed.path.hasPrefix("/r/")
        {
            selectedTab = .passes
            incomingWebRequestLink = link
        }
    }

    /// Answers a teammate's web request link (`https://guest.tenuo.ai/r/CODE`)
    /// by opening the local Guestpass dashboard for the chosen project folder.
    func answerWebRequest(projectPath: String) {
        guard let bin = binaryPath, let link = incomingWebRequestLink else { return }
        let requestID = UUID()

        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: bin)
        proc.environment = enrichedEnvironment()
        proc.currentDirectoryURL = URL(fileURLWithPath: projectPath)
        proc.arguments = ["expose", projectPath, "--for", link, "--open"]
        proc.standardOutput = FileHandle.nullDevice
        let errors = Pipe()
        let output = LockedOutput()
        proc.standardError = errors
        errors.fileHandleForReading.readabilityHandler = { handle in
            let data = handle.availableData
            if data.isEmpty { handle.readabilityHandler = nil } else { output.append(data) }
        }
        proc.terminationHandler = { [weak self] finished in
            errors.fileHandleForReading.readabilityHandler = nil
            output.append(errors.fileHandleForReading.readDataToEndOfFile())
            Task { @MainActor [weak self] in
                guard let self else { return }
                self.answerProcesses.removeValue(forKey: requestID)
                if finished.terminationStatus != 0 {
                    self.sessionError = "Could not answer web request: " + output.text
                    if self.incomingWebRequestLink == nil { self.incomingWebRequestLink = link }
                }
            }
        }
        do {
            try proc.run()
            answerProcesses[requestID] = proc
            incomingWebRequestLink = nil
        } catch {
            sessionError = "Could not answer web request: \(error.localizedDescription)"
        }
    }

    private func readUpstreamsData(_ rawPath: String, projectPath: String) -> Data? {
        let expanded = (rawPath as NSString).expandingTildeInPath
        let url: URL = expanded.hasPrefix("/")
            ? URL(fileURLWithPath: expanded)
            : URL(fileURLWithPath: projectPath, isDirectory: true).appendingPathComponent(expanded)
        return try? Data(contentsOf: url)
    }

    private func upstreamsMatch(for spec: PresetSpec, projectPath: String) -> Bool {
        guard let rawPath = spec.upstreams else {
            return activeSessionPresetSpec?.upstreams == nil && activeSessionUpstreamsData == nil
        }
        guard let launched = activeSessionUpstreamsData,
              let current = readUpstreamsData(rawPath, projectPath: projectPath)
        else {
            return false
        }
        return launched == current
    }

    private func fetchSessionState(_ desc: ControlDescriptor) async -> SessionState? {
        guard let url = URL(string: desc.url)?.appendingPathComponent("state") else { return nil }
        var req = URLRequest(url: url)
        req.httpMethod = "GET"
        req.setValue("Bearer \(desc.token)", forHTTPHeaderField: "Authorization")
        req.timeoutInterval = 3
        guard let (data, response) = try? await URLSession.shared.data(for: req),
              let http = response as? HTTPURLResponse,
              http.statusCode == 200,
              let state = try? JSONDecoder().decode(SessionState.self, from: data)
        else { return nil }
        return state
    }

    /// Starts a preset with `--via https://guest.tenuo.ai` and copies a ready-to-send
    /// 15-minute browser link directly to the clipboard. If the preset is already
    /// running with the web bridge and its configuration matches what was launched,
    /// issues a fresh one-shot invitation on the live session without restarting.
    func sharePresetViaWeb(_ item: PresetItem) {
        let currentProject: String? = item.isNamed
            ? (item.spec.projectPath ?? (activePresetId == item.id ? activeSessionProjectPath : nil))
            : item.key
        let configMatches = currentProject.map { project in
            activeSessionPresetSpec == item.spec
                && activeSessionProjectPath == project
                && upstreamsMatch(for: item.spec, projectPath: project)
        } ?? false
        if activePresetId == item.id,
           sessionUsesWebBridge,
           sessionState?.closed != true,
           configMatches,
           let desc = controlDescriptor
        {
            let gen = sessionGeneration
            copiedFeedbackTask?.cancel()
            copiedFeedbackTask = nil
            copiedWebLinkPresetId = nil
            isCreatingWebLinkForPresetId = item.id
            Task {
                guard let freshState = await fetchSessionState(desc) else {
                    guard gen == sessionGeneration else { return }
                    if isCreatingWebLinkForPresetId == item.id {
                        isCreatingWebLinkForPresetId = nil
                    }
                    sessionError = "Could not inspect the active session. Try Copy Web Link again."
                    return
                }
                guard gen == sessionGeneration else { return }
                if freshState.closed {
                    if isCreatingWebLinkForPresetId == item.id {
                        isCreatingWebLinkForPresetId = nil
                    }
                    startSession(preset: item, viaWebBridge: true)
                    return
                }
                if activeSessionInitialItemIds == nil {
                    activeSessionInitialItemIds = freshState.manifest?.items.map(\.id)
                }
                let excluded = Set(freshState.never?.items ?? [])
                let shareableIds = (activeSessionInitialItemIds ?? []).filter { !excluded.contains($0) }
                guard !shareableIds.isEmpty else {
                    if isCreatingWebLinkForPresetId == item.id {
                        isCreatingWebLinkForPresetId = nil
                    }
                    sessionError = "No shareable items remain in this preset after never-share exclusions."
                    return
                }
                await createAndCopyWebLink(
                    desc,
                    presetId: item.id,
                    generation: gen,
                    itemIds: shareableIds
                )
            }
            return
        }
        startSession(preset: item, viaWebBridge: true)
    }

    private func flashCopiedWebLink(presetId: String) {
        copiedFeedbackTask?.cancel()
        copiedWebLinkPresetId = presetId
        copiedFeedbackTask = Task { @MainActor [weak self] in
            try? await Task.sleep(nanoseconds: 2_000_000_000)
            guard !Task.isCancelled, self?.copiedWebLinkPresetId == presetId else { return }
            self?.copiedWebLinkPresetId = nil
        }
    }

    private func createAndCopyWebLink(
        _ desc: ControlDescriptor,
        presetId: String,
        generation: Int,
        itemIds: [UInt32]? = nil
    ) async {
        var body: [String: Any] = [
            "op": "invite",
            "name": "Web guest",
            "seconds": 900,
            "depth": 0,
        ]
        if let itemIds {
            body["items"] = itemIds
        } else {
            body["all"] = true
        }
        let resp = await sendActionReturningJSON(desc, body: body)
        guard generation == sessionGeneration else { return }
        if isCreatingWebLinkForPresetId == presetId {
            isCreatingWebLinkForPresetId = nil
        }
        if let link = resp?["link"] as? String, !link.isEmpty {
            sessionError = nil
            sharedWebLink = link
            copyToClipboard(link)
            flashCopiedWebLink(presetId: presetId)
            sendNotification(
                title: "Web guestpass link copied",
                body: "Paste the link to your teammate. Approve them here when they open it."
            )
        } else {
            let detail = (resp?["error_description"] as? String)
                ?? (resp?["error"] as? String)
                ?? "Could not create web guestpass link."
            sessionError = detail
        }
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
        var project = preset.isNamed ? preset.spec.projectPath : preset.key
        if project == nil {
            let panel = NSOpenPanel()
            panel.canChooseFiles = false; panel.canChooseDirectories = true
            panel.message = "Choose the project folder for \(preset.displayName)"
            guard panel.runModal() == .OK, let url = panel.url else { return }
            project = url.path
        }
        guard let project else { return }
        stopSession()
        let generation = sessionGeneration
        let shutdown = shutdownTask
        isStartingSession = true
        if viaWebBridge {
            isCreatingWebLinkForPresetId = preset.id
        }
        Task {
            await shutdown?.value
            guard self.sessionGeneration == generation else { return }
            self.launchSession(preset: preset, project: project, viaWebBridge: viaWebBridge)
        }
    }

    private func launchSession(preset: PresetItem, project: String, viaWebBridge: Bool) {
        cancelPairing()

        guard let bin = binaryPath else {
            isStartingSession = false
            isCreatingWebLinkForPresetId = nil
            sessionError = "guestpass CLI binary not found"
            return
        }

        isStartingSession = true
        sessionError = nil
        sharedWebLink = nil
        autoInviteWebGuest = viaWebBridge
        sessionUsesWebBridge = viaWebBridge
        activeSessionPresetSpec = preset.spec
        activeSessionProjectPath = project
        activeSessionUpstreamsData = preset.spec.upstreams.flatMap { readUpstreamsData($0, projectPath: project) }
        activeSessionInitialItemIds = nil
        if viaWebBridge {
            isCreatingWebLinkForPresetId = preset.id
        }
        receiptVerificationOutput = nil
        receiptVerificationDetails = nil
        lastSessionActivity = []
        lastSessionLabel = nil
        notifiedPendingIds.removeAll()
        notifiedAskingIds.removeAll()

        let ctlPath = "/tmp/guestpass-mac-ctl-\(ProcessInfo.processInfo.processIdentifier)-\(UUID().uuidString.prefix(8)).json"
        let receiptsDir = guestpassDir.appendingPathComponent("receipts", isDirectory: true)
        try? ensurePrivateDir(receiptsDir)
        let stamp = Int(Date().timeIntervalSince1970)
        let evPath = receiptsDir.appendingPathComponent("session-\(stamp)-\(UUID().uuidString).json").path

        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: bin)
        proc.environment = enrichedEnvironment()
        proc.currentDirectoryURL = URL(fileURLWithPath: project)

        var args = ["expose"]
        if preset.isNamed {
            args.append(contentsOf: [project, "--preset", preset.key])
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
                    guard let self, self.exposeProcess === proc else { return }
                    self.exposeStderrBuffer += s
                }
            }
        }

        proc.terminationHandler = { [weak self] finished in
            stderrPipe.fileHandleForReading.readabilityHandler = nil
            Task { @MainActor [weak self] in
                guard let self, self.exposeProcess === finished else { return }
                self.archiveSessionActivityIfNeeded()
                self.sessionGeneration += 1
                self.pollTimer?.invalidate()
                self.countdownTimer?.invalidate()
                self.activePresetId = nil
                self.isStartingSession = false
                self.isCreatingWebLinkForPresetId = nil
                self.sessionUsesWebBridge = false
                self.activeSessionPresetSpec = nil
                self.activeSessionProjectPath = nil
                self.activeSessionUpstreamsData = nil
                self.activeSessionInitialItemIds = nil
                self.exposeProcess = nil
                self.controlDescriptor = nil
                self.controlFilePath = nil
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
            isCreatingWebLinkForPresetId = nil
            sessionUsesWebBridge = false
            activeSessionPresetSpec = nil
            activeSessionProjectPath = nil
            activeSessionUpstreamsData = nil
            activeSessionInitialItemIds = nil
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
        guard pid > 0 else { return false }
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
        // While End Pass is still ending a session, it may need to restore
        // that session: attach nothing else until the shutdown has finished.
        if let pending = shutdownTask {
            await pending.value
            guard exposeProcess == nil, !isStartingSession, attachedExternalPid == nil else {
                return
            }
        }
        let scanGeneration = sessionGeneration
        guard let sessions = try? PrivateSessionsDirectory(guestpassDirectory: guestpassDir) else { return }

        let now = Date()
        recentlyStoppedExternalPids = recentlyStoppedExternalPids.filter { now.timeIntervalSince($0.value) < 5.0 }

        let candidates = sessions.descriptors().sorted { $0.modified > $1.modified }

        for file in candidates {
            guard let reg = try? JSONDecoder().decode(RegisteredSession.self, from: file.data) else {
                continue
            }
            if let pid = reg.pid {
                if isProcessGone(pid) {
                    sessions.remove(file.name)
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
            receiptVerificationDetails = nil
            lastSessionActivity = []
            lastSessionLabel = nil
            externalSessionMisses = 0
            notifiedRequestHolder = nil
            notifiedPendingIds.removeAll()
            notifiedAskingIds.removeAll()
            sessionState = state
            if activePresetId != nil, activeSessionInitialItemIds == nil {
                activeSessionInitialItemIds = state.manifest?.items.map(\.id)
            }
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

    private struct ExternalAttachment {
        let pid: Int32
        let title: String?
        let cwd: String?
        let evidencePath: String?
    }

    /// Puts back an attached terminal session that could not be ended.
    private func restoreExternalSession(_ external: ExternalAttachment, desc: ControlDescriptor) {
        guard exposeProcess == nil, attachedExternalPid == nil else { return }
        recentlyStoppedExternalPids[external.pid] = nil
        // A preset waiting on this shutdown sees the new generation and does not start.
        isStartingSession = false
        isCreatingWebLinkForPresetId = nil
        sessionGeneration += 1
        let gen = sessionGeneration
        controlDescriptor = desc
        controlFilePath = nil
        attachedExternalPid = external.pid
        attachedSessionTitle = external.title
        attachedSessionCwd = external.cwd
        attachedEvidencePath = external.evidencePath
        externalSessionMisses = 0
        sessionError = "Could not end the terminal session, so it is still running. Try again, or press Ctrl-C in its terminal."
        startPollingControlFile(path: nil, generation: gen)
        Task { await pollOnce(controlPath: nil, generation: gen) }
    }

    private func archiveSessionActivityIfNeeded() {
        guard let lines = sessionState?.activityLines, !lines.isEmpty else { return }
        lastSessionActivity = lines
        if let activeId = activePresetId, let item = presets.first(where: { $0.id == activeId }) {
            lastSessionLabel = item.displayName
        } else if let title = attachedSessionTitle, !title.isEmpty {
            lastSessionLabel = title
        }
    }

    private func detachExternalSession(receiptPath: String?) {
        archiveSessionActivityIfNeeded()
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
        if let path {
            Task { @MainActor [weak self] in
                for _ in 0..<60 {
                    guard let self,
                          generation == self.sessionGeneration,
                          self.controlFilePath == path,
                          self.controlDescriptor == nil
                    else { return }
                    await self.pollOnce(controlPath: path, generation: generation)
                    if self.controlDescriptor != nil { return }
                    try? await Task.sleep(nanoseconds: 150_000_000)
                }
            }
        }
    }

    private func pollOnce(controlPath: String?, generation: Int) async {
        guard generation == sessionGeneration, controlFilePath == controlPath else { return }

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
                let presetId = activePresetId ?? ""
                if activeSessionInitialItemIds == nil,
                   let initialState = await fetchSessionState(desc),
                   generation == sessionGeneration,
                   self.controlFilePath == controlPath
                {
                    activeSessionInitialItemIds = initialState.manifest?.items.map(\.id)
                }
                await createAndCopyWebLink(desc, presetId: presetId, generation: generation)
            }
        }
        guard generation == sessionGeneration,
              controlFilePath == controlPath,
              let desc = controlDescriptor,
              let url = URL(string: desc.url)?.appendingPathComponent("state")
        else { return }

        var req = URLRequest(url: url)
        req.httpMethod = "GET"
        req.setValue("Bearer \(desc.token)", forHTTPHeaderField: "Authorization")
        req.timeoutInterval = 3

        do {
            let (data, response) = try await URLSession.shared.data(for: req)
            guard generation == sessionGeneration, controlFilePath == controlPath else { return }
            guard let http = response as? HTTPURLResponse, http.statusCode == 200 else {
                // A dashboard that refuses the token is no longer the session it named.
                let refused = (response as? HTTPURLResponse).map { [401, 403, 404].contains($0.statusCode) } ?? false
                externalSessionUnreachable(refused: refused)
                return
            }
            let state = try JSONDecoder().decode(SessionState.self, from: data)
            guard generation == sessionGeneration else { return }
            externalSessionMisses = 0
            if sessionError == Self.unreachableExternalSession {
                sessionError = nil
            }
            sessionState = state
            if activePresetId != nil, activeSessionInitialItemIds == nil {
                activeSessionInitialItemIds = state.manifest?.items.map(\.id)
            }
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
            externalSessionUnreachable(refused: false)
        }
    }

    private static let unreachableExternalSession =
        "Cannot reach the terminal session, which is still running. Retrying; Stop Sharing or Ctrl-C in its terminal ends it."

    /// An attached terminal session did not answer. It is let go only once
    /// its process has exited or its dashboard refuses the token; while it
    /// may still be serving a guest, End Pass stays available.
    private func externalSessionUnreachable(refused: Bool) {
        guard let pid = attachedExternalPid else { return }
        externalSessionMisses += 1
        if refused || (pid > 0 && isProcessGone(pid)) || (pid <= 0 && externalSessionMisses >= 2) {
            detachExternalSession(receiptPath: sessionState?.evidencePath)
            return
        }
        if externalSessionMisses >= 2 {
            sessionError = Self.unreachableExternalSession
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
                body: "\(state.toolLabel(for: c)) is paused. Press ⌃⌥⌘G to review."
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
        let previousShutdown = shutdownTask
        pollTimer?.invalidate()
        countdownTimer?.invalidate()
        let desc = controlDescriptor
        let proc = exposeProcess
        let ctl = controlFilePath
        if let extPid = attachedExternalPid, extPid > 0 {
            recentlyStoppedExternalPids[extPid] = Date()
        }
        let external = attachedExternalPid.map {
            ExternalAttachment(
                pid: $0,
                title: attachedSessionTitle,
                cwd: attachedSessionCwd,
                evidencePath: attachedEvidencePath
            )
        }

        archiveSessionActivityIfNeeded()
        activePresetId = nil
        attachedExternalPid = nil
        attachedSessionTitle = nil
        attachedSessionCwd = nil
        attachedEvidencePath = nil
        externalSessionMisses = 0
        isStartingSession = false
        sharedWebLink = nil
        isCreatingWebLinkForPresetId = nil
        copiedWebLinkPresetId = nil
        copiedFeedbackTask?.cancel()
        copiedFeedbackTask = nil
        autoInviteWebGuest = false
        sessionUsesWebBridge = false
        activeSessionPresetSpec = nil
        activeSessionProjectPath = nil
        activeSessionUpstreamsData = nil
        activeSessionInitialItemIds = nil
        controlDescriptor = nil
        controlFilePath = nil
        exposeProcess = nil
        sessionState = nil
        countdownText = ""

        if let proc {
            stoppingProcesses[ObjectIdentifier(proc)] = proc
        }
        if let ctl {
            stoppingControlFiles.insert(ctl)
        }

        shutdownTask = Task {
            await previousShutdown?.value
            var ended = false
            if let desc {
                let closed = await sendActionSucceeded(desc, body: ["op": "close"])
                let stopped = await sendActionSucceeded(desc, body: ["op": "stop"])
                ended = closed || stopped
            }
            // A stop response precedes host teardown and release of address.lock.
            // Wait for exit before letting a pending pairing task use the address.
            if let external, let desc {
                if ended {
                    let deadline = Date().addingTimeInterval(5)
                    while !externalSessionHasEnded(pid: external.pid, addressLock: guestpassDir.appendingPathComponent("address.lock")) && Date() < deadline && !Task.isCancelled {
                        try? await Task.sleep(nanoseconds: 50_000_000)
                    }
                }
                let gone = external.pid > 0 ? isProcessGone(external.pid) : (ended && externalSessionHasEnded(pid: external.pid, addressLock: guestpassDir.appendingPathComponent("address.lock")))
                if !gone {
                    restoreExternalSession(external, desc: desc)
                    if ended { sessionError = "The terminal session is still stopping. Try pairing again after it exits." }
                }
            }
            if let proc {
                if proc.isRunning {
                    proc.interrupt()
                    try? await Task.sleep(nanoseconds: 400_000_000)
                    if proc.isRunning { proc.terminate() }
                    let deadline = Date().addingTimeInterval(2)
                    while proc.isRunning && Date() < deadline { try? await Task.sleep(nanoseconds: 50_000_000) }
                    if proc.isRunning { kill(proc.processIdentifier, SIGKILL) }
                    proc.waitUntilExit()
                }
                stoppingProcesses.removeValue(forKey: ObjectIdentifier(proc))
            }
            if let ctl {
                try? FileManager.default.removeItem(atPath: ctl)
                stoppingControlFiles.remove(ctl)
            }
        }
    }

    func verifyLastReceipt() {
        guard let bin = binaryPath, let path = lastReceiptPath, let root = lastRootKey else { return }
        // A session still running has no closing checkpoint yet: check what
        // it has recorded so far.
        let running = sessionState.map { !$0.closed } ?? false
        let res = runCapture(bin, args: ["verify-session", path, "--root", root] + (running ? ["--allow-incomplete"] : []))
        if res.code == 0 {
            let out = res.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
            receiptVerificationDetails = out
            // "Calls: 2 allowed, 0 denied." becomes the line people read.
            var calls = ""
            if let line = out.split(separator: "\n").first(where: { $0.hasPrefix("Calls:") }) {
                // "2 allowed, 0 denied." becomes "2 calls allowed, 0 refused."
                let parts = line.dropFirst("Calls:".count).trimmingCharacters(in: .whitespaces)
                    .replacingOccurrences(of: "denied", with: "refused")
                if let space = parts.firstIndex(of: " ") {
                    let count = parts[..<space]
                    calls = " \(count) \(count == "1" ? "call" : "calls")\(parts[space...])"
                }
            }
            receiptVerificationOutput = (running ? "Signed by this Mac so far; the session is still running." : "Signed by this Mac, and unchanged.") + calls
        } else {
            receiptVerificationDetails = res.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
            receiptVerificationOutput = "This record does not check out."
        }
    }

    func revealLastReceipt() {
        guard let path = lastReceiptPath else { return }
        NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: path)])
    }

    func cleanupBeforeQuit() {
        sessionGeneration += 1
        shutdownTask?.cancel()
        sessionDiscoveryTimer?.invalidate()
        pollTimer?.invalidate()
        countdownTimer?.invalidate()
        copiedFeedbackTask?.cancel()
        stopPairProcessSync()

        var toStop: [Process] = Array(stoppingProcesses.values)
        if let proc = exposeProcess {
            toStop.append(proc)
        }
        toStop.append(contentsOf: answerProcesses.values)
        for proc in toStop where proc.isRunning {
            proc.interrupt()
            proc.terminate()
        }
        let deadline = Date().addingTimeInterval(1.0)
        for proc in toStop where proc.isRunning {
            while proc.isRunning && Date() < deadline {
                usleep(25_000)
            }
            if proc.isRunning {
                kill(proc.processIdentifier, SIGKILL)
                proc.waitUntilExit()
            }
        }
        stoppingProcesses.removeAll()
        answerProcesses.removeAll()

        if let ctl = controlFilePath {
            try? FileManager.default.removeItem(atPath: ctl)
        }
        for ctl in stoppingControlFiles {
            try? FileManager.default.removeItem(atPath: ctl)
        }
        stoppingControlFiles.removeAll()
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

    private func actionRequest(_ desc: ControlDescriptor, body: [String: Any]) -> URLRequest? {
        guard let url = URL(string: desc.url)?.appendingPathComponent("action"),
              let data = try? JSONSerialization.data(withJSONObject: body)
        else { return nil }
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("Bearer \(desc.token)", forHTTPHeaderField: "Authorization")
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = data
        req.timeoutInterval = 8
        return req
    }

    /// Whether the session answered the action with success.
    private func sendActionSucceeded(_ desc: ControlDescriptor, body: [String: Any]) async -> Bool {
        guard let req = actionRequest(desc, body: body),
              let (_, response) = try? await URLSession.shared.data(for: req),
              let http = response as? HTTPURLResponse
        else { return false }
        return http.statusCode == 200
    }

    private func sendActionReturningJSON(_ desc: ControlDescriptor, body: [String: Any]) async -> [String: Any]? {
        guard let req = actionRequest(desc, body: body) else { return nil }
        guard let (respData, _) = try? await URLSession.shared.data(for: req),
              let obj = try? JSONSerialization.jsonObject(with: respData) as? [String: Any]
        else { return nil }
        return obj
    }

    private func authenticateUser(reason: String) async -> Bool {
        let ctx = LAContext()
        var error: NSError?
        guard ctx.canEvaluatePolicy(.deviceOwnerAuthentication, error: &error) else {
            sessionError = error?.localizedDescription ?? "Device authentication is unavailable; approval denied"
            return false
        }
        let result: (Bool, String?) = await withCheckedContinuation { cont in
            ctx.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { success, error in
                cont.resume(returning: (success, error?.localizedDescription))
            }
        }
        if !result.0 { sessionError = result.1 ?? "Authentication failed; approval denied" }
        return result.0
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
        _ = try PrivateStoreDirectory(url)
    }

    private func atomicPrivateWrite(_ data: Data, to url: URL) throws {
        try writePrivateAtomically(data, to: url)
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

