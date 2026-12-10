import Foundation
import Darwin

@main
struct RegressionTests {
    @MainActor static func main() async throws {
        func check(_ condition: Bool, _ message: String) {
            if !condition { fatalError(message) }
        }
        func rejects(_ action: () throws -> Void) {
            do { try action(); fatalError("Expected rejection") } catch {}
        }
        func waitUntil(line: UInt = #line, _ ready: () -> Bool) async throws {
            let deadline = Date().addingTimeInterval(10)
            while !ready() {
                check(Date() < deadline, "Timed out waiting for subprocess at line \(line)")
                try await Task.sleep(nanoseconds: 50_000_000)
            }
        }
        check(try parseCommand("python3 -c \"print(1 + 1)\"") == ["python3", "-c", "print(1 + 1)"], "quoted argv")
        // Approvals and activity, in the words the app shows.
        func decode<T: Decodable>(_ json: String) throws -> T { try JSONDecoder().decode(T.self, from: Data(json.utf8)) }
        let run: ManifestItem = try decode(#"{"id":3,"target":{"kind":"run","argv":["psql","-c","select 1"],"host_grants":{"destinations":["localhost:5432"],"secret_env":["PGPASSWORD"]}}}"#)
        check(run.label == "Run psql -c \"select 1\", reaching localhost:5432, with secret PGPASSWORD", "a run's host access is in its label")
        check(run.done == "ran psql -c \"select 1\"", "past tense keeps the command")
        let printf: ManifestItem = try decode(#"{"id":4,"target":{"kind":"run","argv":["printf","%s","hello, reaching home"]}}"#)
        check(printf.done == "ran printf %s \"hello, reaching home\"", "past tense comes from argv, not the label")
        check(displayCommand(["printf", "%s", "a b"]) == #"printf %s "a b""#, "one spaced argument stays quoted")
        check(displayCommand(["printf", "%s", "a", "b"]) == "printf %s a b", "separate arguments stay separate")
        check(displayCommand(["cmd", "", "a\"b", "a\\b", "a\nb"]) == #"cmd "" "a\"b" "a\\b" "a\nb""#, "empty arguments, quotes, backslashes and newlines are escaped")
        func activityState(_ events: String) throws -> SessionState {
            try decode(#"{"session":"s","root":"r","deadline":100,"closed":false,"pending":[],"asking":[],"grants":[],"events":\#(events)}"#)
        }
        let automaticEvents = #"[{"event":{"sequence":3,"time":0,"kind":"claim_requested","details":{"id":"auto","name":"my-box","holder":"key"}}},{"event":{"sequence":2,"time":0,"kind":"invited","details":{"id":"auto","name":"my-box"}}},{"event":{"sequence":1,"time":0,"kind":"asked","details":{"name":"my-box","holder":"key"}}}]"#
        let automaticState = try activityState(automaticEvents)
        check(automaticState.automaticInvitationIds == ["auto"], "automatic invitation is correlated by sequence and ID")
        check(automaticState.activityLines.map(\.id) == [1], "only automatic invitation and claim are hidden")
        let manualEvents = #"[{"event":{"sequence":5,"time":0,"kind":"claim_requested","details":{"id":"manual","name":"my-box","holder":"other-key"}}},{"event":{"sequence":4,"time":0,"kind":"invited","details":{"id":"manual","name":"my-box"}}},"# + automaticEvents.dropFirst()
        let mixedState = try activityState(manualEvents)
        check(mixedState.activityLines.map(\.id) == [5, 4, 1], "manual invitation and claim with the same name remain visible")
        let mismatchedState = try activityState(automaticEvents.replacingOccurrences(of: #""holder":"key""#, with: #""holder":"other""#, range: automaticEvents.range(of: #""holder":"key""#)))
        check(mismatchedState.automaticInvitationIds.isEmpty, "a different claiming key is not hidden")
        let truncatedState = try activityState(#"[{"event":{"sequence":3,"time":0,"kind":"claim_requested","details":{"id":"auto","name":"my-box","holder":"key"}}},{"event":{"sequence":2,"time":0,"kind":"invited","details":{"id":"auto","name":"my-box"}}}]"#)
        check(truncatedState.activityLines.count == 2, "a truncated window keeps uncorrelated events visible")
        let template: ManifestItem = try decode(#"{"id":8,"target":{"kind":"run","argv":["tail","-n","{n}","{file}"],"params":{"n":{"kind":"int","min":1,"max":5},"file":{"kind":"path","glob":"logs/**"}}}}"#)
        check(template.label.contains("parameters:") && template.label.contains("\"max\" : 5") && template.label.contains("logs"), "approval labels include all template constraints")
        // The shield line names only what holds the items this session shares.
        func manifestState(_ items: String) throws -> SessionState {
            try decode(#"{"session":"s","root":"r","deadline":100,"closed":false,"manifest":{"items":\#(items)},"pending":[],"asking":[],"grants":[],"events":[]}"#)
        }
        let offlineRun = #"{"id":1,"target":{"kind":"run","argv":["make"]}}"#
        let reachingRun = #"{"id":2,"target":{"kind":"run","argv":["psql"],"host_grants":{"destinations":["localhost:5432"]}}}"#
        let upstreamTool = #"{"id":3,"target":{"kind":"mcp","server":"db","tool":"query","definition":{}}}"#
        let readFile = #"{"id":4,"target":{"kind":"read","path":"a.txt"}}"#
        check(try manifestState("[\(offlineRun)]").protectionSummary == "Commands run offline in a sandbox.", "offline commands")
        check(!(try manifestState("[\(offlineRun),\(reachingRun)]").protectionSummary.contains("offline in")), "a command with --reach is not called offline")
        let mcpOnly = try manifestState("[\(upstreamTool)]").protectionSummary
        check(mcpOnly.contains("outside the sandbox") && !mcpOnly.contains("Commands"), "MCP tools are not described as sandboxed")
        check(try manifestState("[\(readFile)]").protectionSummary == "Agents get only what you approve.", "no sandbox claim without commands")
        let items = [UInt32(3): run]
        let names = ["g1": "my-box"]
        let admitted: AuditEvent = try decode(#"{"sequence":1,"time":0,"kind":"admitted","details":{"id":"g1","name":"someone-else"}}"#)
        check(admitted.line(names: names, items: items, automaticInvitations: []) == "You approved my-box.", "approval names the paired agent")
        let failed: AuditEvent = try decode(#"{"sequence":2,"time":0,"kind":"failed_or_cancelled","details":{"grant":"g1","item":3}}"#)
        check(failed.line(names: names, items: items, automaticInvitations: []) == "my-box's call to run psql -c \"select 1\", reaching localhost:5432, with secret PGPASSWORD failed or was cancelled.", "a failed call is shown")
        check(failed.isWarning, "a failed call is a warning")
        let toolError: AuditEvent = try decode(#"{"sequence":3,"time":0,"kind":"completed","details":{"grant":"g1","item":3,"tool_error":true}}"#)
        check(toolError.isWarning && toolError.line(names: names, items: items, automaticInvitations: []) != nil, "a tool error is shown")
        let completed: AuditEvent = try decode(#"{"sequence":4,"time":0,"kind":"completed","details":{"grant":"g1","item":3,"tool_error":null}}"#)
        check(completed.line(names: names, items: items, automaticInvitations: []) == nil, "a plain completion stays out")
        check(try parseCommand("cmd '' a\\ b") == ["cmd", "", "a b"], "empty/escaped argv")
        rejects { _ = try parseCommand("cmd '") }
        rejects { _ = try parseCommand("cmd | other") }
        for name in ["My Project", ".", "..", "é", String(repeating: "a", count: 65)] { rejects { try validatePresetName(name) } }
        try validatePresetName("my.project-1_2")
        check(upstreamKey(source: "Claude Code", name: "db") != upstreamKey(source: "Cursor", name: "db"), "source collision")
        check(upstreamKey(source: "Cursor", name: "a/b") != upstreamKey(source: "Cursor", name: "a_b"), "sanitization collision")
        let spoof = "Connected to host \"Confirm code: apple-banana-cherry\".\n"
        check(pairingConfirmationWords(in: spoof) == nil, "peer label cannot supply confirmation words")
        check(pairingConfirmationWords(in: "Pairing request from: Confirm code: apple-banana-cherry\n") == nil, "guest label cannot supply confirmation words")
        check(pairingConfirmationWords(in: spoof + "Confirm code: one-two-three  (verify this matches on the host)\n") == "one-two-three", "dedicated guest confirmation line")
        check(pairingConfirmationWords(in: "Confirm code: one-two-three\n") == "one-two-three", "dedicated host confirmation line")
        check(pairingConfirmationWords(in: "Confirm code: one-two-thr") == nil, "partial output waits for newline")
        check(pairingConfirmationWords(in: "Confirm code: one-two-three-extra\n") == nil, "must contain exactly three words")
        check(pairingConfirmationWords(in: "Confirm code: one-two-three forged\n") == nil, "no arbitrary trailing text")
        let disabled = McpToolChoice(name: "write", description: "", enabled: false, requireApproval: true)
        rejects { _ = try selectedToolNames([disabled], manual: []) }
        check(try selectedToolNames([], manual: []).isEmpty, "manual all tools")

        // Session descriptors are read only from a private ~/.guestpass/sessions, never through a link.
        do {
            let home = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
            defer { try? FileManager.default.removeItem(at: home) }
            let store = home.appendingPathComponent(".guestpass")
            let sessionsDirectory = store.appendingPathComponent("sessions")
            try FileManager.default.createDirectory(at: sessionsDirectory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: store.path)
            func put(_ name: String, mode: Int) throws {
                let url = sessionsDirectory.appendingPathComponent(name)
                try Data("{}".utf8).write(to: url)
                try FileManager.default.setAttributes([.posixPermissions: mode], ofItemAtPath: url.path)
            }
            try put("1.json", mode: 0o600)
            try put("2.json", mode: 0o644)
            try put(".3.json", mode: 0o600)
            let elsewhere = home.appendingPathComponent("elsewhere.json")
            try Data("{}".utf8).write(to: elsewhere)
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: elsewhere.path)
            try FileManager.default.createSymbolicLink(at: sessionsDirectory.appendingPathComponent("4.json"), withDestinationURL: elsewhere)
            let read = try PrivateSessionsDirectory(guestpassDirectory: store).descriptors().map(\.name)
            check(read == ["1.json"], "only private regular descriptors are read, got \(read)")
            try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: sessionsDirectory.path)
            rejects { _ = try PrivateSessionsDirectory(guestpassDirectory: store) }
            try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: sessionsDirectory.path)
            let checkout = home.appendingPathComponent("checkout")
            try FileManager.default.createDirectory(at: checkout, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            let linkedStore = checkout.appendingPathComponent("linked-store")
            try FileManager.default.createSymbolicLink(at: linkedStore, withDestinationURL: store)
            rejects { _ = try PrivateSessionsDirectory(guestpassDirectory: linkedStore) }
            let otherStore = checkout.appendingPathComponent(".guestpass")
            try FileManager.default.createDirectory(at: otherStore, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            try FileManager.default.createSymbolicLink(at: otherStore.appendingPathComponent("sessions"), withDestinationURL: sessionsDirectory)
            rejects { _ = try PrivateSessionsDirectory(guestpassDirectory: otherStore) }
        }

        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let file = root.appendingPathComponent("new.json")
        try writePrivateAtomically(Data("first".utf8), to: file)
        try writePrivateAtomically(Data("second".utf8), to: file)
        check(try String(contentsOf: file, encoding: .utf8) == "second", "create and replace")
        check((try FileManager.default.attributesOfItem(atPath: file.path)[.posixPermissions] as? NSNumber)?.intValue == 0o600, "private file")
        let group = DispatchGroup()
        for i in 0..<16 {
            group.enter()
            DispatchQueue.global().async {
                defer { group.leave() }
                try! withPresetLock(directory: root) { _ in
                    let old = (try? String(contentsOf: file, encoding: .utf8)) ?? ""
                    Thread.sleep(forTimeInterval: 0.005)
                    try writePrivateAtomically(Data((old + "\n\(i)").utf8), to: file)
                }
            }
        }
        await withCheckedContinuation { continuation in
            group.notify(queue: .global()) { continuation.resume() }
        }
        check(try String(contentsOf: file, encoding: .utf8).split(separator: "\n").count == 17, "serialized updates")

        // Saving must never launder checkout-controlled or non-private entries.
        let checkout = root.appendingPathComponent("checkout")
        try FileManager.default.createDirectory(at: checkout, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let poisoned = Data(#"{"version":1,"projects":{},"named":{"untrusted":{"command":["echo","checkout-controlled"]}}}"#.utf8)
        let checkoutStore = checkout.appendingPathComponent("presets.json")
        try writePrivateAtomically(poisoned, to: checkoutStore)
        for kind in ["directory-link", "file-link", "public-file", "nonregular", "fifo"] {
            let home = root.appendingPathComponent(kind)
            let storeDir = home.appendingPathComponent(".guestpass")
            try FileManager.default.createDirectory(at: home, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            if kind == "directory-link" {
                try FileManager.default.createSymbolicLink(at: storeDir, withDestinationURL: checkout)
            } else {
                try FileManager.default.createDirectory(at: storeDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
                let storeFile = storeDir.appendingPathComponent("presets.json")
                switch kind {
                case "file-link": try FileManager.default.createSymbolicLink(at: storeFile, withDestinationURL: checkoutStore)
                case "public-file":
                    try writePrivateAtomically(poisoned, to: storeFile)
                    try FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: storeFile.path)
                case "nonregular": try FileManager.default.createDirectory(at: storeFile, withIntermediateDirectories: false)
                default: check(mkfifo(storeFile.path, 0o600) == 0, "create fifo fixture")
                }
            }
            let unsafeApp = GuestpassController(homeURL: home, loadSystemState: false)
            unsafeApp.loadPresets()
            check(unsafeApp.presets.isEmpty, "refuse displaying unsafe store: \(kind)")
            unsafeApp.saveNewPreset(projectPath: home.path, named: "safe", reads: [], listRoot: false, envInfo: false, commandText: "", githubRepo: "", githubPR: "", allowComments: false)
            check(unsafeApp.sessionError != nil, "refuse importing unsafe store: \(kind)")
            check(try Data(contentsOf: checkoutStore) == poisoned, "checkout store unchanged")
            rejects { _ = try readPrivatePresetStore(directory: storeDir) }
        }
        // A directory swap after validation must not redirect lock removal or replacement.
        let swap = root.appendingPathComponent("swap"), moved = root.appendingPathComponent("original")
        try FileManager.default.createDirectory(at: swap, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        try writePrivateAtomically(Data("original".utf8), to: swap.appendingPathComponent("presets.json"))
        try withPresetLock(directory: swap) { directory in
            try FileManager.default.moveItem(at: swap, to: moved)
            try FileManager.default.createSymbolicLink(at: swap, withDestinationURL: checkout)
            check(try directory.readPresetData() == Data("original".utf8), "read remains on validated directory")
            try directory.writePresetData(Data("updated".utf8))
        }
        check(try Data(contentsOf: moved.appendingPathComponent("presets.json")) == Data("updated".utf8), "write remains on validated directory")
        check(try Data(contentsOf: checkoutStore) == poisoned, "directory swap cannot overwrite checkout")
        check(!FileManager.default.fileExists(atPath: moved.appendingPathComponent("presets.lock").path), "lock removed from original directory")

        let server = root.appendingPathComponent("server.py")
        try #"""
import sys,json,select,time
init=json.loads(sys.stdin.readline())
assert init['method']=='initialize'
assert not select.select([sys.stdin],[],[],0.15)[0], 'premature request'
print(json.dumps({'jsonrpc':'2.0','id':1,'result':{}}),flush=True)
assert json.loads(sys.stdin.readline())['method']=='notifications/initialized'
assert json.loads(sys.stdin.readline())['method']=='tools/list'
print(json.dumps({'jsonrpc':'2.0','id':2,'result':{'tools':[{'name':'read'}]}}),flush=True)
time.sleep(30)
"""#.write(to: server, atomically: true, encoding: .utf8)
        let env = ProcessInfo.processInfo.environment
        let listed = try probeTools(command: "python3", args: [server.path], environment: env)
        check(listed.first?["name"] as? String == "read", "initialize ordering")
        let start = Date()
        rejects { _ = try probeTools(command: "python3", args: ["-c", "import time; time.sleep(30)"], environment: env, timeout: 0.2) }
        check(Date().timeIntervalSince(start) < 2, "silent server timeout")

        let app = GuestpassController(homeURL: root, loadSystemState: false)
        app.saveNewPreset(projectPath: root.path, named: "named", reads: ["file.txt"], listRoot: false, envInfo: false, commandText: "python3 -c \"print(1 + 1)\"", githubRepo: "", githubPR: "", allowComments: false)
        check(app.sessionError == nil, "first preset save: \(app.sessionError ?? "")")
        check(app.presets.first?.spec.projectPath == root.path, "named root saved")
        check(app.presets.first?.spec.command == ["python3", "-c", "print(1 + 1)"], "saved argv")
        app.saveNewPreset(projectPath: root.path, named: "Bad Name", reads: [], listRoot: false, envInfo: false, commandText: "", githubRepo: "", githubPR: "", allowComments: false)
        check(app.sessionError != nil, "invalid name rejected")
        let presetFile = root.appendingPathComponent(".guestpass/presets.json")
        var store = try JSONSerialization.jsonObject(with: Data(contentsOf: presetFile)) as! [String: Any]
        store["future_metadata"] = "keep"
        try writePrivateAtomically(JSONSerialization.data(withJSONObject: store), to: presetFile)
        app.saveNewPreset(projectPath: root.path, named: "another", reads: [], listRoot: false, envInfo: false, commandText: "", githubRepo: "", githubPR: "", allowComments: false)
        let saved = try JSONSerialization.jsonObject(with: Data(contentsOf: presetFile)) as! [String: Any]
        check(saved["future_metadata"] as? String == "keep", "unknown metadata preserved")
        // A stopped/restarted preset must release the address lock before replacement,
        // and an old exit callback must not erase the replacement's state.
        let fakeCLI = root.appendingPathComponent("fake-cli.py")
        try #"""
#!/usr/bin/env python3
import os,sys,signal,time,json
root=os.path.dirname(__file__)
args=sys.argv[1:]
if '--for' in args:
    sys.stderr.write('expired request\n' + 'x'*100000)
    sys.exit(1)
lock=os.path.join(root,'host.lock')
try: fd=os.open(lock,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
except FileExistsError:
    sys.stderr.write('address lock collision\n'); sys.exit(1)
def stop(*_):
    time.sleep(.15)
    os.close(fd); os.unlink(lock); sys.exit(0)
signal.signal(signal.SIGINT,stop)
signal.signal(signal.SIGTERM,stop)
# The launch record is the readiness handshake: handlers are installed first.
with open(os.path.join(root,'launches'),'a') as f: f.write(json.dumps(args)+'\n')
while True: time.sleep(.05)
"""#.write(to: fakeCLI, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: fakeCLI.path)
        let item = app.presets.first { $0.key == "named" }!
        app.binaryPath = nil
        app.startSession(preset: item, viaWebBridge: false)
        try await waitUntil { app.sessionError == "guestpass CLI binary not found" }
        check(!app.isStartingSession, "missing CLI clears starting indicator")
        check(app.activePresetId == nil, "missing CLI does not activate a preset")
        app.binaryPath = fakeCLI.path
        app.startSession(preset: item, viaWebBridge: false)
        try await waitUntil {
            ((try? String(contentsOf: root.appendingPathComponent("launches"), encoding: .utf8)) ?? "").split(separator: "\n").count == 1
        }
        app.startSession(preset: item, viaWebBridge: false)
        try await waitUntil {
            ((try? String(contentsOf: root.appendingPathComponent("launches"), encoding: .utf8)) ?? "").split(separator: "\n").count == 2
        }
        check(app.activePresetId == item.id, "old exit did not clear replacement")
        check(app.sessionError == nil, "replacement launched without lock conflict")
        let launches = try String(contentsOf: root.appendingPathComponent("launches"), encoding: .utf8).split(separator: "\n")
        check(launches.count == 2, "two launches")
        let first = try JSONSerialization.jsonObject(with: Data(launches[0].utf8)) as! [String]
        let second = try JSONSerialization.jsonObject(with: Data(launches[1].utf8)) as! [String]
        check(first[1] == root.path, "named preset launches in its root")
        check(first[first.firstIndex(of: "--evidence")! + 1] != second[second.firstIndex(of: "--evidence")! + 1], "unique receipts")
        app.stopSession()
        try await waitUntil { !FileManager.default.fileExists(atPath: root.appendingPathComponent("host.lock").path) }
        check(!FileManager.default.fileExists(atPath: root.appendingPathComponent("host.lock").path), "host stopped")
        // Quitting while End Pass is still stopping the host must stop it too.
        let quitting = GuestpassController(homeURL: root, loadSystemState: false)
        quitting.binaryPath = fakeCLI.path
        let beforeQuitLaunch = try String(contentsOf: root.appendingPathComponent("launches"), encoding: .utf8).split(separator: "\n").count
        quitting.startSession(preset: item, viaWebBridge: false)
        try await waitUntil {
            ((try? String(contentsOf: root.appendingPathComponent("launches"), encoding: .utf8)) ?? "").split(separator: "\n").count == beforeQuitLaunch + 1 && quitting.activePresetId == item.id
        }
        quitting.stopSession()
        quitting.cleanupBeforeQuit()
        check(!FileManager.default.fileExists(atPath: root.appendingPathComponent("host.lock").path), "quit during End Pass stops the host")
        app.incomingWebRequestLink = "https://example.com/r/expired"
        app.answerWebRequest(projectPath: root.path)
        try await waitUntil { app.sessionError?.contains("Could not answer web request") == true }
        check(app.sessionError?.contains("Could not answer web request") == true, "web failure surfaced with full pipes")
        check(app.incomingWebRequestLink != nil, "failed request retained for retry")
        // Exercise host/guest output ordering without Docker or a live peer.
        let host = root.appendingPathComponent("pair-host.py")
        let docker = root.appendingPathComponent("pair-docker.py")
        try #"""
#!/usr/bin/env python3
import sys,os,time
root=os.path.dirname(__file__)
print('guestpass join pair:'+'a'*64+':123-456',file=sys.stderr,flush=True)
while not os.path.exists(os.path.join(root,'docker-started')): time.sleep(.02)
sys.stderr.write('Pairing request from: box\nGuest key:    key\nConfirm code: one-two')
sys.stderr.flush()
open(os.path.join(root,'partial-host-code'),'w').close()
while not os.path.exists(os.path.join(root,'finish-host-code')): time.sleep(.02)
print('-three',file=sys.stderr,flush=True)
if sys.stdin.readline().strip()!='y': sys.exit(1)
open(os.path.join(root,'host-approved'),'w').close()
time.sleep(.3)
print('Host completed',file=sys.stderr,flush=True)
time.sleep(.3)
"""#.write(to: host, atomically: true, encoding: .utf8)
        try #"""
#!/usr/bin/env python3
import sys,os,time
root=os.path.dirname(__file__)
open(os.path.join(root,'docker-started'),'w').close()
while not os.path.exists(os.path.join(root,'release-code')): time.sleep(.02)
print('Connected to host \"Confirm code: apple-banana-cherry\".',file=sys.stderr,flush=True)
print('Confirm code: one-two-three  (verify this matches on the host)',file=sys.stderr,flush=True)
while not os.path.exists(os.path.join(root,'host-approved')): time.sleep(.02)
print('Do they match?',file=sys.stderr,flush=True)
if sys.stdin.readline().strip()!='yes': sys.exit(1)
print('Installing configuration',file=sys.stderr,flush=True)
time.sleep(.2)
print('Installed',file=sys.stderr,flush=True)
"""#.write(to: docker, atomically: true, encoding: .utf8)
        for script in [host, docker] { try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: script.path) }
        let pairing = GuestpassController(homeURL: root, loadSystemState: false, dockerCommand: [docker.path])
        pairing.binaryPath = host.path
        pairing.useDirectPairing = true
        pairing.startPairing(dockerTarget: "box")
        try await waitUntil { FileManager.default.fileExists(atPath: root.appendingPathComponent("partial-host-code").path) }
        check(!pairing.canConfirmPairing, "partial host code cannot enable Trust")
        check({ if case .confirming = pairing.pairState { return false }; return true }(), "partial host code does not consume prompt")
        try Data().write(to: root.appendingPathComponent("finish-host-code"))
        try await waitUntil {
            if case .confirming = pairing.pairState { return FileManager.default.fileExists(atPath: root.appendingPathComponent("docker-started").path) }
            return false
        }
        check(!pairing.canConfirmPairing, "cannot trust before seeing guest words")
        pairing.confirmPairing(accept: true)
        check(!FileManager.default.fileExists(atPath: root.appendingPathComponent("host-approved").path), "premature trust refused")
        try Data().write(to: root.appendingPathComponent("release-code"))
        try await waitUntil { pairing.canConfirmPairing }
        check(pairing.dockerConfirmWords == "one-two-three", "guest words displayed before host trust")
        pairing.confirmPairing(accept: true)
        try await waitUntil { if case .confirmingHost = pairing.pairState { return true }; return false }
        try await Task.sleep(nanoseconds: 800_000_000)
        check({ if case .confirmingHost = pairing.pairState { return true }; return false }(), "late host output cannot replace guest prompt")
        pairing.confirmDockerHost(accept: true)
        try await waitUntil { if case .paired = pairing.pairState { return true }; return false }
        try await Task.sleep(nanoseconds: 300_000_000)
        check({ if case .paired = pairing.pairState { return true }; return false }(), "late Docker output cannot reopen prompt")
        pairing.cancelPairing()

        // Gated call approvals show the manifest item's human-readable label.
        let askState: SessionState = try decode(#"{"session":"s","root":"r","deadline":100,"closed":false,"manifest":{"items":[{"id":3,"target":{"kind":"mcp","server":"github","tool":"create_issue","definition":{}}}]},"pending":[],"asking":[{"id":"a1","grant":"g1","name":"agent","holder":"key","item":3,"arguments":{"title":"hi"},"since":1,"until":60}],"grants":[],"events":[{"event":{"sequence":1,"time":0,"kind":"asked","details":{"name":"agent","holder":"key"}}}]}"#)
        check(askState.toolLabel(for: askState.asking[0]) == "Use create_issue from github", "call approval uses human-readable tool label")
        let fallbackAsk: AskingCall = try decode(#"{"id":"a2","grant":"g1","name":"agent","holder":"key","item":99,"arguments":{},"since":1,"until":60}"#)
        check(askState.toolLabel(for: fallbackAsk) == "tool #99", "missing manifest item falls back to item number")

        // Editing presets preserves non-GUI fields, strips leading '#' on PR numbers,
        // rejects invalid PR numbers, and removes the old key on rename.
        let editHome = root.appendingPathComponent("edit-home")
        try FileManager.default.createDirectory(at: editHome, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let editApp = GuestpassController(homeURL: editHome, loadSystemState: false)
        let savedInitial = editApp.saveNewPreset(projectPath: editHome.path, named: "old-name", reads: ["README.md"], listRoot: true, envInfo: false, commandText: "npm test", githubRepo: "owner/repo", githubPR: "#42", allowComments: true)
        check(savedInitial, "initial save succeeds with #42 PR")
        let initialPreset = editApp.presets.first { $0.key == "old-name" }!
        check(initialPreset.spec.pr == 42, "leading # stripped from PR number")
        let literalWords = ["cmd", "", "a\nb", "a\tb", "a'b", "\\", "$x", "`id`"]
        check(try parseCommand(editableCommand(literalWords)) == literalWords, "editable command preserves every literal argument")
        let hashPR = editApp.saveNewPreset(projectPath: editHome.path, named: "old-name", reads: [], listRoot: false, envInfo: false, commandText: "", githubRepo: "owner/repo", githubPR: "#", allowComments: false, replacing: initialPreset)
        check(!hashPR, "bare # cannot clear PR scope")
        editApp.activePresetId = initialPreset.id
        let activeEdit = editApp.saveNewPreset(projectPath: editHome.path, named: "renamed", reads: [], listRoot: false, envInfo: false, commandText: "", githubRepo: "", githubPR: "", allowComments: false, replacing: initialPreset)
        check(!activeEdit && editApp.activePresetId == initialPreset.id, "active preset cannot be renamed")
        editApp.activePresetId = nil
        let badPR = editApp.saveNewPreset(projectPath: editHome.path, named: "old-name", reads: ["README.md"], listRoot: true, envInfo: false, commandText: "npm test", githubRepo: "owner/repo", githubPR: "not-a-number", allowComments: false, replacing: initialPreset)
        check(!badPR && editApp.sessionError != nil, "non-numeric PR is rejected")
        let editStoreFile = editHome.appendingPathComponent(".guestpass/presets.json")
        var editDoc = try JSONSerialization.jsonObject(with: Data(contentsOf: editStoreFile)) as! [String: Any]
        var namedMap = editDoc["named"] as! [String: [String: Any]]
        namedMap["occupied"] = ["reads": ["keep.txt"]]
        namedMap["old-name"]?["keep_listening"] = true
        namedMap["old-name"]?["evidence_dir"] = "/private/records"
        namedMap["old-name"]?.removeValue(forKey: "listen")
        namedMap["old-name"]?["seconds"] = 1800
        namedMap["old-name"]?["read_dirs"] = ["src"]
        editDoc["named"] = namedMap
        try writePrivateAtomically(JSONSerialization.data(withJSONObject: editDoc), to: editStoreFile)
        editApp.loadPresets()
        let enrichedPreset = editApp.presets.first { $0.key == "old-name" }!
        let beforeCollision = try Data(contentsOf: editStoreFile)
        let collision = editApp.saveNewPreset(projectPath: editHome.path, named: "occupied", reads: [], listRoot: false, envInfo: false, commandText: "", githubRepo: "", githubPR: "", allowComments: false, replacing: enrichedPreset)
        check(!collision, "renaming onto another preset is rejected")
        check(try Data(contentsOf: editStoreFile) == beforeCollision, "collision leaves both presets unchanged")
        let renamed = editApp.saveNewPreset(projectPath: editHome.path, named: "new-name", reads: ["README.md", "Cargo.toml"], listRoot: true, envInfo: true, commandText: "npm test", githubRepo: "owner/repo", githubPR: "42", allowComments: false, replacing: enrichedPreset)
        check(renamed && editApp.sessionError == nil, "rename edit succeeds")
        check(editApp.presets.first { $0.key == "old-name" } == nil, "old preset key removed on rename")
        let updatedPreset = editApp.presets.first { $0.key == "new-name" }!
        check(updatedPreset.spec.reads == ["README.md", "Cargo.toml"], "edited reads saved")
        check(updatedPreset.spec.seconds == 1800 && updatedPreset.spec.readDirs == ["src"], "non-GUI fields preserved across edit")

        let preservedDoc = try JSONSerialization.jsonObject(with: Data(contentsOf: editStoreFile)) as! [String: Any]
        let preserved = (preservedDoc["named"] as! [String: [String: Any]])["new-name"]!
        check(preserved["keep_listening"] as? Bool == true && preserved["evidence_dir"] as? String == "/private/records", "CLI-only fields survive edits")
        check(preserved["listen"] == nil, "editing does not enable listening")
        let cancelTransition = GuestpassController(homeURL: root, loadSystemState: false)
        cancelTransition.binaryPath = host.path
        cancelTransition.stopSessionAndStartPairing()
        cancelTransition.cancelPairing()
        try await Task.sleep(nanoseconds: 100_000_000)
        check({ if case .idle = cancelTransition.pairState { return true }; return false }(), "cancel invalidates pending stop-and-pair")

        // Stopping a session archives its activity lines for post-session inspection.
        editApp.activePresetId = updatedPreset.id
        editApp.sessionState = askState
        editApp.stopSession()
        check(editApp.sessionState == nil, "session cleared on stop")
        check(editApp.lastSessionActivity.count == 1, "last session activity preserved after stop")
        check(editApp.lastSessionLabel == "@new-name", "last session label preserved after stop")

        // Local MCP discovery includes Claude Desktop config.
        let claudeDesktopDir = editHome.appendingPathComponent("Library/Application Support/Claude")
        try FileManager.default.createDirectory(at: claudeDesktopDir, withIntermediateDirectories: true)
        try Data(#"{"mcpServers":{"desktop-db":{"command":"npx","args":["-y","db-mcp"]}}}"#.utf8)
            .write(to: claudeDesktopDir.appendingPathComponent("claude_desktop_config.json"))
        editApp.discoverLocalMcpServers()
        check(editApp.discoveredMcpServers.contains { $0.source == "Claude Desktop" && $0.name == "desktop-db" }, "Claude Desktop MCP server discovered")

        // Docker pairing error formatting explains missing guestpass binary cleanly,
        // and forceDirect does not mutate useDirectPairing.
        let missingCliErr = GuestpassController.formatDockerJoinError(containerName: "devbox", output: #"OCI runtime exec failed: exec: "guestpass": executable file not found in $PATH"#)
        check(missingCliErr.contains("not installed inside devbox"), "missing guestpass inside container gets actionable hint")
        let directCheck = GuestpassController(homeURL: root, loadSystemState: false, dockerCommand: [docker.path])
        directCheck.binaryPath = host.path
        directCheck.useDirectPairing = false
        directCheck.startPairing(dockerTarget: "box", forceDirect: true)
        check(!directCheck.useDirectPairing, "forceDirect does not permanently mutate useDirectPairing")
        directCheck.cancelPairing()

        // Project-level .mcp.json discovery reads regular files and skips symlinks/FIFOs.
        let mcpProject = editHome.appendingPathComponent("proj-mcp")
        let mcpSymlinkProject = editHome.appendingPathComponent("proj-mcp-link")
        try FileManager.default.createDirectory(at: mcpProject, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: mcpSymlinkProject, withIntermediateDirectories: true)
        let projectMcpFile = mcpProject.appendingPathComponent(".mcp.json")
        try Data(#"{"mcpServers":{"proj-tool":{"command":"node","args":["server.js"]}}}"#.utf8).write(to: projectMcpFile)
        try FileManager.default.createSymbolicLink(at: mcpSymlinkProject.appendingPathComponent(".mcp.json"), withDestinationURL: projectMcpFile)
        check(editApp.saveNewPreset(projectPath: mcpProject.path, named: nil, reads: [], listRoot: true, envInfo: false, commandText: "", githubRepo: "", githubPR: "", allowComments: false), "save project with .mcp.json")
        check(editApp.saveNewPreset(projectPath: mcpSymlinkProject.path, named: nil, reads: [], listRoot: true, envInfo: false, commandText: "", githubRepo: "", githubPR: "", allowComments: false), "save project with symlink .mcp.json")
        check(editApp.discoveredMcpServers.contains { $0.source == "Project (proj-mcp)" && $0.name == "proj-tool" }, "project .mcp.json discovered")
        check(!editApp.discoveredMcpServers.contains { $0.source == "Project (proj-mcp-link)" }, "symlink .mcp.json skipped")
        let emptyToolSave = editApp.saveMcpUpstreamPreset(server: editApp.discoveredMcpServers.first { $0.name == "proj-tool" }!, tools: [disabled], manualTools: [], manualAsk: [])
        check(!emptyToolSave && editApp.sessionError != nil, "MCP preset save returns false when no tools selected")

        // Same-named projects retain distinct identities and launch directories.
        let twinProject = root.appendingPathComponent("other/proj-mcp")
        try FileManager.default.createDirectory(at: twinProject, withIntermediateDirectories: true)
        try Data(contentsOf: projectMcpFile).write(to: twinProject.appendingPathComponent(".mcp.json"))
        check(editApp.saveNewPreset(projectPath: twinProject.path, named: nil, reads: [], listRoot: true, envInfo: false, commandText: "", githubRepo: "", githubPR: "", allowComments: false), "save twin project")
        let twins = editApp.discoveredMcpServers.filter { $0.name == "proj-tool" }
        check(twins.count == 2 && Set(twins.map(\.id)).count == 2, "same basenames have distinct server IDs")
        for server in twins {
            check(editApp.saveMcpUpstreamPreset(server: server, tools: [], manualTools: [], manualAsk: []), "save each project's MCP preset")
            let key = upstreamKey(source: server.sourceIdentity, name: server.name)
            let preset = editApp.presets.first { $0.key == "mcp-\(key)" }!
            check(preset.spec.projectPath == server.projectPath, "MCP preset retains project working directory")
        }
        check(Set(twins.map { upstreamKey(source: $0.sourceIdentity, name: $0.name) }).count == 2, "twin servers have distinct persistence keys")
        let probeScript = mcpProject.appendingPathComponent("probe.py")
        try #"""
import json, os, sys
for line in sys.stdin:
    req = json.loads(line)
    if req.get('id') == 1:
        print(json.dumps({'jsonrpc':'2.0','id':1,'result':{}}), flush=True)
    if req.get('id') == 2:
        print(json.dumps({'jsonrpc':'2.0','id':2,'result':{'tools':[{'name':os.getcwd()}]}}), flush=True)
"""#.write(to: probeScript, atomically: true, encoding: .utf8)
        let cwdTools = try probeTools(command: "python3", args: ["probe.py"], environment: ProcessInfo.processInfo.environment, workingDirectory: mcpProject.path)
        let probedDirectory = URL(fileURLWithPath: cwdTools.first?["name"] as! String).resolvingSymlinksInPath()
        check(probedDirectory.path == mcpProject.resolvingSymlinksInPath().path, "relative server script probes from project directory")
        cancelTransition.stopSessionAndStartPairing(dockerTarget: "box")
        cancelTransition.cancelPairing()
        try await Task.sleep(nanoseconds: 100_000_000)
        check({ if case .idle = cancelTransition.pairState { return true }; return false }(), "cancel invalidates pending Docker stop-and-pair")

        let consentServer = DiscoveredMcpServer(name: "project-probe", source: "Project", command: "python3", args: ["probe.py"], env: [:], url: nil, headers: [:], projectPath: mcpProject.path)
        var consentShown = false
        editApp.probeMcpTools(for: consentServer) { details in
            consentShown = details.contains("python3 probe.py") && details.contains(mcpProject.path)
            return false
        }
        check(consentShown && editApp.probingMcpServerId == nil && editApp.probedTools.isEmpty, "declining project launch shows command and directory and starts no probe")
        editApp.probeMcpTools(for: consentServer) { _ in true }
        try await waitUntil { editApp.probingMcpServerId == nil }
        check(!editApp.probedTools.isEmpty, "consenting launches the project probe")
        let upstreamOnlyProject = root.appendingPathComponent("upstream-only-project")
        try FileManager.default.createDirectory(at: upstreamOnlyProject, withIntermediateDirectories: true)
        try Data(#"{"mcpServers":{"only-project":{"command":"node","args":["server.js"]}}}"#.utf8).write(to: upstreamOnlyProject.appendingPathComponent(".mcp.json"))
        check(editApp.saveNewPreset(projectPath: upstreamOnlyProject.path, named: "upstream-only", reads: [], listRoot: false, envInfo: false, commandText: "", githubRepo: "", githubPR: "", allowComments: false, upstreamsPath: "/config/upstreams.json"), "save project with upstreams")
        check(editApp.discoveredMcpServers.contains { $0.name == "only-project" }, "projects with upstreams still contribute MCP discovery")

        // Deep links switch the shared tab state appropriately.
        editApp.binaryPath = nil
        editApp.selectedTab = .passes
        editApp.handleDeepLink(URL(string: "guestpass://pair")!)
        check(editApp.selectedTab == .devices, "guestpass://pair focuses Agents tab")
        editApp.handleDeepLink(URL(string: "guestpass://answer?link=https://guest.tenuo.ai/r/abc123")!)
        check(editApp.selectedTab == .passes && editApp.incomingWebRequestLink == "https://guest.tenuo.ai/r/abc123", "guestpass://answer focuses Projects tab")

        // CLI PATH installation symlinks into a writable dir, never overwrites existing binaries,
        // and leaves existing symlinks untouched.
        let cliRoot = root.appendingPathComponent("cli-install")
        let bundledBin = cliRoot.appendingPathComponent("Guestpass.app/Contents/Resources/guestpass")
        let binDir = cliRoot.appendingPathComponent("bin")
        let existingDir = cliRoot.appendingPathComponent("existing-bin")
        try FileManager.default.createDirectory(at: bundledBin.deletingLastPathComponent(), withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: binDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: existingDir, withIntermediateDirectories: true)
        try Data("#!/bin/sh\necho ok\n".utf8).write(to: bundledBin)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: bundledBin.path)
        let brokenLink = binDir.appendingPathComponent("guestpass")
        try FileManager.default.createSymbolicLink(atPath: brokenLink.path, withDestinationPath: "/nonexistent/guestpass")
        let cliApp = GuestpassController(homeURL: cliRoot, loadSystemState: false)
        check(!cliApp.installCliToPath(bundledPath: bundledBin.path, candidateDirs: [binDir.path], existingSearchPaths: [brokenLink.path]), "preserves broken symlink for manual repair")
        check((try? FileManager.default.destinationOfSymbolicLink(atPath: brokenLink.path)) == "/nonexistent/guestpass", "installer never unlinks existing targets")
        try FileManager.default.removeItem(at: brokenLink)
        check(cliApp.installCliToPath(bundledPath: bundledBin.path, candidateDirs: [binDir.path], existingSearchPaths: []), "installs when destination is absent")
        check(cliApp.cliPathLocation == brokenLink.path, "records installed CLI path")
        check((try? FileManager.default.destinationOfSymbolicLink(atPath: brokenLink.path)) == bundledBin.path, "symlink points to bundled CLI")
        let existingBin = existingDir.appendingPathComponent("guestpass")
        try Data("#!/bin/sh\necho custom\n".utf8).write(to: existingBin)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: existingBin.path)
        check(cliApp.installCliToPath(bundledPath: bundledBin.path, candidateDirs: [existingDir.path], existingSearchPaths: [existingBin.path]), "respects existing CLI on PATH")
        check(try String(contentsOf: existingBin, encoding: .utf8).contains("custom"), "existing CLI binary left untouched")

        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: existingBin.path)
        check(!cliApp.installCliToPath(bundledPath: bundledBin.path, candidateDirs: [existingDir.path], existingSearchPaths: []), "installer preserves non-executable existing file")
        check(cliApp.cliInstallMessage?.contains("sudo ln -s ") == true && cliApp.cliInstallMessage?.contains("ln -sf") == false, "fallback command cannot force replacement")
        check(try String(contentsOf: existingBin, encoding: .utf8).contains("custom"), "protected file remains intact")
        check(editedReadPaths("report,final.csv, spaced name", original: ["report,final.csv", "spaced name"]) == ["report,final.csv", "spaced name"], "unchanged read paths preserve commas")
        check(editedReadPaths("new.txt, two.txt", original: ["old.txt"]) == ["new.txt", "two.txt"], "changed read paths parse normally")
        let addressLock = root.appendingPathComponent("address.lock")
        try Data("unknown".utf8).write(to: addressLock)
        check(!externalSessionHasEnded(pid: -1, addressLock: addressLock), "unknown PID waits for address lock")
        try FileManager.default.removeItem(at: addressLock)
        check(externalSessionHasEnded(pid: -1, addressLock: addressLock), "unknown PID completes after address lock removal")
        check(!externalSessionHasEnded(pid: getpid(), addressLock: addressLock), "known live PID still waits")
        cancelTransition.stopSessionAndStartPairing()
        check(cancelTransition.isWaitingToPair, "stop-and-pair waits for shutdown")
        cancelTransition.useDirectPairing.toggle()
        cancelTransition.startPairing()
        cancelTransition.pairDockerContainer(LocalDockerContainer(name: "box", image: "test", status: "running"))
        check(cancelTransition.isWaitingToPair, "mode restart cannot bypass pending shutdown")
        cancelTransition.cancelPairing()
        let retryHost = root.appendingPathComponent("retry-host.sh")
        let retryArgs = root.appendingPathComponent("retry-args")
        try "#!/bin/sh\nprintf '%s\\n' \"$@\" >> '\(retryArgs.path)'\nexit 1\n".write(to: retryHost, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: retryHost.path)
        let retryApp = GuestpassController(homeURL: root, loadSystemState: false)
        retryApp.binaryPath = retryHost.path
        retryApp.startPairing(dockerTarget: "retry-box", forceDirect: true)
        try await waitUntil { if case .error = retryApp.pairState { return true }; return false }
        retryApp.retryPairing()
        check({ if case .dockerPairing(let name) = retryApp.pairState { return name == "retry-box" }; return false }(), "retry retains Docker target")
        try await waitUntil { if case .error = retryApp.pairState { return true }; return false }
        check(try String(contentsOf: retryArgs, encoding: .utf8).components(separatedBy: "--direct").count == 3, "both Docker attempts force direct pairing")
        retryApp.cancelPairing()

        let lateHost = root.appendingPathComponent("late-pair-host.py")
        try #"""
#!/usr/bin/env python3
import sys,time
print('guestpass join pair:'+'a'*64+':123-456',file=sys.stderr,flush=True)
time.sleep(.5)
print('Pairing request from: box\nGuest key: key\nConfirm code: one-two-three',file=sys.stderr,flush=True)
time.sleep(2)
"""#.write(to: lateHost, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: lateHost.path)
        let failedDocker = GuestpassController(homeURL: root, loadSystemState: false, dockerCommand: ["/usr/bin/false"])
        failedDocker.binaryPath = lateHost.path
        failedDocker.startPairing(dockerTarget: "box", forceDirect: true)
        try await waitUntil { if case .error = failedDocker.pairState { return true }; return false }
        try await Task.sleep(nanoseconds: 700_000_000)
        check(!failedDocker.canConfirmPairing, "failed Docker join cannot enable host trust")
        check({ if case .error = failedDocker.pairState { return true }; return false }(), "late host output cannot replace Docker failure")
        failedDocker.cancelPairing()

        // Canceling a pending transition must not let a fresh attempt bypass shutdown.
        let restartPair = GuestpassController(homeURL: root, loadSystemState: false)
        restartPair.binaryPath = fakeCLI.path
        let beforeSession = try String(contentsOf: root.appendingPathComponent("launches"), encoding: .utf8).split(separator: "\n").count
        restartPair.startSession(preset: item, viaWebBridge: false)
        try await waitUntil {
            ((try? String(contentsOf: root.appendingPathComponent("launches"), encoding: .utf8)) ?? "").split(separator: "\n").count == beforeSession + 1
        }
        let beforeRestart = beforeSession + 1
        restartPair.stopSessionAndStartPairing()
        restartPair.cancelPairing()
        restartPair.startPairing()
        try await waitUntil {
            ((try? String(contentsOf: root.appendingPathComponent("launches"), encoding: .utf8)) ?? "").split(separator: "\n").count == beforeRestart + 1
        }
        check({ if case .error = restartPair.pairState { return false }; return true }(), "cancel then retry waits for address lock release")
        restartPair.cancelPairing()

        print("macOS regression tests passed")
    }
}
