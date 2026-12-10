import Foundation

enum AppTab: String, CaseIterable, Identifiable {
    case passes = "Projects"
    case devices = "Agents"
    case activity = "Activity"
    var id: String { rawValue }
}

/// Preserve argument boundaries in approvals and activity, as the dashboard does.
func displayCommand(_ argv: [String]) -> String {
    let safe = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_@%+=:,./-")
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.withoutEscapingSlashes]
    return argv.map { arg in
        if !arg.isEmpty && arg.unicodeScalars.allSatisfy({ safe.contains($0) }) { return arg }
        guard let data = try? encoder.encode(arg), let quoted = String(data: data, encoding: .utf8) else {
            return String(reflecting: arg)
        }
        return quoted
    }.joined(separator: " ")
}

// MARK: - Presets (~/.guestpass/presets.json)

struct PresetStore: Codable {
    var version: Int = 1
    var projects: [String: PresetSpec] = [:]
    var named: [String: PresetSpec] = [:]
}

struct PresetSpec: Codable, Equatable {
    var reads: [String]?
    var readDirs: [String]?
    var lists: [String]?
    var envInfo: Bool?
    var runs: [String]?
    var command: [String]?
    var noAuto: Bool?
    var upstreams: String?
    var controlFile: String?
    var github: String?
    var pr: UInt64?
    var allowComments: Bool?
    var listen: Bool?
    var telegram: Bool?
    var seconds: UInt64?
    var projectPath: String?
    var gateway: String?
    var githubTokenFile: String?
    var githubApiUrl: String?

    enum CodingKeys: String, CodingKey {
        case reads
        case readDirs = "read_dirs"
        case lists
        case envInfo = "env_info"
        case runs
        case command
        case noAuto = "no_auto"
        case upstreams
        case controlFile = "control_file"
        case github
        case pr
        case allowComments = "allow_comments"
        case listen
        case telegram
        case seconds
        case projectPath = "project_path"
        case gateway
        case githubTokenFile = "github_token_file"
        case githubApiUrl = "github_api_url"
    }

    var pills: [String] {
        var out: [String] = []
        if let r = reads, !r.isEmpty {
            out.append(r.count == 1 ? "read \(r[0])" : "\(r.count) files")
        }
        // The command before folders and listings: the row shows the first two.
        if let cmd = command, !cmd.isEmpty {
            out.append("run " + displayCommand(cmd))
        }
        if let rd = readDirs, !rd.isEmpty {
            out.append("dir \(rd[0])")
        }
        if let l = lists, !l.isEmpty {
            out.append("list \(l[0])")
        }
        if let gh = github {
            if let prNum = pr {
                out.append("gh \(gh) #\(prNum)")
            } else {
                out.append("gh \(gh)")
            }
        }
        if let up = upstreams {
            let name = URL(fileURLWithPath: up).deletingPathExtension().lastPathComponent
            out.append("MCP: \(name)")
        }
        if telegram == true {
            out.append("Telegram")
        }
        return out
    }
}

struct PresetItem: Identifiable, Equatable {
    let id: String
    let displayName: String
    let subtitle: String
    let isNamed: Bool
    let key: String
    let spec: PresetSpec
}

// MARK: - Trusted Guests (~/.guestpass/known-guests)

struct TrustedGuest: Identifiable, Equatable {
    var id: String { pubkey }
    let label: String
    let pubkey: String

    var shortKey: String {
        if pubkey.count <= 14 { return pubkey }
        return "\(pubkey.prefix(8))...\(pubkey.suffix(4))"
    }
}

// MARK: - Local Docker Containers

struct LocalDockerContainer: Identifiable, Equatable {
    var id: String { name }
    let name: String
    let image: String
    let status: String
}

// MARK: - Discovered Local MCP Servers & Tool Selection

struct DiscoveredMcpServer: Identifiable, Equatable {
    var id: String { "\(sourceIdentity):\(name)" }
    let name: String
    let source: String
    let command: String?
    let args: [String]
    let env: [String: String]
    let url: String?
    let headers: [String: String]

    var projectPath: String? = nil
    var sourceIdentity: String { projectPath.map { "Project:\($0)" } ?? source }

    var isStdio: Bool { command != nil }
}

struct McpToolChoice: Identifiable, Equatable {
    var id: String { name }
    let name: String
    let description: String
    var enabled: Bool
    var requireApproval: Bool
}

// MARK: - Local Control API (GET /state)

struct ControlDescriptor: Codable {
    let url: String
    let token: String
}

/// Session descriptor written to `~/.guestpass/sessions/<pid>.json` by CLI
/// `guestpass expose` runs so the macOS app can attach automatically.
struct RegisteredSession: Decodable {
    let version: Int?
    let url: String
    let token: String
    let pid: Int32?
    let root: String?
    let cwd: String?
    let evidencePath: String?
    let startedAt: UInt64?

    enum CodingKeys: String, CodingKey {
        case version, url, token, pid, root, cwd
        case evidencePath = "evidence_path"
        case startedAt = "started_at"
    }
}

struct SessionState: Decodable {
    let session: String
    let root: String
    let deadline: UInt64
    let closed: Bool
    let manifest: SessionManifest?
    let never: NeverShareState?
    let request: IncomingRequest?
    let pending: [PendingGuest]
    let asking: [AskingCall]
    let grants: [GrantEnvelope]
    let events: [SignedEvent]
    let evidencePath: String?

    enum CodingKeys: String, CodingKey {
        case session, root, deadline, closed, manifest, never, request, pending, asking, grants, events
        case evidencePath = "evidence_path"
    }
}

struct ActivityEntry: Identifiable, Equatable {
    let id: UInt64
    let time: String
    let text: String
    let warning: Bool
}

extension SessionState {
    func toolLabel(for call: AskingCall) -> String {
        itemsById[call.item]?.label ?? "tool #\(call.item)"
    }

    /// Who each id is, as the dashboard works it out.
    var names: [String: String] {
        var known: [String: String] = [:]
        for signed in events {
            let d = signed.event.details
            if let id = d["id"]?.stringValue, let name = d["name"]?.stringValue { known[id] = name }
            if let id = d["grant"]?["id"]?.stringValue, let name = d["grant"]?["name"]?.stringValue { known[id] = name }
        }
        for p in pending { known[p.id] = p.displayName }
        for g in grants { known[g.grant.id] = g.grant.displayName }
        return known
    }

    var itemsById: [UInt32: ManifestItem] {
        Dictionary((manifest?.items ?? []).map { ($0.id, $0) }, uniquingKeysWith: { a, _ in a })
    }

    /// The protection line above a running pass: what holds each kind of
    /// item this session shares, and nothing it does not share.
    var protectionSummary: String {
        let items = manifest?.items ?? []
        let runs = items.filter { $0.target["kind"]?.stringValue == "run" }
        let reaches = runs.contains { item in
            if case .array(let destinations)? = item.target["host_grants"]?["destinations"] { return !destinations.isEmpty }
            return false
        }
        var lines: [String] = []
        if !runs.isEmpty {
            lines.append(reaches
                ? "Commands run in a sandbox, offline except for the local addresses listed with them."
                : "Commands run offline in a sandbox.")
        }
        if items.contains(where: { $0.target["kind"]?.stringValue == "mcp" }) {
            lines.append("MCP tools run outside the sandbox, with your own access.")
        }
        return lines.isEmpty ? "Agents get only what you approve." : lines.joined(separator: " ")
    }

    /// `ask_noting_new` records asked, invited, and claim_requested consecutively.
    /// Only hide the automatic pair when the sequence, invitation ID, name and
    /// holder agree. A truncated event window leaves entries visible.
    var automaticInvitationIds: Set<String> {
        let ordered = events.map(\.event).sorted { $0.sequence < $1.sequence }
        var ids = Set<String>()
        for (asked, pair) in zip(ordered, zip(ordered.dropFirst(), ordered.dropFirst(2))) {
            let (invited, claimed) = pair
            guard asked.kind == "asked", invited.kind == "invited", claimed.kind == "claim_requested",
                  invited.sequence > asked.sequence, invited.sequence - asked.sequence == 1,
                  claimed.sequence > invited.sequence, claimed.sequence - invited.sequence == 1,
                  let id = invited.details["id"]?.stringValue, claimed.details["id"]?.stringValue == id,
                  let name = asked.details["name"]?.stringValue,
                  invited.details["name"]?.stringValue == name, claimed.details["name"]?.stringValue == name,
                  let holder = asked.details["holder"]?.stringValue,
                  claimed.details["holder"]?.stringValue == holder else { continue }
            ids.insert(id)
        }
        return ids
    }

    /// Activity lines, newest first.
    var activityLines: [ActivityEntry] {
        let names = self.names, items = itemsById
        let automaticInvitations = automaticInvitationIds
        return events.compactMap { signed in
            guard let text = signed.event.line(names: names, items: items, automaticInvitations: automaticInvitations) else { return nil }
            return ActivityEntry(id: signed.id, time: signed.event.formattedTime, text: text, warning: signed.event.isWarning)
        }
    }
}

struct NeverShareState: Decodable {
    let items: [UInt32]?
}

/// Request metadata surfaced in `/state` when a session is started with
/// `guestpass expose --for LINK`, approved via `op: "fulfil"`.
struct IncomingRequest: Decodable, Equatable {
    let name: String
    let want: String?
    let holder: String
    let trustedLabel: String?
    let selfHeld: Bool?
    let namedItems: [UInt32]?
    let gateway: String?
    let grant: String?
    let undelivered: Bool?

    enum CodingKeys: String, CodingKey {
        case name, want, holder, gateway, grant, undelivered
        case trustedLabel = "trusted_label"
        case selfHeld = "self_held"
        case namedItems = "named_items"
    }

    var isWaiting: Bool {
        grant == nil
    }

    var hasExplicitItems: Bool {
        !(namedItems ?? []).isEmpty
    }

    var displayName: String {
        trustedLabel ?? (name.isEmpty ? "Unknown requester" : name)
    }

    var shortKey: String {
        if holder.count <= 14 { return holder }
        return "\(holder.prefix(8))...\(holder.suffix(4))"
    }
}

struct SessionManifest: Decodable {
    let items: [ManifestItem]
}

struct ManifestItem: Decodable, Identifiable {
    let id: UInt32
    let target: AnyCodableValue

    /// What the item lets an agent do, as the dashboard says it.
    var label: String {
        let path = target["path"]?.stringValue ?? ""
        switch target["kind"]?.stringValue {
        case "read": return "Read \(path)"
        case "list": return path == "." ? "List the project's files" : "List \(path)"
        case "stat": return "Check \(path)"
        case "env_info": return "See tool versions"
        case "run":
            var text = command.map { "Run " + $0 } ?? "Run a command"
            // What the run may reach or use on this machine besides the
            // project, named so an approval shows it.
            func names(_ key: String) -> [String] {
                if case .array(let values)? = target["host_grants"]?[key] { return values.compactMap(\.stringValue) }
                return []
            }
            if let params = target["params"], case .object(let entries) = params, !entries.isEmpty {
                text += ", parameters: " + params.prettyJSON
            }
            let reach = names("destinations"), secrets = names("secret_env")
            if !reach.isEmpty { text += ", reaching " + reach.joined(separator: ", ") }
            if !secrets.isEmpty { text += ", with secret " + secrets.joined(separator: ", ") }
            return text
        case "mcp":
            return "Use \(target["tool"]?.stringValue ?? "a tool") from \(target["server"]?.stringValue ?? "an MCP server")"
        default: return "Item \(id)"
        }
    }

    /// A run item's command line, from its argv.
    var command: String? {
        guard target["kind"]?.stringValue == "run", case .array(let argv)? = target["argv"] else { return nil }
        return displayCommand(argv.compactMap(\.stringValue))
    }

    /// The same, as a past action: "read package.json", "ran npm test".
    var done: String {
        if let command { return "ran " + command }
        let text = label
        if text.hasPrefix("Read ") { return "read " + text.dropFirst(5) }
        if text.hasPrefix("List ") { return "listed " + text.dropFirst(5) }
        if text.hasPrefix("Check ") { return "checked " + text.dropFirst(6) }
        if text.hasPrefix("See ") { return "saw " + text.dropFirst(4) }
        if text.hasPrefix("Use ") { return "used " + text.dropFirst(4) }
        return "used " + text
    }
}

struct PendingGuest: Decodable, Identifiable, Equatable {
    let id: String
    let name: String
    let holder: String
    let trustedLabel: String?
    let expires: UInt64
    /// What approving gives them.
    let items: [UInt32]?
    /// The line an agent wrote when it asked this Mac itself.
    let askedFor: String?

    enum CodingKeys: String, CodingKey {
        case id, name, holder, expires, items
        case trustedLabel = "trusted_label"
        case askedFor = "asked_for"
    }

    var displayName: String {
        trustedLabel ?? (name.isEmpty ? "Unknown agent" : name)
    }

    var shortKey: String {
        if holder.count <= 14 { return holder }
        return "\(holder.prefix(8))...\(holder.suffix(4))"
    }
}

struct AskingCall: Decodable, Identifiable, Equatable {
    let id: String
    let grant: String
    let name: String
    let holder: String
    let item: UInt32
    let arguments: AnyCodableValue
    let since: UInt64
    let until: UInt64

    var prettyArguments: String {
        arguments.prettyJSON
    }
}

struct GrantEnvelope: Decodable, Identifiable {
    var id: String { grant.id }
    let grant: ActiveGrant
    let active: Bool
}

struct ActiveGrant: Decodable {
    let id: String
    let name: String
    let holder: String
    let trustedLabel: String?
    let expires: UInt64

    enum CodingKeys: String, CodingKey {
        case id, name, holder, expires
        case trustedLabel = "trusted_label"
    }

    var displayName: String {
        trustedLabel ?? name
    }
}

struct SignedEvent: Decodable, Identifiable {
    var id: UInt64 { event.sequence }
    let event: AuditEvent
}

struct AuditEvent: Decodable {
    let sequence: UInt64
    let time: u64Alias
    let kind: String
    let details: AnyCodableValue

    typealias u64Alias = UInt64

    var summary: String {
        switch kind {
        case "started": return "Session started"
        case "admitted":
            let name = details["name"]?.stringValue ?? "agent"
            return "Approved \(name)"
        case "allowed":
            let path = details["path"]?.stringValue ?? details["tool"]?.stringValue
            if let path { return "Allowed \(path)" }
            let item = details["item"]?.intValue.map { "item #\($0)" } ?? "tool"
            return "Allowed \(item)"
        case "denied":
            let reason = details["reason"]?.stringValue ?? "blocked"
            return "Blocked: \(reason)"
        case "approval_answered":
            let approved = details["approved"]?.boolValue ?? false
            return approved ? "Approved waiting call" : "Denied waiting call"
        case "revoked": return "Access revoked"
        case "closed": return "Session sealed"
        default: return kind.replacingOccurrences(of: "_", with: " ")
        }
    }

    /// The line the Activity tab shows, in the dashboard's words; nil for
    /// steps that only matter inside the protocol.
    func line(names: [String: String], items: [UInt32: ManifestItem], automaticInvitations: Set<String>) -> String? {
        func name(_ key: String) -> String {
            if let id = details[key]?.stringValue, let n = names[id] { return n }
            return details["name"]?.stringValue ?? "The agent"
        }
        func what(_ tried: Bool) -> String {
            guard let raw = details["item"]?.intValue, let item = items[UInt32(raw)] else {
                return tried ? "use an item" : "used an item"
            }
            if tried {
                let l = item.label
                return l.prefix(1).lowercased() + l.dropFirst()
            }
            return item.done
        }
        let who = details["name"]?.stringValue ?? "The agent"
        switch kind {
        case "opened", "started": return "You started sharing."
        case "asked": return "\(who) asked for access."
        case "invited", "claim_requested":
            // An agent that asked this Mac gets these steps by itself.
            if let id = details["id"]?.stringValue, automaticInvitations.contains(id) { return nil }
            return kind == "invited" ? "You made a guestpass for \(who)." : "\(who) opened their guestpass."
        case "admitted":
            let id = details["id"]?.stringValue
            return "You approved \(id.flatMap { names[$0] } ?? who)."
        case "admission_denied":
            if let id = details["id"]?.stringValue, let n = names[id] { return "You refused \(n)." }
            return "You refused a request."
        case "allowed": return "\(name("grant")) \(what(false))."
        case "denied": return "\(name("grant")) tried to \(what(true)), and was refused."
        case "revoked":
            let n = details["id"]?.stringValue.flatMap { names[$0] } ?? "the agent"
            return details["by"]?.stringValue == "guest" ? "\(n) ended their access." : "You ended access for \(n)."
        case "approval_answered":
            return (details["approved"]?.boolValue ?? false) ? "You approved a call." : "You refused a call."
        case "reissued": return "You changed access."
        case "closed": return "You ended the session."
        case "completed":
            // An MCP tool that answered with an error.
            if details["tool_error"]?.boolValue == true {
                return "\(name("grant"))'s call to \(what(true)) returned an error."
            }
            return nil
        case "failed_or_cancelled": return "\(name("grant"))'s call to \(what(true)) failed or was cancelled."
        case "gateway_custody": return nil
        default: return nil
        }
    }

    var isWarning: Bool {
        kind == "denied" || kind == "failed_or_cancelled" || (kind == "completed" && details["tool_error"]?.boolValue == true)
    }

    var formattedTime: String {
        let date = Date(timeIntervalSince1970: TimeInterval(time))
        let f = DateFormatter()
        f.dateFormat = "HH:mm:ss"
        return f.string(from: date)
    }
}

// MARK: - Lightweight JSON Value Wrapper

enum AnyCodableValue: Decodable, Equatable {
    case string(String)
    case int(Int)
    case double(Double)
    case bool(Bool)
    case array([AnyCodableValue])
    case object([String: AnyCodableValue])
    case null

    init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        if container.decodeNil() {
            self = .null
        } else if let b = try? container.decode(Bool.self) {
            self = .bool(b)
        } else if let i = try? container.decode(Int.self) {
            self = .int(i)
        } else if let d = try? container.decode(Double.self) {
            self = .double(d)
        } else if let s = try? container.decode(String.self) {
            self = .string(s)
        } else if let a = try? container.decode([AnyCodableValue].self) {
            self = .array(a)
        } else if let o = try? container.decode([String: AnyCodableValue].self) {
            self = .object(o)
        } else {
            self = .null
        }
    }

    subscript(key: String) -> AnyCodableValue? {
        if case .object(let dict) = self { return dict[key] }
        return nil
    }

    var stringValue: String? {
        if case .string(let s) = self { return s }
        return nil
    }

    var intValue: Int? {
        if case .int(let i) = self { return i }
        return nil
    }

    var boolValue: Bool? {
        if case .bool(let b) = self { return b }
        return nil
    }

    var toRawObject: Any {
        switch self {
        case .string(let s): return s
        case .int(let i): return i
        case .double(let d): return d
        case .bool(let b): return b
        case .array(let a): return a.map { $0.toRawObject }
        case .object(let o): return o.mapValues { $0.toRawObject }
        case .null: return NSNull()
        }
    }

    var prettyJSON: String {
        guard JSONSerialization.isValidJSONObject(toRawObject),
              let data = try? JSONSerialization.data(withJSONObject: toRawObject, options: [.prettyPrinted, .sortedKeys]),
              let str = String(data: data, encoding: .utf8)
        else {
            return String(describing: toRawObject)
        }
        return str
    }
}

