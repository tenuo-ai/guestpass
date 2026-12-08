import Foundation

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
        if let rd = readDirs, !rd.isEmpty {
            out.append("dir \(rd[0])")
        }
        if let l = lists, !l.isEmpty {
            out.append("list \(l[0])")
        }
        if let cmd = command, !cmd.isEmpty {
            out.append(cmd.joined(separator: " "))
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
    var id: String { "\(source):\(name)" }
    let name: String
    let source: String
    let command: String?
    let args: [String]
    let env: [String: String]
    let url: String?
    let headers: [String: String]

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
}

struct PendingGuest: Decodable, Identifiable, Equatable {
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

    var isWarning: Bool {
        kind == "denied" || kind == "revoked"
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

