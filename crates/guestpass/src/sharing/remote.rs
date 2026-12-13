//! Shared adapter for native tools; the guest never needs to know manifest IDs.
use super::{
    Ticket,
    network::{self, Request},
};
use anyhow::{Result, ensure};
use guestpass_authz::call_args_with;
use guestpass_manifest::{Item, Target};
use guestpass_session::{
    messages::{B64, decode_warrant},
    room::Grant,
};
use serde_json::{Value, json};
use tenuo::SigningKey;

#[derive(Debug)]
pub(super) struct AccessEnded(pub &'static str);
impl AccessEnded {
    pub fn message(&self) -> &'static str {
        match self.0 {
            "access_revoked" => {
                "The owner revoked access to this shared environment. No further tools can run. Ask the owner for a new invitation if you need to continue."
            }
            "access_expired" => {
                "Your access window has expired. Ask the owner for a new invitation to continue."
            }
            _ => {
                "The sharing session has ended. Ask the owner to start a new session if you need to continue."
            }
        }
    }
}
impl std::fmt::Display for AccessEnded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message())
    }
}
impl std::error::Error for AccessEnded {}

pub(super) fn check_access(current: &Value) -> Result<()> {
    let code = match current["access"].as_str() {
        Some("revoked") => Some("access_revoked"),
        Some("expired") => Some("access_expired"),
        Some("ended") => Some("session_ended"),
        _ => None,
    };
    if let Some(code) = code {
        return Err(AccessEnded(code).into());
    }
    Ok(())
}

pub(super) async fn status(
    endpoint: &iroh::Endpoint,
    ticket: &Ticket,
    key: &SigningKey,
) -> Result<Value> {
    let current = network::rpc(
        endpoint,
        ticket,
        key,
        Request::Status {
            grant: ticket.id.clone(),
        },
    )
    .await?;
    check_access(&current)?;
    Ok(current)
}
/// A guest's status as the host last gave it, kept a short while so that
/// a run of calls asks for it once and not before each. Only a status
/// with a grant is kept: one still waiting for the owner is asked for
/// every time. The host checks every call itself, whatever is kept here,
/// so a status gone stale costs one refused call, after which it is
/// asked for again.
#[derive(Default)]
pub(super) struct Recent(
    std::sync::Mutex<Option<(std::time::Instant, Value)>>,
    /// When the session ends, in Unix seconds, as the host last said.
    /// Nothing extends it, unlike a grant. Kept after the status is
    /// dropped: once it has passed, nothing is asked of a host that may be
    /// gone.
    std::sync::atomic::AtomicU64,
);
/// How long a status is kept.
const RECENT: std::time::Duration = std::time::Duration::from_secs(30);
impl Recent {
    fn kept(&self, now: std::time::Instant) -> Option<Value> {
        let held = self.0.lock().ok()?;
        let (since, status) = held.as_ref()?;
        (now.saturating_duration_since(*since) < RECENT).then(|| status.clone())
    }
    /// The status, if it was had a short while ago.
    pub(super) fn get(&self) -> Option<Value> {
        self.kept(std::time::Instant::now())
    }
    /// Keeps a status the host just gave, or nothing if it holds no grant.
    pub(super) fn put(&self, status: &Value) {
        if let Some(deadline) = status["deadline"].as_u64() {
            self.1.store(deadline, std::sync::atomic::Ordering::Relaxed);
        }
        if let Ok(mut held) = self.0.lock() {
            *held =
                (!status["grant"].is_null()).then(|| (std::time::Instant::now(), status.clone()));
        }
    }
    /// Whether the session has ended. The host says the same, when it can
    /// still be reached; this answers at once.
    pub(super) fn ended(&self) -> bool {
        let expires = self.1.load(std::sync::atomic::Ordering::Relaxed);
        expires != 0 && now_secs() >= expires
    }
    /// Drops what is kept: the next call asks the host.
    pub(super) fn forget(&self) {
        if let Ok(mut held) = self.0.lock() {
            *held = None;
        }
    }
}
/// As [`status`], always asking the host, and keeping its answer.
pub(super) async fn status_fresh(
    endpoint: &iroh::Endpoint,
    ticket: &Ticket,
    key: &SigningKey,
    recent: &Recent,
) -> Result<Value> {
    match status(endpoint, ticket, key).await {
        Ok(current) => {
            recent.put(&current);
            Ok(current)
        }
        Err(error) => {
            recent.forget();
            Err(error)
        }
    }
}
fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
pub(super) fn items(status: &Value) -> Result<Vec<Item>> {
    ensure!(
        status.get("pending").is_none(),
        "The owner has not approved access yet. Keep the invitation page open."
    );
    let mut items: Vec<Item> = serde_json::from_value(status["items"].clone())?;
    // A sign-in is for `ssh` and `git`, through `guestpass ssh-agent`: the
    // agent is not offered it as a tool.
    items.retain(|item| !matches!(item.target, Target::SignIn { .. }));
    Ok(items)
}
/// The sign-in items in a status, for `guestpass ssh-agent`.
pub(super) fn sign_in_items(status: &Value) -> Result<Vec<Item>> {
    ensure!(
        status.get("pending").is_none(),
        "The owner has not approved access yet."
    );
    let mut items: Vec<Item> = serde_json::from_value(status["items"].clone())?;
    items.retain(|item| matches!(item.target, Target::SignIn { .. }));
    Ok(items)
}
pub(super) fn name(item: &Item) -> String {
    let suffix = match &item.target {
        Target::Mcp { tool, .. } => tool.clone(),
        // `web1_logs`: the server, then what the command does.
        Target::Remote { name, host, .. } => format!("{}_{name}", host.alias)
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' {
                    c
                } else {
                    '_'
                }
            })
            .collect(),
        _ => item.target.tool().name().into(),
    };
    format!(
        "gp{}_{}",
        item.id,
        suffix.chars().take(96).collect::<String>()
    )
}
/// Whether the host reads a file a part at a time. One that does not
/// refuses a read with an offset, so the offset is offered only then.
pub(super) fn reads_parts(status: &Value) -> bool {
    status["read_parts"] == true
}
fn tool_description(target: &Target) -> String {
    let raw = crate::policy::describe(target);
    for (padded, single) in [
        ("read   ", "read "),
        ("run    ", "run "),
        ("list   ", "list "),
        ("stat   ", "stat "),
    ] {
        if let Some(rest) = raw.strip_prefix(padded) {
            return format!("{single}{rest}");
        }
    }
    raw
}

/// Validate tool call arguments on the guest side before sending a signed call
/// to the host so parameter mistakes return actionable errors instead of
/// looking like revocation or expiry.
pub(super) fn validate_arguments(
    item: &Item,
    parts: bool,
    arguments: &Value,
) -> std::result::Result<(), String> {
    let Some(supplied) = arguments.as_object() else {
        return Err("Invalid arguments: expected a JSON object.".into());
    };
    match &item.target {
        Target::Read { .. } if parts => {
            for (k, v) in supplied {
                if k != "offset" {
                    return Err(format!(
                        "Invalid arguments: unexpected field '{k}' (only optional integer 'offset' is accepted)."
                    ));
                }
                if v.as_i64().is_none() {
                    return Err(
                        "Invalid arguments: 'offset' must be a signed 64-bit integer.".into(),
                    );
                }
            }
            Ok(())
        }
        Target::Mcp {
            definition, fixed, ..
        } => {
            for (k, expected) in fixed {
                if let Some(given) = supplied.get(k)
                    && given != expected
                {
                    return Err(format!(
                        "Invalid arguments: '{k}' is fixed by the owner to {expected} (you may omit it)."
                    ));
                }
            }
            let mut effective = supplied.clone();
            for (k, expected) in fixed {
                effective
                    .entry(k.clone())
                    .or_insert_with(|| expected.clone());
            }
            let effective_val = Value::Object(effective);
            if let Ok(validator) = jsonschema::validator_for(&definition["inputSchema"]) {
                let errors = validator
                    .iter_errors(&effective_val)
                    .take(2)
                    .map(|e| e.to_string().replace(['\n', '\r'], " "))
                    .collect::<Vec<_>>();
                if !errors.is_empty() {
                    let mut summary = errors.join("; ");
                    if summary.chars().count() > 300 {
                        summary = summary.chars().take(297).collect();
                        summary.push_str("...");
                    }
                    return Err(format!("Invalid arguments: {summary}"));
                }
            }
            Ok(())
        }
        Target::Run { argv, params, .. } if !params.is_empty() => {
            guestpass_manifest::resolve_run_argv(argv, params, arguments)
                .map_err(|e| format!("Invalid arguments: {e}"))?;
            for (name, spec) in params {
                if let guestpass_manifest::ParamSpec::Path { .. } = spec
                    && let Some(path) = supplied.get(name).and_then(Value::as_str)
                    && guestpass_tools::is_secret_path(std::path::Path::new(path))
                {
                    return Err(format!(
                        "Invalid arguments: '{name}' refers to a secret file path that cannot be accessed."
                    ));
                }
            }
            Ok(())
        }
        Target::Remote { argv, params, .. } if !params.is_empty() => {
            guestpass_manifest::resolve_run_argv(argv, params, arguments)
                .map_err(|e| format!("Invalid arguments: {e}"))?;
            Ok(())
        }
        _ => {
            if !supplied.is_empty() {
                return Err("Invalid arguments: this tool takes no arguments.".into());
            }
            Ok(())
        }
    }
}

/// Whether these arguments ask an item for something its pass does not
/// hold: another value for one the owner fixed, or anything of the guest's
/// choosing for an item that takes none. A mistake in a tool's own
/// arguments, such as a missing field, is not that.
pub(super) fn outside_pass(item: &Item, parts: bool, arguments: &Value) -> bool {
    let Some(supplied) = arguments.as_object() else {
        return false;
    };
    match &item.target {
        Target::Read { .. } if parts => supplied.keys().any(|k| k != "offset"),
        Target::Mcp { fixed, .. } => fixed
            .iter()
            .any(|(k, value)| supplied.get(k).is_some_and(|given| given != value)),
        Target::Run { argv, params, .. } if !params.is_empty() => {
            match guestpass_manifest::resolve_run_argv(argv, params, arguments) {
                Ok(_) => params.iter().any(|(name, spec)| {
                    matches!(spec, guestpass_manifest::ParamSpec::Path { .. })
                        && supplied.get(name).and_then(Value::as_str).is_some_and(|p| {
                            guestpass_tools::is_secret_path(std::path::Path::new(p))
                        })
                }),
                Err(guestpass_manifest::ParamError::MissingArg(_)) => false,
                Err(_) => true,
            }
        }
        Target::Remote { argv, params, .. } if !params.is_empty() => matches!(
            guestpass_manifest::resolve_run_argv(argv, params, arguments),
            Err(e) if !matches!(e, guestpass_manifest::ParamError::MissingArg(_))
        ),
        _ => !supplied.is_empty(),
    }
}

/// Sends the host a call this side refuses, so that the host refuses it
/// too and the owner's record shows it: a refusal the owner never sees
/// tells them nothing. The host counts it among the refusals it records
/// for one guestpass.
///
/// Nothing this side could sign authorizes such a call. In place of that
/// proof, the guest's key signs what was asked.
///
/// The host has the last word. If it runs the call after all, its answer
/// is returned and is the result.
pub(super) async fn refused_call(
    endpoint: &iroh::Endpoint,
    ticket: &Ticket,
    key: &SigningKey,
    status: &Value,
    item: u32,
    arguments: Value,
) -> Option<Value> {
    let grant: Grant = serde_json::from_value(status["grant"].clone()).ok()?;
    let asked = serde_json::to_vec(
        &json!({"refused":{"grant":grant.id,"item":item,"arguments":arguments}}),
    )
    .ok()?;
    let pop = B64::encode(&key.sign(&asked).to_bytes());
    let answer = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        network::rpc(
            endpoint,
            ticket,
            key,
            Request::CallMcp {
                grant: grant.id,
                item,
                pop,
                arguments,
                answered: None,
            },
        ),
    )
    .await
    .ok()?
    .ok()?;
    Some(json!({"content":[{"type":"text","text":answer["output"].to_string()}],"isError":false}))
}

/// Applies owner-pinned `fixed` arguments to an upstream tool's `inputSchema`
/// without broadening it. Merges `const`/`default` directly into top-level
/// `properties` when the upstream schema is a flat object schema (required by
/// strict MCP/LLM tool-schema validators), falling back to `allOf` otherwise.
fn pin_input_schema(schema: &Value, fixed: &std::collections::BTreeMap<String, Value>) -> Value {
    if fixed.is_empty() {
        return schema.clone();
    }
    if let Some(merged) = try_merge_flat_schema(schema, fixed) {
        return merged;
    }
    let fields = fixed
        .iter()
        .map(|(k, v)| (k.clone(), json!({"const": v, "default": v})))
        .collect::<serde_json::Map<_, _>>();
    json!({"type": "object", "allOf": [schema, {"type": "object", "properties": fields}]})
}

/// Whether `value` contains any JSON Schema reference or anchor keyword whose
/// meaning could change if a property schema is narrowed in place (for example
/// `{"$ref": "#/properties/source"}` or `{"$anchor": "repo"}`).
fn contains_schema_reference(value: &Value) -> bool {
    match value {
        Value::Object(map) => map.iter().any(|(k, v)| {
            matches!(
                k.as_str(),
                "$ref" | "$dynamicRef" | "$anchor" | "$dynamicAnchor" | "$id"
            ) || contains_schema_reference(v)
        }),
        Value::Array(items) => items.iter().any(contains_schema_reference),
        _ => false,
    }
}

fn try_merge_flat_schema(
    schema: &Value,
    fixed: &std::collections::BTreeMap<String, Value>,
) -> Option<Value> {
    let obj = schema.as_object()?;
    if let Some(ty) = obj.get("type")
        && ty.as_str() != Some("object")
    {
        return None;
    }
    for combiner in ["allOf", "anyOf", "oneOf", "not"] {
        if obj.contains_key(combiner) {
            return None;
        }
    }
    if contains_schema_reference(schema) {
        return None;
    }
    let mut props = match obj.get("properties") {
        Some(Value::Object(map)) => map.clone(),
        Some(_) => return None,
        None => serde_json::Map::new(),
    };
    // Adding an undeclared fixed key to `properties` would bypass schema-valued
    // or `false` `additionalProperties` / `unevaluatedProperties` (and
    // `patternProperties`); fall back to `allOf` when any of those constrain
    // undeclared keys.
    let undeclared_constrained = obj
        .get("additionalProperties")
        .is_some_and(|v| v != &Value::Bool(true))
        || obj
            .get("unevaluatedProperties")
            .is_some_and(|v| v != &Value::Bool(true))
        || obj.contains_key("patternProperties");

    let mut out = obj.clone();
    for (k, v) in fixed {
        match props.get_mut(k) {
            Some(Value::Object(prop)) => {
                // Do not overwrite existing value constraints; fall back to `allOf`.
                for existing in ["const", "enum", "allOf", "anyOf", "oneOf", "not", "$ref"] {
                    if prop.contains_key(existing) {
                        return None;
                    }
                }
                prop.insert("const".into(), v.clone());
                prop.insert("default".into(), v.clone());
            }
            Some(_) => return None,
            None if undeclared_constrained => return None,
            None => {
                props.insert(k.clone(), json!({"const": v, "default": v}));
            }
        }
    }
    out.insert("type".into(), json!("object"));
    out.insert("properties".into(), Value::Object(props));
    Some(Value::Object(out))
}

fn tool_title(target: &Target) -> String {
    match target {
        Target::Read { path, .. } => format!("Read {path}"),
        Target::List { path, .. } => format!("List {path}"),
        Target::Stat { path } => format!("Stat {path}"),
        Target::EnvInfo => "Inspect host environment".into(),
        Target::Run { argv, .. } => {
            let cmd = argv.join(" ");
            if cmd.chars().count() > 64 {
                let short: String = cmd.chars().take(61).collect();
                format!("Run {short}...")
            } else {
                format!("Run {cmd}")
            }
        }
        Target::Remote { name, host, .. } => format!("Run {name} on {}", host.alias),
        Target::SignIn { .. } => "SSH sign-in".into(),
        Target::Mcp {
            definition,
            tool,
            server,
            ..
        } => definition
            .get("title")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                definition
                    .get("annotations")
                    .and_then(|a| a.get("title"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
            })
            .map(str::to_owned)
            .unwrap_or_else(|| format!("{tool} ({server})")),
    }
}

fn tool_annotations(target: &Target, title: &str) -> Value {
    match target {
        Target::Read { .. } | Target::List { .. } | Target::Stat { .. } | Target::EnvInfo => {
            json!({
                "title": title,
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            })
        }
        Target::Run {
            host_grants,
            network,
            ..
        } => {
            // Even offline commands can modify the live project.
            let open_world = host_grants
                .as_ref()
                .is_some_and(|g| !g.destinations.is_empty())
                || matches!(network, guestpass_manifest::Network::Online);
            json!({
                "title": title,
                "readOnlyHint": false,
                "destructiveHint": true,
                "openWorldHint": open_world
            })
        }
        Target::Remote { .. } => json!({
            "title": title,
            "readOnlyHint": false,
            "destructiveHint": true,
            "openWorldHint": true
        }),
        Target::SignIn { .. } => json!({
            "title": title,
            "readOnlyHint": false,
            "destructiveHint": false,
            "openWorldHint": true
        }),
        Target::Mcp { definition, .. } => {
            let upstream = definition.get("annotations").and_then(Value::as_object);
            // Fail closed on unannotated upstream tools so clients do not treat
            // unknown remote tools as read-only.
            let destructive = upstream
                .and_then(|a| a.get("destructiveHint"))
                .and_then(Value::as_bool);
            let read_only = destructive != Some(true)
                && upstream
                    .and_then(|a| a.get("readOnlyHint"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
            let destructive = destructive.unwrap_or(!read_only);
            let open_world = upstream
                .and_then(|a| a.get("openWorldHint"))
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let mut ann = serde_json::Map::new();
            ann.insert("title".into(), json!(title));
            ann.insert("readOnlyHint".into(), json!(read_only));
            ann.insert("destructiveHint".into(), json!(destructive));
            if let Some(idempotent) = upstream
                .and_then(|a| a.get("idempotentHint"))
                .and_then(Value::as_bool)
            {
                ann.insert("idempotentHint".into(), json!(idempotent));
            }
            ann.insert("openWorldHint".into(), json!(open_world));
            Value::Object(ann)
        }
    }
}

pub(super) fn definition(item: &Item, parts: bool) -> Value {
    let title = tool_title(&item.target);
    let annotations = tool_annotations(&item.target, &title);
    match &item.target {
        // What a person is shown for the tool, its description, is as for
        // any read. How to read on is said where the agent looks for it:
        // on the argument.
        Target::Read { .. } if parts => json!({
            "name": name(item),
            "title": title,
            "description": tool_description(&item.target),
            "annotations": annotations,
            "inputSchema": {
                "type": "object",
                "properties": {"offset": {
                    "type": "integer",
                    "description": format!(
                        "Where in the file's text to start, counted in characters. 0, the default, is the start. One read returns up to {},{:03} characters and gives next_offset, where the next part starts. A negative number counts back from the end: -20000 is the last 20,000 characters.",
                        guestpass_tools::MAX_READ_CHARS / 1000,
                        guestpass_tools::MAX_READ_CHARS % 1000
                    )
                }},
                "additionalProperties": false
            }
        }),
        Target::Mcp {
            definition,
            server,
            fixed,
            ..
        } => {
            let mut d = definition.clone();
            d["name"] = json!(name(item));
            d["title"] = json!(title);
            d["annotations"] = annotations;
            let base = d["description"].as_str().unwrap_or("");
            let suffix = if fixed.is_empty() {
                format!("Shared from {server}.")
            } else {
                format!(
                    "Shared from {server}. Owner-pinned arguments: {}",
                    serde_json::to_string(fixed).unwrap_or_default()
                )
            };
            d["description"] = json!(if base.is_empty() {
                suffix
            } else {
                format!("{base}\n{suffix}")
            });
            // Preserve the original schema; pin fields rather than broadening it.
            if !fixed.is_empty() {
                d["inputSchema"] = pin_input_schema(&definition["inputSchema"], fixed);
            }
            d
        }
        Target::Run { params, .. } | Target::Remote { params, .. } if !params.is_empty() => json!({
            "name": name(item),
            "title": title,
            "description": tool_description(&item.target),
            "annotations": annotations,
            "inputSchema": guestpass_manifest::run_input_schema(params)
        }),
        _ => json!({
            "name": name(item),
            "title": title,
            "description": tool_description(&item.target),
            "annotations": annotations,
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": false}
        }),
    }
}
pub(super) async fn call(
    endpoint: &iroh::Endpoint,
    ticket: &Ticket,
    key: &SigningKey,
    status: &Value,
    item: &Item,
    arguments: Value,
) -> Result<Value> {
    let output = call_output(endpoint, ticket, key, status, item, arguments).await?;
    if matches!(item.target, Target::Mcp { .. }) {
        Ok(output)
    } else {
        Ok(json!({"content":[{"type":"text","text":output.to_string()}],"isError":false}))
    }
}

/// Makes one call of `item`, through any wait for the owner, and gives
/// back what the host sent as its output.
pub(super) async fn call_output(
    endpoint: &iroh::Endpoint,
    ticket: &Ticket,
    key: &SigningKey,
    status: &Value,
    item: &Item,
    mut arguments: Value,
) -> Result<Value> {
    if let Target::Mcp { fixed, .. } = &item.target {
        let supplied = arguments
            .as_object_mut()
            .ok_or_else(|| anyhow::anyhow!("arguments must be an object"))?;
        for (name, value) in fixed {
            supplied
                .entry(name.clone())
                .or_insert_with(|| value.clone());
        }
    }
    let args = call_args_with(item, &arguments)?;
    let grant: Grant = serde_json::from_value(status["grant"].clone())?;
    let leaf = decode_warrant(
        grant
            .chain
            .last()
            .ok_or_else(|| anyhow::anyhow!("missing grant"))?,
    )?;
    // A call that waits for the owner is asked again through the wait,
    // each time with a fresh proof and the id the host gave for it.
    let started = std::time::Instant::now();
    let mut answered: Option<String> = None;
    let result = loop {
        let pop = B64::encode(&leaf.sign(key, item.target.tool().name(), &args)?.to_bytes());
        let asked = network::rpc(
            endpoint,
            ticket,
            key,
            Request::CallMcp {
                grant: grant.id.clone(),
                item: item.id,
                pop,
                arguments: arguments.clone(),
                answered: answered.clone(),
            },
        )
        .await;
        // Asking again while the call waits: the host says it still
        // waits, or it is busy at that moment. Either way the id is kept
        // and the question is not asked of the owner a second time.
        let waits = match &asked {
            Err(error) if error.is::<network::Waits>() => {
                answered = error.downcast_ref::<network::Waits>().map(|w| w.0.clone());
                true
            }
            Err(error) => answered.is_some() && error.is::<network::Busy>(),
            Ok(_) => false,
        };
        if !waits {
            break asked?;
        }
        if started.elapsed() > network::OWNER_WAIT + std::time::Duration::from_secs(20) {
            return Err(network::OwnerSaidNo { answered: false }.into());
        }
        tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
    };
    Ok(result["output"].clone())
}
/// Protocol framing, negotiation and lifecycle are owned by the official MCP SDK.
#[derive(Clone)]
pub(super) struct McpServer {
    pub endpoint: iroh::Endpoint,
    pub ticket: Ticket,
    pub key: std::sync::Arc<SigningKey>,
    /// This guest's status, shared by every server made for them.
    pub recent: std::sync::Arc<Recent>,
}
impl rmcp::ServerHandler for McpServer {
    fn get_info(&self) -> rmcp::model::ServerConfig {
        rmcp::model::ServerConfig::new(
            rmcp::model::ServerCapabilities::builder()
                .enable_tools()
                .build(),
        )
        .with_server_info(rmcp::model::Implementation::new(
            "guestpass",
            env!("CARGO_PKG_VERSION"),
        ))
    }
    async fn list_tools(
        &self,
        _request: Option<rmcp::model::PaginatedRequestParams>,
        _context: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> std::result::Result<rmcp::model::ListToolsResult, rmcp::ErrorData> {
        if self.recent.ended() {
            return Err(status_error(AccessEnded("session_ended").into()));
        }
        // What is listed is what the host says now.
        let current = status_fresh(&self.endpoint, &self.ticket, &self.key, &self.recent)
            .await
            .map_err(status_error)?;
        let tools = items(&current)
            .map_err(mcp_error)?
            .iter()
            .map(|i| serde_json::from_value(definition(i, reads_parts(&current))))
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(mcp_error)?;
        Ok(rmcp::model::ListToolsResult::with_all_items(tools))
    }
    async fn call_tool(
        &self,
        request: rmcp::model::CallToolRequestParams,
        _context: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> std::result::Result<rmcp::model::CallToolResponse, rmcp::ErrorData> {
        Ok(super::tool_result(
            self.invoke(
                &request.name,
                Value::Object(request.arguments.unwrap_or_default()),
            )
            .await?,
        )
        .map_err(mcp_error)?
        .into())
    }
}
/// Why the session's state could not be had. That access was revoked, ran
/// out or ended with the session is said as it is: the guest's agent can
/// act on it, and it tells nothing the guest's own page does not.
fn status_error(error: anyhow::Error) -> rmcp::ErrorData {
    match error.downcast_ref::<AccessEnded>() {
        Some(ended) => rmcp::ErrorData::invalid_params(ended.message(), None),
        // No answer at all: said as such, and nothing was sent.
        None if network::unanswered(&error) => {
            rmcp::ErrorData::invalid_params(network::NOT_SENT, None)
        }
        None => mcp_error(error),
    }
}
fn mcp_error(_error: impl std::fmt::Display) -> rmcp::ErrorData {
    rmcp::ErrorData::invalid_params(
        "Request unavailable. Check admission, tool selection, and session expiry.",
        None,
    )
}
impl McpServer {
    pub async fn invoke(
        &self,
        tool: &str,
        arguments: Value,
    ) -> std::result::Result<Value, rmcp::ErrorData> {
        if self.recent.ended() {
            return Err(status_error(AccessEnded("session_ended").into()));
        }
        let arguments = if arguments.is_null() {
            json!({})
        } else {
            arguments
        };
        // What the host said a short while ago will do for a call: it
        // checks the call itself.
        // A tool it does not hold may have been given since: then the
        // host is asked.
        let kept = self
            .recent
            .get()
            .filter(|kept| items(kept).is_ok_and(|items| items.iter().any(|i| name(i) == tool)));
        let mut was_kept = kept.is_some();
        let mut current = match kept {
            Some(kept) => kept,
            None => status_fresh(&self.endpoint, &self.ticket, &self.key, &self.recent)
                .await
                .map_err(status_error)?,
        };
        let failed = |text: &str| json!({"content":[{"type":"text","text":text}],"isError":true});
        let refused = || {
            failed(
                "Call refused or failed. Access may have expired, been revoked, or the upstream tool changed.",
            )
        };
        // A mistake in the arguments is said before the call is sent.
        // With it: the item, when the arguments ask for something outside
        // the guestpass, which the host is told.
        let check = |current: &Value| {
            let items = items(current).map_err(mcp_error)?;
            let item = items
                .iter()
                .find(|i| name(i) == tool)
                .ok_or_else(|| mcp_error("unknown tool"))?;
            let parts = reads_parts(current);
            Ok::<_, rmcp::ErrorData>(validate_arguments(item, parts, &arguments).map_err(
                |message| {
                    (
                        message,
                        outside_pass(item, parts, &arguments).then_some(item.id),
                    )
                },
            ))
        };
        if let Err(first) = check(&current)? {
            // The status kept is what found the mistake, and the tool or
            // the guest's access may have changed since. The host is
            // asked before the arguments are blamed.
            let (message, outside) = if was_kept {
                current = status_fresh(&self.endpoint, &self.ticket, &self.key, &self.recent)
                    .await
                    .map_err(status_error)?;
                was_kept = false;
                match check(&current)? {
                    Err(found) => found,
                    Ok(()) => (String::new(), None),
                }
            } else {
                first
            };
            if !message.is_empty() {
                if let Some(item) = outside
                    && let Some(ran) = refused_call(
                        &self.endpoint,
                        &self.ticket,
                        &self.key,
                        &current,
                        item,
                        arguments.clone(),
                    )
                    .await
                {
                    return Ok(ran);
                }
                return Ok(failed(&message));
            }
        }
        match self.attempt(&current, tool, arguments.clone()).await? {
            Ok(result) => Ok(result),
            Err(error) if error.is::<network::Busy>() => Ok(failed(network::BUSY)),
            Err(error) if error.is::<network::OwnerSaidNo>() => Ok(failed(&error.to_string())),
            Err(error) if error.is::<network::Failed>() => Ok(failed(&error.to_string())),
            Err(first) => {
                // The host says it refused this before running anything.
                // Without that, something may have run, and the call is
                // never made a second time.
                let not_run = first.is::<network::NotRun>();
                // Only an answer from the host is worth asking it about. A
                // request that did not get through says nothing of the
                // grant: what was kept is dropped, and the failure is
                // reported without waiting on the host a second time.
                if !not_run && !first.is::<network::Refused>() {
                    self.recent.forget();
                    if self.recent.ended() {
                        return Err(status_error(AccessEnded("session_ended").into()));
                    }
                    return Ok(failed(network::NO_ANSWER));
                }
                // The status kept may be why: a grant changed or ended
                // since. Ask the host again, so the next call starts from
                // what it says now.
                match status_fresh(&self.endpoint, &self.ticket, &self.key, &self.recent).await {
                    // Access is over: said as it is.
                    Err(error) if error.is::<AccessEnded>() => Err(status_error(error)),
                    // The owner changed this guest's access after the
                    // status was kept, and the call named the grant that
                    // was replaced. Nothing ran, so it is made once more
                    // under the grant the guest has now.
                    Ok(fresh)
                        if not_run
                            && was_kept
                            && fresh["grant"]["id"] != current["grant"]["id"] =>
                    {
                        match self.attempt(&fresh, tool, arguments).await? {
                            Ok(result) => Ok(result),
                            Err(error) if error.is::<network::Busy>() => Ok(failed(network::BUSY)),
                            Err(error) if error.is::<network::Failed>() => {
                                Ok(failed(&error.to_string()))
                            }
                            Err(error) if error.is::<network::OwnerSaidNo>() => {
                                Ok(failed(&error.to_string()))
                            }
                            // No answer: said as on the first attempt, and
                            // not made a third time.
                            Err(error) if network::unanswered(&error) => {
                                self.recent.forget();
                                Ok(failed(network::NO_ANSWER))
                            }
                            Err(_) => Ok(refused()),
                        }
                    }
                    _ => Ok(refused()),
                }
            }
        }
    }
    /// Makes one call under `current`. The outer error is a tool the
    /// status does not hold; the inner one is the call's own.
    async fn attempt(
        &self,
        current: &Value,
        tool: &str,
        arguments: Value,
    ) -> std::result::Result<Result<Value>, rmcp::ErrorData> {
        let items = items(current).map_err(mcp_error)?;
        let item = items
            .iter()
            .find(|i| name(i) == tool)
            .ok_or_else(|| mcp_error("unknown tool"))?;
        Ok(call(
            &self.endpoint,
            &self.ticket,
            &self.key,
            current,
            item,
            arguments,
        )
        .await)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn the_end_of_the_session_is_kept_after_its_status_goes() {
        let recent = Recent::default();
        assert!(!recent.ended(), "nothing known yet");
        // A grant's own end is not the session's: the owner may extend it.
        recent.put(&json!({"grant": {"id": "g", "expires": now_secs() - 1}}));
        assert!(!recent.ended());
        recent.put(&json!({"grant": {"id": "g"}, "deadline": now_secs() + 60}));
        assert!(!recent.ended());
        recent.put(&json!({"grant": {"id": "g"}, "deadline": now_secs() - 1}));
        recent.forget();
        assert!(recent.ended(), "the end is kept when the status is dropped");
    }

    #[test]
    fn a_read_offers_its_offset_only_where_the_host_reads_in_parts() {
        let manifest = guestpass_manifest::Manifest::from_groups(
            guestpass_manifest::PolicyRef {
                source: "test".into(),
                commit: "test".into(),
            },
            vec![(
                "log".into(),
                vec![Target::Read {
                    path: "build.log".into(),
                    max_bytes: guestpass_tools::MAX_FILE_BYTES,
                    file_id: guestpass_manifest::FileId { dev: 1, ino: 2 },
                }],
            )],
        )
        .unwrap();
        let item = manifest.get(1).unwrap();
        let old = definition(item, false);
        assert_eq!(old["inputSchema"]["properties"], json!({}));
        let paged = definition(item, reads_parts(&json!({"read_parts": true})));
        assert_eq!(paged["name"], old["name"]);
        assert_eq!(
            paged["inputSchema"]["properties"]["offset"]["type"],
            "integer"
        );
        assert_eq!(paged["inputSchema"]["additionalProperties"], false);
        // What a person is shown for the tool is the same; how to read on
        // is on the argument.
        assert_eq!(paged["description"], old["description"]);
        let help = paged["inputSchema"]["properties"]["offset"]["description"]
            .as_str()
            .unwrap();
        assert!(help.contains("up to 32,000 characters"), "{help}");
        assert!(!reads_parts(&json!({"grant": {}})));
    }

    #[test]
    fn a_status_is_kept_a_short_while_and_only_with_a_grant() {
        let recent = Recent::default();
        assert!(recent.get().is_none());
        // Waiting for the owner: asked for every time.
        recent.put(&json!({"pending": "abc"}));
        assert!(recent.get().is_none());
        let granted = json!({"grant": {"id": "g1"}, "items": []});
        recent.put(&granted);
        assert_eq!(recent.get(), Some(granted.clone()));
        // Kept for less than its time, and no longer.
        let now = std::time::Instant::now();
        assert!(
            recent
                .kept(now + RECENT - std::time::Duration::from_secs(1))
                .is_some()
        );
        assert!(recent.kept(now + RECENT).is_none());
        // A status without a grant replaces one with, and forgetting empties it.
        recent.put(&json!({"access": "revoked"}));
        assert!(recent.get().is_none());
        recent.put(&granted);
        recent.forget();
        assert!(recent.get().is_none());
    }

    #[test]
    fn check_access_reports_revoked_expired_and_ended_clearly() {
        assert!(check_access(&json!({"grant": {}})).is_ok());
        let revoked = check_access(&json!({"access": "revoked", "grant": null})).unwrap_err();
        assert!(revoked.to_string().contains("revoked"), "{revoked}");
        let expired = check_access(&json!({"access": "expired", "grant": null})).unwrap_err();
        assert!(expired.to_string().contains("expired"), "{expired}");
        let ended = check_access(&json!({"access": "ended", "grant": null})).unwrap_err();
        assert!(ended.to_string().contains("ended"), "{ended}");
        // A tool call says the same. Any other failure says nothing of
        // itself: a host's refusal is the same few words, and no answer at
        // all is said as that.
        assert_eq!(
            status_error(revoked).message,
            AccessEnded("access_revoked").message()
        );
        assert!(
            status_error(network::NotRun.into())
                .message
                .starts_with("Request unavailable")
        );
        assert_eq!(
            status_error(anyhow::anyhow!("no route to /home/me")).message,
            network::NOT_SENT
        );
    }

    #[test]
    fn validate_arguments_reports_specific_parameter_errors() {
        let manifest = guestpass_manifest::Manifest::from_groups(
            guestpass_manifest::PolicyRef {
                source: "test".into(),
                commit: "test".into(),
            },
            vec![(
                "items".into(),
                vec![
                    Target::Read {
                        path: "my  file.log".into(),
                        max_bytes: guestpass_tools::MAX_FILE_BYTES,
                        file_id: guestpass_manifest::FileId { dev: 1, ino: 2 },
                    },
                    Target::Run {
                        argv: vec!["echo".into(), "ok".into()],
                        params: Default::default(),
                        host_grants: None,
                        binary_sha256: "0".repeat(64),
                        cwd: ".".into(),
                        timeout_s: 60,
                        network: guestpass_manifest::Network::Offline,
                        env: Default::default(),
                    },
                    Target::Mcp {
                        server: "incidents".into(),
                        tool: "lookup_incident".into(),
                        fixed: [("workspace".into(), json!("acme"))].into_iter().collect(),
                        definition: json!({
                            "name": "lookup_incident",
                            "description": "Look up an incident.",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "workspace": {"type": "string"},
                                    "incident": {"type": "string"},
                                    "limit": {"type": "integer", "maximum": 100}
                                },
                                "required": ["workspace", "incident"],
                                "additionalProperties": false
                            }
                        }),
                    },
                    Target::Mcp {
                        server: "application".into(),
                        tool: "k8s_list".into(),
                        fixed: Default::default(),
                        definition: json!({
                            "name": "k8s_list",
                            "description": "List workloads.",
                            "inputSchema": {
                                "type": "object",
                                "properties": {"resource": {"type": "string", "enum": ["pods"]}},
                                "required": ["resource"],
                                "additionalProperties": false
                            }
                        }),
                    },
                ],
            )],
        )
        .unwrap();

        let read_item = manifest.get(1).unwrap();
        assert_eq!(
            definition(read_item, true)["description"],
            "read my  file.log"
        );
        assert!(validate_arguments(read_item, true, &json!({})).is_ok());
        assert!(validate_arguments(read_item, true, &json!({"offset": -200})).is_ok());
        assert!(
            validate_arguments(read_item, true, &json!({"offset": "bad"}))
                .unwrap_err()
                .contains("signed 64-bit integer")
        );
        assert!(
            validate_arguments(
                read_item,
                true,
                &json!({"offset": 9_223_372_036_854_775_808_u64})
            )
            .unwrap_err()
            .contains("signed 64-bit integer")
        );
        assert!(
            validate_arguments(read_item, true, &json!({"extra": 1}))
                .unwrap_err()
                .contains("unexpected field 'extra'")
        );
        assert!(
            validate_arguments(read_item, false, &json!({"offset": 0}))
                .unwrap_err()
                .contains("takes no arguments")
        );

        let run_item = manifest.get(2).unwrap();
        assert_eq!(
            definition(run_item, true)["description"],
            "run echo ok (offline, 60 s)"
        );
        assert!(validate_arguments(run_item, true, &json!({})).is_ok());
        assert!(validate_arguments(run_item, true, &json!({"arg": 1})).is_err());

        let mcp_pinned = manifest.get(3).unwrap();
        let pinned_desc = definition(mcp_pinned, true)["description"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(
            pinned_desc.contains("Owner-pinned arguments:"),
            "{pinned_desc}"
        );
        assert!(validate_arguments(mcp_pinned, true, &json!({"incident": "INC-1"})).is_ok());
        let wrong_pin = validate_arguments(
            mcp_pinned,
            true,
            &json!({"workspace": "evil", "incident": "INC-1"}),
        )
        .unwrap_err();
        assert!(wrong_pin.contains("fixed by the owner"), "{wrong_pin}");
        // What asks for something outside the guestpass is told to the
        // host. A mistake in a tool's own arguments is not.
        let outside = |item, arguments| outside_pass(item, true, &arguments);
        assert!(outside(
            mcp_pinned,
            json!({"workspace": "evil", "incident": "INC-1"})
        ));
        assert!(!outside(
            mcp_pinned,
            json!({"workspace": "acme", "incident": "INC-1"})
        ));
        assert!(!outside(mcp_pinned, json!({})));
        assert!(!outside(mcp_pinned, json!({"incident": 7})));
        assert!(outside(read_item, json!({"path": "/etc/passwd"})));
        assert!(outside(read_item, json!({"offset": 0, "path": "x"})));
        assert!(!outside(read_item, json!({"offset": "bad"})));
        assert!(!outside(read_item, json!({})));
        assert!(outside(run_item, json!({"arg": "--other"})));
        assert!(!outside(run_item, json!({})));
        assert!(!outside(run_item, json!("not an object")));
        // A host that reads a whole file takes no offset: any argument is
        // outside what the item holds.
        assert!(outside_pass(read_item, false, &json!({"offset": 0})));
        let missing_req = validate_arguments(mcp_pinned, true, &json!({})).unwrap_err();
        assert!(missing_req.contains("incident"), "{missing_req}");
        let over_max = validate_arguments(
            mcp_pinned,
            true,
            &json!({"incident": "INC-1", "limit": 999}),
        )
        .unwrap_err();
        assert!(over_max.contains("100"), "{over_max}");

        let mcp_unpinned = manifest.get(4).unwrap();
        let unpinned_desc = definition(mcp_unpinned, true)["description"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(
            !unpinned_desc.contains("Owner-pinned arguments"),
            "{unpinned_desc}"
        );
        assert!(
            unpinned_desc.ends_with("Shared from application."),
            "{unpinned_desc}"
        );
        let extra_ns = validate_arguments(
            mcp_unpinned,
            true,
            &json!({"resource": "pods", "namespace": "prod"}),
        )
        .unwrap_err();
        assert!(extra_ns.contains("namespace"), "{extra_ns}");
    }

    #[test]
    fn pin_input_schema_merges_flat_objects_and_falls_back_to_all_of() {
        let mut fixed = std::collections::BTreeMap::new();
        fixed.insert("repository".into(), json!("tenuo-ai/guestpass"));

        // Flat object schema (like --github and k8s-tools): merged directly into top-level properties.
        let flat = json!({
            "type": "object",
            "properties": {
                "repository": {"type": "string", "description": "Pinned repo"},
                "number": {"type": "integer", "minimum": 1}
            },
            "required": ["number"],
            "additionalProperties": false
        });
        let merged = pin_input_schema(&flat, &fixed);
        assert!(merged.get("allOf").is_none(), "{merged}");
        assert_eq!(merged["type"], "object");
        assert_eq!(merged["properties"]["repository"]["type"], "string");
        assert_eq!(
            merged["properties"]["repository"]["description"],
            "Pinned repo"
        );
        assert_eq!(
            merged["properties"]["repository"]["const"],
            "tenuo-ai/guestpass"
        );
        assert_eq!(
            merged["properties"]["repository"]["default"],
            "tenuo-ai/guestpass"
        );
        assert_eq!(merged["properties"]["number"]["type"], "integer");
        assert_eq!(merged["required"], json!(["number"]));
        assert_eq!(merged["additionalProperties"], false);

        // Existing enum constraint on pinned property: falls back to allOf without overwriting.
        let with_enum = json!({
            "type": "object",
            "properties": {
                "repository": {"type": "string", "enum": ["a/b", "tenuo-ai/guestpass"]}
            }
        });
        assert!(pin_input_schema(&with_enum, &fixed).get("allOf").is_some());

        // Undeclared fixed key with additionalProperties: false: falls back to allOf.
        let strict = json!({
            "type": "object",
            "properties": {"number": {"type": "integer"}},
            "additionalProperties": false
        });
        assert!(pin_input_schema(&strict, &fixed).get("allOf").is_some());

        // Undeclared fixed key with schema-valued additionalProperties or unevaluatedProperties: falls back to allOf.
        let typed_additional = json!({
            "type": "object",
            "properties": {},
            "additionalProperties": {"type": "integer"}
        });
        assert!(
            pin_input_schema(&typed_additional, &fixed)
                .get("allOf")
                .is_some()
        );
        let unevaluated = json!({
            "type": "object",
            "properties": {},
            "unevaluatedProperties": false
        });
        assert!(
            pin_input_schema(&unevaluated, &fixed)
                .get("allOf")
                .is_some()
        );

        // Unconstrained object schema with missing `properties` merges flat.
        let bare = json!({"type": "object"});
        let bare_merged = pin_input_schema(&bare, &fixed);
        assert!(bare_merged.get("allOf").is_none(), "{bare_merged}");
        assert_eq!(
            bare_merged["properties"]["repository"]["const"],
            "tenuo-ai/guestpass"
        );

        // Schema containing `$anchor`/`$ref` falls back to `allOf` so pinning one
        // property never narrows another property referencing it.
        let referenced = json!({
            "type": "object",
            "properties": {
                "repository": {"type": "string", "$anchor": "repo"},
                "destination": {"$ref": "#repo"}
            }
        });
        assert!(pin_input_schema(&referenced, &fixed).get("allOf").is_some());

        // Top-level combinator: falls back to allOf.
        let combined = json!({
            "type": "object",
            "properties": {"repository": {"type": "string"}},
            "anyOf": [{"required": ["repository"]}]
        });
        assert!(pin_input_schema(&combined, &fixed).get("allOf").is_some());
    }

    #[test]
    fn parameterized_run_schema_validation_and_outside_pass() {
        let (argv, params) = guestpass_manifest::parse_command_template(&[
            "pytest".into(),
            "{file:path:tests/**}".into(),
            "--maxfail={n:int:1..5}".into(),
            "-k".into(),
            "{filter:ident}".into(),
        ])
        .unwrap();
        let item = Item {
            id: 4,
            selector: "commands".into(),
            target: Target::Run {
                host_grants: None,
                argv,
                params,
                binary_sha256: "0".repeat(64),
                cwd: ".".into(),
                timeout_s: 60,
                network: guestpass_manifest::Network::Offline,
                env: Default::default(),
            },
        };

        let def = definition(&item, true);
        let schema = &def["inputSchema"];
        assert_eq!(schema["type"], "object");
        assert_eq!(schema["additionalProperties"], false);
        assert_eq!(schema["properties"]["n"]["type"], "integer");
        assert_eq!(schema["properties"]["n"]["minimum"], 1);
        assert_eq!(schema["properties"]["n"]["maximum"], 5);
        assert_eq!(schema["properties"]["file"]["type"], "string");
        assert_eq!(schema["properties"]["filter"]["type"], "string");
        assert_eq!(schema["required"], json!(["file", "filter", "n"]));

        let valid = json!({"file": "tests/auth.py", "n": 2, "filter": "login"});
        assert!(validate_arguments(&item, true, &valid).is_ok());
        assert!(!outside_pass(&item, true, &valid));

        // Missing required argument is a validation mistake, not outside_pass.
        let missing = json!({"file": "tests/auth.py", "n": 2});
        assert!(validate_arguments(&item, true, &missing).is_err());
        assert!(!outside_pass(&item, true, &missing));

        // Out-of-bounds value and secret file path are outside_pass.
        let oob = json!({"file": "tests/auth.py", "n": 99, "filter": "login"});
        assert!(validate_arguments(&item, true, &oob).is_err());
        assert!(outside_pass(&item, true, &oob));

        let secret = json!({"file": "tests/.env", "n": 2, "filter": "login"});
        assert!(validate_arguments(&item, true, &secret).is_err());
        assert!(outside_pass(&item, true, &secret));
    }

    #[test]
    fn definitions_include_titles_and_annotations_for_all_target_kinds() {
        let host = guestpass_manifest::RemoteHost {
            alias: "build".into(),
            host_key: "fixture".into(),
        };
        let cases: Vec<(Item, &str, bool, bool, bool)> = vec![
            (
                Item {
                    id: 1,
                    selector: "files".into(),
                    target: Target::Read {
                        path: "package.json".into(),
                        max_bytes: 1024,
                        file_id: guestpass_manifest::FileId { dev: 1, ino: 1 },
                    },
                },
                "Read package.json",
                true,
                false,
                false,
            ),
            (
                Item {
                    id: 2,
                    selector: "files".into(),
                    target: Target::List {
                        path: "src".into(),
                        depth: 2,
                    },
                },
                "List src",
                true,
                false,
                false,
            ),
            (
                Item {
                    id: 3,
                    selector: "commands".into(),
                    target: Target::Run {
                        host_grants: None,
                        argv: vec!["node".into(), "--version".into()],
                        params: Default::default(),
                        binary_sha256: "0".repeat(64),
                        cwd: ".".into(),
                        timeout_s: 60,
                        network: guestpass_manifest::Network::Offline,
                        env: Default::default(),
                    },
                },
                "Run node --version",
                false,
                true,
                false,
            ),
            (
                Item {
                    id: 4,
                    selector: "commands".into(),
                    target: Target::Run {
                        host_grants: Some(guestpass_manifest::HostGrants {
                            destinations: vec!["api.github.com:443".into()],
                            secret_env: vec![],
                        }),
                        argv: vec!["gh".into(), "pr".into(), "view".into()],
                        params: Default::default(),
                        binary_sha256: "0".repeat(64),
                        cwd: ".".into(),
                        timeout_s: 60,
                        network: guestpass_manifest::Network::Offline,
                        env: Default::default(),
                    },
                },
                "Run gh pr view",
                false,
                true,
                true,
            ),
            (
                Item {
                    id: 5,
                    selector: "mcp".into(),
                    target: Target::Mcp {
                        server: "github".into(),
                        tool: "get_issue".into(),
                        definition: json!({
                            "name": "get_issue",
                            "description": "Fetch an issue",
                            "inputSchema": {"type": "object", "properties": {}},
                            "annotations": {"readOnlyHint": true}
                        }),
                        fixed: Default::default(),
                    },
                },
                "get_issue (github)",
                true,
                false,
                true,
            ),
            (
                Item {
                    id: 6,
                    selector: "mcp".into(),
                    target: Target::Mcp {
                        server: "github".into(),
                        tool: "create_comment".into(),
                        definition: json!({
                            "name": "create_comment",
                            "description": "Comment on an issue",
                            "inputSchema": {"type": "object", "properties": {}}
                        }),
                        fixed: Default::default(),
                    },
                },
                "create_comment (github)",
                false,
                true,
                true,
            ),
            (
                Item {
                    id: 7,
                    selector: "mcp".into(),
                    target: Target::Mcp {
                        server: "github".into(),
                        tool: "delete_repo".into(),
                        definition: json!({
                            "name": "delete_repo",
                            "title": "Delete repository",
                            "description": "Delete a repository",
                            "inputSchema": {"type": "object", "properties": {}},
                            "annotations": {"readOnlyHint": true, "destructiveHint": true}
                        }),
                        fixed: Default::default(),
                    },
                },
                "Delete repository",
                false,
                true,
                true,
            ),
            (
                Item {
                    id: 8,
                    selector: "mcp".into(),
                    target: Target::Mcp {
                        server: "linear".into(),
                        tool: "list_issues".into(),
                        definition: json!({
                            "name": "list_issues",
                            "description": "List issues",
                            "inputSchema": {"type": "object", "properties": {}},
                            "annotations": {
                                "title": "List Linear issues",
                                "readOnlyHint": true,
                                "openWorldHint": "invalid",
                                "idempotentHint": "invalid"
                            }
                        }),
                        fixed: Default::default(),
                    },
                },
                "List Linear issues",
                true,
                false,
                true,
            ),
            (
                Item {
                    id: 9,
                    selector: "files".into(),
                    target: Target::Stat { path: "src".into() },
                },
                "Stat src",
                true,
                false,
                false,
            ),
            (
                Item {
                    id: 10,
                    selector: "env".into(),
                    target: Target::EnvInfo,
                },
                "Inspect host environment",
                true,
                false,
                false,
            ),
            (
                Item {
                    id: 11,
                    selector: "remote".into(),
                    target: Target::Remote {
                        name: "logs".into(),
                        host: host.clone(),
                        argv: vec!["logs".into()],
                        params: Default::default(),
                        sudo: false,
                        timeout_s: 10,
                    },
                },
                "Run logs on build",
                false,
                true,
                true,
            ),
            (
                Item {
                    id: 12,
                    selector: "ssh".into(),
                    target: Target::SignIn {
                        key: "fixture".into(),
                        hosts: vec![host],
                        plain: vec![],
                    },
                },
                "SSH sign-in",
                false,
                false,
                true,
            ),
        ];

        for (item, want_title, want_ro, want_destr, want_open) in cases {
            let def = definition(&item, true);
            let tool: rmcp::model::Tool =
                serde_json::from_value(def.clone()).expect("must deserialize into rmcp Tool");
            assert_eq!(tool.title.as_deref(), Some(want_title), "{def}");
            let ann = tool.annotations.expect("annotations must be present");
            assert_eq!(ann.title.as_deref(), Some(want_title), "{def}");
            assert_eq!(ann.read_only_hint, Some(want_ro), "{def}");
            assert_eq!(ann.destructive_hint, Some(want_destr), "{def}");
            assert_eq!(ann.open_world_hint, Some(want_open), "{def}");
        }
    }
}
