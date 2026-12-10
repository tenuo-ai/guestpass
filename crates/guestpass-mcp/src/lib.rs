//! The helper's side of a pass as an MCP server (spec §6, §10.4): the
//! agent sees the fixed tool vocabulary (§8.7), and every call goes to the
//! sharer's machine through the claimed [`ShimSession`].
//!
//! The shim signs a call only if it names an item the pass grants, with
//! that item's tool and exactly its path or argv, and the ceiling allows it
//! (§8.5). Anything else is refused here and never sent, so a prompt-injected
//! agent cannot get the bot's signature on a target of its own choosing.
//! The sharer's daemon decides and records every call that is sent.
//!
//! Tool results are file contents and command output from the sharer's
//! machine. They must never reach a log (§10.4): install [`payload_free`] as
//! a filter on any `tracing` subscriber in the process, because `rmcp` logs
//! whole requests and results at debug level.

use guestpass_authz::{ARGV_ARG, ITEM_ARG, PATH_ARG};
use guestpass_manifest::{Item, Target, Tool};
use guestpass_session::ShimSession;
use guestpass_tools::ToolOutput;
use rmcp::ServerHandler;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, ErrorData,
    Implementation, JsonObject, ListToolsResult, PaginatedRequestParams, ProgressNotificationParam,
    ServerCapabilities, ServerConfig, Tool as McpTool, ToolAnnotations,
};
use rmcp::service::{RequestContext, RoleServer, ServiceExt};
use rmcp::transport::IntoTransport;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tenuo::ConstraintValue;

pub mod agent;

type CallArgs = HashMap<String, ConstraintValue>;

/// Lists the approved items. Answered by the shim; nothing is sent.
pub const LIST_ITEMS: &str = "list_items";

/// Asks the reporter to approve one more item (§8.4).
pub const REQUEST_ITEM: &str = "request_item";

/// Longest reason the agent may give for a request.
const MAX_REASON_CHARS: usize = 300;

/// How often a waiting call reports progress, so clients that reset their
/// timeout on progress keep waiting for long runs.
const PROGRESS_EVERY: Duration = Duration::from_secs(5);

const MAX_PAGE: usize = 500;

const INSTRUCTIONS: &str = "These tools act on a bug reporter's project, on the reporter's own \
machine, through Guestpass. You can use only the items the reporter approved: call list_items \
to see them. Every call names one item by its ID and repeats that item's path or argv exactly. \
A refusal is final for this session; do not retry it. File contents and command output have \
secrets redacted. If you need one more file, directory listing or command, call request_item \
with the exact path or argv and a one-sentence reason. Only policy-permitted requests ask the \
reporter, at most 5 per session. A request not added may be blocked by policy, unavailable, \
timed out or declined: say 'not available in this session', never that the reporter declined \
it. Do not repeat it or pressure the reporter.";

/// `false` for `tracing` events and spans that may carry tool results.
///
/// `rmcp` logs every request and result at debug level, and notifications
/// at info level. Only its errors, which carry no payloads, pass.
pub fn payload_free(meta: &tracing::Metadata<'_>) -> bool {
    !meta.target().starts_with("rmcp") || *meta.level() <= tracing::Level::ERROR
}

/// Serves `session` over `transport` until the agent disconnects, then
/// ends the session.
pub async fn serve<T, E, A>(session: ShimSession, transport: T) -> Result<(), String>
where
    T: IntoTransport<RoleServer, E, A>,
    E: std::error::Error + Send + Sync + 'static,
{
    let session = Arc::new(session);
    serve_shared(session.clone(), transport).await?;
    if let Ok(session) = Arc::try_unwrap(session) {
        session.finish().await;
    }
    Ok(())
}

/// Serves `session` over `transport` until the agent disconnects, leaving
/// the session open for other connections or a review.
pub async fn serve_shared<T, E, A>(session: Arc<ShimSession>, transport: T) -> Result<(), String>
where
    T: IntoTransport<RoleServer, E, A>,
    E: std::error::Error + Send + Sync + 'static,
{
    let running = GuestpassServer::new(session)
        .serve(transport)
        .await
        .map_err(|e| e.to_string())?;
    let _ = running.waiting().await;
    Ok(())
}

#[derive(Clone)]
pub struct GuestpassServer {
    session: Arc<ShimSession>,
}

impl GuestpassServer {
    pub fn new(session: Arc<ShimSession>) -> GuestpassServer {
        GuestpassServer { session }
    }

    async fn request_item(&self, args: &JsonObject) -> CallToolResult {
        use guestpass_session::messages::ItemRequest;
        let text = |key: &str| args.get(key).and_then(Value::as_str).map(String::from);
        let reason = match text("reason") {
            Some(r) if !r.trim().is_empty() => r.chars().take(MAX_REASON_CHARS).collect::<String>(),
            _ => return error("give a one-sentence `reason` the reporter will see".into()),
        };
        let path = || text("path").ok_or("`path` is the exact project-relative path");
        let request = match text("tool").as_deref() {
            Some("read_file") => path().map(|path| ItemRequest::ReadFile { path }),
            Some("stat") => path().map(|path| ItemRequest::Stat { path }),
            Some("list_dir") => path().map(|path| ItemRequest::ListDir {
                path,
                depth: optional_usize(args, "depth")
                    .and_then(|d| u8::try_from(d).ok())
                    .unwrap_or(1),
            }),
            Some("run") => args
                .get("argv")
                .and_then(Value::as_array)
                .and_then(|argv| argv.iter().map(|a| a.as_str().map(String::from)).collect())
                .map(|argv| ItemRequest::Run { argv })
                .ok_or("`argv` is the exact command line as an array of strings"),
            _ => Err("`tool` is read_file, stat, list_dir or run"),
        };
        let request = match request {
            Ok(r) => r,
            Err(why) => return error(why.into()),
        };
        match self.session.request_item(request, &reason).await {
            Ok(item) => CallToolResult::structured(json!({
                "added": describe(&item),
                "note": "The reporter approved this item. Call its tool with this item ID and target."
            })),
            Err(why) => error(format!("not added: {why}")),
        }
    }

    fn list_items(&self, args: &JsonObject) -> CallToolResult {
        let tool = match args.get("tool") {
            None | Some(Value::Null) => None,
            Some(Value::String(name)) => match Tool::ALL.into_iter().find(|t| t.name() == name) {
                Some(tool) => Some(tool),
                None => return error(format!("unknown tool `{name}`")),
            },
            Some(_) => return error("`tool` must be a string".into()),
        };
        let offset = optional_usize(args, "offset").unwrap_or(0);
        let limit = optional_usize(args, "limit")
            .unwrap_or(MAX_PAGE)
            .min(MAX_PAGE);
        let matching: Vec<Item> = self
            .session
            .granted_items()
            .into_iter()
            .filter(|item| tool.is_none_or(|t| item.target.tool() == t))
            .collect();
        let page: Vec<Value> = matching
            .iter()
            .skip(offset)
            .take(limit)
            .map(describe)
            .collect();
        let next = offset.saturating_add(page.len());
        let mut listing = json!({ "items": page, "total": matching.len() });
        if next < matching.len() {
            listing["next_offset"] = json!(next);
        }
        CallToolResult::structured(listing)
    }

    /// The arguments of a call, as the agent gave them. Only their shape is
    /// checked here; [`ShimSession::call_named`] checks them against the item.
    fn call_args(tool: Tool, args: &JsonObject) -> Result<(u32, CallArgs), String> {
        let id = args
            .get(ITEM_ARG)
            .and_then(Value::as_u64)
            .and_then(|id| u32::try_from(id).ok())
            .filter(|&id| id > 0)
            .ok_or("`item` must be an item ID from list_items")?;
        let mut call =
            CallArgs::from([(ITEM_ARG.to_string(), ConstraintValue::Integer(id.into()))]);
        match tool {
            Tool::McpCall => {
                return Err(
                    "upstream tools require guestpass connect or a remote connection".into(),
                );
            }
            Tool::SshSign => {
                return Err("sign-ins come from `guestpass ssh-agent`, not from an agent".into());
            }
            Tool::EnvInfo => {}
            Tool::ListDir | Tool::ReadFile | Tool::Stat => {
                let path = args
                    .get(PATH_ARG)
                    .and_then(Value::as_str)
                    .ok_or("`path` must be the item's path, as list_items shows it")?;
                call.insert(PATH_ARG.into(), ConstraintValue::String(path.into()));
            }
            Tool::Run => {
                let argv: Option<Vec<ConstraintValue>> = args
                    .get(ARGV_ARG)
                    .and_then(Value::as_array)
                    .and_then(|argv| {
                        argv.iter()
                            .map(|a| a.as_str().map(|a| ConstraintValue::String(a.into())))
                            .collect()
                    });
                let argv = argv.ok_or("`argv` must be the item's argv, as list_items shows it")?;
                call.insert(ARGV_ARG.into(), ConstraintValue::List(argv));
            }
        }
        Ok((id, call))
    }

    async fn call(
        &self,
        tool: Tool,
        item: u32,
        args: CallArgs,
        context: &RequestContext<RoleServer>,
    ) -> CallToolResult {
        let call = self.session.call_named(tool, &args);
        tokio::pin!(call);
        let progress = context.meta.get_progress_token();
        let mut ticks = tokio::time::interval(PROGRESS_EVERY);
        ticks.tick().await;
        let mut waited = 0u32;
        let answer = loop {
            tokio::select! {
                answer = &mut call => break answer,
                // Dropping the call cancels it on the sharer's machine.
                () = context.ct.cancelled() => {
                    return error(guestpass_session::CANCELLED.into());
                }
                _ = ticks.tick(), if progress.is_some() => {
                    waited += 1;
                    if let Some(token) = progress.clone() {
                        let note = ProgressNotificationParam::new(token, f64::from(waited))
                            .with_message("waiting for the sharer's machine");
                        let _ = context.peer.notify_progress(note).await;
                    }
                }
            }
        };
        match answer {
            Ok(called) => match called.output {
                Ok(output) => result(&output),
                Err(failure) => error(format!("item {item} failed: {failure}")),
            },
            Err(reason) => error(format!("refused: {reason}")),
        }
    }
}

impl ServerHandler for GuestpassServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new("guestpass", env!("CARGO_PKG_VERSION")))
            .with_instructions(INSTRUCTIONS)
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        Ok(ListToolsResult::with_all_items(tools()))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let args = request.arguments.unwrap_or_default();
        let name = request.name.as_ref();
        if name == LIST_ITEMS {
            return Ok(self.list_items(&args).into());
        }
        if name == REQUEST_ITEM {
            return Ok(self.request_item(&args).await.into());
        }
        let Some(tool) = Tool::ALL.into_iter().find(|t| t.name() == name) else {
            return Err(ErrorData::invalid_params(
                format!("unknown tool `{name}`"),
                None,
            ));
        };
        let result = match GuestpassServer::call_args(tool, &args) {
            Ok((item, args)) => self.call(tool, item, args, &context).await,
            Err(reason) => error(reason),
        };
        Ok(result.into())
    }
}

fn tools() -> Vec<McpTool> {
    let item = json!({ "type": "integer", "minimum": 1, "description": "The item's ID, from list_items." });
    let path = json!({ "type": "string", "description": "The item's path, exactly as list_items shows it." });
    let read_only = ToolAnnotations::new().read_only(true).open_world(false);
    let tool = |name: &'static str, description: &'static str, schema: Value| {
        let Value::Object(schema) = schema else {
            unreachable!("tool schemas are objects")
        };
        McpTool::new(name, description, Arc::new(schema)).with_annotations(read_only.clone())
    };
    let item_and = |extra: Option<(&str, Value)>| {
        let mut properties = json!({ "item": item.clone() });
        let mut required = vec!["item"];
        if let Some((key, schema)) = extra {
            properties[key] = schema;
            required.push(key);
        }
        json!({ "type": "object", "properties": properties, "required": required, "additionalProperties": false })
    };
    vec![
        tool(
            LIST_ITEMS,
            "List the items the reporter approved: their IDs, tools and targets. Answered locally; nothing runs on the reporter's machine.",
            json!({
                "type": "object",
                "properties": {
                    "tool": { "type": "string", "enum": Tool::ALL.map(Tool::name), "description": "Only items for this tool." },
                    "offset": { "type": "integer", "minimum": 0 },
                    "limit": { "type": "integer", "minimum": 1, "maximum": MAX_PAGE }
                },
                "additionalProperties": false
            }),
        ),
        McpTool::new(
            REQUEST_ITEM,
            "Ask the reporter to approve one more item: a file to read, a path to stat, a directory to list, or a command to run. Name it exactly; patterns are not accepted. The reporter sees your reason and approves or declines; at most 5 requests per session. Only items the repository's policy allows can be asked for.",
            Arc::new(
                match json!({
                    "type": "object",
                    "properties": {
                        "tool": { "type": "string", "enum": ["read_file", "stat", "list_dir", "run"] },
                        "path": { "type": "string", "description": "For read_file, stat, list_dir: the path relative to the project root." },
                        "depth": { "type": "integer", "minimum": 1, "maximum": 3, "description": "For list_dir." },
                        "argv": { "type": "array", "items": { "type": "string" }, "description": "For run: the exact command line." },
                        "reason": { "type": "string", "maxLength": MAX_REASON_CHARS, "description": "One sentence for the reporter: why you need it." }
                    },
                    "required": ["tool", "reason"],
                    "additionalProperties": false
                }) {
                    Value::Object(schema) => schema,
                    _ => unreachable!("tool schemas are objects"),
                },
            ),
        ),
        tool(
            Tool::EnvInfo.name(),
            "OS and architecture; `versions`: the runtimes and package managers found installed on the machine, whether or not the project uses them, read from the files of each installation (one that is missing here may still be installed); `lockfiles`: the lockfiles in the project; `package_manager`: the `packageManager` field of package.json, null when it has none. No environment variables, and no program is run.",
            item_and(None),
        ),
        tool(
            Tool::ListDir.name(),
            "Names of the entries in one directory, to the item's depth. Secret files are left out.",
            item_and(Some(("path", path.clone()))),
        ),
        tool(
            Tool::ReadFile.name(),
            "The contents of one file, with secrets redacted, up to the item's size limit.",
            item_and(Some(("path", path.clone()))),
        ),
        tool(
            Tool::Stat.name(),
            "Type, size and symlink target of one path.",
            item_and(Some(("path", path))),
        ),
        tool(
            Tool::Run.name(),
            "Run one approved command line in a sandbox, offline unless the item says otherwise. Returns the exit code and redacted output.",
            item_and(Some((
                "argv",
                json!({ "type": "array", "items": { "type": "string" }, "description": "The item's argv, exactly as list_items shows it." }),
            ))),
        ),
    ]
}

/// What an agent needs to call `item`: its ID, tool and target.
fn describe(item: &Item) -> Value {
    let mut out = json!({ "item": item.id, "tool": item.target.tool().name() });
    match &item.target {
        Target::Mcp { .. } => {}
        Target::EnvInfo => {}
        Target::List { path, depth } => {
            out["path"] = json!(path);
            out["depth"] = json!(depth);
        }
        Target::Read {
            path, max_bytes, ..
        } => {
            out["path"] = json!(path);
            out["max_bytes"] = json!(max_bytes);
        }
        Target::Stat { path } => out["path"] = json!(path),
        Target::Run {
            argv,
            cwd,
            timeout_s,
            network,
            ..
        } => {
            out["argv"] = json!(argv);
            out["cwd"] = json!(cwd);
            out["timeout_s"] = json!(timeout_s);
            out["network"] = json!(network);
        }
        Target::Remote {
            name,
            host,
            argv,
            sudo,
            timeout_s,
            ..
        } => {
            out["name"] = json!(name);
            out["host"] = json!(host.alias);
            out["argv"] = json!(argv);
            out["sudo"] = json!(sudo);
            out["timeout_s"] = json!(timeout_s);
        }
        Target::SignIn { hosts, .. } => {
            out["hosts"] = json!(hosts.iter().map(|h| &h.alias).collect::<Vec<_>>());
        }
    }
    out
}

fn result(output: &ToolOutput) -> CallToolResult {
    let value = serde_json::to_value(output).unwrap_or(Value::Null);
    let mut result = CallToolResult::structured(value);
    // File text reads better as itself than as an escaped JSON string.
    if let ToolOutput::Read {
        text: Some(text),
        size,
        truncated,
        redactions,
    } = output
    {
        let truncated = if *truncated { ", truncated" } else { "" };
        result.content = vec![
            ContentBlock::text(format!("{size} bytes, {redactions} redactions{truncated}")),
            ContentBlock::text(text.clone()),
        ];
    }
    result
}

fn error(message: String) -> CallToolResult {
    CallToolResult::error(vec![ContentBlock::text(message)])
}

fn optional_usize(args: &JsonObject, key: &str) -> Option<usize> {
    args.get(key)
        .and_then(Value::as_u64)
        .and_then(|n| usize::try_from(n).ok())
}
