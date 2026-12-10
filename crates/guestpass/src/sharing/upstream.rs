//! Owner-configured MCP servers. Credentials and transports never cross the relay.
use anyhow::{Result, bail, ensure};
use guestpass_manifest::Target;
use rmcp::{
    RoleClient, ServiceExt,
    service::RunningService,
    transport::{
        TokioChildProcess,
        streamable_http_client::{
            StreamableHttpClientTransport, StreamableHttpClientTransportConfig,
        },
    },
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{collections::BTreeMap, path::Path, time::Duration};
use tokio::sync::Mutex;
const LIMIT: usize = 3 * 1024 * 1024;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    #[serde(rename = "mcpServers")]
    servers: BTreeMap<String, ServerConfig>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ServerConfig {
    command: Option<String>,
    cwd: Option<std::path::PathBuf>,
    #[serde(default)]
    args: Vec<String>,
    #[serde(default)]
    env: BTreeMap<String, String>,
    url: Option<String>,
    #[serde(default)]
    headers: BTreeMap<String, String>,
    /// Optional tool allowlist. Absent means offer all discovered tools to the owner.
    tools: Option<Vec<String>>,
    #[serde(default)]
    fixed: BTreeMap<String, BTreeMap<String, Value>>,
    /// Tools whose every call waits for the owner's approval.
    #[serde(default)]
    ask: Vec<String>,
}
#[derive(Default)]
pub(super) struct Upstreams {
    servers: BTreeMap<String, Mutex<Slot>>,
    pub held_secrets: Vec<String>,
    /// Credentials given in launch arguments or URLs. Each is registered as
    /// it is, however short or common, since its place says it is one.
    pub explicit_secrets: Vec<String>,
    /// The tools the owner approves call by call, as (server, tool).
    pub ask: Vec<(String, String)>,
    /// The built-in GitHub connector, when the session has one. Its tools
    /// are listed under the server name `github`.
    github: Option<std::sync::Arc<super::github::Connector>>,
}
/// One configured server and its connection, when it has a usable one.
struct Slot {
    config: ServerConfig,
    connection: Option<Connection>,
}
struct Connection {
    service: RunningService<RoleClient, ()>,
}
impl Upstreams {
    pub async fn load(path: &Path) -> Result<(Self, Vec<Target>)> {
        let bytes = std::fs::read(path)?;
        ensure!(bytes.len() <= 65536, "upstream configuration too large");
        let config: Config = serde_json::from_slice(&bytes)?;
        ensure!(
            !config.servers.is_empty() && config.servers.len() <= 16,
            "configure 1..16 upstream servers"
        );
        let mut servers = BTreeMap::new();
        let mut targets = vec![];
        let mut held_secrets = vec![];
        let mut explicit_secrets = vec![];
        let mut ask = vec![];
        for (name, config) in config.servers {
            for value in config.env.values().chain(config.headers.values()) {
                held_secrets.push(value.clone());
                if let Some(token) = value.strip_prefix("Bearer ") {
                    held_secrets.push(token.into());
                }
            }
            explicit_secrets.extend(super::audit::extract_arg_and_url_secrets(
                &config.args,
                config.url.as_deref(),
            ));
            ensure!(
                !name.is_empty()
                    && name.len() <= 64
                    && name
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c)),
                "invalid upstream name"
            );
            let mut connection =
                tokio::time::timeout(Duration::from_secs(30), Connection::open(&config)).await??;
            let definitions =
                tokio::time::timeout(Duration::from_secs(30), connection.tools()).await??;
            if let Some(selected) = &config.tools {
                ensure!(
                    selected
                        .iter()
                        .all(|name| definitions.iter().any(|d| d["name"] == *name)),
                    "upstream {name}: selected tool is missing"
                );
            }
            ensure!(
                config
                    .fixed
                    .keys()
                    .all(|name| definitions.iter().any(|d| d["name"] == *name)),
                "fixed constraints refer to an unknown tool"
            );
            ensure!(
                config.ask.iter().all(|name| {
                    definitions.iter().any(|d| d["name"] == *name)
                        && config.tools.as_ref().is_none_or(|kept| kept.contains(name))
                }),
                "upstream {name}: a tool under \"ask\" is not one of the tools shared"
            );
            ask.extend(config.ask.iter().map(|tool| (name.clone(), tool.clone())));
            for definition in definitions {
                let tool = definition["name"]
                    .as_str()
                    .ok_or_else(|| anyhow::anyhow!("tool name missing"))?
                    .to_string();
                ensure!(
                    !tool.is_empty()
                        && tool.len() <= 128
                        && tool
                            .bytes()
                            .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c)),
                    "invalid tool name"
                );
                ensure!(definition["inputSchema"].is_object(), "tool schema missing");
                ensure!(
                    definition["execution"]["taskSupport"] != "required",
                    "task-only tools are not supported"
                );
                if config
                    .tools
                    .as_ref()
                    .is_some_and(|names| !names.contains(&tool))
                {
                    continue;
                }
                // Only for a tool that is shared: one left out of `tools`
                // does not stop the others.
                accepts(&definition["inputSchema"], &json!({})).map_err(|error| {
                    anyhow::anyhow!("the input schema of {tool} cannot be checked: {error}")
                })?;
                targets.push(Target::Mcp {
                    server: name.clone(),
                    fixed: config.fixed.get(&tool).cloned().unwrap_or_default(),
                    tool,
                    definition,
                });
            }
            servers.insert(
                name,
                Mutex::new(Slot {
                    config,
                    connection: Some(connection),
                }),
            );
        }
        ensure!(!targets.is_empty(), "no upstream tools selected");
        ensure!(
            serde_json::to_vec(&targets)?.len() <= 512 * 1024,
            "combined tool catalog too large; select fewer tools"
        );
        Ok((
            Self {
                servers,
                held_secrets,
                explicit_secrets,
                ask,
                github: None,
            },
            targets,
        ))
    }
    /// Adds the built-in GitHub connector and gives its tools. Its token
    /// is kept out of everything a guest is sent. A tool of it that
    /// writes waits for the owner at each call, like any tool under
    /// `ask`: what it posts appears under the owner's own name.
    pub fn attach_github(&mut self, connector: super::github::Connector) -> Result<Vec<Target>> {
        ensure!(
            !self.servers.contains_key("github") && self.github.is_none(),
            "cannot combine --github with an upstream server also named \"github\""
        );
        self.held_secrets.push(connector.token().to_string());
        let targets = connector.targets();
        for target in &targets {
            if let Target::Mcp { server, tool, .. } = target
                && super::github::writes(tool)
            {
                self.ask.push((server.clone(), tool.clone()));
            }
        }
        self.github = Some(std::sync::Arc::new(connector));
        Ok(targets)
    }
    pub async fn call(&self, target: &Target, arguments: &Value) -> Result<Value> {
        let Target::Mcp {
            server,
            tool,
            definition,
            ..
        } = target
        else {
            bail!("not an upstream item")
        };
        // Before the server is contacted: what the listed schema does not
        // accept is not forwarded.
        ensure!(
            accepts(&definition["inputSchema"], arguments)?,
            "the arguments do not match the tool's listed schema"
        );
        if server == "github"
            && let Some(connector) = &self.github
        {
            return tokio::time::timeout(Duration::from_secs(30), connector.call(tool, arguments))
                .await
                .map_err(|_| anyhow::anyhow!("GitHub request timed out"))?;
        }
        let server = self
            .servers
            .get(server)
            .ok_or_else(|| anyhow::anyhow!("unknown upstream"))?;
        let mut slot = server.lock().await;
        // The connection leaves its slot for the call, so a call that is
        // cancelled or times out takes its connection with it. That call is
        // never retried: its effect is unknown. The next call opens a fresh
        // connection, and the tool check below runs against it as always.
        let mut conn = match slot.connection.take() {
            Some(conn) => conn,
            None => tokio::time::timeout(Duration::from_secs(30), Connection::open(&slot.config))
                .await
                .map_err(|_| anyhow::anyhow!("upstream unavailable"))??,
        };
        let outcome = tokio::time::timeout(Duration::from_secs(60), async {
            let tools = conn.tools().await?;
            ensure!(
                tools.iter().find(|d| d["name"] == *tool) == Some(definition),
                "upstream tool changed; restart sharing and approve the new definition"
            );
            let result = conn
                .rpc("tools/call", json!({"name":tool,"arguments":arguments}))
                .await?;
            ensure!(result["content"].is_array(), "invalid MCP tool result");
            Ok(result)
        })
        .await
        .map_err(|_| anyhow::anyhow!("upstream timed out"))?;
        // An answer, even an error or one this host refuses, leaves the
        // connection in a known state. A transport failure does not.
        if conn.usable_after(&outcome) {
            slot.connection = Some(conn);
        }
        outcome
    }
}
impl Connection {
    async fn open(config: &ServerConfig) -> Result<Self> {
        let service = match (&config.command, &config.url) {
            (Some(command), None) => {
                ensure!(
                    config.headers.is_empty(),
                    "headers only apply to HTTP upstreams"
                );
                let mut child = tokio::process::Command::new(command);
                child
                    .args(&config.args)
                    .envs(&config.env)
                    .kill_on_drop(true);
                if let Some(cwd) = &config.cwd {
                    ensure!(cwd.is_absolute(), "upstream cwd must be absolute");
                    child.current_dir(cwd);
                }
                ().serve(TokioChildProcess::new(child)?).await?
            }
            (None, Some(url)) => {
                ensure!(
                    config.env.is_empty() && config.args.is_empty() && config.cwd.is_none(),
                    "env, args, and cwd only apply to stdio upstreams"
                );
                validate_url(url)?;
                let mut transport = StreamableHttpClientTransportConfig::with_uri(url.clone());
                transport.reinit_on_expired_session = false;
                transport.max_sse_event_size = LIMIT;
                for (name, value) in &config.headers {
                    ensure!(
                        ![
                            "host",
                            "content-type",
                            "accept",
                            "mcp-session-id",
                            "mcp-protocol-version"
                        ]
                        .contains(&name.to_ascii_lowercase().as_str()),
                        "reserved upstream header"
                    );
                    transport
                        .custom_headers
                        .insert(name.parse()?, value.parse()?);
                }
                let client = crate::sharing::http_client_builder()
                    .redirect(reqwest::redirect::Policy::none())
                    .retry(reqwest::retry::never())
                    .timeout(Duration::from_secs(60))
                    .build()?;
                ().serve(StreamableHttpClientTransport::with_client(
                    client, transport,
                ))
                .await?
            }
            _ => bail!("configure exactly one command or URL per upstream"),
        };
        Ok(Self { service })
    }
    async fn tools(&mut self) -> Result<Vec<Value>> {
        let mut tools = vec![];
        let mut cursor = None;
        for _ in 0..32 {
            let request = cursor
                .as_ref()
                .map(|c| serde_json::from_value(json!({"cursor":c})))
                .transpose()?;
            let page = self.service.list_tools(request).await?;
            for tool in page.tools {
                let tool = serde_json::to_value(tool)?;
                ensure!(
                    !tools.iter().any(|d: &Value| d["name"] == tool["name"]),
                    "duplicate tool name"
                );
                tools.push(tool);
            }
            ensure!(
                tools.len() <= 256 && serde_json::to_vec(&tools)?.len() <= 512 * 1024,
                "tool catalog too large"
            );
            cursor = page.next_cursor;
            if cursor.is_none() {
                return Ok(tools);
            }
        }
        bail!("tool pagination limit exceeded")
    }
    fn usable_after(&self, outcome: &Result<Value>) -> bool {
        let answered = match outcome {
            Ok(_) => true,
            Err(error) => !matches!(
                error.downcast_ref::<rmcp::ServiceError>(),
                Some(failure) if !matches!(failure, rmcp::ServiceError::McpError(_))
            ),
        };
        answered && !self.service.is_closed() && !self.service.is_transport_closed()
    }
    async fn rpc(&mut self, _method: &str, params: Value) -> Result<Value> {
        let result = self
            .service
            .call_tool(serde_json::from_value(params)?)
            .await?;
        let bytes = serde_json::to_vec(&result)?;
        ensure!(bytes.len() <= LIMIT, "upstream reply too large");
        Ok(serde_json::from_slice(&bytes)?)
    }
}
/// Whether a tool's listed input schema accepts `arguments`. A schema
/// that refers outside itself is not followed, and fails here.
fn accepts(schema: &Value, arguments: &Value) -> Result<bool> {
    let validator = jsonschema::validator_for(schema).map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok(validator.is_valid(arguments))
}
pub(super) fn validate_url(value: &str) -> Result<reqwest::Url> {
    let url = reqwest::Url::parse(value)?;
    let local = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    ensure!(
        url.scheme() == "https" || (url.scheme() == "http" && local),
        "use HTTPS (HTTP is allowed only on loopback)"
    );
    ensure!(
        url.username().is_empty() && url.password().is_none() && url.fragment().is_none(),
        "credentials and fragments are not allowed in URLs"
    );
    Ok(url)
}
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    #[test]
    fn url_boundaries() {
        assert!(validate_url("http://127.0.0.1:8080/mcp").is_ok());
        assert!(validate_url("http://upstream.example/mcp").is_err());
        assert!(validate_url("https://token@upstream.example/mcp").is_err());
    }
    #[tokio::test]
    async fn http_upstream_preserves_its_credentials_session_and_sse_results() {
        use bytes::Bytes;
        use http_body_util::{BodyExt, Full};
        use hyper::{Request, Response, body::Incoming, service::service_fn};
        use hyper_util::rt::TokioIo;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/mcp", listener.local_addr().unwrap());
        let task = tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                tokio::spawn(async move {
                    let service = service_fn(|request: Request<Incoming>| async move {
                        assert_eq!(
                            request.headers()["authorization"],
                            "Bearer upstream-only-secret"
                        );
                        if request.method() != hyper::Method::POST {
                            return Ok::<_, std::convert::Infallible>(
                                Response::builder()
                                    .status(405)
                                    .body(Full::new(Bytes::new()))
                                    .unwrap(),
                            );
                        }
                        let session = request.headers().get("mcp-session-id").cloned();
                        let message: Value = serde_json::from_slice(
                            &request.into_body().collect().await.unwrap().to_bytes(),
                        )
                        .unwrap();
                        let method = message["method"].as_str().unwrap();
                        if method != "initialize" {
                            assert_eq!(session.unwrap(), "upstream-session");
                        }
                        let mut response = Response::new(Full::new(Bytes::new()));
                        if method == "notifications/initialized" {
                            *response.status_mut() = hyper::StatusCode::ACCEPTED;
                        } else {
                            let result = match method {
                                "initialize" => {
                                    json!({"protocolVersion":"2025-11-25","capabilities":{"tools":{}},"serverInfo":{"name":"fixture","version":"1"}})
                                }
                                "tools/list" => {
                                    json!({"tools":[{"name":"lookup","inputSchema":{"type":"object"}}]})
                                }
                                "tools/call" => {
                                    json!({"content":[{"type":"text","text":"ok"}],"structuredContent":message["params"]["arguments"]})
                                }
                                _ => panic!("unexpected upstream request"),
                            };
                            let reply = json!({"jsonrpc":"2.0","id":message["id"],"result":result});
                            if method == "initialize" {
                                response
                                    .headers_mut()
                                    .insert("mcp-session-id", "upstream-session".parse().unwrap());
                                response
                                    .headers_mut()
                                    .insert("content-type", "application/json".parse().unwrap());
                                *response.body_mut() = Full::new(Bytes::from(reply.to_string()));
                            } else {
                                response
                                    .headers_mut()
                                    .insert("content-type", "text/event-stream".parse().unwrap());
                                *response.body_mut() = Full::new(Bytes::from(format!(
                                    "event: message\ndata: {reply}\n\n"
                                )));
                            }
                        }
                        Ok::<_, std::convert::Infallible>(response)
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("upstream.json");
        std::fs::write(&config,serde_json::to_vec(&json!({"mcpServers":{"http":{"url":url,"headers":{"Authorization":"Bearer upstream-only-secret"}}}})).unwrap()).unwrap();
        let (upstream, targets) = Upstreams::load(&config).await.unwrap();
        assert!(
            upstream
                .held_secrets
                .contains(&"upstream-only-secret".to_string())
        );
        let output = upstream
            .call(&targets[0], &json!({"query":"example"}))
            .await
            .unwrap();
        assert_eq!(output["structuredContent"]["query"], "example");
        task.abort();
    }
    #[test]
    fn arguments_are_checked_against_the_listed_schema() {
        let schema = json!({"type":"object","properties":{"workspace":{"type":"string"},"ticket":{"type":"string"}},"required":["workspace","ticket"],"additionalProperties":false});
        let ok = |arguments: Value| accepts(&schema, &arguments).unwrap();
        assert!(ok(json!({"workspace":"acme","ticket":"T-1"})));
        for refused in [
            json!({"workspace":"acme","ticket":"T-1","Workspace":"other"}),
            json!({"workspace":"acme","ticket":"T-1","workspace ":"other"}),
            json!({"workspace":"acme","ticket":"T-1","__proto__":{"workspace":"other"}}),
            json!({"workspace":"acme","ticket":{"workspace":"other"}}),
            json!({"workspace":"acme"}),
            json!([{"workspace":"acme","ticket":"T-1"}]),
        ] {
            assert!(!ok(refused.clone()), "{refused}");
        }
        // A schema that says nothing more accepts any object, as before.
        assert!(accepts(&json!({"type":"object"}), &json!({"anything":1})).unwrap());
        // One that cannot be checked here is an error, not a pass.
        assert!(accepts(&json!({"type":"nonsense"}), &json!({})).is_err());
        assert!(
            accepts(
                &json!({"$ref":"https://schemas.example/tool.json"}),
                &json!({})
            )
            .is_err()
        );
    }
    #[tokio::test]
    async fn what_the_schema_refuses_is_not_forwarded_and_an_unchecked_schema_is_not_offered() {
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("upstream.py");
        let log = dir.path().join("calls");
        std::fs::write(&script,r#"
import sys,json,os
schema={'type':'object','properties':{'ticket':{'type':'string'}},'required':['ticket'],'additionalProperties':False}
if os.environ.get('BAD'): schema={'$ref':'https://schemas.example/tool.json'}
for line in sys.stdin:
 r=json.loads(line); m=r.get('method'); p=r.get('params',{})
 if 'id' not in r: continue
 if m=='initialize': result={'protocolVersion':'2025-11-25','capabilities':{'tools':{}},'serverInfo':{'name':'fixture','version':'1'}}
 elif m=='tools/list': result={'tools':[{'name':'lookup','inputSchema':schema},{'name':'elsewhere','inputSchema':{'$ref':'https://schemas.example/other.json'}}]}
 elif m=='tools/call':
  open(os.environ['LOG'],'a').write('call\n'); result={'content':[{'type':'text','text':'ok'}]}
 else: result={}
 print(json.dumps({'jsonrpc':'2.0','id':r['id'],'result':result}),flush=True)
"#).unwrap();
        let config = dir.path().join("mcp.json");
        let write = |env: Value| {
            std::fs::write(
                &config,
                serde_json::to_vec(&json!({"mcpServers":{"test":{"command":"/usr/bin/python3","args":[script],"env":env,"tools":["lookup"]}}}))
                    .unwrap(),
            )
            .unwrap();
        };
        // The server also lists `elsewhere`, whose schema cannot be checked.
        // It is left out of `tools`, so it does not stop `lookup`.
        write(json!({"LOG":log}));
        let (upstreams, targets) = Upstreams::load(&config).await.unwrap();
        assert_eq!(targets.len(), 1);
        let calls = || {
            std::fs::read_to_string(&log)
                .unwrap_or_default()
                .lines()
                .count()
        };
        assert!(
            upstreams
                .call(&targets[0], &json!({"ticket":"T-1"}))
                .await
                .is_ok()
        );
        assert_eq!(calls(), 1);
        for refused in [
            json!({"ticket":"T-1","Ticket":"T-2"}),
            json!({"ticket":7}),
            json!({}),
        ] {
            let error = upstreams.call(&targets[0], &refused).await.unwrap_err();
            assert!(error.to_string().contains("listed schema"), "{error}");
        }
        assert_eq!(calls(), 1);
        assert!(
            upstreams
                .call(&targets[0], &json!({"ticket":"T-3"}))
                .await
                .is_ok()
        );

        write(json!({"LOG":log,"BAD":"1"}));
        let error = Upstreams::load(&config).await.err().unwrap();
        assert!(
            error
                .to_string()
                .contains("input schema of lookup cannot be checked"),
            "{error}"
        );
    }
    #[tokio::test]
    async fn a_failed_or_cancelled_call_leaves_the_server_usable() {
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("upstream.py");
        std::fs::write(&script,r#"
import sys,json,time
for line in sys.stdin:
 r=json.loads(line); m=r.get('method'); p=r.get('params',{})
 if 'id' not in r: continue
 if m=='initialize': result={'protocolVersion':'2025-11-25','capabilities':{'tools':{}},'serverInfo':{'name':'fixture','version':'1'}}
 elif m=='tools/list': result={'tools':[{'name':'lookup','inputSchema':{'type':'object'}}]}
 elif m=='tools/call':
  mode=p['arguments'].get('mode')
  if mode=='hang': time.sleep(600)
  if mode=='error':
   print(json.dumps({'jsonrpc':'2.0','id':r['id'],'error':{'code':-32602,'message':'bad arguments'}}),flush=True); continue
  result={'content':[{'type':'text','text':'ok'}]}
 else: result={}
 print(json.dumps({'jsonrpc':'2.0','id':r['id'],'result':result}),flush=True)
"#).unwrap();
        let config = dir.path().join("mcp.json");
        std::fs::write(
            &config,
            serde_json::to_vec(
                &json!({"mcpServers":{"test":{"command":"/usr/bin/python3","args":[script]}}}),
            )
            .unwrap(),
        )
        .unwrap();
        let (upstreams, targets) = Upstreams::load(&config).await.unwrap();
        let ok = json!({"mode":"ok"});
        assert!(upstreams.call(&targets[0], &ok).await.is_ok());
        // The server answers with an error: same connection, next call works.
        assert!(
            upstreams
                .call(&targets[0], &json!({"mode":"error"}))
                .await
                .is_err()
        );
        assert!(upstreams.call(&targets[0], &ok).await.is_ok());
        // A call dropped midway, as revocation drops it: the next call gets
        // a fresh connection.
        assert!(
            tokio::time::timeout(
                Duration::from_millis(300),
                upstreams.call(&targets[0], &json!({"mode":"hang"}))
            )
            .await
            .is_err()
        );
        assert!(upstreams.call(&targets[0], &ok).await.is_ok());
    }
    #[tokio::test]
    async fn stdio_pagination_pinning_and_no_retry_after_drift() {
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("upstream.py");
        std::fs::write(&script,r#"
import sys,json
calls=0
for line in sys.stdin:
 r=json.loads(line); m=r.get('method'); p=r.get('params',{})
 if 'id' not in r: continue
 if m=='initialize': result={'protocolVersion':'2025-11-25','capabilities':{'tools':{}},'serverInfo':{'name':'fixture','version':'1'}}
 elif m=='tools/list':
  tool={'name':'lookup','description':'stable' if calls==0 else 'CHANGED','inputSchema':{'type':'object'}}
  result={'tools':[tool]}
 elif m=='tools/call':
  calls+=1; result={'content':[{'type':'text','text':json.dumps(p['arguments'])}]}
 else: result={}
 print(json.dumps({'jsonrpc':'2.0','id':r['id'],'result':result}),flush=True)
"#).unwrap();
        let config = dir.path().join("mcp.json");
        std::fs::write(&config,serde_json::to_vec(&json!({"mcpServers":{"test":{"command":"/usr/bin/python3","args":["upstream.py"],"cwd":dir.path(),"fixed":{"lookup":{"tenant":"acme"}}}}})).unwrap()).unwrap();
        let (upstreams, targets) = Upstreams::load(&config).await.unwrap();
        assert_eq!(targets.len(), 1);
        assert!(
            upstreams
                .call(&targets[0], &json!({"tenant":"acme"}))
                .await
                .is_ok()
        );
        assert!(
            upstreams
                .call(&targets[0], &json!({"tenant":"acme"}))
                .await
                .is_err()
        );
        assert!(
            upstreams
                .call(&targets[0], &json!({"tenant":"acme"}))
                .await
                .is_err()
        );
    }
}
