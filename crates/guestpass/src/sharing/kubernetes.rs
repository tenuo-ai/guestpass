//! A deliberately small Kubernetes API surface. No arbitrary URLs, exec, proxy,
//! secrets, writes, watches, or guest-selected cluster/namespace/credentials.
use anyhow::{Result, bail, ensure};
use clap::Args;
use rmcp::{ServerHandler, ServiceExt};
use serde_json::{Value, json};
use std::{
    io::Read,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

const SA: &str = "/var/run/secrets/kubernetes.io/serviceaccount";
const MAX_BODY: usize = 1024 * 1024;
/// A page of a namespace listing. Full pod objects run to tens of
/// kilobytes each, so a page gets more room than a single object.
const MAX_LIST_BODY: usize = 4 * 1024 * 1024;
/// Objects per listing page, and pages per scan: 1,000 objects in all.
const SCAN_PAGE: usize = 50;
const SCAN_PAGES: usize = 20;
/// Application objects whose events are fetched one by one when the
/// namespace has too many events to read whole.
const EVENT_OBJECTS: usize = 100;
/// How many of those requests run at once.
const EVENT_REQUESTS: usize = 8;
/// Room for event summaries in one result. The MCP reply carries a result
/// twice, as text and as structured content, and the host accepts 3 MiB
/// for one upstream reply.
const EVENT_BYTES: usize = 768 * 1024;
const MAX_LOG: usize = 32768;
const RESOURCES: [&str; 6] = [
    "pods",
    "deployments",
    "replicasets",
    "statefulsets",
    "daemonsets",
    "jobs",
];
#[derive(Args, Clone)]
pub struct Kubernetes {
    /// Fixed namespace. Guests cannot override it.
    #[arg(long)]
    namespace: String,
    /// Restrict to this Deployment and its controller-owned ReplicaSets/pods.
    #[arg(long)]
    deployment: Option<String>,
    /// HTTPS API-server origin. HTTP is accepted only on literal loopback for tests.
    #[arg(long, default_value = "https://kubernetes.default.svc")]
    api_server: String,
    /// Projected service-account token, reread on each request for rotation.
    #[arg(
        long,
        default_value = "/var/run/secrets/kubernetes.io/serviceaccount/token"
    )]
    token_file: PathBuf,
    /// PEM CA bundle. Uses the in-cluster CA when omitted.
    #[arg(long)]
    ca_file: Option<PathBuf>,
    /// Offer bounded pod logs. Requires separate pods/log RBAC permission.
    #[arg(long)]
    allow_logs: bool,
    /// Offer API version/readiness. Requires separate non-resource RBAC permission.
    #[arg(long)]
    allow_cluster_health: bool,
}
#[derive(Clone)]
struct Connector {
    config: Arc<Kubernetes>,
    origin: reqwest::Url,
    http: reqwest::Client,
    deployment_uid: Option<String>,
}
fn read_bounded(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take((limit + 1) as u64)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= limit,
        "credential or CA file exceeds size limit"
    );
    Ok(bytes)
}
/// A namespace: a name that is also one DNS label, at most 63 bytes and
/// without a dot.
pub(super) fn namespace(value: &str) -> Result<&str> {
    name(value)?;
    ensure!(
        value.len() <= 63 && !value.contains('.'),
        "a namespace is at most 63 characters, without a dot"
    );
    Ok(value)
}

/// An API server: an origin only, such as `https://k8s.example.com:6443`,
/// with no path, user, query or fragment.
pub(super) fn api_origin(value: &str) -> Result<reqwest::Url> {
    let origin =
        anyhow::Context::context(reqwest::Url::parse(value), "the API server must be a URL")?;
    ensure!(
        origin.host_str().is_some()
            && origin.username().is_empty()
            && origin.password().is_none()
            && origin.path() == "/"
            && origin.query().is_none()
            && origin.fragment().is_none(),
        "the API server must be an origin only, such as https://k8s.example.com:6443"
    );
    Ok(origin)
}

pub(super) fn name(value: &str) -> Result<&str> {
    ensure!(
        !value.is_empty()
            && value.len() <= 253
            && value.split('.').all(|part| !part.is_empty()
                && part.len() <= 63
                && part.as_bytes()[0].is_ascii_alphanumeric()
                && part.as_bytes()[part.len() - 1].is_ascii_alphanumeric()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')),
        "expected a Kubernetes resource name"
    );
    Ok(value)
}
fn resource_path(resource: &str) -> Result<&'static str> {
    match resource {
        "pods" | "events" => Ok("api/v1"),
        "deployments" | "replicasets" | "statefulsets" | "daemonsets" => Ok("apis/apps/v1"),
        "jobs" => Ok("apis/batch/v1"),
        _ => bail!("unsupported resource; only diagnostic workload resources are available"),
    }
}
fn number(args: &Value, key: &str, default: u64, max: u64) -> Result<u64> {
    let value = match args.get(key) {
        Some(v) => v
            .as_u64()
            .ok_or_else(|| anyhow::anyhow!("{key} must be an integer"))?,
        None => default,
    };
    ensure!(
        value > 0 && value <= max,
        "{key} must be between 1 and {max}"
    );
    Ok(value)
}
// Avoid returning pod environment variables, annotations, volumes, managedFields,
// command arguments or embedded workload templates. Free-text diagnostics can
// still contain sensitive application information; owners must choose recipients.
fn summary(value: &Value) -> Value {
    let meta = &value["metadata"];
    let mut result = json!({"kind":value["kind"],"name":meta["name"],"namespace":meta["namespace"],
        "uid":meta["uid"],"generation":meta["generation"],"created":meta["creationTimestamp"]});
    let status_keys = [
        "phase",
        "reason",
        "conditions",
        "observedGeneration",
        "replicas",
        "readyReplicas",
        "availableReplicas",
        "unavailableReplicas",
        "updatedReplicas",
        "currentReplicas",
        "numberReady",
        "numberAvailable",
        "desiredNumberScheduled",
        "currentNumberScheduled",
        "active",
        "succeeded",
        "failed",
        "startTime",
        "completionTime",
    ];
    let mut status = serde_json::Map::new();
    for key in status_keys {
        if let Some(v) = value["status"].get(key) {
            status.insert(key.into(), v.clone());
        }
    }
    result["status"] = Value::Object(status);
    summary_containers(value, &mut result);
    if let Some(controller) = meta["ownerReferences"]
        .as_array()
        .and_then(|refs| refs.iter().find(|r| r["controller"] == true))
    {
        result["controller"] =
            json!({"kind":controller["kind"],"name":controller["name"],"uid":controller["uid"]});
    }
    summary_event(value, &mut result);
    result
}

fn container_summary(c: &Value) -> Value {
    let mut out = json!({
        "name": c["name"],
        "ready": c["ready"],
        "restartCount": c["restartCount"],
        "image": c["image"],
        "imageID": c["imageID"],
        "state": c["state"],
    });
    if let Some(last) = c
        .get("lastState")
        .filter(|v| v.as_object().is_some_and(|m| !m.is_empty()))
    {
        out["lastState"] = last.clone();
    }
    out
}

fn event_timestamp(value: &Value) -> &Value {
    for candidate in [
        &value["lastTimestamp"],
        &value["series"]["lastObservedTime"],
        &value["eventTime"],
        &value["firstTimestamp"],
    ] {
        if candidate.as_str().is_some_and(|s| !s.is_empty()) {
            return candidate;
        }
    }
    &Value::Null
}

/// Parse an RFC 3339 timestamp (`YYYY-MM-DDTHH:MM:SS[.frac](Z|±HH:MM)`) into
/// `(unix_seconds, nanoseconds)` for chronological event sorting across mixed
/// second- and microsecond-precision Kubernetes events.
pub(super) fn parse_rfc3339_sort_key(ts: &str) -> Option<(i64, u32)> {
    let b = ts.as_bytes();
    if b.len() < 20
        || b[4] != b'-'
        || b[7] != b'-'
        || !matches!(b[10], b'T' | b't' | b' ')
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let year: i64 = ts.get(0..4)?.parse().ok()?;
    let month: u32 = ts.get(5..7)?.parse().ok()?;
    let day: u32 = ts.get(8..10)?.parse().ok()?;
    let hour: i64 = ts.get(11..13)?.parse().ok()?;
    let minute: i64 = ts.get(14..16)?.parse().ok()?;
    let second: i64 = ts.get(17..19)?.parse().ok()?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=60).contains(&second)
    {
        return None;
    }
    let mut rest = ts.get(19..)?;
    let mut nanos: u32 = 0;
    if let Some(after_dot) = rest.strip_prefix('.') {
        let digits = after_dot.bytes().take_while(|c| c.is_ascii_digit()).count();
        if digits == 0 {
            return None;
        }
        let frac = &after_dot[..digits];
        let mut scale = 100_000_000u32;
        for ch in frac.bytes().take(9) {
            nanos += u32::from(ch - b'0') * scale;
            scale /= 10;
        }
        rest = &after_dot[digits..];
    }
    let offset_secs: i64 = if rest == "Z" || rest == "z" {
        0
    } else if rest.len() == 6
        && matches!(rest.as_bytes()[0], b'+' | b'-')
        && rest.as_bytes()[3] == b':'
    {
        let sign = if rest.as_bytes()[0] == b'+' { 1 } else { -1 };
        let oh: i64 = rest.get(1..3)?.parse().ok()?;
        let om: i64 = rest.get(4..6)?.parse().ok()?;
        if !(0..=23).contains(&oh) || !(0..=59).contains(&om) {
            return None;
        }
        sign * (oh * 3600 + om * 60)
    } else {
        return None;
    };
    // Civil date to days since 1970-01-01 (Howard Hinnant's algorithm).
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = i64::from(month);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let unix_secs = days * 86_400 + hour * 3600 + minute * 60 + second - offset_secs;
    Some((unix_secs, nanos))
}

fn parse_k8s_bad_request(body: &[u8], token: &str) -> Option<String> {
    let text = String::from_utf8_lossy(body);
    let value: Value = serde_json::from_str(&text).ok()?;
    if value["kind"].as_str() != Some("Status") {
        return None;
    }
    let raw = value["message"].as_str()?;
    // Redact both before and after control-character stripping so neither JSON
    // escapes (e.g. \u0073...) nor injected control chars can reconstruct the
    // bearer token.
    let scrubbed = if token.is_empty() {
        raw.to_string()
    } else {
        raw.replace(token, "[redacted]")
    };
    let cleaned: String = scrubbed
        .chars()
        .map(|c| {
            if matches!(c, '\n' | '\r' | '\t') {
                ' '
            } else {
                c
            }
        })
        .filter(|c| !c.is_control())
        .collect();
    let cleaned = if token.is_empty() {
        cleaned
    } else {
        cleaned.replace(token, "[redacted]")
    };
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut out: String = trimmed.chars().take(240).collect();
    if trimmed.chars().count() > 240 {
        out.push_str("...");
    }
    Some(out)
}

fn summary_containers(value: &Value, result: &mut Value) {
    if let Some(containers) = value["status"]["containerStatuses"].as_array() {
        result["containers"] = json!(containers.iter().map(container_summary).collect::<Vec<_>>());
    }
    if let Some(init_containers) = value["status"]["initContainerStatuses"]
        .as_array()
        .filter(|arr| !arr.is_empty())
    {
        result["initContainers"] = json!(
            init_containers
                .iter()
                .map(container_summary)
                .collect::<Vec<_>>()
        );
    }
}

fn summary_event(value: &Value, result: &mut Value) {
    if value.get("involvedObject").is_some() {
        result["event"] = json!({
            "type": value["type"],
            "reason": value["reason"],
            "message": value["message"],
            "count": value["count"],
            "lastTimestamp": event_timestamp(value),
            "object": {
                "kind": value["involvedObject"]["kind"],
                "name": value["involvedObject"]["name"],
            }
        });
    }
}
impl Connector {
    fn new(config: Kubernetes) -> Result<Self> {
        namespace(&config.namespace)?;
        if let Some(deployment) = &config.deployment {
            name(deployment)?;
            ensure!(
                !config.allow_cluster_health,
                "application scope excludes cluster health"
            );
        }
        let origin = api_origin(&config.api_server)?;
        ensure!(
            origin.scheme() == "https"
                || (origin.scheme() == "http"
                    && matches!(origin.host_str(), Some("127.0.0.1" | "[::1]"))),
            "API server requires HTTPS (literal loopback HTTP is test-only)"
        );
        let mut http = super::http_client_builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(15));
        if origin.scheme() == "https" {
            let ca = config
                .ca_file
                .clone()
                .unwrap_or_else(|| PathBuf::from(format!("{SA}/ca.crt")));
            for certificate in reqwest::Certificate::from_pem_bundle(&read_bounded(&ca, 65536)?)? {
                http = http.add_root_certificate(certificate);
            }
        }
        // Fail before advertising tools if credentials are unavailable.
        ensure!(
            !read_bounded(&config.token_file, 16384)?.is_empty(),
            "service-account token is empty"
        );
        Ok(Self {
            config: Arc::new(config),
            origin,
            http: http.build()?,
            deployment_uid: None,
        })
    }
    fn definitions(&self) -> Vec<Value> {
        let resources: &[&str] = if self.config.deployment.is_some() {
            &["deployments", "replicasets", "pods"]
        } else {
            &RESOURCES
        };
        let resource = json!({"type":"string","enum":resources});
        let resource_name = json!({"type":"string","description":"Exact Kubernetes resource name"});
        let cursor = json!({"type":"string","maxLength":4096,"description":"Opaque next_page returned by a previous list; omit for the first page"});
        let mut definitions = vec![
            (
                "k8s_list",
                "List workload status summaries; up to 100 objects per page",
                json!({"resource":resource,"continue":cursor}),
                vec!["resource"],
            ),
            (
                "k8s_get",
                "Get one workload status summary; excludes spec/environment/annotations",
                json!({"resource":resource,"name":resource_name}),
                vec!["resource", "name"],
            ),
            (
                "k8s_events",
                "List namespace events; up to 100 objects per page",
                json!({"continue":cursor}),
                vec![],
            ),
        ];
        if self.config.allow_logs {
            definitions.push((
                "k8s_pod_logs",
                "Read bounded pod logs: at most 32 KiB, 1000 lines, 24 hours; no follow",
                json!({
                    "pod": resource_name,
                    "container": {
                        "type": "string",
                        "description": "Container name; required when the pod has more than one container (see k8s_get)."
                    },
                    "tail_lines": {"type": "integer", "minimum": 1, "maximum": 1000, "default": 200},
                    "since_seconds": {"type": "integer", "minimum": 1, "maximum": 86400, "default": 3600},
                    "previous": {"type": "boolean", "default": false}
                }),
                vec!["pod"],
            ));
        }
        if self.config.allow_cluster_health {
            definitions.push((
                "k8s_api_health",
                "Read the API server version and readiness; no node or etcd access",
                json!({}),
                vec![],
            ));
        }
        let mut scope = format!(
            "Owner-fixed API: {}; namespace: {}",
            self.origin, self.config.namespace
        );
        if let Some(deployment) = &self.config.deployment {
            scope.push_str(&format!(
                "; Deployment: {deployment}; pinned UID: {}",
                self.deployment_uid.as_deref().unwrap_or("not initialized")
            ));
        }
        definitions.into_iter().map(|(tool,description,mut properties,required)| {
            let description = if self.config.deployment.is_some() {
                if let Some(fields) = properties.as_object_mut() { fields.remove("continue"); }
                match tool {
                    "k8s_list" => "List approved application workload summaries; bounded complete scan, no pagination",
                    "k8s_events" => "List only events referencing approved application object UIDs",
                    _ => description,
                }
            } else { description };
            json!({"name":tool,"description":format!("{description}. {scope}."),"inputSchema":{"type":"object","properties":properties,"required":required,"additionalProperties":false},"annotations":{"readOnlyHint":true,"destructiveHint":false,"idempotentHint":true,"openWorldHint":true}}) }).collect()
    }
    async fn get(
        &self,
        path: &str,
        query: &[(&str, String)],
        limit: usize,
        health: bool,
    ) -> Result<(u16, String)> {
        let token = String::from_utf8(read_bounded(&self.config.token_file, 16384)?)?;
        let token = token.trim();
        ensure!(!token.is_empty(), "service-account token is empty");
        let mut response = self
            .http
            .get(self.origin.join(path)?)
            .bearer_auth(token)
            .query(query)
            .send()
            .await
            .map_err(|_| anyhow::anyhow!("Kubernetes API unreachable or TLS validation failed"))?;
        let status = response.status().as_u16();
        match status {
            200 => {}
            503 if health => {}
            400 => {
                let mut err_bytes = Vec::new();
                while let Ok(Some(chunk)) = response.chunk().await {
                    let take = 4096usize.saturating_sub(err_bytes.len());
                    if take == 0 {
                        break;
                    }
                    err_bytes.extend_from_slice(&chunk[..chunk.len().min(take)]);
                }
                if let Some(message) = parse_k8s_bad_request(&err_bytes, token) {
                    bail!("Kubernetes API rejected the request (HTTP 400): {message}");
                }
                bail!("Kubernetes API returned HTTP 400");
            }
            401 => bail!("Kubernetes credential expired or invalid; check the projected token"),
            403 => bail!("Kubernetes RBAC denied this operation; check the namespace RoleBinding"),
            404 => bail!("Kubernetes resource not found in the configured namespace"),
            410 => bail!("Kubernetes page cursor expired; retry without continue"),
            429 => bail!("Kubernetes API rate limited the request; retry later"),
            _ => bail!("Kubernetes API returned HTTP {status}"),
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| anyhow::anyhow!("Kubernetes response interrupted"))?
        {
            ensure!(
                bytes.len() + chunk.len() <= limit,
                "Kubernetes response exceeds the configured limit"
            );
            bytes.extend_from_slice(&chunk);
        }
        // In addition to host-side redaction, never return our API credential even
        // if a misconfigured API/log endpoint echoes it back.
        Ok((
            status,
            String::from_utf8_lossy(&bytes).replace(token, "[redacted]"),
        ))
    }
    async fn invoke(&self, tool: &str, args: Value) -> Result<Value> {
        let definition = self
            .definitions()
            .into_iter()
            .find(|d| d["name"] == tool)
            .ok_or_else(|| anyhow::anyhow!("tool not offered by this connector"))?;
        let object = args
            .as_object()
            .ok_or_else(|| anyhow::anyhow!("arguments must be an object"))?;
        let properties = definition["inputSchema"]["properties"]
            .as_object()
            .ok_or_else(|| anyhow::anyhow!("invalid tool definition"))?;
        ensure!(
            object.keys().all(|key| properties.contains_key(key)),
            "unexpected argument; cluster and namespace are fixed by the owner"
        );
        if self.config.deployment.is_some() {
            return self.invoke_application(tool, &args).await;
        }
        if tool == "k8s_api_health" {
            let (_, version) = self.get("version", &[], 16384, false).await?;
            let (status, ready) = self.get("readyz", &[], 16384, true).await?;
            return Ok(
                json!({"version":serde_json::from_str::<Value>(&version)?,"ready":status == 200,"readiness":ready}),
            );
        }
        let (resource, suffix, query, limit) = if tool == "k8s_pod_logs" {
            let pod = name(args["pod"].as_str().unwrap_or(""))?;
            let mut query = vec![
                (
                    "tailLines",
                    number(&args, "tail_lines", 200, 1000)?.to_string(),
                ),
                (
                    "sinceSeconds",
                    number(&args, "since_seconds", 3600, 86400)?.to_string(),
                ),
                ("limitBytes", MAX_LOG.to_string()),
                ("timestamps", "true".into()),
                ("follow", "false".into()),
            ];
            if let Some(container) = args.get("container") {
                query.push(("container", name(container.as_str().unwrap_or(""))?.into()));
            }
            if let Some(previous) = args.get("previous") {
                query.push((
                    "previous",
                    previous
                        .as_bool()
                        .ok_or_else(|| anyhow::anyhow!("previous must be boolean"))?
                        .to_string(),
                ));
            }
            ("pods", format!("/{pod}/log"), query, MAX_LOG)
        } else {
            let resource = if tool == "k8s_events" {
                "events"
            } else {
                args["resource"].as_str().unwrap_or("")
            };
            ensure!(
                tool == "k8s_events" || RESOURCES.contains(&resource),
                "unsupported workload resource"
            );
            if tool == "k8s_get" {
                (
                    resource,
                    format!("/{}", name(args["name"].as_str().unwrap_or(""))?),
                    vec![],
                    MAX_BODY,
                )
            } else {
                let mut query = vec![("limit", "100".into())];
                if let Some(cursor) = args.get("continue") {
                    let cursor = cursor
                        .as_str()
                        .ok_or_else(|| anyhow::anyhow!("continue must be a string"))?;
                    ensure!(cursor.len() <= 4096, "continue exceeds size limit");
                    query.push(("continue", cursor.into()));
                }
                (resource, String::new(), query, MAX_BODY)
            }
        };
        let path = format!(
            "{}/namespaces/{}/{}{}",
            resource_path(resource)?,
            self.config.namespace,
            resource,
            suffix
        );
        let (_, text) = self.get(&path, &query, limit, false).await?;
        if tool == "k8s_pod_logs" {
            return Ok(
                json!({"namespace":self.config.namespace,"pod":args["pod"],"logs":text,"bounded":true,"max_bytes":MAX_LOG}),
            );
        }
        let value: Value = serde_json::from_str(&text)?;
        if tool == "k8s_get" {
            return Ok(summary(&value));
        }
        let items = value["items"]
            .as_array()
            .ok_or_else(|| anyhow::anyhow!("invalid Kubernetes list response"))?;
        ensure!(items.len() <= 100, "Kubernetes list ignored the page limit");
        Ok(
            json!({"namespace":self.config.namespace,"items":items.iter().map(summary).collect::<Vec<_>>(),"next_page":value["metadata"]["continue"]}),
        )
    }
}
impl ServerHandler for Connector {
    fn get_info(&self) -> rmcp::model::ServerConfig {
        rmcp::model::ServerConfig::new(
            rmcp::model::ServerCapabilities::builder()
                .enable_tools()
                .build(),
        )
        .with_server_info(rmcp::model::Implementation::new(
            "guestpass-kubernetes",
            env!("CARGO_PKG_VERSION"),
        ))
    }
    async fn list_tools(
        &self,
        _: Option<rmcp::model::PaginatedRequestParams>,
        _: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> std::result::Result<rmcp::model::ListToolsResult, rmcp::ErrorData> {
        let tools = self
            .definitions()
            .into_iter()
            .map(serde_json::from_value)
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|_| rmcp::ErrorData::internal_error("invalid tool definition", None))?;
        Ok(rmcp::model::ListToolsResult::with_all_items(tools))
    }
    async fn call_tool(
        &self,
        request: rmcp::model::CallToolRequestParams,
        _: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> std::result::Result<rmcp::model::CallToolResponse, rmcp::ErrorData> {
        let result = match self
            .invoke(
                &request.name,
                Value::Object(request.arguments.unwrap_or_default()),
            )
            .await
        {
            Ok(value) => {
                json!({"content":[{"type":"text","text":value.to_string()}],"structuredContent":value,"isError":false})
            }
            Err(error) => {
                json!({"content":[{"type":"text","text":error.to_string()}],"isError":true})
            }
        };
        super::tool_result(result)
            .map(Into::into)
            .map_err(|_| rmcp::ErrorData::internal_error("invalid tool result", None))
    }
}
pub async fn run(args: Kubernetes) -> Result<()> {
    Connector::new(args)?
        .pin_application()
        .await?
        .serve(rmcp::transport::stdio())
        .await?
        .waiting()
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests;

mod application;
