use super::{Host, Ticket};
use anyhow::{Result, ensure};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{Request, Response, body::Incoming, service::service_fn};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashMap},
    convert::Infallible,
    sync::{Arc, Mutex},
    time::Duration,
};

const MAX_PREVIEW_RISK_CACHE: usize = 256;
const MAX_GATEWAY_INFO_CACHE: usize = 16;
const MAX_GATEWAY_INFO_BYTES: usize = 16 * 1024;
const GATEWAY_INFO_OK_TTL: Duration = Duration::from_secs(300);
const GATEWAY_INFO_ERR_TTL: Duration = Duration::from_secs(30);
const MAX_HISTORY_RESULTS: usize = 20;
const MAX_HISTORY_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Default)]
struct GatewayInfoCache {
    entries: HashMap<String, (std::time::Instant, Duration, Value)>,
}

impl GatewayInfoCache {
    fn get(&self, origin: &str) -> Option<Value> {
        let (at, ttl, value) = self.entries.get(origin)?;
        (at.elapsed() < *ttl).then(|| value.clone())
    }

    fn insert(&mut self, origin: String, ttl: Duration, value: Value) {
        if !self.entries.contains_key(&origin) && self.entries.len() >= MAX_GATEWAY_INFO_CACHE {
            self.entries.clear();
        }
        self.entries
            .insert(origin, (std::time::Instant::now(), ttl, value));
    }
}

fn display_path(
    path: &std::path::Path,
    home: &std::path::Path,
    home_canon: Option<&std::path::Path>,
) -> String {
    let rel = path
        .strip_prefix(home)
        .ok()
        .or_else(|| home_canon.and_then(|canon| path.strip_prefix(canon).ok()));
    match rel {
        Some(rest) if rest.as_os_str().is_empty() => "~".to_string(),
        Some(rest) => format!("~/{}", rest.display()),
        None => path.display().to_string(),
    }
}

fn is_valid_history_id(id: &str) -> bool {
    id.starts_with("sharing-")
        && id.len() > "sharing-".len()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

type FileStamp = (u64, u64, u64, i64, i64);

/// Caches advisory `secret_risk` results keyed by path and file stamp
/// `(dev, ino, len, mtime, mtime_nsec)` so polling `/state` does not re-scan
/// unchanged files. Offered manifest items are kept separately from folder
/// previews so browsing never evicts the active session's working set.
#[derive(Default)]
struct RiskCache {
    manifest: HashMap<String, (FileStamp, Option<String>)>,
    preview: HashMap<String, (FileStamp, Option<String>)>,
}

impl RiskCache {
    fn check(
        cache: &Mutex<Self>,
        tools: &guestpass_tools::RunContext,
        target: &guestpass_manifest::Target,
        for_manifest: bool,
    ) -> Option<String> {
        use std::os::unix::fs::MetadataExt;
        let guestpass_manifest::Target::Read { path, file_id, .. } = target else {
            return None;
        };
        let meta = std::fs::metadata(tools.project_root.join(path)).ok()?;
        if !meta.is_file() || meta.dev() != file_id.dev || meta.ino() != file_id.ino {
            return None;
        }
        let stamp: FileStamp = (
            meta.dev(),
            meta.ino(),
            meta.len(),
            meta.mtime(),
            meta.mtime_nsec(),
        );
        {
            let mut guard = cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some((cached, value)) = guard.manifest.get(path)
                && *cached == stamp
            {
                return value.clone();
            }
            if let Some((cached, value)) = guard.preview.get(path)
                && *cached == stamp
            {
                let value = value.clone();
                if for_manifest && guard.manifest.len() < guestpass_manifest::MAX_ITEMS {
                    guard.preview.remove(path);
                    guard.manifest.insert(path.clone(), (stamp, value.clone()));
                }
                return value;
            }
        }
        let computed = guestpass_tools::secret_risk_whole(tools, target);
        let mut guard = cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if for_manifest {
            if !guard.manifest.contains_key(path)
                && guard.manifest.len() >= guestpass_manifest::MAX_ITEMS
            {
                return computed;
            }
            guard
                .manifest
                .insert(path.clone(), (stamp, computed.clone()));
            guard.preview.remove(path);
        } else {
            if !guard.preview.contains_key(path) && guard.preview.len() >= MAX_PREVIEW_RISK_CACHE {
                guard.preview.clear();
            }
            guard
                .preview
                .insert(path.clone(), (stamp, computed.clone()));
        }
        computed
    }

    fn retain_manifest(cache: &Mutex<Self>, active_paths: &std::collections::HashSet<&str>) {
        let mut guard = cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .manifest
            .retain(|path, _| active_paths.contains(path.as_str()));
    }
}

/// Adds each command's parameter bounds as text made here (`params_text`):
/// the page reads JSON numbers as doubles, which past 2^53 would show the
/// owner a different bound from the one they approve.
fn add_params_text(items: &mut Value) {
    let Some(items) = items.as_array_mut() else {
        return;
    };
    for item in items {
        let target = &mut item["target"];
        let Some(params) = target.get("params").cloned() else {
            continue;
        };
        if let Ok(specs) = serde_json::from_value::<
            std::collections::BTreeMap<String, guestpass_manifest::ParamSpec>,
        >(params)
        {
            let text: std::collections::BTreeMap<String, String> = specs
                .iter()
                .map(|(name, spec)| (name.clone(), spec.display_spec()))
                .collect();
            target["params_text"] = json!(text);
        }
    }
}

pub(super) async fn serve(listener: tokio::net::TcpListener, host: Arc<Host>) {
    let slots = Arc::new(tokio::sync::Semaphore::new(16));
    let risks = Arc::new(Mutex::new(RiskCache::default()));
    let gateway_cache = Arc::new(Mutex::new(GatewayInfoCache::default()));
    let mut tasks = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let Ok((stream, _)) = accepted else { break; };
                let Ok(permit) = slots.clone().try_acquire_owned() else { continue; };
                let host = host.clone();
                let risks = risks.clone();
                let gateway_cache = gateway_cache.clone();
                tasks.spawn(async move {
                    let _permit = permit;
                    let service = service_fn(move |request| {
                        let host = host.clone();
                        let risks = risks.clone();
                        let gateway_cache = gateway_cache.clone();
                        async move {
                            let response = handle(request, host, risks, gateway_cache).await.unwrap_or_else(|e| response(400,"application/json", json!({"error":e.to_string()}).to_string()));
                            Ok::<_,Infallible>(response)
                        }
                    });
                    super::serve_for(stream, service, Duration::from_secs(140)).await;
                });
            },
            _ = tasks.join_next(), if !tasks.is_empty() => {}
        }
    }
}
const FAVICON_SVG: &str = "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 24 30\"><style>.t{fill:#001848}.g{fill:#fff}@media (prefers-color-scheme:dark){.t{fill:#fff}.g{fill:#001848}}</style><path class=\"t\" fill=\"#001848\" d=\"M0 0h24v12l-3.4 3L24 18v12H0V18l3.4-3L0 12z\"/><text class=\"g\" fill=\"#fff\" x=\"12\" y=\"21\" text-anchor=\"middle\" font-family=\"Georgia,serif\" font-weight=\"700\" font-size=\"20\">g</text></svg>";

fn response(status: u16, kind: &str, body: String) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::from(body)));
    *response.status_mut() =
        hyper::StatusCode::from_u16(status).unwrap_or(hyper::StatusCode::INTERNAL_SERVER_ERROR);
    for (name, value) in [
        ("content-type", kind),
        ("cache-control", "no-store"),
        ("referrer-policy", "no-referrer"),
        ("x-content-type-options", "nosniff"),
        (
            "content-security-policy",
            "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
        ),
    ] {
        if let Ok(value) = value.parse() {
            response
                .headers_mut()
                .insert(hyper::header::HeaderName::from_static(name), value);
        }
    }
    response
}
async fn handle(
    req: Request<Incoming>,
    host: Arc<Host>,
    risks: Arc<Mutex<RiskCache>>,
    gateway_cache: Arc<Mutex<GatewayInfoCache>>,
) -> Result<Response<Full<Bytes>>> {
    // Literal loopback Host protects against DNS rebinding. No CORS headers.
    let authority = req
        .headers()
        .get("host")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    ensure!(
        authority.starts_with("127.0.0.1:") && authority[10..].parse::<u16>().is_ok(),
        "invalid host"
    );
    if let Some(origin) = req.headers().get("origin") {
        ensure!(
            origin.to_str()? == format!("http://{authority}"),
            "cross-origin request refused"
        );
    }
    if req.method() == hyper::Method::GET && req.uri().path() == "/" {
        return Ok(response(
            200,
            "text/html; charset=utf-8",
            include_str!("dashboard.html").into(),
        ));
    }
    if req.method() == hyper::Method::GET
        && matches!(req.uri().path(), "/favicon.svg" | "/favicon.ico")
    {
        return Ok(response(
            200,
            "image/svg+xml; charset=utf-8",
            FAVICON_SVG.into(),
        ));
    }
    ensure!(
        req.headers()
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            == Some(format!("Bearer {}", host.control).as_str()),
        "owner authentication required"
    );
    let value = if req.method() == hyper::Method::GET && req.uri().path() == "/state" {
        let tools = host.tools();
        let (mut state, covered, read_items, session_id) = {
            let room = host.room.lock().await;
            // Offered items the sharer's never-share list covers: refused
            // from now on, whoever was granted them.
            let covered: Vec<u32> = room
                .manifest()
                .items
                .iter()
                .filter(|item| {
                    tools
                        .never
                        .as_ref()
                        .is_some_and(|never| crate::never_share::covers(never, &item.target))
                })
                .map(|item| item.id)
                .collect();
            let read_items: Vec<(u32, guestpass_manifest::Target)> = room
                .manifest()
                .items
                .iter()
                .filter(|item| matches!(item.target, guestpass_manifest::Target::Read { .. }))
                .map(|item| (item.id, item.target.clone()))
                .collect();
            (room.snapshot(), covered, read_items, room.id.clone())
        };
        let trusted_keys = super::trust::load_best_effort(&tools.home);
        if let Some(mut asked) = host.asked() {
            if let Some(holder) = asked["holder"].as_str()
                && let Some(label) = trusted_keys.get(holder)
            {
                asked["trusted_label"] = json!(label);
            }
            state["request"] = asked;
        }
        if let Some(pending) = state["pending"].as_array_mut() {
            for p in pending {
                if let Some(holder) = p["holder"].as_str()
                    && let Some(label) = trusted_keys.get(holder)
                {
                    p["trusted_label"] = json!(label);
                }
            }
        }
        if let Some(grants) = state["grants"].as_array_mut() {
            for g in grants {
                if let Some(holder) = g["grant"]["holder"].as_str()
                    && let Some(label) = trusted_keys.get(holder)
                {
                    g["grant"]["trusted_label"] = json!(label);
                }
            }
        }
        // The project folder for this session's file picker and commands
        // (upstream MCP tools configured via --upstreams may reach outside it).
        // Shown with the home folder as `~`.
        let root = &tools.project_root;
        let home_canon = tools.home.canonicalize().ok();
        let shown = |path: &std::path::Path| display_path(path, &tools.home, home_canon.as_deref());
        state["project"] = json!({
            "root": shown(root),
            "name": root.file_name().map(|n| n.to_string_lossy().into_owned()),
        });
        state["session_id"] = json!(session_id);
        state["evidence_path"] = json!(shown(&host.evidence));
        state["gateway"] = json!(host.gateway);
        add_params_text(&mut state["manifest"]["items"]);
        // Read items whose recorded file identity no longer matches disk.
        let stale = super::picker::stale_read_items(root, &state["manifest"]["items"]);
        let to_scan: Vec<(u32, guestpass_manifest::Target)> = read_items
            .into_iter()
            .filter(|(id, _)| {
                let id_u64 = u64::from(*id);
                !covered.contains(id)
                    && !stale.replaced.contains(&id_u64)
                    && !stale.changed.contains(&id_u64)
                    && !stale.missing.contains(&id_u64)
            })
            .collect();
        let risks_for_scan = risks.clone();
        let tools_for_scan = tools.clone();
        let item_risks = tokio::task::spawn_blocking(move || {
            let mut item_risks: BTreeMap<String, String> = BTreeMap::new();
            let mut active_paths: std::collections::HashSet<&str> =
                std::collections::HashSet::new();
            for (id, target) in &to_scan {
                if let guestpass_manifest::Target::Read { path, .. } = target {
                    active_paths.insert(path.as_str());
                }
                if let Some(warning) =
                    RiskCache::check(&risks_for_scan, &tools_for_scan, target, true)
                {
                    item_risks.insert(id.to_string(), warning);
                }
            }
            RiskCache::retain_manifest(&risks_for_scan, &active_paths);
            item_risks
        })
        .await?;
        state["replaced"] = json!(stale.replaced);
        state["changed"] = json!(stale.changed);
        state["missing"] = json!(stale.missing);
        state["risks"] = json!(item_risks);
        let patterns = host
            .never
            .patterns
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        state["never"] = json!({
            "file": shown(&host.never.file),
            "patterns": patterns,
            "items": covered,
        });
        state
    } else if req.method() == hyper::Method::GET && req.uri().path() == "/browse" {
        ensure!(
            host.room.lock().await.snapshot()["can_add_items"] == true,
            "browsing project files is not available for this session"
        );
        let url = reqwest::Url::parse(&format!("http://127.0.0.1{}", req.uri()))?;
        let rel = url
            .query_pairs()
            .find_map(|(k, v)| (k == "path").then(|| v.into_owned()))
            .unwrap_or_default();
        // Which files are offered already, by what they are now: a file
        // replaced since it was added can be added again.
        let offered: super::picker::Offered = host
            .room
            .lock()
            .await
            .manifest()
            .items
            .iter()
            .filter_map(|item| match &item.target {
                guestpass_manifest::Target::Read { path, file_id, .. } => {
                    Some((path.clone(), file_id.dev, file_id.ino))
                }
                _ => None,
            })
            .collect();
        serde_json::to_value(super::picker::browse(&host.tools(), &rel, &offered)?)?
    } else if req.method() == hyper::Method::GET && req.uri().path() == "/suggestions" {
        ensure!(
            host.room.lock().await.snapshot()["can_add_items"] == true,
            "adding commands is not available for this session"
        );
        let isolation = super::validate_command_isolation(&host.tools());
        let commands = if isolation.is_ok() {
            super::picker::suggest_commands(&host.tools())
        } else {
            Vec::new()
        };
        json!({
            "commands": commands,
            "commands_supported": isolation.is_ok(),
            "commands_reason": isolation.err().map(|e| e.to_string()),
            "isolation": host.tools().isolation.describe(),
        })
    } else if req.method() == hyper::Method::GET && req.uri().path() == "/evidence" {
        let room = host.room.lock().await;
        if room.live().is_err() {
            host.record_sent
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
        serde_json::to_value(room.evidence())?
    } else if req.method() == hyper::Method::GET && req.uri().path() == "/gateway-info" {
        let url = reqwest::Url::parse(&format!("http://127.0.0.1{}", req.uri()))?;
        let requested = url
            .query_pairs()
            .find_map(|(k, v)| (k == "origin").then(|| v.into_owned()));
        // Only allow origins explicitly configured by the owner (--gateway or --for).
        // Never allow guest-supplied custody values from pending claims to trigger fetches.
        let mut allowed: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        if let Some(gw) = &host.gateway {
            allowed.insert(gw.clone());
        }
        if let Some(asked) = host.asked()
            && let Some(gw) = asked["gateway"].as_str()
        {
            allowed.insert(gw.to_string());
        }
        let target = match requested {
            Some(origin) if !origin.is_empty() => {
                let normalized = super::gateway::public_url(&origin)?;
                ensure!(
                    allowed.contains(&normalized),
                    "gateway origin is not configured for this session"
                );
                Some(normalized)
            }
            _ => host.gateway.clone(),
        };
        match target {
            None => json!({"configured": false}),
            Some(origin) => fetch_gateway_info(&origin, &gateway_cache).await,
        }
    } else if req.method() == hyper::Method::GET && req.uri().path() == "/history" {
        let tools = host.tools();
        let history_dir = tools.project_root.join(".guestpass");
        let evidence = host.evidence.clone();
        let home = tools.home.clone();
        tokio::task::spawn_blocking(move || list_history(&history_dir, &evidence, &home)).await??
    } else if req.method() == hyper::Method::GET && req.uri().path() == "/history/download" {
        let url = reqwest::Url::parse(&format!("http://127.0.0.1{}", req.uri()))?;
        let id = url
            .query_pairs()
            .find_map(|(k, v)| (k == "id").then(|| v.into_owned()))
            .unwrap_or_default();
        let history_dir = host.tools().project_root.join(".guestpass");
        let raw =
            tokio::task::spawn_blocking(move || read_history_download(&history_dir, &id)).await??;
        return Ok(response(200, "application/json", raw));
    } else {
        ensure!(
            req.method() == hyper::Method::POST && req.uri().path() == "/action",
            "unknown route"
        );
        let body = Limited::new(req.into_body(), 65536)
            .collect()
            .await
            .map_err(|e| anyhow::anyhow!(e.to_string()))?
            .to_bytes();
        let action: Value = serde_json::from_slice(&body)?;
        if action["op"] == "close" {
            // Set retention while holding the same lock used by the exit monitor.
            // The owner can durably copy this response before explicitly stopping.
            {
                let mut room = host.room.lock().await;
                host.retain_evidence
                    .store(true, std::sync::atomic::Ordering::SeqCst);
                room.stop_by_owner();
            }
            host.seal().await?;
            let evidence = host.room.lock().await.evidence();
            return Ok(response(
                200,
                "application/json",
                serde_json::to_string(&evidence)?,
            ));
        }
        if action["op"] == "never_add" {
            // A path picked in the browser is covered exactly; a pattern
            // is taken as written. The list is checked whole before it
            // is written, so a pattern that cannot be used changes nothing.
            let mut instead = None;
            let pattern = match (action["path"].as_str(), action["pattern"].as_str()) {
                (Some(path), _) => {
                    // The rule is for where the row leads, which is the path
                    // an offered file is kept under: a link's own name would
                    // leave its target readable.
                    let tools = host.tools();
                    let real = tools.project_root.join(path).canonicalize().ok();
                    let real = real
                        .as_deref()
                        .and_then(|real| real.strip_prefix(&tools.project_root).ok())
                        .and_then(|rel| rel.to_str())
                        .filter(|rel| !rel.is_empty() && *rel != path.trim_matches('/'));
                    instead = real.map(String::from);
                    crate::never_share::pattern_for(real.unwrap_or(path))
                }
                (None, Some(pattern)) => pattern.to_string(),
                _ => anyhow::bail!("a path or a pattern is required"),
            };
            host.never_add(&pattern)?;
            return Ok(response(
                200,
                "application/json",
                json!({"ok": true, "pattern": pattern.trim(), "instead": instead}).to_string(),
            ));
        }
        if action["op"] == "fulfil" {
            // Approves the request this session was started for.
            let items = chosen(&host, host.room.lock().await.manifest(), &action)?;
            let grant = host.fulfil(items, parse_seconds(&action)?).await?;
            return Ok(response(
                200,
                "application/json",
                json!({"grant":grant}).to_string(),
            ));
        }
        if matches!(
            action["op"].as_str(),
            Some("add_file" | "list_dir" | "add_files" | "add_run")
        ) {
            // Do filesystem and sandbox checks before locking the room so
            // slow directory scans never block guest authorization or revocation.
            ensure!(
                host.room.lock().await.snapshot()["can_add_items"] == true,
                "items cannot be added to this session"
            );
            let value = match action["op"].as_str().unwrap_or("") {
                "add_file" => {
                    let path = action["path"]
                        .as_str()
                        .ok_or_else(|| anyhow::anyhow!("path is required"))?;
                    let target = super::validate_read_target(&host.tools(), path)?;
                    let (item, added) = host.room.lock().await.add_item("dashboard", target)?;
                    json!({"item": item, "added": added})
                }
                // A folder is added in two steps, so the owner sees its
                // files before any is offered: this lists them, and
                // `add_files` adds exactly the ones that were shown.
                "list_dir" => {
                    let path = action["path"].as_str().unwrap_or("").to_string();
                    let tools = host.tools();
                    let risks_for_scan = risks.clone();
                    tokio::task::spawn_blocking(move || -> Result<Value> {
                        let (targets, skipped) =
                            super::picker::collect_directory_files(&tools, &path)?;
                        let mut files = Vec::new();
                        let mut dir_risks: BTreeMap<String, String> = BTreeMap::new();
                        for target in &targets {
                            if let guestpass_manifest::Target::Read { path, .. } = target {
                                files.push(path.clone());
                                if let Some(warning) =
                                    RiskCache::check(&risks_for_scan, &tools, target, false)
                                {
                                    dir_risks.insert(path.clone(), warning);
                                }
                            }
                        }
                        Ok(json!({"files": files, "skipped": skipped, "risks": dir_risks}))
                    })
                    .await??
                }
                "add_files" => {
                    let paths: Vec<String> = serde_json::from_value(action["paths"].clone())
                        .map_err(|_| anyhow::anyhow!("paths is required"))?;
                    ensure!(
                        !paths.is_empty() && paths.len() <= super::picker::MAX_DIR_FILES,
                        "between 1 and {} files at a time",
                        super::picker::MAX_DIR_FILES
                    );
                    // Each as a file added by itself would be, and all
                    // before any is added.
                    let targets = paths
                        .iter()
                        .map(|path| super::validate_read_target(&host.tools(), path))
                        .collect::<Result<Vec<_>>>()?;
                    // Together or not at all.
                    let added = host.room.lock().await.add_items("dashboard", targets)?;
                    let ids: Vec<u32> = added.iter().map(|(id, _)| *id).collect();
                    let added_count = added.iter().filter(|(_, new)| *new).count();
                    json!({"items": ids, "added": added_count})
                }
                "add_run" => {
                    let argv = if let Some(arr) = action.get("argv").and_then(|v| v.as_array()) {
                        arr.iter()
                            .map(|v| {
                                v.as_str()
                                    .map(String::from)
                                    .ok_or_else(|| anyhow::anyhow!("argv entries must be strings"))
                            })
                            .collect::<Result<Vec<String>>>()?
                    } else {
                        let cmd = action["command"]
                            .as_str()
                            .ok_or_else(|| anyhow::anyhow!("enter a command to run"))?;
                        super::picker::parse_command_line(cmd)?
                    };
                    let target = super::validate_run_target(&host.tools(), argv)?;
                    let (item, added) = host.room.lock().await.add_item("dashboard", target)?;
                    json!({"item": item, "added": added})
                }
                _ => unreachable!(),
            };
            host.save().await?;
            return Ok(response(200, "application/json", value.to_string()));
        }
        let mut room = host.room.lock().await;
        let id = action["id"].as_str().unwrap_or("");
        match action["op"].as_str().unwrap_or("") {
            "invite" => {
                ensure!(
                    action["qr"] != true || host.gateway.is_some(),
                    "no link to show as a QR code: start the host with --gateway"
                );
                let items = chosen(&host, room.manifest(), &action)?;
                // Items whose every call waits for the owner's approval.
                let ask: std::collections::BTreeSet<u32> = match action.get("ask") {
                    Some(ask) if !ask.is_null() => serde_json::from_value(ask.clone())?,
                    _ => Default::default(),
                };
                let name: String = action["name"].as_str().unwrap_or("").into();
                let invitation = if ask.is_empty() {
                    room.invite(
                        name,
                        items,
                        parse_seconds(&action)?,
                        900,
                        action["depth"].as_u64().unwrap_or(0).try_into()?,
                    )?
                } else {
                    ensure!(
                        action["depth"].as_u64().unwrap_or(0) == 0,
                        "a guestpass with calls to approve is not passed on"
                    );
                    room.invite_asking(name, items, ask, parse_seconds(&action)?, 900)?
                };
                let id = invitation.id.clone();
                let ticket = Ticket {
                    version: 2,
                    endpoint: host.endpoint.clone(),
                    root: room.root(),
                    id: invitation.id,
                    secret: Some(invitation.secret),
                };
                let encoded = ticket.encode()?;
                let link = host
                    .gateway
                    .as_ref()
                    .map(|gateway| format!("{gateway}/#{}", encoded));
                json!({
                    "id": id,
                    "ticket": encoded,
                    "link": link,
                    "claim_by": invitation.claim_by,
                    "ttl": invitation.ttl,
                })
            }
            "invitation_ticket" => {
                room.live()?;
                let invitation = room
                    .invitations
                    .get(id)
                    .ok_or_else(|| anyhow::anyhow!("unknown invitation"))?;
                ensure!(
                    invitation.claim_by > guestpass_session::room::now(),
                    "this guestpass link has expired"
                );
                let ticket = Ticket {
                    version: 2,
                    endpoint: host.endpoint.clone(),
                    root: room.root(),
                    id: invitation.id.clone(),
                    secret: Some(invitation.secret.clone()),
                };
                let encoded = ticket.encode()?;
                let link = host
                    .gateway
                    .as_ref()
                    .map(|gateway| format!("{gateway}/#{}", encoded));
                json!({
                    "id": invitation.id,
                    "name": invitation.name,
                    "items": invitation.items,
                    "claim_by": invitation.claim_by,
                    "ttl": invitation.ttl,
                    "depth": invitation.depth,
                    "ticket": encoded,
                    "link": link,
                })
            }
            "qr" => {
                // For the dashboard: the invitation link as a code to scan.
                let qr = super::qr::encode(action["text"].as_str().unwrap_or(""))?;
                json!({"size":qr.size,"modules":qr.modules()})
            }
            "approve" => {
                if let Some(holder) = action.get("holder") {
                    ensure!(
                        room.pending
                            .get(id)
                            .is_some_and(|p| holder.as_str() == Some(p.holder.0.as_str())),
                        "pending holder key mismatch"
                    );
                }
                room.decide(id, true)?;
                json!({"ok":true})
            }
            "approve_call" => {
                room.answer_call(id, true, "machine")?;
                json!({"ok":true})
            }
            "deny_call" => {
                room.answer_call(id, false, "machine")?;
                json!({"ok":true})
            }
            "deny" => {
                room.decide(id, false)?;
                json!({"ok":true})
            }
            "reissue" => {
                let items = chosen(&host, room.manifest(), &action)?;
                let new_id = room.reissue(id, items, parse_seconds(&action)?)?;
                json!({"grant":new_id})
            }
            "revoke" => {
                room.revoke(id)?;
                json!({"ok":true})
            }
            "cancel_invitation" => {
                room.record("invitation_cancelled", json!({"id":id}))?;
                room.invitations.remove(id);
                json!({"ok":true})
            }
            "stop" => {
                host.retain_evidence
                    .store(false, std::sync::atomic::Ordering::SeqCst);
                room.stop_by_owner();
                json!({"ok":true})
            }
            _ => anyhow::bail!("unknown action"),
        }
    };
    host.save().await?;
    Ok(response(200, "application/json", value.to_string()))
}

fn parse_seconds(action: &Value) -> Result<u64> {
    match action.get("seconds") {
        None => Ok(900),
        Some(v) => v
            .as_u64()
            .ok_or_else(|| anyhow::anyhow!("duration must be a whole number of seconds")),
    }
}

/// The items a guestpass is made for: those named, or with `all`
/// everything on offer. Nothing on the never-share list goes on a
/// guestpass, since every call for it would be refused.
fn chosen(
    host: &Host,
    manifest: &guestpass_manifest::Manifest,
    action: &Value,
) -> Result<std::collections::BTreeSet<u32>> {
    use guestpass_manifest::Target;
    let never = host.tools().never;
    let listed = |target: &Target| {
        never
            .as_deref()
            .is_some_and(|never| crate::never_share::covers(never, target))
    };
    if action["all"] == true {
        ensure!(
            action["items"].as_array().is_none_or(|v| v.is_empty()),
            "choose all or specific items"
        );
        return Ok(manifest
            .items
            .iter()
            .filter(|item| !listed(&item.target))
            .map(|item| item.id)
            .collect());
    }
    let items: std::collections::BTreeSet<u32> = serde_json::from_value(action["items"].clone())?;
    if let Some(item) = manifest
        .items
        .iter()
        .find(|item| items.contains(&item.id) && listed(&item.target))
    {
        let name = match &item.target {
            Target::Read { path, .. } | Target::Stat { path } | Target::List { path, .. } => {
                path.clone()
            }
            _ => format!("item {}", item.id),
        };
        anyhow::bail!("{name} is on your never-share list, so it cannot go on a guestpass");
    }
    Ok(items)
}

async fn fetch_gateway_info(origin: &str, cache: &Mutex<GatewayInfoCache>) -> Value {
    if let Some(cached) = cache
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(origin)
    {
        return cached;
    }
    let https = origin.starts_with("https://");
    let url = format!("{origin}{}", super::gateway::GATEWAY_INFO_PATH);
    let outcome: Result<(bool, Value)> = async {
        let client = super::http_client_builder()
            .timeout(Duration::from_secs(4))
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        let mut resp = client.get(&url).send().await?;
        let status = resp.status();
        ensure!(
            status.is_success(),
            "gateway returned HTTP {}",
            status.as_u16()
        );
        let mut buf = Vec::new();
        while let Some(chunk) = resp.chunk().await? {
            ensure!(
                buf.len() + chunk.len() <= MAX_GATEWAY_INFO_BYTES,
                "gateway metadata response exceeded size limit"
            );
            buf.extend_from_slice(&chunk);
        }
        let info: Value = serde_json::from_slice(&buf)?;
        let verify = super::gateway::verify_gateway_info(origin, &info);
        let verified = verify.is_ok();
        Ok((
            verified,
            json!({
                "configured": true,
                "origin": origin,
                "https": https,
                "reachable": true,
                "signature_verified": verified,
                "verify_error": verify.err().map(|e| e.to_string()),
                "info": info,
            }),
        ))
    }
    .await;

    let (ttl, value) = match outcome {
        Ok((verified, v)) => (
            if verified {
                GATEWAY_INFO_OK_TTL
            } else {
                GATEWAY_INFO_ERR_TTL
            },
            v,
        ),
        Err(e) => (
            GATEWAY_INFO_ERR_TTL,
            json!({
                "configured": true,
                "origin": origin,
                "https": https,
                "reachable": false,
                "signature_verified": false,
                "error": e.to_string(),
            }),
        ),
    };
    cache
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(origin.to_string(), ttl, value.clone());
    value
}

fn list_history(
    history_dir: &std::path::Path,
    active_evidence: &std::path::Path,
    home: &std::path::Path,
) -> Result<Value> {
    let home_canon = home.canonicalize().ok();
    let dir_display = display_path(history_dir, home, home_canon.as_deref());
    let Ok(dir_meta) = std::fs::symlink_metadata(history_dir) else {
        return Ok(json!({"directory": dir_display, "sessions": []}));
    };
    if !dir_meta.is_dir() {
        return Ok(json!({"directory": dir_display, "sessions": []}));
    }
    let dir_canon = history_dir.canonicalize().ok();
    let active_in_history_dir = active_evidence.parent().is_some_and(|parent| {
        parent == history_dir
            || dir_canon
                .as_deref()
                .is_some_and(|dc| parent.canonicalize().ok().as_deref() == Some(dc))
    });
    let active_name = active_in_history_dir
        .then(|| active_evidence.file_name())
        .flatten();
    // Maintain a bounded min-heap of the newest eligible records across all
    // directory entries so old files never crowd out recent sessions, while
    // keeping expensive file reads and signature checks capped to MAX_HISTORY_RESULTS.
    let mut newest: std::collections::BinaryHeap<
        std::cmp::Reverse<(std::time::SystemTime, String, std::path::PathBuf)>,
    > = std::collections::BinaryHeap::with_capacity(MAX_HISTORY_RESULTS + 1);
    let Ok(entries) = std::fs::read_dir(history_dir) else {
        return Ok(json!({"directory": dir_display, "sessions": []}));
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        if active_name == Some(name.as_os_str()) {
            continue;
        }
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Some(id) = name_str.strip_suffix(".json") else {
            continue;
        };
        if !is_valid_history_id(id) {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.is_file() || meta.len() > MAX_HISTORY_BYTES {
            continue;
        }
        let modified = meta.modified().unwrap_or(std::time::UNIX_EPOCH);
        newest.push(std::cmp::Reverse((modified, id.to_string(), path)));
        if newest.len() > MAX_HISTORY_RESULTS {
            newest.pop();
        }
    }
    let mut candidates: Vec<_> = newest.into_iter().map(|r| r.0).collect();
    candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));

    let mut sessions = Vec::new();
    for (_, id, path) in candidates {
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        if bytes.len() as u64 > MAX_HISTORY_BYTES {
            continue;
        }
        let Ok(evidence) = serde_json::from_slice::<guestpass_session::room::Evidence>(&bytes)
        else {
            continue;
        };
        let (valid, sealed) = match evidence.verify(&evidence.root) {
            Ok(closed) => (true, closed),
            Err(_) => (false, false),
        };
        let started_at = evidence.events.first().map(|e| e.event.time);
        let ended_at = evidence.events.last().map(|e| e.event.time);
        let mut guest_names: Vec<String> = Vec::new();
        let mut seen_guests: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        let mut calls: u64 = 0;
        let mut denied: u64 = 0;
        for signed in &evidence.events {
            match signed.event.kind.as_str() {
                "admitted" => {
                    if let Some(name) = signed.event.details["name"].as_str()
                        && seen_guests.insert(name.to_string())
                    {
                        guest_names.push(name.to_string());
                    }
                }
                "allowed" => calls += 1,
                "denied" | "sign_in_refused" => {
                    calls += 1;
                    denied += 1;
                }
                "admission_denied" => denied += 1,
                _ => {}
            }
        }
        let root_value = evidence
            .root
            .decode::<32>()
            .ok()
            .map(|_| evidence.root.0.clone());
        sessions.push(json!({
            "id": id,
            "file": display_path(&path, home, home_canon.as_deref()),
            "root": root_value,
            "started_at": started_at,
            "ended_at": ended_at,
            "sealed": sealed,
            "valid": valid,
            "guests": guest_names,
            "calls": calls,
            "denied": denied,
            "items": evidence.manifest.items.len(),
            "events": evidence.events.len(),
        }));
    }
    Ok(json!({
        "directory": dir_display,
        "sessions": sessions,
    }))
}

fn read_history_download(history_dir: &std::path::Path, id: &str) -> Result<String> {
    ensure!(is_valid_history_id(id), "invalid session record id");
    let dir_meta = std::fs::symlink_metadata(history_dir)?;
    ensure!(dir_meta.is_dir(), "session history directory is invalid");
    let path = history_dir.join(format!("{id}.json"));
    let meta = std::fs::symlink_metadata(&path)?;
    ensure!(
        meta.is_file() && meta.len() <= MAX_HISTORY_BYTES,
        "session record is unavailable or too large"
    );
    let raw = std::fs::read_to_string(&path)?;
    let _: guestpass_session::room::Evidence = serde_json::from_str(&raw)?;
    Ok(raw)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use guestpass_manifest::{Manifest, PolicyRef};
    use guestpass_session::room::{Evidence, Room, random_id};

    /// A session over `root` with nothing offered yet, its dashboard's
    /// bearer value and the key its record verifies against.
    fn session(
        root: &std::path::Path,
        never_file: std::path::PathBuf,
    ) -> (Arc<Host>, String, guestpass_session::messages::B64) {
        let manifest = Manifest::from_groups(
            PolicyRef {
                source: "owner-selected".into(),
                commit: "sharing-v2".into(),
            },
            vec![("selected".into(), vec![])],
        )
        .unwrap();
        let room = Room::new(manifest, 600).unwrap();
        let root_key = room.root();
        let control = random_id();
        let evidence_path = root.join("evidence.json");
        super::super::private_write(
            &evidence_path,
            &serde_json::to_vec_pretty(&room.evidence()).unwrap(),
        )
        .unwrap();
        let host = Arc::new(Host {
            answer_where: std::sync::OnceLock::new(),
            room: tokio::sync::Mutex::new(room),
            never: super::super::NeverList {
                file: never_file,
                patterns: Default::default(),
            },
            tools: std::sync::RwLock::new(guestpass_tools::RunContext {
                project_root: root.canonicalize().unwrap(),
                home: root.to_path_buf(),
                isolation: guestpass_sandbox::Isolation::Seatbelt,
                launcher: guestpass_sandbox::Launcher {
                    program: "unused".into(),
                    prefix: vec![],
                },
                env: std::env::vars().filter(|(k, _)| k == "PATH").collect(),
                max_output: 1000,
                host_grant: None,
                secrets: Default::default(),
                never: None,
            }),
            endpoint: "test-endpoint".into(),
            control: control.clone(),
            evidence: evidence_path,
            execution: tokio::sync::Semaphore::new(4),
            connections: Arc::new(tokio::sync::Semaphore::new(
                crate::sharing::network::CONNECTIONS,
            )),
            retain_evidence: std::sync::atomic::AtomicBool::new(false),
            record_sent: std::sync::atomic::AtomicBool::new(false),
            upstreams: Default::default(),
            gateway: None,
            request: None,
            listen: None,
            owner: None,
            wants: std::sync::Mutex::new(Vec::new()),
            asks_guest: false,
        });
        (host, control, root_key)
    }

    #[tokio::test]
    async fn dashboard_can_browse_add_items_and_produce_verifiable_evidence() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join("README.md"), "hello\n").unwrap();
        std::fs::write(root.join("src/a.txt"), "a\n").unwrap();
        std::fs::write(root.join(".env"), "TOKEN=secret\n").unwrap();

        let (host, control, root_key) = session(root, Default::default());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(serve(listener, host.clone()));
        let base = format!("http://{addr}");
        let client = super::super::http_client_builder().build().unwrap();
        let auth = format!("Bearer {control}");

        let state: Value = client
            .get(format!("{base}/state"))
            .header("authorization", &auth)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(state["project"]["root"], "~");
        assert!(
            state["project"]["name"]
                .as_str()
                .is_some_and(|n| !n.is_empty())
        );

        let browse: Value = client
            .get(format!("{base}/browse"))
            .header("authorization", &auth)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            browse["entries"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["name"] == "README.md" && e.get("blocked").is_none())
        );

        let suggestions: Value = client
            .get(format!("{base}/suggestions"))
            .header("authorization", &auth)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(suggestions["commands_supported"], true);

        let added_file: Value = client
            .post(format!("{base}/action"))
            .header("authorization", &auth)
            .json(&json!({"op": "add_file", "path": "README.md"}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(added_file["item"], 1);
        assert_eq!(added_file["added"], true);

        let refused = client
            .post(format!("{base}/action"))
            .header("authorization", &auth)
            .json(&json!({"op": "add_file", "path": ".env"}))
            .send()
            .await
            .unwrap();
        assert_eq!(refused.status(), 400);

        // A folder is listed first, and nothing is offered by listing it.
        let listed: Value = client
            .post(format!("{base}/action"))
            .header("authorization", &auth)
            .json(&json!({"op": "list_dir", "path": "src"}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            listed["files"].as_array().map(Vec::len),
            Some(1),
            "{listed}"
        );
        let before = host.room.lock().await.manifest().items.len();
        let refused = client
            .post(format!("{base}/action"))
            .header("authorization", &auth)
            .json(&json!({"op": "add_files", "paths": [listed["files"][0], ".env"]}))
            .send()
            .await
            .unwrap();
        // One refused file, and none of the others is added either.
        assert_eq!(refused.status(), 400);
        assert_eq!(host.room.lock().await.manifest().items.len(), before);
        let added_dir: Value = client
            .post(format!("{base}/action"))
            .header("authorization", &auth)
            .json(&json!({"op": "add_files", "paths": listed["files"]}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(added_dir["added"], 1);

        let added_run: Value = client
            .post(format!("{base}/action"))
            .header("authorization", &auth)
            .json(&json!({"op": "add_run", "command": "true"}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(added_run["added"], true);

        // Fractional seconds must be rejected rather than silently falling back to 900.
        let bad_ttl = client
            .post(format!("{base}/action"))
            .header("authorization", &auth)
            .json(&json!({"op": "invite", "name": "Dana", "items": [1], "seconds": 60.06}))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_ttl.status(), 400);

        let invited: Value = client
            .post(format!("{base}/action"))
            .header("authorization", &auth)
            .json(&json!({"op": "invite", "name": "Dana", "items": [1], "seconds": 3600}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(invited["ttl"], 3600);
        assert!(invited["id"].as_str().is_some_and(|s| !s.is_empty()));
        // The room deadline is 600s from start, so claim_by must be capped at state["deadline"].
        assert_eq!(invited["claim_by"], state["deadline"]);

        // Oversized files are refused by add_file just as by /browse.
        std::fs::write(
            root.join("big.log"),
            vec![b'x'; (guestpass_tools::MAX_FILE_BYTES + 1) as usize],
        )
        .unwrap();
        let too_big = client
            .post(format!("{base}/action"))
            .header("authorization", &auth)
            .json(&json!({"op": "add_file", "path": "big.log"}))
            .send()
            .await
            .unwrap();
        assert_eq!(too_big.status(), 400);

        // Replacing an offered file atomically surfaces it in state["changed"] right away.
        std::fs::write(root.join("README.md.tmp"), "updated\n").unwrap();
        std::fs::rename(root.join("README.md.tmp"), root.join("README.md")).unwrap();
        let state_after: Value = client
            .get(format!("{base}/state"))
            .header("authorization", &auth)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(state_after["changed"], json!([1]));
        assert_eq!(state_after["replaced"], json!([]));
        assert_eq!(state_after["missing"], json!([]));

        let closed: Evidence = client
            .post(format!("{base}/action"))
            .header("authorization", &auth)
            .json(&json!({"op": "close"}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(closed.manifest.items.len(), 3);
        assert!(closed.verify(&root_key).unwrap());

        server.abort();
    }

    #[tokio::test]
    async fn what_goes_on_the_never_share_list_is_refused_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("customers")).unwrap();
        std::fs::write(root.join("README.md"), "hello\n").unwrap();
        std::fs::write(root.join("customers/list.csv"), "a,b\n").unwrap();
        std::fs::write(root.join("customers/more.csv"), "c,d\n").unwrap();
        // The list is kept outside the project, as the sharer's is.
        let config = tempfile::tempdir().unwrap();
        let list = config.path().join("guestpass/never-share");
        let (host, control, _) = session(root, list.clone());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(serve(listener, host.clone()));
        let base = format!("http://{addr}");
        let client = super::super::http_client_builder().build().unwrap();
        let auth = format!("Bearer {control}");
        let act = |body: Value| {
            client
                .post(format!("{base}/action"))
                .header("authorization", &auth)
                .json(&body)
                .send()
        };
        let get = |path: &str| {
            client
                .get(format!("{base}{path}"))
                .header("authorization", &auth)
                .send()
        };

        for path in ["README.md", "customers/list.csv"] {
            let added = act(json!({"op": "add_file", "path": path})).await.unwrap();
            assert_eq!(added.status(), 200, "{path}");
        }
        let state: Value = get("/state").await.unwrap().json().await.unwrap();
        assert_eq!(state["never"]["patterns"], json!([]));
        assert_eq!(state["never"]["items"], json!([]));

        // A pattern the list cannot use changes nothing, on disk or here.
        for bad in [
            "[",
            "!customers",
            "# customers",
            "a\nb",
            "a\u{0}b",
            "../up",
            "/",
        ] {
            let refused = act(json!({"op": "never_add", "pattern": bad}))
                .await
                .unwrap();
            assert_eq!(refused.status(), 400, "{bad:?}");
        }
        assert!(!list.exists());
        assert!(host.tools().never.is_none());

        // A folder picked in the browser is covered with what is in it.
        let done: Value = act(json!({"op": "never_add", "path": "customers"}))
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(done["pattern"], "/customers");
        assert_eq!(std::fs::read_to_string(&list).unwrap(), "/customers\n");

        // The file already offered is named as covered, and is refused.
        let state: Value = get("/state").await.unwrap().json().await.unwrap();
        assert_eq!(state["never"]["patterns"], json!(["/customers"]));
        assert_eq!(state["never"]["items"], json!([2]));
        assert!(matches!(
            guestpass_tools::offered(&host.tools(), "customers/list.csv"),
            Err(guestpass_tools::ToolError::NeverShared(_))
        ));
        assert!(guestpass_tools::offered(&host.tools(), "README.md").is_ok());

        // It goes on no new guestpass: named, it is refused by name; with
        // everything on offer, it is left out.
        let refused = act(json!({"op": "invite", "name": "Dana", "items": [1, 2]}))
            .await
            .unwrap();
        assert_eq!(refused.status(), 400);
        let why: Value = refused.json().await.unwrap();
        assert!(
            why["error"]
                .as_str()
                .unwrap()
                .starts_with("customers/list.csv is on your never-share list"),
            "{why}"
        );
        assert!(
            host.room.lock().await.snapshot()["invitations"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        let made = act(json!({"op": "invite", "name": "Dana", "all": true}))
            .await
            .unwrap();
        assert_eq!(made.status(), 200);
        let state: Value = get("/state").await.unwrap().json().await.unwrap();
        assert_eq!(state["invitations"][0]["items"], json!([1]), "{state}");

        // Nothing under it can be added, one file at a time or as a folder.
        let refused = act(json!({"op": "add_file", "path": "customers/more.csv"}))
            .await
            .unwrap();
        assert_eq!(refused.status(), 400);
        let before = host.room.lock().await.manifest().items.len();
        let refused = act(json!({"op": "add_files", "paths": ["customers/more.csv"]}))
            .await
            .unwrap();
        assert_eq!(refused.status(), 400);
        assert_eq!(host.room.lock().await.manifest().items.len(), before);
        let browse: Value = get("/browse").await.unwrap().json().await.unwrap();
        assert!(
            browse["entries"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["name"] == "customers" && e["blocked"] == "never-shared"),
            "{browse}"
        );

        // A link's row is covered by where it leads: the path the file is
        // offered under, so whoever was given it is refused.
        std::fs::write(root.join("big.log"), "log\n").unwrap();
        std::os::unix::fs::symlink("big.log", root.join("alias.log")).unwrap();
        let added: Value = act(json!({"op": "add_file", "path": "alias.log"}))
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let done: Value = act(json!({"op": "never_add", "path": "alias.log"}))
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(done["pattern"], "/big.log");
        assert_eq!(done["instead"], "big.log");
        let state: Value = get("/state").await.unwrap().json().await.unwrap();
        assert!(
            state["never"]["items"]
                .as_array()
                .unwrap()
                .contains(&added["item"]),
            "{state}"
        );
        for path in ["big.log", "alias.log"] {
            assert!(matches!(
                guestpass_tools::offered(&host.tools(), path),
                Err(guestpass_tools::ToolError::NeverShared(_))
            ));
        }
        // Asking twice writes it once.
        let before = std::fs::read_to_string(&list).unwrap();
        act(json!({"op": "never_add", "path": "customers"}))
            .await
            .unwrap();
        assert_eq!(std::fs::read_to_string(&list).unwrap(), before);

        // A session's list only grows. A line taken out of the file is
        // gone from the file, and stays in force here: the next addition
        // is written after what the file holds, and gives nothing back.
        std::fs::write(&list, "/customers\n").unwrap();
        let done = act(json!({"op": "never_add", "pattern": " *.pem "}))
            .await
            .unwrap();
        assert_eq!(done.status(), 200);
        assert_eq!(
            std::fs::read_to_string(&list).unwrap(),
            "/customers\n*.pem\n"
        );
        let state: Value = get("/state").await.unwrap().json().await.unwrap();
        assert_eq!(
            state["never"]["patterns"],
            json!(["/customers", "/big.log", "*.pem"])
        );
        assert!(matches!(
            guestpass_tools::offered(&host.tools(), "big.log"),
            Err(guestpass_tools::ToolError::NeverShared(_))
        ));

        server.abort();
    }

    #[tokio::test]
    async fn dashboard_reports_secret_risks_in_state_and_folder_preview() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join("src/clean.txt"), "hello world\n").unwrap();
        std::fs::write(
            root.join("src/leaked.txt"),
            "token = ghp_1234567890abcdef1234567890abcdef1234\n",
        )
        .unwrap();

        let (host, control, _) = session(root, root.join("never-share"));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(serve(listener, host.clone()));
        let base = format!("http://{addr}");
        let client = super::super::http_client_builder().build().unwrap();
        let auth = format!("Bearer {control}");

        // Folder preview flags files that contain key-like strings before adding them.
        let listed: Value = client
            .post(format!("{base}/action"))
            .header("authorization", &auth)
            .json(&json!({"op": "list_dir", "path": "src"}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            listed["risks"]["src/leaked.txt"]
                .as_str()
                .is_some_and(|w| w.contains("looks like a key")),
            "{listed}"
        );
        assert!(listed["risks"].get("src/clean.txt").is_none(), "{listed}");

        // Once added, /state reports the warning keyed by item id.
        let added: Value = client
            .post(format!("{base}/action"))
            .header("authorization", &auth)
            .json(&json!({"op": "add_file", "path": "src/leaked.txt"}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let id = added["item"].as_u64().unwrap().to_string();
        let state: Value = client
            .get(format!("{base}/state"))
            .header("authorization", &auth)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            state["risks"][&id]
                .as_str()
                .is_some_and(|w| w.contains("looks like a key")),
            "{state}"
        );

        // Moving the file to never-share clears it from state["risks"].
        let never_resp = client
            .post(format!("{base}/action"))
            .header("authorization", &auth)
            .json(&json!({"op": "never_add", "path": "src/leaked.txt"}))
            .send()
            .await
            .unwrap();
        assert_eq!(never_resp.status(), 200);
        let state_after: Value = client
            .get(format!("{base}/state"))
            .header("authorization", &auth)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(state_after["risks"].get(&id).is_none(), "{state_after}");

        // Favicon routes succeed without owner bearer auth.
        for path in ["/favicon.svg", "/favicon.ico"] {
            let fav = client.get(format!("{base}{path}")).send().await.unwrap();
            assert_eq!(fav.status(), 200, "{path}");
            assert!(
                fav.headers()["content-type"]
                    .to_str()
                    .unwrap()
                    .starts_with("image/svg+xml")
            );
            assert!(fav.text().await.unwrap().contains("<svg"));
        }

        server.abort();
    }

    #[test]
    fn parameter_bounds_reach_the_page_as_exact_text() {
        let mut items = json!([{
            "id": 1,
            "target": {
                "kind": "run",
                "argv": ["tool", "{n}"],
                "params": {"n": {"kind": "int", "min": 9007199254740992i64, "max": 9007199254740993i64}}
            }
        }, {"id": 2, "target": {"kind": "read", "path": "a.txt"}}]);
        super::add_params_text(&mut items);
        assert_eq!(
            items[0]["target"]["params_text"]["n"],
            "int:9007199254740992..9007199254740993"
        );
        assert!(items[1]["target"].get("params_text").is_none());
    }

    #[tokio::test]
    async fn owner_dashboard_exposes_evidence_path_reopenable_ticket_history_and_gateway_info() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let gp_dir = root.join(".guestpass");
        std::fs::create_dir_all(&gp_dir).unwrap();
        std::fs::write(root.join("notes.txt"), "hello").unwrap();

        let empty_manifest = || {
            Manifest::from_groups(
                PolicyRef {
                    source: "owner-selected".into(),
                    commit: "sharing-v2".into(),
                },
                vec![("selected".into(), vec![])],
            )
            .unwrap()
        };

        // Create two prior session evidence files in .guestpass/: one sealed, one incomplete.
        let mut prev_sealed = Room::new(empty_manifest(), 300).unwrap();
        prev_sealed.close().unwrap();
        let sealed_path = gp_dir.join("sharing-prev1.json");
        std::fs::write(
            &sealed_path,
            serde_json::to_vec_pretty(&prev_sealed.evidence()).unwrap(),
        )
        .unwrap();

        let prev_open = Room::new(empty_manifest(), 300).unwrap();
        let open_path = gp_dir.join("sharing-prev2.json");
        std::fs::write(
            &open_path,
            serde_json::to_vec_pretty(&prev_open.evidence()).unwrap(),
        )
        .unwrap();

        // Start a mock local gateway serving /.well-known/guestpass-gateway.json.
        let gw_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gw_origin = format!("http://{}", gw_listener.local_addr().unwrap());
        let gw_key = tenuo::SigningKey::generate();
        let gw_pub = guestpass_session::room::public(&gw_key.public_key()).0;
        let gw_started = guestpass_session::room::now();
        let payload = format!(
            "guestpass-gateway-info/v1\n{gw_origin}\n0.9.9\nabc123def456\nhttps://github.com/tenuo-ai/guestpass\n{gw_started}\n{gw_pub}\nconfigured\nexplicit_key_custodian_for_browser_guests\ntrue\ntrue\ntrue\ntrue"
        );
        let sig =
            guestpass_session::messages::B64::encode(&gw_key.sign(payload.as_bytes()).to_bytes()).0;
        let gw_body = json!({
            "schema": "guestpass-gateway-info/v1",
            "origin": gw_origin,
            "version": "0.9.9",
            "git_commit": "abc123def456",
            "source_repository": "https://github.com/tenuo-ai/guestpass",
            "started_at": gw_started,
            "identity_key": gw_pub,
            "identity_scope": "configured",
            "custody_model": {
                "role": "explicit_key_custodian_for_browser_guests",
                "keys_in_memory_only": true,
                "host_enforces_policy": true,
                "host_signs_evidence": true,
                "cli_bypasses_gateway": true
            },
            "statement_signature": sig
        })
        .to_string();
        let gw_server = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = gw_listener.accept().await else {
                    break;
                };
                let body = gw_body.clone();
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let body = body.clone();
                        async move {
                            let resp =
                                if req.uri().path() == super::super::gateway::GATEWAY_INFO_PATH {
                                    response(200, "application/json", body)
                                } else {
                                    response(
                                        404,
                                        "application/json",
                                        json!({"error": "not_found"}).to_string(),
                                    )
                                };
                            Ok::<_, Infallible>(resp)
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(hyper_util::rt::TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        // Build active session inside .guestpass/ with configured gateway.
        let room = Room::new(empty_manifest(), 300).unwrap();
        let active_evidence = gp_dir.join(format!("sharing-{}.json", room.id));
        std::fs::write(
            &active_evidence,
            serde_json::to_vec_pretty(&room.evidence()).unwrap(),
        )
        .unwrap();
        let tools = guestpass_tools::RunContext {
            project_root: root.clone(),
            home: root.clone(),
            isolation: guestpass_sandbox::Isolation::Seatbelt,
            launcher: guestpass_sandbox::Launcher {
                program: "unused".into(),
                prefix: vec![],
            },
            env: std::env::vars().filter(|(k, _)| k == "PATH").collect(),
            max_output: 1000,
            host_grant: None,
            secrets: Default::default(),
            never: None,
        };
        let control = random_id();
        let host = Arc::new(Host {
            answer_where: std::sync::OnceLock::new(),
            room: tokio::sync::Mutex::new(room),
            tools: std::sync::RwLock::new(tools),
            never: super::super::NeverList {
                patterns: std::sync::Mutex::new(Vec::new()),
                file: root.join("never-share"),
            },
            endpoint: "test-endpoint".into(),
            control: control.clone(),
            evidence: active_evidence,
            execution: tokio::sync::Semaphore::new(4),
            connections: Arc::new(tokio::sync::Semaphore::new(
                crate::sharing::network::CONNECTIONS,
            )),
            retain_evidence: std::sync::atomic::AtomicBool::new(false),
            record_sent: std::sync::atomic::AtomicBool::new(false),
            upstreams: Default::default(),
            gateway: Some(gw_origin.clone()),
            request: None,
            listen: None,
            owner: None,
            wants: std::sync::Mutex::new(Vec::new()),
            asks_guest: false,
        });

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(serve(listener, host.clone()));
        let client = super::super::http_client_builder().build().unwrap();
        let auth = format!("Bearer {control}");

        // /state includes evidence_path and gateway.
        let state: Value = client
            .get(format!("{base}/state"))
            .header("authorization", &auth)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            state["evidence_path"]
                .as_str()
                .is_some_and(|p| p.contains(".guestpass/sharing-")),
            "{state}"
        );
        assert_eq!(state["gateway"], gw_origin);

        // Add file, create invitation, then reopen it via invitation_ticket.
        let added: Value = client
            .post(format!("{base}/action"))
            .header("authorization", &auth)
            .json(&json!({"op": "add_file", "path": "notes.txt"}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let item_id = added["item"].as_u64().unwrap();
        let inv: Value = client
            .post(format!("{base}/action"))
            .header("authorization", &auth)
            .json(&json!({"op": "invite", "name": "Dana", "items": [item_id], "seconds": 900, "depth": 0}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let reopened: Value = client
            .post(format!("{base}/action"))
            .header("authorization", &auth)
            .json(&json!({"op": "invitation_ticket", "id": inv["id"]}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(reopened["ticket"], inv["ticket"]);
        assert_eq!(reopened["link"], inv["link"]);
        assert_eq!(reopened["name"], "Dana");

        // /gateway-info verifies configured gateway and refuses unconfigured origins.
        let gw_info: Value = client
            .get(format!("{base}/gateway-info"))
            .header("authorization", &auth)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(gw_info["reachable"], true, "{gw_info}");
        assert_eq!(gw_info["signature_verified"], true, "{gw_info}");
        assert_eq!(gw_info["info"]["version"], "0.9.9");

        let ssrf = client
            .get(format!("{base}/gateway-info?origin=https://evil.example"))
            .header("authorization", &auth)
            .send()
            .await
            .unwrap();
        assert_eq!(ssrf.status(), 400);

        // /history lists both prior sessions (excluding active) and supports safe download.
        let history: Value = client
            .get(format!("{base}/history"))
            .header("authorization", &auth)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let sessions = history["sessions"].as_array().unwrap();
        assert_eq!(sessions.len(), 2, "{history}");
        let by_id: HashMap<&str, &Value> = sessions
            .iter()
            .map(|s| (s["id"].as_str().unwrap(), s))
            .collect();
        assert_eq!(by_id["sharing-prev1"]["sealed"], true);
        assert_eq!(by_id["sharing-prev1"]["valid"], true);
        assert_eq!(by_id["sharing-prev2"]["sealed"], false);
        assert_eq!(by_id["sharing-prev2"]["valid"], true);

        let dl = client
            .get(format!("{base}/history/download?id=sharing-prev1"))
            .header("authorization", &auth)
            .send()
            .await
            .unwrap();
        assert_eq!(dl.status(), 200);
        let dl_ev: Evidence = dl.json().await.unwrap();
        assert!(dl_ev.verify(&prev_sealed.root()).unwrap());

        let bad_dl = client
            .get(format!("{base}/history/download?id=../notes"))
            .header("authorization", &auth)
            .send()
            .await
            .unwrap();
        assert_eq!(bad_dl.status(), 400);

        // Even if an unapproved claim supplies a different custody origin, /gateway-info refuses it.
        {
            let mut r = host.room.lock().await;
            let holder =
                guestpass_session::room::public(&tenuo::SigningKey::generate().public_key());
            let inv_id = inv["id"].as_str().unwrap().to_string();
            let secret = r.invitations[&inv_id].secret.clone();
            let pending_id = r.claim(&inv_id, &secret, holder).unwrap();
            r.pending.get_mut(&pending_id).unwrap().custody = Some("http://127.0.0.1:9999".into());
            assert_eq!(
                r.pending[&pending_id].custody.as_deref(),
                Some("http://127.0.0.1:9999")
            );
        }
        let pending_ssrf = client
            .get(format!("{base}/gateway-info?origin=http://127.0.0.1:9999"))
            .header("authorization", &auth)
            .send()
            .await
            .unwrap();
        assert_eq!(pending_ssrf.status(), 400);

        // Once closed, invitation_ticket refuses to reopen an unopened invitation.
        let inv2: Value = client
            .post(format!("{base}/action"))
            .header("authorization", &auth)
            .json(&json!({"op": "invite", "name": "Alex", "items": [item_id], "seconds": 900, "depth": 0}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let closed = client
            .post(format!("{base}/action"))
            .header("authorization", &auth)
            .json(&json!({"op": "close"}))
            .send()
            .await
            .unwrap();
        assert_eq!(closed.status(), 200);
        let reopen_closed = client
            .post(format!("{base}/action"))
            .header("authorization", &auth)
            .json(&json!({"op": "invitation_ticket", "id": inv2["id"]}))
            .send()
            .await
            .unwrap();
        assert_eq!(reopen_closed.status(), 400);

        server.abort();
        gw_server.abort();
    }

    #[test]
    fn list_history_omits_malformed_roots_and_keeps_newest_past_100_files() {
        let dir = tempfile::tempdir().unwrap();
        let gp_dir = dir.path().join(".guestpass");
        std::fs::create_dir_all(&gp_dir).unwrap();
        let active = gp_dir.join("sharing-active.json");
        std::fs::write(&active, "{}").unwrap();

        let manifest = Manifest::from_groups(
            PolicyRef {
                source: "owner-selected".into(),
                commit: "sharing-v2".into(),
            },
            vec![("selected".into(), vec![])],
        )
        .unwrap();
        let room = Room::new(manifest.clone(), 300).unwrap();
        let valid_bytes = serde_json::to_vec(&room.evidence()).unwrap();

        // Create 110 older records so an arbitrary pre-sort cap of 100 could miss the newest.
        for i in 0..110 {
            let path = gp_dir.join(format!("sharing-old{i:03}.json"));
            std::fs::write(&path, &valid_bytes).unwrap();
        }
        // Sleep briefly and write a newest valid record and a crafted malformed-root record.
        std::thread::sleep(Duration::from_millis(20));
        let newest_path = gp_dir.join("sharing-newest.json");
        std::fs::write(&newest_path, &valid_bytes).unwrap();

        let mut crafted = room.evidence();
        crafted.root = guestpass_session::messages::B64("ok; printf MARKER; #".into());
        let crafted_path = gp_dir.join("sharing-crafted.json");
        std::fs::write(&crafted_path, serde_json::to_vec(&crafted).unwrap()).unwrap();

        let history = list_history(&gp_dir, &active, dir.path()).unwrap();
        let sessions = history["sessions"].as_array().unwrap();
        assert_eq!(sessions.len(), MAX_HISTORY_RESULTS);
        let ids: Vec<&str> = sessions.iter().map(|s| s["id"].as_str().unwrap()).collect();
        assert!(ids.contains(&"sharing-newest"), "{ids:?}");
        let crafted_row = sessions
            .iter()
            .find(|s| s["id"] == "sharing-crafted")
            .expect("crafted record in newest window");
        assert_eq!(crafted_row["valid"], false);
        assert!(crafted_row["root"].is_null(), "{crafted_row}");

        // Passing an active --evidence path in another directory still keeps history scoped to .guestpass.
        let other_dir = tempfile::tempdir().unwrap();
        let external_active = other_dir.path().join("sharing-newest.json");
        std::fs::write(&external_active, "{}").unwrap();
        let scoped = list_history(&gp_dir, &external_active, dir.path()).unwrap();
        let scoped_ids: Vec<&str> = scoped["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["id"].as_str().unwrap())
            .collect();
        assert!(scoped_ids.contains(&"sharing-newest"), "{scoped_ids:?}");
    }

    #[test]
    fn dashboard_html_includes_ux_controls() {
        let html = include_str!("dashboard.html");
        assert!(html.contains("rel=\"icon\""));
        assert!(html.contains("class=\"brand-text\""));
        assert!(html.contains("id=\"gateway-trust\""));
        assert!(html.contains("id=\"storage-box\""));
        assert!(html.contains("id=\"evidence-path\""));
        assert!(html.contains("id=\"history-details\""));
        assert!(html.contains("id=\"pass-close\""));
        assert!(html.contains("id=\"qr-caption\""));
        assert!(html.contains("id=\"item-filter\""));
        assert!(html.contains("id=\"selected-count\""));
        assert!(html.contains("id=\"copy-cmd\""));
        assert!(html.contains("id=\"copy-claude\""));
        assert!(html.contains("id=\"verify-cmd\""));
        assert!(html.contains("id=\"event-filters\""));
        assert!(html.contains("duration-presets"));
    }
}
