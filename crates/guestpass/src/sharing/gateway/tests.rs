#![allow(clippy::unwrap_used)]
use super::super::{Host, upstream::Upstreams};
use super::*;
use guestpass_manifest::{FileId, Manifest, PolicyRef, Target};
use guestpass_session::room::Room;
use iroh::{Endpoint, address_lookup::memory::MemoryLookup, endpoint::presets};
use rmcp::{
    ServiceExt,
    transport::streamable_http_client::{
        StreamableHttpClientTransport, StreamableHttpClientTransportConfig,
    },
};

async fn endpoint(lookup: MemoryLookup) -> Endpoint {
    Endpoint::builder(presets::Minimal)
        .address_lookup(lookup)
        .bind_addr("127.0.0.1:0")
        .unwrap()
        .alpns(vec![network::ALPN.to_vec()])
        .bind()
        .await
        .unwrap()
}
async fn post(
    http: &reqwest::Client,
    origin: &str,
    path: &str,
    cookie: &str,
    data: Value,
) -> reqwest::Response {
    http.post(format!("{origin}{path}"))
        .header("Origin", origin)
        .header("Cookie", cookie)
        .json(&data)
        .send()
        .await
        .unwrap()
}
// HTTP contract fixture, not a claim of live AuthProvider conformance.
async fn auth_fixture() -> (AuthProvider, Arc<Mutex<Value>>, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!("http://{}", listener.local_addr().unwrap());
    let fixture = Arc::new(Mutex::new(json!({})));
    let data = fixture.clone();
    let public = issuer.clone();
    let task = tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let data = data.clone();
            let public = public.clone();
            tokio::spawn(async move {
                let service = service_fn(move |request: Request<Incoming>| {
                    let data = data.clone();
                    let public = public.clone();
                    async move {
                        let path = request.uri().path().to_string();
                        let body = body(request).await.unwrap();
                        let mut data = data.lock().await;
                        let result = if path == "/token/introspection" {
                            let p = params(std::str::from_utf8(&body).unwrap()).unwrap();
                            if p["token"] == "test-access-token" {
                                data["claims"].clone()
                            } else {
                                json!({"active":false})
                            }
                        } else if path.ends_with("/accept") {
                            let payload: Value = serde_json::from_slice(&body).unwrap();
                            if path.contains("/login/") {
                                assert_eq!(payload["subject"], data["claims"]["sub"]);
                            } else {
                                assert_eq!(
                                    payload["grant_access_token_audience"],
                                    data["claims"]["aud"]
                                );
                                assert!(
                                    payload["grant_scope"]
                                        .as_array()
                                        .unwrap()
                                        .iter()
                                        .any(|s| s == "guestpass")
                                );
                            }
                            assert_eq!(payload["remember"], false);
                            data["accepted"] = json!(data["accepted"].as_u64().unwrap_or(0) + 1);
                            json!({"redirect_to":format!("{public}/oauth2/auth?continue=fixture")})
                        } else {
                            data["request"].clone()
                        };
                        Ok::<_, Infallible>(json_response(200, result))
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    (
        AuthProvider::new(&issuer, &issuer, &"s".repeat(43)).unwrap(),
        fixture,
        task,
    )
}

#[tokio::test]
async fn browser_auth_contract_sdk_upstream_and_revocation_end_to_end() {
    sharing_end_to_end(false).await;
}

#[tokio::test]
#[ignore = "requires Node 24 and npm ci in services/auth; set GUESTPASS_TEST_NODE"]
async fn live_oauth_sdk_upstream_and_revocation_end_to_end() {
    sharing_end_to_end(true).await;
}

async fn sharing_end_to_end(live: bool) {
    let dir = tempfile::tempdir().unwrap();
    let script = dir.path().join("upstream.py");
    let calls = dir.path().join("calls.jsonl");
    std::fs::write(&script,r#"
import sys,json,time
for line in sys.stdin:
 r=json.loads(line); m=r.get('method'); p=r.get('params',{})
 if 'id' not in r: continue
 if m=='initialize': result={'protocolVersion':'2025-11-25','capabilities':{'tools':{}},'serverInfo':{'name':'fixture','version':'1'}}
 elif m=='tools/list': result={'tools':[
  {'name':'lookup','description':'Read one tenant','inputSchema':{'type':'object','properties':{'tenant':{'type':'string'},'query':{'type':'string'}},'required':['query']}},
  {'name':'delete_all','inputSchema':{'type':'object'}}]}
 elif m=='tools/call':
  with open(sys.argv[1],'a') as f: f.write(json.dumps(p)+'\n')
  if p['arguments'].get('query')=='slow': time.sleep(1.5)
  result={'content':[{'type':'text','text':json.dumps(p['arguments'])}],'structuredContent':p['arguments']}
 else: result={}
 print(json.dumps({'jsonrpc':'2.0','id':r['id'],'result':result}),flush=True)
"#).unwrap();
    let config = dir.path().join("mcp.json");
    std::fs::write(&config,serde_json::to_vec(&json!({"mcpServers":{"database":{"command":"/usr/bin/python3","args":[script,calls],"fixed":{"lookup":{"tenant":"acme"}}}}})).unwrap()).unwrap();
    let (upstreams, mut targets) = Upstreams::load(&config).await.unwrap();
    // A real owner-local file, exposed as a pinned MCP tool alongside upstreams.
    use std::os::unix::fs::MetadataExt;
    let readme = dir.path().join("README.txt");
    std::fs::write(
        &readme,
        "Synthetic local environment: Acme service on port 4000",
    )
    .unwrap();
    let meta = std::fs::metadata(&readme).unwrap();
    targets.push(Target::Read {
        path: "README.txt".into(),
        max_bytes: 1000,
        file_id: FileId {
            dev: meta.dev(),
            ino: meta.ino(),
        },
    });
    let manifest = Manifest::from_groups(
        PolicyRef {
            source: "test".into(),
            commit: "test".into(),
        },
        vec![("mcp".into(), targets)],
    )
    .unwrap();
    let mut room = Room::new(manifest, 600).unwrap();
    let invite = room
        .invite("Browser helper".into(), [1].into(), 300, 60, 1)
        .unwrap();
    let server = endpoint(MemoryLookup::new()).await;
    let lookup = MemoryLookup::new();
    lookup.add_endpoint_info(server.addr());
    let relay = endpoint(lookup).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let host = Arc::new(Host {
        answer_where: std::sync::OnceLock::new(),
        room: Mutex::new(room),
        never: Default::default(),
        tools: std::sync::RwLock::new(guestpass_tools::RunContext {
            project_root: dir.path().canonicalize().unwrap(),
            home: dir.path().canonicalize().unwrap(),
            isolation: guestpass_sandbox::Isolation::Seatbelt,
            launcher: guestpass_sandbox::Launcher {
                program: "unused".into(),
                prefix: vec![],
            },
            env: Default::default(),
            max_output: 1000,
            host_grant: None,
            secrets: Default::default(),
            never: None,
        }),
        endpoint: server.id().to_string(),
        control: random_id(),
        evidence: dir.path().join("evidence.json"),
        execution: tokio::sync::Semaphore::new(4),
        connections: Arc::new(tokio::sync::Semaphore::new(
            crate::sharing::network::CONNECTIONS,
        )),
        retain_evidence: std::sync::atomic::AtomicBool::new(false),
        record_sent: std::sync::atomic::AtomicBool::new(false),
        upstreams,
        gateway: Some(origin.clone()),
        request: None,
        listen: None,
        owner: None,
        wants: std::sync::Mutex::new(Vec::new()),
        asks_guest: false,
    });
    let ticket = Ticket {
        version: 2,
        endpoint: host.endpoint.clone(),
        root: host.room.lock().await.root(),
        id: invite.id.clone(),
        secret: Some(invite.secret),
    }
    .encode()
    .unwrap();
    let host_task = tokio::spawn(network::serve(server.clone(), host.clone()));
    let (mut auth, fixture, auth_task) = auth_fixture().await;
    let mut auth_process = None;
    if live {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let admin_port = listener.local_addr().unwrap().port();
        drop(listener);
        let issuer = format!("http://127.0.0.1:{port}");
        let secret = dir.path().join("auth-secret");
        std::fs::write(&secret, "s".repeat(43)).unwrap();
        let child = tokio::process::Command::new(
            std::env::var("GUESTPASS_TEST_NODE").unwrap_or_else(|_| "node".into()),
        )
        .arg("../../services/auth/server.mjs")
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .env("AUTH_ISSUER", &issuer)
        .env("GATEWAY_ORIGIN", &origin)
        .env("AUTH_SECRET_FILE", &secret)
        .env("AUTH_DATABASE", dir.path().join("auth.sqlite"))
        .env("PORT", port.to_string())
        .env("ADMIN_PORT", admin_port.to_string())
        .env("LISTEN_HOST", "127.0.0.1")
        .stdout(std::process::Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
        auth_process = Some(child);
        let http = crate::sharing::http_client_builder()
            .no_proxy()
            .build()
            .unwrap();
        let mut ready = false;
        for _ in 0..100 {
            if http.get(format!("{issuer}/health")).send().await.is_ok() {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(ready, "authorization service failed to start");
        auth = AuthProvider::new(
            &issuer,
            &format!("http://127.0.0.1:{admin_port}"),
            &"s".repeat(43),
        )
        .unwrap();
    }
    let issuer = auth.issuer.clone();
    let gateway_state = Arc::new(State::new(origin.clone(), relay.clone(), auth).unwrap());
    let gateway_task = tokio::spawn(serve(listener, gateway_state.clone()));
    let http = crate::sharing::http_client_builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let denied = http
        .post(format!("{origin}/guest/claim"))
        .header("Origin", "https://evil.example")
        .json(&json!({"ticket":ticket}))
        .send()
        .await
        .unwrap();
    assert_eq!(denied.status(), 403);
    let claim = post(&http, &origin, "/guest/claim", "", json!({"ticket":ticket})).await;
    assert_eq!(claim.status(), 200);
    let cookie = claim.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let claimed: Value = claim.json().await.unwrap();
    let id = claimed["id"].as_str().unwrap();
    let resource = format!("{origin}/mcp");
    let unauthorized = http
        .post(&resource)
        .json(&json!({"jsonrpc":"2.0","id":1,"method":"initialize"}))
        .send()
        .await
        .unwrap();
    assert_eq!(unauthorized.status(), 401);
    assert!(
        unauthorized.headers()["www-authenticate"]
            .to_str()
            .unwrap()
            .contains("resource_metadata")
    );
    let pending: Value = http
        .get(format!("{origin}/guest/state?id={id}"))
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(pending["pending"], true);
    // A connection the host still holds as waiting keeps its full hour,
    // whatever shorter time the gateway had noted for it.
    let access = gateway_state.accesses.lock().await[id].clone();
    access.expires.store(0, Ordering::Relaxed);
    gateway_state.reconcile().await;
    assert!(access.expires.load(Ordering::Relaxed) > now() + 3500);
    assert!(gateway_state.accesses.lock().await.contains_key(id));
    let other = http
        .get(format!("{origin}/guest/state?id={id}"))
        .send()
        .await
        .unwrap();
    assert!(!other.status().is_success());
    assert_eq!(
        host.room.lock().await.pending[&invite.id]
            .custody
            .as_deref(),
        Some(origin.as_str())
    );
    host.room.lock().await.decide(&invite.id, true).unwrap();
    // Approved while the guest was away and past the waiting time: the
    // gateway asks the host before dropping anything, and keeps it.
    access.expires.store(0, Ordering::Relaxed);
    gateway_state.reconcile().await;
    assert!(gateway_state.accesses.lock().await.contains_key(id));
    assert!(access.expires.load(Ordering::Relaxed) > now());
    let active: Value = http
        .get(format!("{origin}/guest/state?id={id}"))
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(active["tools"].as_array().unwrap().len(), 1);
    assert_eq!(active["tools"][0]["name"], "gp1_lookup");
    let resumed: Value = post(
        &http,
        &origin,
        "/guest/claim",
        &cookie,
        json!({"ticket":ticket}),
    )
    .await
    .json()
    .await
    .unwrap();
    assert_eq!(resumed["id"], id);
    let token = if live {
        assert_eq!(
            live_token(&issuer, &origin, id, &cookie, true).await,
            "denied"
        );
        live_token(&issuer, &origin, id, &cookie, false).await
    } else {
        *fixture.lock().await = json!({
            "request":{"request_url":format!("{issuer}/oauth2/auth?{}",url::form_urlencoded::Serializer::new(String::new()).append_pair("resource", &resource).append_pair("response_type", "code").append_pair("code_challenge_method", "S256").append_pair("code_challenge", &digest("test verifier")).finish()), "requested_scope":["guestpass"], "requested_resources":[resource], "subject":id, "redirect_uri":"http://127.0.0.1:9876/callback", "client":{"client_name":"SDK fixture","redirect_uris":["http://127.0.0.1:9876/callback"]}},
            "claims":{"active":true,"iss":issuer,"exp":now()+300,"sub":id,"client_id":"fixture","scope":"guestpass","aud":[resource]}
        });
        // AuthProvider challenge acceptance is bound to the browser which claimed this connection.
        for kind in ["login", "consent"] {
            let query = format!("{kind}_challenge=fixture");
            let denied = post(
                &http,
                &origin,
                "/oauth/approve",
                "guestpass=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                json!({"query":query,"connection":id}),
            )
            .await;
            assert!(!denied.status().is_success());
            let preview = post(
                &http,
                &origin,
                "/guest/authorize",
                &cookie,
                json!({"query":query,"connection":id}),
            )
            .await;
            assert!(preview.status().is_success());
            let preview: Value = preview.json().await.unwrap();
            assert_eq!(preview["tools"][0]["name"], "gp1_lookup");
            assert_eq!(preview["expires"], active["expires"]);
            assert_eq!(preview["destination"]["kind"], "local");
            let approved = post(
                &http,
                &origin,
                "/oauth/approve",
                &cookie,
                json!({"query":query,"connection":id}),
            )
            .await;
            assert!(approved.status().is_success());
        }
        assert_eq!(fixture.lock().await["accepted"], 2);
        // Protocol endpoints belong to AuthProvider, never the gateway.
        assert_eq!(
            post(&http, &origin, "/register", "", json!({}))
                .await
                .status(),
            404
        );
        let token = "test-access-token";
        // Even an active token cannot cross the audience or connection boundary.
        for field in ["aud", "sub", "active"] {
            let old = fixture.lock().await["claims"][field].clone();
            fixture.lock().await["claims"][field] = match field {
                "aud" => json!(["https://other.example/mcp"]),
                "sub" => json!(random_id()),
                _ => json!(false),
            };
            let denied = http
                .post(&resource)
                .bearer_auth(token)
                .json(&json!({}))
                .send()
                .await
                .unwrap();
            assert_eq!(denied.status(), 401);
            fixture.lock().await["claims"][field] = old;
        }
        "test-access-token".to_string()
    };
    let transport = StreamableHttpClientTransport::with_client(
        http.clone(),
        StreamableHttpClientTransportConfig::with_uri(resource.clone()).auth_header(token.clone()),
    );
    let client = ().serve(transport).await.unwrap();
    let tools = client.list_all_tools().await.unwrap();
    assert_eq!(tools.len(), 1);
    assert_eq!(tools[0].name, "gp1_lookup");
    let output = client
        .call_tool(
            serde_json::from_value(json!({"name":"gp1_lookup","arguments":{"query":"hello"}}))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_ne!(output.is_error, Some(true));
    let called: Value =
        serde_json::from_str(std::fs::read_to_string(&calls).unwrap().trim()).unwrap();
    assert_eq!(
        called["arguments"],
        json!({"query":"hello","tenant":"acme"})
    );
    let changed = client
        .call_tool(
            serde_json::from_value(
                json!({"name":"gp1_lookup","arguments":{"tenant":"other","query":"hello"}}),
            )
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(changed.is_error, Some(true));
    let hidden = client
        .call_tool(serde_json::from_value(json!({"name":"gp2_delete_all","arguments":{}})).unwrap())
        .await;
    assert!(hidden.is_err());
    assert_eq!(std::fs::read_to_string(&calls).unwrap().lines().count(), 1);
    // A second browser gets a disjoint grant through the same canonical endpoint.
    let second_invite = host
        .room
        .lock()
        .await
        .invite("Second helper".into(), [2].into(), 300, 60, 1)
        .unwrap();
    let second_ticket = Ticket {
        version: 2,
        endpoint: host.endpoint.clone(),
        root: host.room.lock().await.root(),
        id: second_invite.id.clone(),
        secret: Some(second_invite.secret),
    }
    .encode()
    .unwrap();
    let second_claim = post(
        &http,
        &origin,
        "/guest/claim",
        "",
        json!({"ticket":second_ticket}),
    )
    .await;
    let second_cookie = second_claim.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let second: Value = second_claim.json().await.unwrap();
    let second_id = second["id"].as_str().unwrap();
    host.room
        .lock()
        .await
        .decide(&second_invite.id, true)
        .unwrap();
    let connections: Value = http
        .get(format!("{origin}/guest/connections"))
        .header("cookie", &second_cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(connections["connections"], json!([second_id]));
    // A browser that never opened an invitation holds none, and is told so
    // without an error: every page asks.
    let none = http
        .get(format!("{origin}/guest/connections"))
        .send()
        .await
        .unwrap();
    assert_eq!(none.status(), 200);
    assert_eq!(
        none.json::<Value>().await.unwrap(),
        json!({"connections": []})
    );
    // Browser A cannot consent to browser B's connection.
    if live {
        let second_token = live_token(&issuer, &origin, second_id, &second_cookie, false).await;
        let transport = StreamableHttpClientTransport::with_client(
            http.clone(),
            StreamableHttpClientTransportConfig::with_uri(resource.clone())
                .auth_header(second_token),
        );
        let second_client = ().serve(transport).await.unwrap();
        let tools = second_client.list_all_tools().await.unwrap();
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0].name, "gp2_delete_all");
        assert_eq!(client.list_all_tools().await.unwrap()[0].name, "gp1_lookup");
        second_client.cancel().await.unwrap();
    } else {
        fixture.lock().await["request"]["subject"] = json!(second_id);
        let denied = post(
            &http,
            &origin,
            "/oauth/approve",
            &cookie,
            json!({"query":"consent_challenge=fixture","connection":second_id}),
        )
        .await;
        assert!(!denied.status().is_success());
        fixture.lock().await["claims"]["sub"] = json!(second_id);
        let tools = client.list_all_tools().await.unwrap();
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0].name, "gp2_delete_all");
        fixture.lock().await["claims"]["sub"] = json!(id);
        fixture.lock().await["request"]["subject"] = json!(id);
        assert_eq!(client.list_all_tools().await.unwrap()[0].name, "gp1_lookup");
    }
    let browser_call: Value = post(
        &http,
        &origin,
        "/guest/call",
        &cookie,
        json!({"id":id,"name":"gp1_lookup","arguments":{"query":"browser"}}),
    )
    .await
    .json()
    .await
    .unwrap();
    assert_eq!(
        browser_call["result"]["structuredContent"]["tenant"],
        "acme"
    );
    let runs = || std::fs::read_to_string(&calls).unwrap().lines().count();
    assert_eq!(runs(), 2);
    // The owner changes this guest's access and keeps the tool. The
    // gateway still holds the status it had a moment ago, so its call
    // names the grant that was replaced. The host refuses that before
    // anything runs, and the call is made once more: the tool runs once.
    let kept = host
        .room
        .lock()
        .await
        .reissue(&invite.id, [1, 3].into(), 120)
        .unwrap();
    let after_change: Value = post(
        &http,
        &origin,
        "/guest/call",
        &cookie,
        json!({"id":id,"name":"gp1_lookup","arguments":{"query":"after a change"}}),
    )
    .await
    .json()
    .await
    .unwrap();
    assert_eq!(
        after_change["result"]["structuredContent"]["query"], "after a change",
        "{after_change}"
    );
    assert_eq!(runs(), 3);
    // A call the host let through, whose grant is replaced while the tool
    // runs, fails. It is not made a second time: the tool has run.
    let slow = tokio::spawn({
        let (http, origin, cookie, id) =
            (http.clone(), origin.clone(), cookie.clone(), id.to_string());
        async move {
            post(
                &http,
                &origin,
                "/guest/call",
                &cookie,
                json!({"id":id,"name":"gp1_lookup","arguments":{"query":"slow"}}),
            )
            .await
            .json::<Value>()
            .await
            .unwrap()
        }
    });
    tokio::time::timeout(Duration::from_secs(10), async {
        while runs() < 4 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    let kept = host
        .room
        .lock()
        .await
        .reissue(&kept, [1, 3].into(), 120)
        .unwrap();
    let slow = slow.await.unwrap();
    assert_eq!(slow["result"]["isError"], true, "{slow}");
    tokio::time::sleep(Duration::from_millis(1800)).await;
    assert_eq!(runs(), 4);
    // The owner replaces a live grant: an already-connected client must see
    // the new tool set, and its cached old tool name must stop working.
    let replacement = host
        .room
        .lock()
        .await
        .reissue(&kept, [3].into(), 120)
        .unwrap();
    assert_eq!(
        client.list_all_tools().await.unwrap()[0].name,
        "gp3_read_file"
    );
    let local = client
        .call_tool(serde_json::from_value(json!({"name":"gp3_read_file","arguments":{}})).unwrap())
        .await
        .unwrap();
    assert_ne!(local.is_error, Some(true));
    assert!(
        serde_json::to_string(&local)
            .unwrap()
            .contains("Synthetic local environment")
    );
    let escaped = client
        .call_tool(
            serde_json::from_value(
                json!({"name":"gp3_read_file","arguments":{"path":"../private.txt"}}),
            )
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(escaped.is_error, Some(true));
    assert!(
        client
            .call_tool(
                serde_json::from_value(
                    json!({"name":"gp1_lookup","arguments":{"query":"cached old tool"}})
                )
                .unwrap()
            )
            .await
            .is_err()
    );
    let updated: Value = http
        .get(format!("{origin}/guest/state?id={id}"))
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(updated["tools"][0]["name"], "gp3_read_file");
    assert!(updated["expires"].as_u64().unwrap() <= now() + 120);
    host.room.lock().await.revoke(&replacement).unwrap();
    // The gateway still holds the status from before the revoke. A call
    // whose arguments that status would turn down is not answered from
    // it: the host is asked, and the guest is told access has ended.
    let mistaken = post(
        &http,
        &origin,
        "/guest/call",
        &cookie,
        json!({"id":id,"name":"gp3_read_file","arguments":{"nope":1}}),
    )
    .await;
    assert_eq!(mistaken.status(), 403);
    let mistaken: Value = mistaken.json().await.unwrap();
    assert_eq!(mistaken["error"], "access_revoked", "{mistaken}");
    let revoked = http
        .get(format!("{origin}/guest/state?id={id}"))
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(revoked.status(), 403);
    let revoked: Value = revoked.json().await.unwrap();
    assert_eq!(revoked["error"], "access_revoked");
    assert!(
        revoked["error_description"]
            .as_str()
            .unwrap()
            .contains("owner revoked access")
    );
    let revoked_call = post(
        &http,
        &origin,
        "/guest/call",
        &cookie,
        json!({"id":id,"name":"gp3_read_file","arguments":{}}),
    )
    .await;
    assert_eq!(revoked_call.status(), 403);
    let revoked_call: Value = revoked_call.json().await.unwrap();
    assert_eq!(revoked_call["error"], "access_revoked");
    let stranger = http
        .get(format!("{origin}/guest/state?id={id}"))
        .header("Cookie", format!("guestpass={}", "x".repeat(43)))
        .send()
        .await
        .unwrap();
    let stranger: Value = stranger.json().await.unwrap();
    assert_ne!(stranger["error"], "access_revoked");
    assert!(client.list_all_tools().await.is_err());
    assert!(
        client
            .call_tool(
                serde_json::from_value(
                    json!({"name":"gp1_lookup","arguments":{"query":"after revocation"}})
                )
                .unwrap()
            )
            .await
            .is_err()
    );
    assert_eq!(std::fs::read_to_string(&calls).unwrap().lines().count(), 4);
    // The gateway keeps a connection its host has ended only long enough
    // to explain it, then lets go.
    let ended = gateway_state.accesses.lock().await[id].clone();
    assert_ne!(ended.ended.load(Ordering::Relaxed), 0);
    // Whatever its grant's own deadline, it stays to say why it ended.
    ended.expires.store(0, Ordering::Relaxed);
    gateway_state.reconcile().await;
    assert!(gateway_state.accesses.lock().await.contains_key(id));
    let why = http
        .get(format!("{origin}/guest/state?id={id}"))
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(why.status(), 403);
    assert_eq!(
        why.json::<Value>().await.unwrap()["error"],
        "access_revoked"
    );
    // Ten minutes after that was first heard, it goes.
    ended.ended.store(now() - 601, Ordering::Relaxed);
    gateway_state.reconcile().await;
    let left: Value = http
        .get(format!("{origin}/guest/connections"))
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!left["connections"].as_array().unwrap().contains(&json!(id)));
    // Never approved, and its hour is over: this one goes.
    let late_invite = host
        .room
        .lock()
        .await
        .invite("Late helper".into(), [2].into(), 300, 60, 0)
        .unwrap();
    let late_ticket = Ticket {
        version: 2,
        endpoint: host.endpoint.clone(),
        root: host.room.lock().await.root(),
        id: late_invite.id.clone(),
        secret: Some(late_invite.secret),
    }
    .encode()
    .unwrap();
    let late: Value = post(
        &http,
        &origin,
        "/guest/claim",
        "",
        json!({"ticket":late_ticket}),
    )
    .await
    .json()
    .await
    .unwrap();
    let late_id = late["id"].as_str().unwrap();
    let waiting = gateway_state.accesses.lock().await[late_id].clone();
    waiting.claimed.store(now() - 3601, Ordering::Relaxed);
    waiting.expires.store(0, Ordering::Relaxed);
    gateway_state.reconcile().await;
    assert!(!gateway_state.accesses.lock().await.contains_key(late_id));
    // A host's share counts claims in flight, so concurrent claims cannot
    // each take the last place.
    let places: Vec<_> = futures_util::future::join_all(
        (0..HOST_CONNECTIONS + 8).map(|_| gateway_state.reserve("some-host")),
    )
    .await
    .into_iter()
    .flatten()
    .collect();
    assert_eq!(places.len(), HOST_CONNECTIONS);
    assert!(gateway_state.reserve("another-host").await.is_ok());
    drop(places);
    assert!(gateway_state.reserve("some-host").await.is_ok());
    let mut room = host.room.lock().await;
    room.close().unwrap();
    assert!(room.evidence().verify(&room.root()).unwrap());
    drop(room);
    client.cancel().await.unwrap();
    gateway_task.abort();
    auth_task.abort();
    if let Some(child) = auth_process.as_mut() {
        child.kill().await.unwrap();
    }
    host_task.abort();
    relay.close().await;
    server.close().await;
}

async fn live_token(issuer: &str, origin: &str, id: &str, cookie: &str, deny: bool) -> String {
    let output = tokio::process::Command::new(
        std::env::var("GUESTPASS_TEST_NODE").unwrap_or_else(|_| "node".into()),
    )
    .arg("../../services/auth/test/gateway-flow.mjs")
    .current_dir(env!("CARGO_MANIFEST_DIR"))
    .env("AUTH_ISSUER", issuer)
    .env("GATEWAY_ORIGIN", origin)
    .env("TEST_CONNECTION", id)
    .env("TEST_COOKIE", cookie)
    .env("TEST_DENY", if deny { "1" } else { "0" })
    .kill_on_drop(true)
    .output()
    .await
    .unwrap();
    assert!(
        output.status.success(),
        "OAuth browser flow failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

/// Opt-in live deployment client. The orchestrator supplies a temporary OAuth
/// token file, then revokes the owner grant before writing the signal file.
/// Keeps the same SDK client and token across the revocation boundary.
#[tokio::test]
#[ignore = "requires an explicitly provisioned isolated live sharing session"]
async fn deployed_kubernetes_oauth_client() {
    let directory = std::path::PathBuf::from(std::env::var("GUESTPASS_REMOTE_TEST_DIR").unwrap());
    let config: Value =
        serde_json::from_slice(&std::fs::read(directory.join("client.json")).unwrap()).unwrap();
    let resource = config["resource"].as_str().unwrap();
    let url = reqwest::Url::parse(resource).unwrap();
    assert!(
        url.scheme() == "https"
            || (url.scheme() == "http"
                && url.host_str() == Some("127.0.0.1")
                && (config["transport"] == "kubectl-port-forward"
                    || config["transport"] == "loopback-support")),
        "live validation requires HTTPS or an explicit loopback Kubernetes port-forward"
    );
    let token = std::fs::read_to_string(directory.join("access-token")).unwrap();
    let transport = StreamableHttpClientTransport::with_client(
        super::super::http_client_builder().build().unwrap(),
        StreamableHttpClientTransportConfig::with_uri(resource.to_string())
            .auth_header(token.trim()),
    );
    let client = ().serve(transport).await.unwrap();
    let tools = client.list_all_tools().await.unwrap();
    let support_case = config["transport"] == "loopback-support";
    assert_eq!(
        tools.len(),
        if support_case { 4 } else { 3 },
        "only the explicitly invited diagnostic tools should be exposed"
    );
    let find = |suffix: &str| {
        tools
            .iter()
            .find(|t| t.name.ends_with(suffix))
            .unwrap()
            .name
            .to_string()
    };
    let list = find("_k8s_list");
    let events = find("_k8s_events");
    let get = find("_k8s_get");
    let mut observations = serde_json::Map::new();
    for (label, tool, arguments) in [
        (
            "deployments",
            list.clone(),
            json!({"resource":"deployments"}),
        ),
        ("pods", list.clone(), json!({"resource":"pods"})),
        ("events", events, json!({})),
        (
            "deployment",
            get,
            json!({"resource":"deployments","name":if support_case { "acme" } else { "guestpass-troubleshooting-demo" }}),
        ),
    ] {
        let result = client
            .call_tool(serde_json::from_value(json!({"name":tool,"arguments":arguments})).unwrap())
            .await
            .unwrap();
        assert_ne!(
            result.is_error,
            Some(true),
            "diagnostic operation {label} failed"
        );
        observations.insert(
            label.into(),
            serde_json::to_value(result).unwrap()["structuredContent"].clone(),
        );
    }
    // The fixture is deliberately unready. Let the external agent inspect the
    // actual status and event text, rather than embedding a diagnosis here.
    let deployment = &observations["deployment"];
    assert_eq!(
        deployment["name"],
        if support_case {
            "acme"
        } else {
            "guestpass-troubleshooting-demo"
        }
    );
    assert_eq!(deployment["namespace"], config["namespace"]);
    assert!(
        deployment["status"]["unavailableReplicas"]
            .as_u64()
            .unwrap_or(0)
            > 0
    );
    for arguments in [
        json!({"resource":"secrets"}),
        json!({"resource":"pods","namespace":"kube-system"}),
    ] {
        let result = client
            .call_tool(serde_json::from_value(json!({"name":list,"arguments":arguments})).unwrap())
            .await
            .unwrap();
        assert_eq!(
            result.is_error,
            Some(true),
            "scope override was not refused"
        );
    }
    if support_case {
        for label in ["deployments", "pods", "events"] {
            assert_eq!(
                observations[label]["items"].as_array().unwrap().len(),
                if label == "pods" && config["scenario"] == "image-pull" {
                    2
                } else {
                    1
                },
                "neighbor leaked through {label}"
            );
        }
        assert_eq!(observations["pods"]["items"][0]["name"], "acme-pod");
        assert_eq!(observations["events"]["items"][0]["name"], "acme-event");
        let logs = find("_k8s_pod_logs");
        let result = client
            .call_tool(
                serde_json::from_value(json!({"name":logs,"arguments":{"pod":"acme-pod"}}))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_ne!(result.is_error, Some(true));
        observations.insert(
            "logs".into(),
            serde_json::to_value(result).unwrap()["structuredContent"].clone(),
        );
        for (tool, arguments) in [
            (
                find("_k8s_get"),
                json!({"resource":"pods","name":"neighbor-pod"}),
            ),
            (logs.clone(), json!({"pod":"neighbor-pod"})),
            (logs.clone(), json!({"pod":"acme-spoof"})),
            (logs, json!({"pod":"acme-pod","follow":true})),
            (
                list.clone(),
                json!({"resource":"pods","continue":"foreign-cursor"}),
            ),
        ] {
            let result = client
                .call_tool(
                    serde_json::from_value(json!({"name":tool,"arguments":arguments})).unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(result.is_error, Some(true), "application boundary failed");
        }
        // Even an admitted guest cannot discover or guess a mutation tool.
        for tool in ["k8s_patch", "k8s_restart", "k8s_delete"] {
            assert!(!tools.iter().any(|t| t.name.ends_with(tool)));
            let result = client
                .call_tool(
                    serde_json::from_value(
                        json!({"name":format!("gp1_{tool}"),"arguments":{"deployment":"acme"}}),
                    )
                    .unwrap(),
                )
                .await;
            assert!(
                result.is_err() || result.unwrap().is_error == Some(true),
                "write tool was callable"
            );
        }
        assert!(
            !serde_json::to_string(&observations)
                .unwrap()
                .contains("DO-NOT-RETURN")
        );
    }
    super::super::private_write(
        &directory.join("observations.json"),
        &serde_json::to_vec_pretty(&observations).unwrap(),
    )
    .unwrap();
    super::super::private_write(&directory.join("client-ready"), b"ready").unwrap();
    tokio::time::timeout(Duration::from_secs(180), async {
        while !directory.join("owner-revoked").exists() {
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    })
    .await
    .expect("owner revocation signal was not received");
    assert!(
        client.list_all_tools().await.is_err(),
        "revoked grant still lists tools"
    );
    let result = client
        .call_tool(
            serde_json::from_value(json!({"name":list,"arguments":{"resource":"pods"}})).unwrap(),
        )
        .await;
    assert!(
        result.is_err() || result.unwrap().is_error == Some(true),
        "revoked token still executes calls"
    );
    client.cancel().await.unwrap();
    super::super::private_write(&directory.join("revocation-verified"), b"verified").unwrap();
}

/// A visit to a public demo through the gateway: admitted by the host
/// without its owner, one visit per browser, files only.
#[tokio::test]
async fn public_demo_visit_end_to_end() {
    use std::os::unix::fs::MetadataExt;
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("build.log");
    std::fs::write(&log, "error: plugin needs buildkit >=3.0.0, found 2.8.1").unwrap();
    let meta = std::fs::metadata(&log).unwrap();
    let manifest = Manifest::from_groups(
        PolicyRef {
            source: "test".into(),
            commit: "test".into(),
        },
        vec![(
            "demo".into(),
            vec![Target::Read {
                path: "build.log".into(),
                max_bytes: 1000,
                file_id: FileId {
                    dev: meta.dev(),
                    ino: meta.ino(),
                },
            }],
        )],
    )
    .unwrap();
    let host_for = |room: Room, endpoint: &Endpoint, origin: &str| {
        Arc::new(Host {
            answer_where: std::sync::OnceLock::new(),
            room: Mutex::new(room),
            never: Default::default(),
            tools: std::sync::RwLock::new(guestpass_tools::RunContext {
                project_root: dir.path().canonicalize().unwrap(),
                home: dir.path().canonicalize().unwrap(),
                isolation: guestpass_sandbox::Isolation::Seatbelt,
                launcher: guestpass_sandbox::Launcher {
                    program: "unused".into(),
                    prefix: vec![],
                },
                env: Default::default(),
                max_output: 1000,
                host_grant: None,
                secrets: Default::default(),
                never: None,
            }),
            endpoint: endpoint.id().to_string(),
            control: random_id(),
            evidence: dir.path().join(format!("evidence-{}.json", random_id())),
            execution: tokio::sync::Semaphore::new(4),
            connections: Arc::new(tokio::sync::Semaphore::new(
                crate::sharing::network::CONNECTIONS,
            )),
            retain_evidence: std::sync::atomic::AtomicBool::new(false),
            record_sent: std::sync::atomic::AtomicBool::new(false),
            upstreams: Upstreams::default(),
            gateway: Some(origin.into()),
            request: None,
            listen: None,
            owner: None,
            wants: std::sync::Mutex::new(Vec::new()),
            asks_guest: false,
        })
    };
    let server = endpoint(MemoryLookup::new()).await;
    let plain_server = endpoint(MemoryLookup::new()).await;
    let lookup = MemoryLookup::new();
    lookup.add_endpoint_info(server.addr());
    lookup.add_endpoint_info(plain_server.addr());
    let relay = endpoint(lookup).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let mut room = Room::new(manifest.clone(), 600).unwrap();
    room.public_demo().unwrap();
    let host = host_for(room, &server, &origin);
    let host_task = tokio::spawn(network::serve(server.clone(), host.clone()));
    // A second host that runs no demo.
    let plain = host_for(Room::new(manifest, 600).unwrap(), &plain_server, &origin);
    let plain_task = tokio::spawn(network::serve(plain_server.clone(), plain.clone()));
    let (auth, _fixture, auth_task) = auth_fixture().await;
    let demo_file = dir.path().join("demo-host.json");
    let describe = |host: &Arc<Host>, root| {
        std::fs::write(
            &demo_file,
            serde_json::to_vec(&crate::sharing::DemoHost {
                version: 1,
                endpoint: host.endpoint.clone(),
                root,
                files: vec!["package.json".into()],
                commands: vec!["node --version".into()],
            })
            .unwrap(),
        )
        .unwrap()
    };
    let mut state = State::new(origin.clone(), relay.clone(), auth).unwrap();
    state.demo = Some(demo_file.clone());
    let state = Arc::new(state);
    let gateway_task = tokio::spawn(serve(listener, state.clone()));
    let http = crate::sharing::http_client_builder()
        .no_proxy()
        .build()
        .unwrap();
    let get = |path: &str, cookie: &str| {
        http.get(format!("{origin}{path}"))
            .header("Cookie", cookie)
            .send()
    };
    // No host has published itself yet: no demo is offered.
    let offered: Value = get("/guest/demo", "").await.unwrap().json().await.unwrap();
    assert_eq!(offered["available"], false);
    let early = post(&http, &origin, "/guest/demo", "", json!({})).await;
    assert_eq!(early.status(), 503);
    assert_eq!(early.json::<Value>().await.unwrap()["error"], "demo_busy");
    describe(&host, host.room.lock().await.root());
    // An address its host stopped rewriting is a host that stopped.
    let written = std::fs::File::options()
        .write(true)
        .open(&demo_file)
        .unwrap();
    written
        .set_modified(std::time::SystemTime::now() - Duration::from_secs(300))
        .unwrap();
    let offered: Value = get("/guest/demo", "").await.unwrap().json().await.unwrap();
    assert_eq!(offered["available"], false);
    describe(&host, host.room.lock().await.root());
    let offered: Value = get("/guest/demo", "").await.unwrap().json().await.unwrap();
    assert_eq!(offered["available"], true);
    assert_eq!(offered["link"], format!("{origin}/demo"));
    // The page's example pass shows what this host shares.
    assert_eq!(offered["files"], json!(["package.json"]));
    assert_eq!(offered["commands"], json!(["node --version"]));
    let size = offered["qr"]["size"].as_u64().unwrap() as usize;
    assert_eq!(
        offered["qr"]["modules"].as_str().unwrap().len(),
        size * size
    );
    assert_eq!(get("/demo", "").await.unwrap().status(), 200);
    // The visit needs the page's own origin, as every guest action does.
    let foreign = http
        .post(format!("{origin}/guest/demo"))
        .header("Origin", "https://evil.example")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(foreign.status(), 403);
    let visit = post(&http, &origin, "/guest/demo", "", json!({})).await;
    assert_eq!(visit.status(), 200);
    let cookie = visit.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let visit: Value = visit.json().await.unwrap();
    let id = visit["id"].as_str().unwrap();
    // Admitted at once, by the host's demo policy, for ten minutes at most.
    let current: Value = get(&format!("/guest/state?id={id}"), &cookie)
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(current["pending"], false);
    assert_eq!(current["tools"].as_array().unwrap().len(), 1);
    assert!(current["expires"].as_u64().unwrap() <= now() + 600);
    // The gateway holds the visit no longer than the host granted it.
    assert!(
        state.accesses.lock().await[id]
            .expires
            .load(Ordering::Relaxed)
            <= now() + 600
    );
    let read: Value = post(
        &http,
        &origin,
        "/guest/call",
        &cookie,
        json!({"id":id,"name":current["tools"][0]["name"],"arguments":{}}),
    )
    .await
    .json()
    .await
    .unwrap();
    assert!(read.to_string().contains("found 2.8.1"), "{read}");
    // The same browser resumes its visit; another browser gets its own.
    let again: Value = post(&http, &origin, "/guest/demo", &cookie, json!({}))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(again["id"], id);
    let other: Value = post(&http, &origin, "/guest/demo", "", json!({}))
        .await
        .json()
        .await
        .unwrap();
    assert_ne!(other["id"], id);
    // Two tabs of one browser opening at once share one visit.
    let tabs = format!("guestpass={}", "t".repeat(43));
    let (first, second) = tokio::join!(
        post(&http, &origin, "/guest/demo", &tabs, json!({})),
        post(&http, &origin, "/guest/demo", &tabs, json!({}))
    );
    let first: Value = first.json().await.unwrap();
    let second: Value = second.json().await.unwrap();
    assert!(first["id"].is_string());
    assert_eq!(first["id"], second["id"]);
    {
        let room = host.room.lock().await;
        assert_eq!(room.grants.len(), 3);
        assert!(room.grants.values().all(|g| g.name == "Demo visitor"));
    }
    // A host's share of the gateway full of visits: no place while they
    // are live, and one at once when they are over.
    let demo_root = host.room.lock().await.root();
    let filler = |expires: u64, endpoint: &str| {
        Arc::new(Access {
            ticket: Ticket {
                version: 2,
                endpoint: endpoint.into(),
                root: demo_root.clone(),
                id: random_id(),
                secret: None,
            },
            key: Arc::new(SigningKey::generate()),
            browser: random_id(),
            claimed: AtomicU64::new(now()),
            expires: AtomicU64::new(expires),
            demo: true,
            ended: AtomicU64::new(0),
            capacity: std::sync::Mutex::new(Some(
                state.capacity.clone().try_acquire_owned().unwrap(),
            )),
            recent: Default::default(),
        })
    };
    let fill = |expires: u64| {
        let (state, filler, host) = (state.clone(), &filler, &host);
        async move {
            let mut accesses = state.accesses.lock().await;
            accesses.retain(|id, _| !id.starts_with("filler"));
            for n in accesses.len()..HOST_CONNECTIONS {
                accesses.insert(format!("filler{n}"), filler(expires, &host.endpoint));
            }
        }
    };
    fill(now() + 600).await;
    let full = post(&http, &origin, "/guest/demo", "", json!({})).await;
    assert_eq!(full.status(), 503);
    fill(now() - 1).await;
    let freed = post(&http, &origin, "/guest/demo", "", json!({})).await;
    assert_eq!(freed.status(), 200);
    assert_eq!(state.accesses.lock().await.len(), HOST_CONNECTIONS);
    state
        .accesses
        .lock()
        .await
        .retain(|id, _| !id.starts_with("filler"));
    assert_eq!(host.room.lock().await.grants.len(), 4);
    // The whole gateway full, mostly of other hosts' connections: a visit
    // of this host that is over still gives its place, also while a sweep
    // in progress holds on to it.
    let mut swept = Vec::new();
    {
        let mut accesses = state.accesses.lock().await;
        for n in 0..8 {
            let over = filler(now() - 1, &host.endpoint);
            swept.push(over.clone());
            accesses.insert(format!("filler-over{n}"), over);
        }
        for n in accesses.len()..CONNECTIONS {
            accesses.insert(
                format!("filler-other{n}"),
                filler(now() + 600, "another-host"),
            );
        }
        assert_eq!(state.capacity.available_permits(), 0);
    }
    let room = post(&http, &origin, "/guest/demo", "", json!({})).await;
    assert_eq!(room.status(), 200);
    assert_eq!(state.accesses.lock().await.len(), CONNECTIONS);
    state
        .accesses
        .lock()
        .await
        .retain(|id, _| !id.starts_with("filler"));
    assert_eq!(host.room.lock().await.grants.len(), 5);
    drop(swept);
    // A host that runs no demo admits nobody this way.
    describe(&plain, plain.room.lock().await.root());
    let refused = post(&http, &origin, "/guest/demo", "", json!({})).await;
    assert_eq!(refused.status(), 503);
    assert!(refused.headers().contains_key("set-cookie"));
    assert_eq!(refused.json::<Value>().await.unwrap()["error"], "demo_busy");
    assert!(plain.room.lock().await.grants.is_empty());
    let mut room = host.room.lock().await;
    room.close().unwrap();
    assert!(room.evidence().verify(&room.root()).unwrap());
    drop(room);
    for task in [gateway_task, host_task, plain_task, auth_task] {
        task.abort();
    }
    relay.close().await;
    server.close().await;
    plain_server.close().await;
}

/// A request from an asker who holds their own key, answered without
/// asking for a key the owner keeps: only what the owner named goes into
/// the guestpass, it lasts as one does by default, the record says why
/// nobody approved, and the gateway takes no part in the grant.
#[tokio::test]
async fn a_known_key_is_answered_without_asking_for_what_was_named() {
    use std::os::unix::fs::MetadataExt;
    let dir = tempfile::tempdir().unwrap();
    let read = |name: &str| {
        let path = dir.path().join(name);
        std::fs::write(&path, "x").unwrap();
        let meta = std::fs::metadata(&path).unwrap();
        Target::Read {
            path: name.into(),
            max_bytes: 1000,
            file_id: FileId {
                dev: meta.dev(),
                ino: meta.ino(),
            },
        }
    };
    // One file the owner named, one guestpass picked for the dashboard.
    let manifest = Manifest::from_groups(
        PolicyRef {
            source: "test".into(),
            commit: "test".into(),
        },
        vec![(
            "offered".into(),
            vec![read("build.log"), read("package.json")],
        )],
    )
    .unwrap();
    let picked = std::collections::BTreeSet::from(["package.json".to_string()]);
    let named = crate::sharing::named_items(&manifest, &picked);
    assert_eq!(named, vec![(1, "read build.log".to_string())]);

    let server = endpoint(MemoryLookup::new()).await;
    let lookup = MemoryLookup::new();
    lookup.add_endpoint_info(server.addr());
    let relay = endpoint(lookup).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let (auth, _fixture, auth_task) = auth_fixture().await;
    let state = Arc::new(State::new(origin.clone(), relay.clone(), auth).unwrap());
    let gateway_task = tokio::spawn(serve(listener, state.clone()));
    let http = crate::sharing::http_client_builder()
        .no_proxy()
        .build()
        .unwrap();

    let agent = SigningKey::generate();
    let agent_key = public(&agent.public_key());
    let made = post(
        &http,
        &origin,
        "/guest/request",
        "",
        json!({"name":"my-agent","holder":agent_key,"want":"the build log"}),
    )
    .await;
    assert_eq!(made.status(), 200);
    let cookie = made.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let code = made.json::<Value>().await.unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    let asked = crate::sharing::asked(&origin, &code).await.unwrap();
    assert_eq!(asked.holder, agent_key);
    assert!(asked.self_held);
    // As `expose` makes it: with the items the owner named.
    let asked = crate::sharing::Asked {
        named: named.iter().map(|(id, _)| *id).collect(),
        ..asked
    };
    // A key the owner does not keep, or nothing named, is not answered
    // without asking.
    let may = crate::sharing::known_key_may_be_answered;
    assert!(may(true, &named, None, &agent_key.0).is_err());
    assert!(may(false, &named, Some("laptop"), &agent_key.0).is_err());
    assert!(may(true, &[], Some("laptop"), &agent_key.0).is_err());
    assert!(may(true, &named, Some("laptop"), &agent_key.0).is_ok());

    let host = Arc::new(Host {
        answer_where: std::sync::OnceLock::new(),
        room: Mutex::new(Room::new(manifest, 3600).unwrap()),
        never: Default::default(),
        tools: std::sync::RwLock::new(guestpass_tools::RunContext {
            project_root: dir.path().canonicalize().unwrap(),
            home: dir.path().canonicalize().unwrap(),
            isolation: guestpass_sandbox::Isolation::Seatbelt,
            launcher: guestpass_sandbox::Launcher {
                program: "unused".into(),
                prefix: vec![],
            },
            env: Default::default(),
            max_output: 1000,
            host_grant: None,
            secrets: Default::default(),
            never: None,
        }),
        endpoint: server.id().to_string(),
        control: random_id(),
        evidence: dir.path().join("evidence.json"),
        execution: tokio::sync::Semaphore::new(4),
        connections: Arc::new(tokio::sync::Semaphore::new(
            crate::sharing::network::CONNECTIONS,
        )),
        retain_evidence: std::sync::atomic::AtomicBool::new(false),
        record_sent: std::sync::atomic::AtomicBool::new(false),
        upstreams: Upstreams::default(),
        gateway: Some(origin.clone()),
        request: Some(asked),
        listen: None,
        owner: None,
        wants: std::sync::Mutex::new(Vec::new()),
        asks_guest: false,
    });
    // The dashboard is told which items the owner named, and starts with
    // those chosen: the file guestpass suggested on its own is not one.
    assert_eq!(host.asked().unwrap()["named_items"], json!([1]));
    let before = guestpass_session::room::now();
    // A bridge with no room for the approval right now has not refused
    // it. Nobody is at this session to approve again: the guestpass is
    // kept, and the same one is offered until the bridge takes it.
    let items: std::collections::BTreeSet<u32> = named.iter().map(|(id, _)| *id).collect();
    let no_room = state.claims.acquire_many(8).await.unwrap();
    let busy = host
        .approve_known("laptop", items.clone())
        .await
        .unwrap_err();
    assert!(busy.is::<crate::sharing::Undelivered>(), "{busy}");
    assert_eq!(host.asked().unwrap()["undelivered"], true);
    let kept = {
        let made = host.request.as_ref().unwrap().grant.lock().unwrap();
        made.clone().unwrap().0
    };
    assert!(host.room.lock().await.active(&kept).is_ok());
    let offering = tokio::spawn({
        let host = host.clone();
        async move {
            host.keep_offering(items, std::time::Duration::from_millis(50))
                .await
        }
    });
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert!(
        !offering.is_finished(),
        "it is offered while there is no room"
    );
    drop(no_room);
    let grant = offering.await.unwrap().unwrap();
    assert_eq!(grant, kept);
    assert_eq!(host.asked().unwrap()["undelivered"], false);
    {
        let room = host.room.lock().await;
        let made = &room.grants[&grant];
        assert_eq!(made.holder, agent_key);
        assert_eq!(made.items, std::collections::BTreeSet::from([1]));
        assert!(made.custody.is_none(), "the gateway holds no key");
        let lasts = made.expires - before;
        assert!(
            (crate::sharing::PASS_SECONDS - 2..=crate::sharing::PASS_SECONDS + 2).contains(&lasts),
            "{lasts}"
        );
        let evidence = room.evidence();
        let kinds: Vec<&str> = evidence
            .events
            .iter()
            .map(|e| e.event.kind.as_str())
            .collect();
        assert_eq!(
            kinds,
            [
                "opened",
                "known_key",
                "invited",
                "claim_requested",
                "admitted"
            ]
        );
        let why = &evidence.events[1].event.details;
        assert_eq!(why["name"], "laptop");
        assert_eq!(why["holder"], json!(agent_key));
        assert_eq!(why["admission"], "automatic");
    }
    // The asker is handed the ticket of the host that answered.
    let mine: Value = http
        .get(format!("{origin}/guest/request?id={code}"))
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ticket = Ticket::parse(mine["ticket"].as_str().unwrap()).unwrap();
    assert_eq!(ticket.id, grant);
    assert_eq!(ticket.root, host.room.lock().await.root());

    // An answered request whose asker holds the key keeps its place: one
    // browser cannot ask without end by answering its own requests.
    let host_root = public(&SigningKey::generate().public_key());
    let mut taken = 1;
    loop {
        let more = post(
            &http,
            &origin,
            "/guest/request",
            &cookie,
            json!({"name":"again","holder":agent_key}),
        )
        .await;
        if more.status() != 200 {
            break;
        }
        let id = more.json::<Value>().await.unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();
        let answered = http
            .post(format!("{origin}/host/fulfil"))
            .json(&json!({"id": id, "endpoint": relay.id().to_string(), "root": host_root, "grant": "g"}))
            .send()
            .await
            .unwrap();
        assert_eq!(answered.status(), 200);
        taken += 1;
        assert!(taken <= 16, "answered requests gave their places back");
    }
    assert_eq!(taken, 4, "what one browser may have waiting");

    // Offering again after the bridge has taken the guestpass, as when
    // the owner approved on the dashboard meanwhile, finds it done.
    let soon = std::time::Duration::from_millis(10);
    let named_items = || named.iter().map(|(id, _)| *id).collect();
    assert_eq!(
        host.keep_offering(named_items(), soon).await.unwrap(),
        grant
    );
    assert!(host.fulfil(named_items(), 300).await.is_err());
    // A kept guestpass that ended before the bridge took it is not
    // offered: the asker would be handed one that does not work.
    host.room.lock().await.revoke(&grant).unwrap();
    *host.request.as_ref().unwrap().grant.lock().unwrap() = Some((grant.clone(), false));
    let over = host.keep_offering(named_items(), soon).await.unwrap_err();
    assert!(!over.is::<crate::sharing::Undelivered>(), "{over}");
    assert!(over.to_string().contains("is over"), "{over}");
    assert!(
        host.request
            .as_ref()
            .unwrap()
            .grant
            .lock()
            .unwrap()
            .is_none()
    );
    assert_eq!(host.asked().unwrap()["undelivered"], false);

    gateway_task.abort();
    auth_task.abort();
    server.close().await;
    relay.close().await;
}

/// Someone asks for a guestpass with a link. The person they send it to
/// grants it from their own host, and the asker's page becomes the
/// guestpass: no invitation travels back and no key is compared.
#[tokio::test]
async fn a_request_becomes_a_guestpass() {
    use std::os::unix::fs::MetadataExt;
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("build.log");
    std::fs::write(&log, "error: plugin needs buildkit >=3.0.0, found 2.8.1").unwrap();
    let meta = std::fs::metadata(&log).unwrap();
    let manifest = Manifest::from_groups(
        PolicyRef {
            source: "test".into(),
            commit: "test".into(),
        },
        vec![(
            "asked".into(),
            vec![Target::Read {
                path: "build.log".into(),
                max_bytes: 1000,
                file_id: FileId {
                    dev: meta.dev(),
                    ino: meta.ino(),
                },
            }],
        )],
    )
    .unwrap();
    let server = endpoint(MemoryLookup::new()).await;
    let lookup = MemoryLookup::new();
    lookup.add_endpoint_info(server.addr());
    let relay = endpoint(lookup).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let (auth, _fixture, auth_task) = auth_fixture().await;
    let state = Arc::new(State::new(origin.clone(), relay.clone(), auth).unwrap());
    let gateway_task = tokio::spawn(serve(listener, state.clone()));
    let http = crate::sharing::http_client_builder()
        .no_proxy()
        .build()
        .unwrap();
    let get = |path: String, cookie: &str| {
        let request = http.get(format!("{origin}{path}")).header("Cookie", cookie);
        async move { request.send().await.unwrap() }
    };

    // Asking: a name, and a link comes back. A name is one short line.
    for name in ["", "two\nlines", &"n".repeat(81), &"\u{e9}".repeat(41)] {
        let refused = post(&http, &origin, "/guest/request", "", json!({"name":name})).await;
        assert_eq!(refused.status(), 400, "{name:?}");
        assert_eq!(
            refused.json::<Value>().await.unwrap()["error"],
            "request_refused"
        );
    }
    let made = post(
        &http,
        &origin,
        "/guest/request",
        "",
        json!({"name":"  Dana "}),
    )
    .await;
    assert_eq!(made.status(), 200);
    let cookie = made.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let made: Value = made.json().await.unwrap();
    let code = made["id"].as_str().unwrap().to_string();
    assert_eq!(code.len(), 10);
    assert!(code.chars().all(|c| c.is_ascii_alphanumeric()));
    assert_eq!(made["link"], format!("{origin}/r/{code}"));
    assert_eq!(get(format!("/r/{code}"), "").await.status(), 200);
    assert_eq!(get("/ask".into(), "").await.status(), 200);

    // The person asked sees who asked and nothing of the connection.
    let shown: Value = get(format!("/guest/request?id={code}"), "")
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(shown["name"], "Dana");
    assert_eq!(shown["mine"], false);
    assert_eq!(shown["granted"], false);
    assert!(shown["connection"].is_null());
    assert_eq!(
        get("/guest/request?id=nosuchcode".into(), "")
            .await
            .status(),
        404
    );

    // Their host reads the request from the gateway and grants it.
    assert!(crate::sharing::asked(&origin, "nosuchcode").await.is_err());
    let asked = crate::sharing::asked(&origin, &code).await.unwrap();
    let host = Arc::new(Host {
        answer_where: std::sync::OnceLock::new(),
        room: Mutex::new(Room::new(manifest, 600).unwrap()),
        never: Default::default(),
        tools: std::sync::RwLock::new(guestpass_tools::RunContext {
            project_root: dir.path().canonicalize().unwrap(),
            home: dir.path().canonicalize().unwrap(),
            isolation: guestpass_sandbox::Isolation::Seatbelt,
            launcher: guestpass_sandbox::Launcher {
                program: "unused".into(),
                prefix: vec![],
            },
            env: Default::default(),
            max_output: 1000,
            host_grant: None,
            secrets: Default::default(),
            never: None,
        }),
        endpoint: server.id().to_string(),
        control: random_id(),
        evidence: dir.path().join("evidence.json"),
        execution: tokio::sync::Semaphore::new(4),
        connections: Arc::new(tokio::sync::Semaphore::new(
            crate::sharing::network::CONNECTIONS,
        )),
        retain_evidence: std::sync::atomic::AtomicBool::new(false),
        record_sent: std::sync::atomic::AtomicBool::new(false),
        upstreams: Upstreams::default(),
        gateway: Some(origin.clone()),
        request: Some(asked),
        listen: None,
        owner: None,
        wants: std::sync::Mutex::new(Vec::new()),
        asks_guest: false,
    });
    let host_task = tokio::spawn(network::serve(server.clone(), host.clone()));
    assert_eq!(host.asked().unwrap()["name"], "Dana");
    assert!(host.asked().unwrap()["grant"].is_null());
    // Two approvals at once make one grant.
    let (first, second) = tokio::join!(host.fulfil([1].into(), 300), host.fulfil([1].into(), 300));
    assert!(first.is_ok() != second.is_ok());
    let grant = first.or(second).unwrap();
    assert_eq!(host.asked().unwrap()["grant"], grant);
    assert_eq!(host.asked().unwrap()["undelivered"], false);
    assert_eq!(host.room.lock().await.grants.len(), 1);
    {
        let room = host.room.lock().await;
        assert_eq!(room.grants[&grant].name, "Dana");
        assert_eq!(
            room.grants[&grant].custody.as_deref(),
            Some(origin.as_str())
        );
    }

    // The asker's page learns the connection; nobody else's does.
    let mine: Value = get(format!("/guest/request?id={code}"), &cookie)
        .await
        .json()
        .await
        .unwrap();
    // The cookie is given again with the connection: a request can wait
    // a day, and its guestpass last longer than the first cookie.
    let renewed = get(format!("/guest/request?id={code}"), &cookie).await;
    assert!(
        renewed.headers()["set-cookie"]
            .to_str()
            .unwrap()
            .starts_with(&cookie)
    );
    assert!(
        !get(format!("/guest/request?id={code}"), "")
            .await
            .headers()
            .contains_key("set-cookie")
    );
    assert_eq!(mine["mine"], true);
    let connection = mine["connection"].as_str().unwrap().to_string();
    let other: Value = get(format!("/guest/request?id={code}"), "")
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(other["granted"], true);
    assert!(other["connection"].is_null());
    let ready: Value = get(format!("/guest/state?id={connection}"), &cookie)
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(ready["pending"], false);
    assert_eq!(ready["name"], "Dana");
    assert_eq!(ready["tools"].as_array().unwrap().len(), 1);
    let read: Value = post(
        &http,
        &origin,
        "/guest/call",
        &cookie,
        json!({"id":connection,"name":"gp1_read_file","arguments":{}}),
    )
    .await
    .json()
    .await
    .unwrap();
    assert!(read.to_string().contains("found 2.8.1"), "{read}");

    // A request is granted once, and a host cannot read it again.
    assert!(host.fulfil([1].into(), 300).await.is_err());
    assert!(crate::sharing::asked(&origin, &code).await.is_err());
    assert_eq!(host.room.lock().await.grants.len(), 1);

    // A host whose first answer was lost may say the same thing again;
    // another grant for the same request is still refused.
    let root = host.room.lock().await.root();
    let again = |grant: &str| {
        http.post(format!("{origin}/host/fulfil"))
            .json(&json!({"id":code,"endpoint":host.endpoint,"root":root,"grant":grant}))
            .send()
    };
    assert_eq!(again(&grant).await.unwrap().status(), 200);
    let (one, two) = tokio::join!(again(&grant), again(&grant));
    assert_eq!(one.unwrap().status(), 200);
    assert_eq!(two.unwrap().status(), 200);
    assert_eq!(again("another-grant").await.unwrap().status(), 400);
    assert_eq!(state.accesses.lock().await.len(), 1);

    // A grant made for another key is not taken for a request: the host
    // is asked with the request's own key, and refuses.
    let second = post(&http, &origin, "/guest/request", "", json!({"name":"Eve"})).await;
    let second: Value = second.json().await.unwrap();
    let second = second["id"].as_str().unwrap();
    let root = host.room.lock().await.root();
    let stolen = http
        .post(format!("{origin}/host/fulfil"))
        .json(&json!({"id":second,"endpoint":host.endpoint,"root":root,"grant":grant}))
        .send()
        .await
        .unwrap();
    assert_eq!(stolen.status(), 400);
    let still: Value = get(format!("/guest/request?id={second}"), "")
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(still["granted"], false);
    assert_eq!(state.accesses.lock().await.len(), 1);

    // A request gives its place to another while its answer is on the
    // way: the host has granted it and is slow to tell the bridge so.
    // The answer is then refused, not kept where nobody can find it.
    let elsewhere = |n: usize| std::net::IpAddr::from([10, 1, (n / 256) as u8, (n % 256) as u8]);
    let third = state
        .ask("browser-third", elsewhere(0), "Finn", None, None, None)
        .unwrap();
    let third_key = state.requests.lock().unwrap()[&third].holder();
    let third_grant = {
        let mut room = host.room.lock().await;
        let invitation = room.invite("Finn".into(), [1].into(), 300, 900, 0).unwrap();
        let grant = room
            .claim(&invitation.id, &invitation.secret, third_key)
            .unwrap();
        room.disclose_custody(&grant, &origin).unwrap();
        room.decide(&grant, true).unwrap();
        grant
    };
    let slow = host.room.lock().await;
    let answering = tokio::spawn({
        let (state, third, endpoint, root) = (
            state.clone(),
            third.clone(),
            host.endpoint.clone(),
            root.clone(),
        );
        async move { state.fulfil(&third, &endpoint, root, &third_grant).await }
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!answering.is_finished(), "the host has not answered yet");
    // Its asker went away, and every place is taken.
    state.requests.lock().unwrap()[&third]
        .seen
        .store(0, Ordering::Relaxed);
    let mut fillers = Vec::new();
    while state.requests.lock().unwrap().len() < REQUESTS {
        let n = fillers.len() + 1;
        fillers.push(
            state
                .ask(
                    &format!("filler-{n}"),
                    elsewhere(n),
                    "Filler",
                    None,
                    None,
                    None,
                )
                .unwrap(),
        );
    }
    fillers.push(
        state
            .ask(
                "filler-last",
                elsewhere(REQUESTS),
                "Filler",
                None,
                None,
                None,
            )
            .unwrap(),
    );
    assert!(!state.requests.lock().unwrap().contains_key(&third));
    drop(slow);
    assert!(answering.await.unwrap().is_err());
    assert_eq!(state.accesses.lock().await.len(), 1);
    state
        .requests
        .lock()
        .unwrap()
        .retain(|code, _| !fillers.contains(code));

    // One browser holds a few waiting requests at a time, not any number.
    let busy = format!("guestpass={}", "b".repeat(43));
    for n in 0..BROWSER_REQUESTS + 1 {
        let made = post(
            &http,
            &origin,
            "/guest/request",
            &busy,
            json!({"name":"Busy"}),
        )
        .await;
        assert_eq!(
            made.status(),
            if n < BROWSER_REQUESTS { 200 } else { 400 },
            "request {n}"
        );
    }

    // Nor can one address fill the gateway by sending no cookie at all:
    // Eve's request and Busy's four are waiting, and three more fit.
    for n in 0..CALLER_REQUESTS - 5 + 1 {
        let made = post(
            &http,
            &origin,
            "/guest/request",
            "",
            json!({"name":"Nobody"}),
        )
        .await;
        assert_eq!(
            made.status(),
            if n < CALLER_REQUESTS - 5 { 200 } else { 400 },
            "request {n}"
        );
    }

    // Revoking on the host ends the asker's access like any guest's.
    host.room.lock().await.revoke(&grant).unwrap();
    let ended = get(format!("/guest/state?id={connection}"), &cookie).await;
    assert_eq!(
        ended.json::<Value>().await.unwrap()["error"],
        "access_revoked"
    );
    for task in [gateway_task, host_task, auth_task] {
        task.abort();
    }
    relay.close().await;
    server.close().await;
}

/// A caller's address comes from the proxy only when the proxy is trusted,
/// and then from the entry the proxy itself added.
/// The person who approves is told where access goes, from the address
/// the authorization uses, whatever the client calls itself.
#[test]
fn where_an_authorization_sends_its_result_is_named() {
    for local in [
        "http://localhost:60283/callback",
        "http://127.0.0.1:9876/cb",
        "http://[::1]:1/",
        "https://127.0.0.1/callback",
        "https://localhost:8443/cb",
    ] {
        assert_eq!(destination(Some(local)), json!({"kind":"local"}), "{local}");
    }
    assert_eq!(
        destination(Some("https://claude.ai/api/mcp/auth_callback")),
        json!({"kind":"site","host":"claude.ai"})
    );
    // A name that only looks like another is shown in its plain form.
    let lookalike = destination(Some("https://cl\u{0430}ude.ai/cb"));
    assert!(
        lookalike["host"].as_str().unwrap().starts_with("xn--"),
        "{lookalike}"
    );
    // Not this computer, though it says so.
    assert_eq!(
        destination(Some("https://localhost.example.com/cb")),
        json!({"kind":"site","host":"localhost.example.com"})
    );
    assert_eq!(destination(Some("http://example.com/cb"))["kind"], "other");
    assert_eq!(
        destination(Some("cursor://anysphere/callback"))["kind"],
        "other"
    );
    assert_eq!(destination(Some("not a url")), json!({"kind":"unknown"}));
    assert_eq!(destination(None), json!({"kind":"unknown"}));
}

#[test]
fn a_callers_address_is_the_proxys_word_only_when_trusted() {
    let peer: std::net::IpAddr = "10.0.0.2".parse().unwrap();
    let said = Some("198.51.100.7, 203.0.113.9");
    assert_eq!(caller(false, said, peer), peer);
    assert_eq!(caller(true, said, peer).to_string(), "203.0.113.9");
    // One IPv6 subscriber's addresses are one caller.
    assert_eq!(
        caller(true, Some("2001:db8:1:2:aaaa:bbbb:cccc:dddd"), peer).to_string(),
        "2001:db8:1:2::"
    );
    assert_eq!(
        caller(true, Some("2001:db8:1:2::1"), peer),
        caller(true, Some("2001:db8:1:2:ffff::9"), peer)
    );
    assert_eq!(
        caller(true, Some("::ffff:203.0.113.9"), peer).to_string(),
        "::ffff:203.0.113.9"
    );
    assert_eq!(caller(true, Some("not an address"), peer), peer);
    assert_eq!(caller(true, None, peer), peer);
}

#[tokio::test]
async fn guest_claim_distinguishes_invalid_and_already_used_invitations() {
    let dir = tempfile::tempdir().unwrap();
    let readme = dir.path().join("README.txt");
    std::fs::write(&readme, "hello").unwrap();
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::metadata(&readme).unwrap();
    let manifest = Manifest::from_groups(
        PolicyRef {
            source: "test".into(),
            commit: "test".into(),
        },
        vec![(
            "docs".into(),
            vec![Target::Read {
                path: "README.txt".into(),
                max_bytes: 1024,
                file_id: FileId {
                    dev: meta.dev(),
                    ino: meta.ino(),
                },
            }],
        )],
    )
    .unwrap();
    let mut room = Room::new(manifest, 600).unwrap();
    let invite = room.invite("Guest".into(), [1].into(), 300, 60, 0).unwrap();
    let server = endpoint(MemoryLookup::new()).await;
    let lookup = MemoryLookup::new();
    lookup.add_endpoint_info(server.addr());
    let relay = endpoint(lookup).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let host = Arc::new(Host {
        answer_where: std::sync::OnceLock::new(),
        room: Mutex::new(room),
        never: Default::default(),
        tools: std::sync::RwLock::new(guestpass_tools::RunContext {
            project_root: dir.path().canonicalize().unwrap(),
            home: dir.path().canonicalize().unwrap(),
            isolation: guestpass_sandbox::Isolation::Seatbelt,
            launcher: guestpass_sandbox::Launcher {
                program: "unused".into(),
                prefix: vec![],
            },
            env: Default::default(),
            max_output: 1000,
            host_grant: None,
            secrets: Default::default(),
            never: None,
        }),
        endpoint: server.id().to_string(),
        control: dir.path().join("control").to_string_lossy().into(),
        evidence: dir.path().join("evidence.json"),
        execution: tokio::sync::Semaphore::new(4),
        connections: Arc::new(tokio::sync::Semaphore::new(
            crate::sharing::network::CONNECTIONS,
        )),
        retain_evidence: Default::default(),
        record_sent: std::sync::atomic::AtomicBool::new(false),
        upstreams: Upstreams::default(),
        gateway: Some(origin.clone()),
        request: None,
        listen: None,
        owner: None,
        wants: std::sync::Mutex::new(Vec::new()),
        asks_guest: false,
    });
    let host_task = {
        let host = host.clone();
        let server = server.clone();
        tokio::spawn(async move {
            let _ = network::serve(server, host).await;
        })
    };
    let (auth, _, auth_task) = auth_fixture().await;
    let state = Arc::new(State::new(origin.clone(), relay.clone(), auth).unwrap());
    let gateway_task = tokio::spawn(async move {
        let _ = serve(listener, state).await;
    });
    let http = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // Malformed ticket -> invalid_invitation
    let bad = post(
        &http,
        &origin,
        "/guest/claim",
        "",
        json!({"ticket": "guestpass2:broken!!!"}),
    )
    .await;
    assert_eq!(bad.status(), 400);
    assert_eq!(
        bad.json::<Value>().await.unwrap()["error"],
        "invalid_invitation"
    );

    // Well-formed ticket with invalid endpoint -> invalid_invitation (not 503)
    let bad_endpoint = Ticket {
        version: 2,
        endpoint: "not-an-endpoint-id".into(),
        root: host.room.lock().await.root(),
        id: invite.id.clone(),
        secret: Some(invite.secret.clone()),
    }
    .encode()
    .unwrap();
    let bad_ep_resp = post(
        &http,
        &origin,
        "/guest/claim",
        "",
        json!({"ticket": bad_endpoint}),
    )
    .await;
    assert_eq!(bad_ep_resp.status(), 400);
    assert_eq!(
        bad_ep_resp.json::<Value>().await.unwrap()["error"],
        "invalid_invitation"
    );

    // Delegated ticket without secret -> invalid_invitation
    let delegated = Ticket {
        version: 2,
        endpoint: server.id().to_string(),
        root: host.room.lock().await.root(),
        id: invite.id.clone(),
        secret: None,
    }
    .encode()
    .unwrap();
    let del_resp = post(
        &http,
        &origin,
        "/guest/claim",
        "",
        json!({"ticket": delegated}),
    )
    .await;
    assert_eq!(del_resp.status(), 400);
    assert_eq!(
        del_resp.json::<Value>().await.unwrap()["error"],
        "invalid_invitation"
    );

    // First browser claims successfully; second browser gets invitation_refused
    let ticket = Ticket {
        version: 2,
        endpoint: server.id().to_string(),
        root: host.room.lock().await.root(),
        id: invite.id.clone(),
        secret: Some(invite.secret.clone()),
    }
    .encode()
    .unwrap();
    let first = post(
        &http,
        &origin,
        "/guest/claim",
        "",
        json!({"ticket": ticket}),
    )
    .await;
    assert_eq!(first.status(), 200);
    let second = post(
        &http,
        &origin,
        "/guest/claim",
        "",
        json!({"ticket": ticket}),
    )
    .await;
    assert_eq!(second.status(), 400);
    let second_body: Value = second.json().await.unwrap();
    assert_eq!(second_body["error"], "invitation_refused");
    assert!(
        second_body["error_description"]
            .as_str()
            .unwrap()
            .contains("already claimed")
    );

    for task in [gateway_task, host_task, auth_task] {
        task.abort();
    }
    relay.close().await;
    server.close().await;
}

#[test]
fn guest_html_includes_copy_controls_and_current_cli_syntax() {
    let html = include_str!("guest.html");
    assert!(html.contains("id=\"copy-holder\""));
    assert!(html.contains("id=\"copy-request\""));
    assert!(html.contains("id=\"copy-oauth-request\""));
    assert!(html.contains("id=\"connect-first\""));
    assert!(html.contains("id=\"oauth-connect-machine\""));
    assert!(html.contains("id=\"oauth-demo\""));
    assert!(html.contains("id=\"copy-claude\""));
    assert!(html.contains("id=\"copy-config\""));
    assert!(html.contains("rel=\"icon\""));
    assert!(html.contains("og:title"));
    assert!(!html.contains("--run-json"));
    assert!(html.contains("--open"));
}

#[tokio::test]
async fn oauth_protected_resource_metadata_is_served_at_mcp_and_root_paths() {
    let relay = endpoint(MemoryLookup::new()).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let origin = format!("http://{address}");
    let (auth, _, auth_task) = auth_fixture().await;
    let state = Arc::new(State::new(origin.clone(), relay.clone(), auth).unwrap());
    let gateway_task = tokio::spawn(async move {
        let _ = serve(listener, state).await;
    });
    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    for path in [
        "/.well-known/oauth-protected-resource/mcp",
        "/.well-known/oauth-protected-resource",
    ] {
        let resp = http.get(format!("{origin}{path}")).send().await.unwrap();
        assert_eq!(resp.status(), 200, "{path}");
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["resource"], format!("{origin}/mcp"), "{path}");
        assert_eq!(body["scopes_supported"], json!(["guestpass"]), "{path}");
        assert_eq!(
            body["bearer_methods_supported"],
            json!(["header"]),
            "{path}"
        );
    }
    gateway_task.abort();
    auth_task.abort();
    relay.close().await;
}

/// A request whose body never comes is answered when its time is up, and
/// until then takes neither a claim's slot nor every connection.
#[tokio::test]
async fn requests_whose_body_never_comes_do_not_hold_the_gateway() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let relay = endpoint(MemoryLookup::new()).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let origin = format!("http://{address}");
    let (auth, _, auth_task) = auth_fixture().await;
    let state = Arc::new(State::new(origin.clone(), relay.clone(), auth).unwrap());
    let gateway_task = tokio::spawn(async move {
        let _ = serve(listener, state).await;
    });
    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    let stalled = || async {
        let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
        let head = format!(
            "POST /host/fulfil HTTP/1.1\r\nHost: {address}\r\nContent-Type: application/json\r\nContent-Length: 64\r\n\r\n"
        );
        stream.write_all(head.as_bytes()).await.unwrap();
        stream
    };
    let health = || async {
        let answer = http.get(format!("{origin}/health")).send().await.unwrap();
        answer.status().as_u16()
    };

    // As many as there are slots for claims: a claim is still looked at.
    let mut held = Vec::new();
    for _ in 0..8 {
        held.push(stalled().await);
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    let claim = post(&http, &origin, "/guest/claim", "", json!({"ticket":"x"})).await;
    let claim: Value = claim.json().await.unwrap();
    assert_eq!(claim["error"], "invalid_invitation", "{claim}");

    // As many as one caller may have in progress: the next is refused,
    // and said so, while the gateway goes on serving.
    for _ in held.len()..CALLER_IN_PROGRESS {
        held.push(stalled().await);
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(health().await, 429);

    // Their time up, each is answered and its connection closed.
    for mut stream in held {
        let mut answer = Vec::new();
        tokio::time::timeout(
            Duration::from_secs(BODY_SECONDS + 5),
            stream.read_to_end(&mut answer),
        )
        .await
        .expect("the connection is closed")
        .unwrap();
        assert!(answer.starts_with(b"HTTP/1.1 400"), "{answer:?}");
    }
    assert_eq!(health().await, 200);
    gateway_task.abort();
    auth_task.abort();
}

/// A bridge that has no room, or cannot reach the host, says to try again:
/// that is not its no, and a host keeps what it granted. One caller's
/// claims do not take every claim slot.
#[tokio::test]
async fn a_bridge_that_cannot_take_an_approval_now_says_so() {
    let relay = endpoint(MemoryLookup::new()).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let (auth, _, auth_task) = auth_fixture().await;
    let state = Arc::new(State::new(origin.clone(), relay.clone(), auth).unwrap());
    let caller: std::net::IpAddr = "203.0.113.9".parse().unwrap();
    let other: std::net::IpAddr = "203.0.113.10".parse().unwrap();
    let held: Vec<_> = (0..CALLER_CLAIMS)
        .map(|_| ClaimingBy::begin(&state, caller).unwrap())
        .collect();
    assert!(ClaimingBy::begin(&state, caller).is_none());
    assert!(ClaimingBy::begin(&state, other).is_some());
    drop(held);
    assert!(ClaimingBy::begin(&state, caller).is_some());

    let gateway_task = tokio::spawn({
        let state = state.clone();
        async move {
            let _ = serve(listener, state).await;
        }
    });
    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    let asked = post(&http, &origin, "/guest/request", "", json!({"name":"Sam"})).await;
    assert!(asked.status().is_success());
    let asked: Value = asked.json().await.unwrap();
    // A host that granted, and cannot be reached when the bridge asks it.
    let gone = endpoint(MemoryLookup::new()).await;
    let gone_id = gone.id().to_string();
    gone.close().await;
    let answer = http
        .post(format!("{origin}/host/fulfil"))
        .json(&json!({
            "id": asked["id"],
            "endpoint": gone_id,
            "root": public(&SigningKey::generate().public_key()),
            "grant": "grant-1",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(answer.status(), 503, "{:?}", answer.text().await);
    // A request the bridge does not have is its no, as before.
    let unknown = http
        .post(format!("{origin}/host/fulfil"))
        .json(&json!({
            "id": "nosuchcode",
            "endpoint": gone_id,
            "root": public(&SigningKey::generate().public_key()),
            "grant": "grant-1",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(unknown.status(), 400);
    gateway_task.abort();
    auth_task.abort();
}

#[tokio::test]
async fn gateway_serves_head_favicon_robots_guide_js_and_html_404() {
    let relay = endpoint(MemoryLookup::new()).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let (auth, _, auth_task) = auth_fixture().await;
    let state = Arc::new(State::new(origin.clone(), relay.clone(), auth).unwrap());
    let gateway_task = tokio::spawn(async move {
        let _ = serve(listener, state).await;
    });
    let http = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // HEAD / returns 200 with HTML content-type and empty body.
    let head = http.head(format!("{origin}/")).send().await.unwrap();
    assert_eq!(head.status(), 200);
    assert!(
        head.headers()["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/html")
    );
    assert!(
        head.headers()["content-security-policy"]
            .to_str()
            .unwrap()
            .contains("img-src 'self'")
    );
    assert!(head.bytes().await.unwrap().is_empty());

    // Favicon and robots.txt are served cleanly.
    let fav = http
        .get(format!("{origin}/favicon.svg"))
        .send()
        .await
        .unwrap();
    assert_eq!(fav.status(), 200);
    assert!(
        fav.headers()["content-type"]
            .to_str()
            .unwrap()
            .starts_with("image/svg+xml")
    );
    assert!(fav.text().await.unwrap().contains("<svg"));

    // The home page's recordings and their still frames are images the
    // page's own policy allows. The page serves the still, and its script
    // plays the recording, which a button stops.
    for (path, kind, magic) in [
        ("/social-card.jpg", "image/jpeg", &[0xff, 0xd8][..]),
        ("/ci-demo.gif", "image/gif", &b"GIF8"[..]),
        ("/container-demo.gif", "image/gif", &b"GIF8"[..]),
        ("/ci-demo.jpg", "image/jpeg", &[0xff, 0xd8][..]),
        ("/container-demo.jpg", "image/jpeg", &[0xff, 0xd8][..]),
        ("/mac-app-demo.gif", "image/gif", &b"GIF8"[..]),
        ("/mac-app-demo.jpg", "image/jpeg", &[0xff, 0xd8][..]),
    ] {
        let answer = http.get(format!("{origin}{path}")).send().await.unwrap();
        assert_eq!(answer.status(), 200, "{path}");
        assert_eq!(answer.headers()["content-type"], kind, "{path}");
        assert!(answer.bytes().await.unwrap().starts_with(magic), "{path}");
    }
    let page = include_str!("guest.html");
    for name in ["ci-demo", "container-demo", "mac-app-demo"] {
        assert!(page.contains(&format!(
            "src=\"/{name}.jpg\" data-gif=\"/{name}.gif\" data-still=\"/{name}.jpg\""
        )));
    }
    assert_eq!(page.matches("class=\"secondary demo-toggle\"").count(), 3);

    // A link to the site is shown with a large picture, named by this
    // bridge's own public address: a preview needs the address in full.
    let home = http
        .get(format!("{origin}/"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(home.contains(&format!(
        "<meta property=\"og:image\" content=\"{origin}/social-card.jpg\">"
    )));
    assert!(home.contains("<meta name=\"twitter:card\" content=\"summary_large_image\">"));
    assert!(home.contains(&format!(
        "<meta name=\"twitter:image\" content=\"{origin}/social-card.jpg\">"
    )));
    assert!(!home.contains("{{origin}}"));

    let robots = http
        .get(format!("{origin}/robots.txt"))
        .send()
        .await
        .unwrap();
    assert_eq!(robots.status(), 200);
    let robots_body = robots.text().await.unwrap();
    assert!(robots_body.contains("Disallow: /r/"));

    let guide_js = http.get(format!("{origin}/guide.js")).send().await.unwrap();
    assert_eq!(guide_js.status(), 200);

    // Unknown browser path with Accept: text/html gets styled HTML 404;
    // API/non-HTML callers still get JSON 404.
    let html_404 = http
        .get(format!("{origin}/does-not-exist"))
        .header("Accept", "text/html,application/xhtml+xml")
        .send()
        .await
        .unwrap();
    assert_eq!(html_404.status(), 404);
    assert!(
        html_404.headers()["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/html")
    );
    assert!(html_404.text().await.unwrap().contains("Page not found"));

    let json_404 = http
        .get(format!("{origin}/does-not-exist"))
        .header("Accept", "application/json")
        .send()
        .await
        .unwrap();
    assert_eq!(json_404.status(), 404);
    assert_eq!(
        json_404.json::<Value>().await.unwrap()["error"],
        "not_found"
    );

    let api_404 = http
        .get(format!("{origin}/guest/unknown"))
        .header("Accept", "text/html")
        .send()
        .await
        .unwrap();
    assert_eq!(api_404.status(), 404);
    assert_eq!(api_404.json::<Value>().await.unwrap()["error"], "not_found");

    // Signed gateway identity & build transparency endpoint supports GET and HEAD.
    let info_resp = http
        .get(format!("{origin}{GATEWAY_INFO_PATH}"))
        .send()
        .await
        .unwrap();
    assert_eq!(info_resp.status(), 200);
    let info: Value = info_resp.json().await.unwrap();
    assert_eq!(info["schema"], "guestpass-gateway-info/v1");
    assert_eq!(info["origin"], origin);
    assert_eq!(info["identity_scope"], "ephemeral_process");
    assert_eq!(info["custody_model"]["cli_bypasses_gateway"], true);
    verify_gateway_info(&origin, &info).unwrap();

    let mut tampered = info.clone();
    tampered["version"] = json!("0.0.0-tampered");
    assert!(verify_gateway_info(&origin, &tampered).is_err());
    let mut tampered_repo = info.clone();
    tampered_repo["source_repository"] = json!("https://evil.example/repo");
    assert!(verify_gateway_info(&origin, &tampered_repo).is_err());
    let mut tampered_custody = info.clone();
    tampered_custody["custody_model"]["cli_bypasses_gateway"] = json!(false);
    assert!(verify_gateway_info(&origin, &tampered_custody).is_err());
    assert!(verify_gateway_info("https://other.example", &info).is_err());

    let info_head = http
        .head(format!("{origin}{GATEWAY_INFO_PATH}"))
        .send()
        .await
        .unwrap();
    assert_eq!(info_head.status(), 200);
    assert!(info_head.bytes().await.unwrap().is_empty());

    gateway_task.abort();
    auth_task.abort();
    relay.close().await;
}

#[test]
fn load_identity_key_requires_private_file_and_accepts_base64_or_raw() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let key = SigningKey::generate();
    let raw_path = dir.path().join("raw.key");
    std::fs::write(&raw_path, key.secret_key_bytes()).unwrap();
    std::fs::set_permissions(&raw_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(load_identity_key(&raw_path).is_err());

    std::fs::set_permissions(&raw_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let loaded_raw = load_identity_key(&raw_path).unwrap();
    assert_eq!(loaded_raw.public_key(), key.public_key());

    let b64_path = dir.path().join("b64.key");
    std::fs::write(
        &b64_path,
        format!("{}\n", B64::encode(&key.secret_key_bytes()).0),
    )
    .unwrap();
    std::fs::set_permissions(&b64_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let loaded_b64 = load_identity_key(&b64_path).unwrap();
    assert_eq!(loaded_b64.public_key(), key.public_key());
}

#[tokio::test]
async fn gateway_supports_self_held_vps_agent_request_rendezvous() {
    let lookup = MemoryLookup::new();
    let relay = endpoint(lookup.clone()).await;
    let (auth, _, auth_task) = auth_fixture().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let state = Arc::new(State::new(origin.clone(), relay.clone(), auth).unwrap());
    let gateway_task = tokio::spawn(serve(listener, state));
    let http = super::super::http_client_builder().build().unwrap();

    // Headless VPS agent submits a self-held public key + scope hint.
    let agent_key = SigningKey::generate();
    let agent_pub = public(&agent_key.public_key()).0;
    let created = http
        .post(format!("{origin}/guest/request"))
        .header("Origin", &origin)
        .json(&json!({
            "name": "my-vps-bot",
            "holder": agent_pub,
            "want": "the build log of the api"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(created.status(), 200);
    let cookie = created
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .filter_map(|v| v.split(';').next())
        .collect::<Vec<_>>()
        .join("; ");
    let req_body: Value = created.json().await.unwrap();
    let code = req_body["id"].as_str().unwrap();

    // Host queries /host/request and sees self custody + holder + want hint.
    let host_view: Value = http
        .get(format!("{origin}/host/request?id={code}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(host_view["name"], "my-vps-bot");
    assert_eq!(host_view["holder"], agent_pub);
    assert_eq!(host_view["custody"], "self");
    assert_eq!(host_view["want"], "the build log of the api");

    // Host fulfils directly with its endpoint/root/grant; gateway stores ticket without taking custody.
    let host_root = public(&SigningKey::generate().public_key());
    // An answer the asker could not connect with is refused, and leaves
    // the request open for one it can.
    for (endpoint, grant) in [
        ("not-an-endpoint".to_string(), "grant-123"),
        (relay.id().to_string(), "grant 123"),
    ] {
        let refused = http
            .post(format!("{origin}/host/fulfil"))
            .json(&json!({"id": code, "endpoint": endpoint, "root": host_root, "grant": grant}))
            .send()
            .await
            .unwrap();
        assert_eq!(refused.status(), 400, "{endpoint} {grant}");
    }
    let still_open: Value = http
        .get(format!("{origin}/guest/request?id={code}"))
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(still_open["granted"], false);
    assert!(still_open["ticket"].is_null());
    let fulfil = http
        .post(format!("{origin}/host/fulfil"))
        .json(&json!({
            "id": code,
            "endpoint": relay.id().to_string(),
            "root": host_root,
            "grant": "grant-123"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(fulfil.status(), 200);

    // Other callers do not receive the ticket; the requester with its cookie does.
    let stranger: Value = http
        .get(format!("{origin}/guest/request?id={code}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(stranger["granted"], true);
    assert!(stranger["ticket"].is_null());

    let mine: Value = http
        .get(format!("{origin}/guest/request?id={code}"))
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(mine["granted"], true);
    assert_eq!(mine["custody"], "self");
    assert!(mine["connection"].is_null());
    let ticket_str = mine["ticket"].as_str().unwrap();
    let parsed = Ticket::parse(ticket_str).unwrap();
    assert_eq!(parsed.id, "grant-123");
    assert_eq!(parsed.root, host_root);
    assert!(parsed.secret.is_none());

    gateway_task.abort();
    auth_task.abort();
    relay.close().await;
}

/// With every place taken, the request that makes room for a new one is
/// one nobody answered. One that has its answer stays: the host that gave
/// it may say so again, and is told the same.
#[tokio::test]
async fn an_answered_request_is_not_the_one_that_makes_room() {
    let lookup = MemoryLookup::new();
    let relay = endpoint(lookup.clone()).await;
    let (auth, _, auth_task) = auth_fixture().await;
    let state = State::new("http://127.0.0.1:1".into(), relay.clone(), auth).unwrap();
    let root = public(&SigningKey::generate().public_key());
    let host = relay.id().to_string();
    // Each request from its own browser and address, for a key its asker holds.
    let ask = |n: usize| {
        let holder = public(&SigningKey::generate().public_key()).0;
        let caller = std::net::IpAddr::from([10, 0, (n / 256) as u8, (n % 256) as u8]);
        state.ask(
            &format!("browser-{n}"),
            caller,
            "my-vps-bot",
            Some(&holder),
            None,
            None,
        )
    };
    let away = |code: &str| {
        state.requests.lock().unwrap()[code]
            .seen
            .store(0, Ordering::Relaxed);
    };
    let codes: Vec<String> = (0..REQUESTS).map(|n| ask(n).unwrap()).collect();

    // The first has its answer, and its asker has not been back since.
    // Everyone else is at their page: nobody makes room.
    state
        .fulfil(&codes[0], &host, root.clone(), "grant-1")
        .await
        .unwrap();
    away(&codes[0]);
    assert!(ask(REQUESTS).is_err());
    state
        .fulfil(&codes[0], &host, root.clone(), "grant-1")
        .await
        .unwrap();

    // One nobody answered, whose asker went away, makes room.
    away(&codes[1]);
    ask(REQUESTS + 1).unwrap();
    {
        let requests = state.requests.lock().unwrap();
        assert_eq!(requests.len(), REQUESTS);
        assert!(!requests.contains_key(&codes[1]));
        assert!(requests.contains_key(&codes[0]));
    }
    state
        .fulfil(&codes[0], &host, root, "grant-1")
        .await
        .unwrap();
    auth_task.abort();
}

/// A request its asker ended takes no new answer and is no longer shown.
/// The answer it already had is still taken as given when the host says
/// it a second time: the host's first reply may have been lost, and a
/// refusal would make it end a guestpass that is in use.
#[tokio::test]
async fn a_request_its_asker_ended_takes_no_new_answer_and_remembers_its_own() {
    let lookup = MemoryLookup::new();
    let relay = endpoint(lookup.clone()).await;
    let (auth, _, auth_task) = auth_fixture().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let state = Arc::new(State::new(origin.clone(), relay.clone(), auth).unwrap());
    let gateway_task = tokio::spawn(serve(listener, state));
    let http = super::super::http_client_builder().build().unwrap();
    let host_root = public(&SigningKey::generate().public_key());

    let ask = || async {
        let holder = public(&SigningKey::generate().public_key()).0;
        let created = http
            .post(format!("{origin}/guest/request"))
            .header("Origin", &origin)
            .json(&json!({"name": "my-vps-bot", "holder": holder, "seconds": 60}))
            .send()
            .await
            .unwrap();
        assert_eq!(created.status(), 200);
        let cookie = created
            .headers()
            .get_all("set-cookie")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .filter_map(|v| v.split(';').next())
            .collect::<Vec<_>>()
            .join("; ");
        let body: Value = created.json().await.unwrap();
        // The asker's own deadline is the request's, not the usual day.
        assert!(body["expires"].as_u64().unwrap() <= now() + 60);
        (body["id"].as_str().unwrap().to_string(), cookie)
    };
    let end = |code: String, cookie: String| {
        let (http, origin) = (http.clone(), origin.clone());
        async move {
            http.post(format!("{origin}/guest/request/end"))
                .header("Origin", &origin)
                .header("Cookie", cookie)
                .json(&json!({"id": code}))
                .send()
                .await
                .unwrap()
                .status()
                .as_u16()
        }
    };
    let fulfil = |code: String, grant: &'static str| {
        let (http, origin, root, endpoint) = (
            http.clone(),
            origin.clone(),
            host_root.clone(),
            relay.id().to_string(),
        );
        async move {
            http.post(format!("{origin}/host/fulfil"))
                .json(&json!({"id": code, "endpoint": endpoint, "root": root, "grant": grant}))
                .send()
                .await
                .unwrap()
                .status()
                .as_u16()
        }
    };
    let seen = |code: String| {
        let (http, origin) = (http.clone(), origin.clone());
        async move {
            http.get(format!("{origin}/host/request?id={code}"))
                .send()
                .await
                .unwrap()
                .status()
                .as_u16()
        }
    };

    // Ended before any answer: only by its asker, and then it is gone
    // for a host and takes no answer.
    let (code, cookie) = ask().await;
    assert_eq!(end(code.clone(), String::new()).await, 404, "no cookie");
    let (_, another) = ask().await;
    assert_eq!(end(code.clone(), another).await, 404, "another asker");
    assert_eq!(seen(code.clone()).await, 200);
    assert_eq!(end(code.clone(), cookie.clone()).await, 200);
    assert_eq!(seen(code.clone()).await, 404);
    assert_eq!(fulfil(code.clone(), "grant-1").await, 400);
    // Said twice by the asker, it is still ended.
    assert_eq!(end(code.clone(), cookie).await, 200);

    // Answered, then ended by the asker who took the answer: the same
    // answer said again is taken, another is not.
    let (code, cookie) = ask().await;
    assert_eq!(fulfil(code.clone(), "grant-2").await, 200);
    assert_eq!(end(code.clone(), cookie).await, 200);
    assert_eq!(fulfil(code.clone(), "grant-2").await, 200, "a retry");
    assert_eq!(fulfil(code.clone(), "grant-3").await, 400);
    assert_eq!(seen(code).await, 404);

    gateway_task.abort();
    auth_task.abort();
    relay.close().await;
}

/// An ended request is remembered for a host's retry for the same while,
/// whatever its own time was: one taken up in its last second is no
/// sooner forgotten than another.
#[test]
fn an_ended_request_is_kept_for_a_retry_whatever_its_own_time_was() {
    let request = |created: u64, lasts: u64, ended: u64| Asked {
        name: "my-vps-bot".into(),
        want: None,
        key: AskedKey::SelfHeld {
            holder: public(&SigningKey::generate().public_key()),
            ticket: std::sync::Mutex::new(None),
        },
        browser: "b".into(),
        caller: std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        created,
        lasts,
        seen: AtomicU64::new(created),
        connection: std::sync::Mutex::new(None),
        ended: AtomicU64::new(ended),
    };
    let now = now();
    // Open: kept until its own time is over.
    assert!(request(now - 10, 60, 0).kept());
    assert!(!request(now - 100, 60, 0).kept());
    // Ended one second before its time was over, 40 seconds ago: its own
    // time is long past, and it is still remembered.
    let taken_up_late = request(now - 100, 60, now - 41);
    assert!(taken_up_late.kept());
    assert!(taken_up_late.gone());
    // Ended longer ago than a retry needs: forgotten.
    assert!(!request(now - 400, 60, now - REQUEST_ENDED_SECONDS - 1).kept());
}

#[tokio::test]
async fn pairing_register_lookup_is_one_shot_and_rate_limited() {
    let relay = endpoint(MemoryLookup::new()).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let (auth, _, auth_task) = auth_fixture().await;
    let state = Arc::new(State::new(origin.clone(), relay.clone(), auth).unwrap());
    let gateway_task = tokio::spawn(async move {
        let _ = serve(listener, state).await;
    });
    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    let host_addr = iroh::SecretKey::generate().public().to_string();

    // Register a 6-digit pairing code.
    let reg = post(
        &http,
        &origin,
        "/guest/pair",
        "",
        json!({"address": host_addr, "host_name": "macbook"}),
    )
    .await;
    assert_eq!(reg.status().as_u16(), 200);
    let reg_body: Value = reg.json().await.unwrap();
    let code = reg_body["code"].as_str().unwrap().to_string();
    assert_eq!(code.len(), 7, "expected NNN-NNN format, got {code}");

    // First lookup succeeds and returns the host address + name.
    let found = post(
        &http,
        &origin,
        "/guest/pair/lookup",
        "",
        json!({"code": code}),
    )
    .await;
    assert_eq!(found.status().as_u16(), 200);
    let found_body: Value = found.json().await.unwrap();
    assert_eq!(found_body["address"].as_str(), Some(host_addr.as_str()));
    assert_eq!(found_body["host_name"].as_str(), Some("macbook"));

    // Second lookup of the same code is gone (one-shot).
    let again = post(
        &http,
        &origin,
        "/guest/pair/lookup",
        "",
        json!({"code": code}),
    )
    .await;
    assert_eq!(again.status().as_u16(), 404);

    // Invalid host address is rejected.
    let bad = post(
        &http,
        &origin,
        "/guest/pair",
        "",
        json!({"address": "not-an-address", "host_name": "macbook"}),
    )
    .await;
    assert_eq!(bad.status().as_u16(), 400);

    // Exceeding the per-IP lookup rate limit returns 429.
    let mut hit_429 = false;
    for _ in 0..=MAX_PAIR_LOOKUPS_PER_MINUTE {
        let r = post(
            &http,
            &origin,
            "/guest/pair/lookup",
            "",
            json!({"code": "000-000"}),
        )
        .await;
        if r.status().as_u16() == 429 {
            hit_429 = true;
            break;
        }
    }
    assert!(
        hit_429,
        "expected 429 after exceeding pairing lookup rate limit"
    );

    gateway_task.abort();
    auth_task.abort();
    relay.close().await;
}
