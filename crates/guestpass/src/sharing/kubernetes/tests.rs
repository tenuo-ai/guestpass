#![allow(clippy::unwrap_used)]
use super::*;
use bytes::Bytes;
use http_body_util::Full;
use hyper::{Response, service::service_fn};
use hyper_util::rt::TokioIo;
use std::{convert::Infallible, sync::Mutex};

async fn fixture() -> (
    Connector,
    tempfile::TempDir,
    Arc<Mutex<Vec<String>>>,
    tokio::task::JoinHandle<()>,
) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let dir = tempfile::tempdir().unwrap();
    let token = dir.path().join("token");
    std::fs::write(&token, "first-token").unwrap();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let captured = requests.clone();
    let task = tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let captured = captured.clone();
            tokio::spawn(async move {
                let service = service_fn(move |request: hyper::Request<hyper::body::Incoming>| {
                    captured.lock().unwrap().push(format!(
                        "{} {} {}",
                        request.method(),
                        request.uri(),
                        request.headers()["authorization"].to_str().unwrap()
                    ));
                    async move {
                        let path = request.uri().path();
                        let (status, body) = if path.ends_with("/redirect") {
                            (302, "".into())
                        } else if path.ends_with("/forbidden") {
                            (403, "sensitive backend error".into())
                        } else if path.ends_with("/large") {
                            (200, "x".repeat(MAX_BODY + 1))
                        } else if path.ends_with("/log") {
                            (200, "test first-token second-token".into())
                        } else {
                            (200,json!({"items":[{"kind":"Pod","metadata":{"name":"demo","namespace":"fixed","annotations":{"secret":"do-not-return"}},"spec":{"containers":[{"env":[{"value":"do-not-return"}]}]},"status":{"phase":"Pending"}}],"metadata":{"continue":"next-page"}}).to_string())
                        };
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(status)
                                .header("location", "http://127.0.0.1:1/credential-leak")
                                .body(Full::new(Bytes::from(body)))
                                .unwrap(),
                        )
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    let connector = Connector::new(Kubernetes {
        namespace: "fixed".into(),
        deployment: None,
        api_server: origin,
        token_file: token,
        ca_file: None,
        allow_logs: true,
        allow_cluster_health: false,
    })
    .unwrap();
    (connector, dir, requests, task)
}
#[tokio::test]
async fn pinned_scope_and_read_only_surface_fail_before_network() {
    let (connector, _dir, requests, task) = fixture().await;
    for (tool, args) in [
        ("k8s_list", json!({"resource":"secrets"})),
        ("k8s_list", json!({"resource":"pods","namespace":"other"})),
        ("k8s_get", json!({"resource":"pods","name":"../../secrets"})),
        ("k8s_get", json!({"resource":"pods","name":"pod%2Fexec"})),
        ("k8s_exec", json!({"command":"id"})),
        ("k8s_api_health", json!({})),
        ("k8s_pod_logs", json!({"pod":"demo","follow":true})),
        ("k8s_pod_logs", json!({"pod":"demo","tail_lines":1001})),
        ("k8s_pod_logs", json!({"pod":"demo","since_seconds":86401})),
        ("k8s_pod_logs", json!({"pod":"demo","previous":"true"})),
    ] {
        assert!(connector.invoke(tool, args).await.is_err(), "{tool}");
    }
    assert!(requests.lock().unwrap().is_empty());
    task.abort();
}
#[tokio::test]
async fn summaries_pagination_rotation_and_bounded_logs() {
    let (connector, dir, requests, task) = fixture().await;
    let result = connector
        .invoke(
            "k8s_list",
            json!({"resource":"pods","continue":"a&namespace=other"}),
        )
        .await
        .unwrap();
    assert_eq!(result["items"][0]["status"]["phase"], "Pending");
    assert_eq!(result["next_page"], "next-page");
    assert!(!result.to_string().contains("do-not-return"));
    std::fs::write(dir.path().join("token"), "second-token\n").unwrap();
    let logs = connector
        .invoke(
            "k8s_pod_logs",
            json!({"pod":"demo","container":"app","previous":true}),
        )
        .await
        .unwrap();
    assert!(!logs.to_string().contains("second-token"));
    let captured = requests.lock().unwrap();
    assert!(
        captured[0].starts_with(
            "GET /api/v1/namespaces/fixed/pods?limit=100&continue=a%26namespace%3Dother"
        )
    );
    assert!(captured[0].ends_with("Bearer first-token"));
    assert!(captured[1].contains("limitBytes=32768"));
    assert!(captured[1].contains("follow=false"));
    assert!(captured[1].ends_with("Bearer second-token"));
    task.abort();
}
#[tokio::test]
async fn no_redirects_generic_rbac_errors_and_bounded_responses() {
    let (connector, _dir, requests, task) = fixture().await;
    for (name, expected) in [
        ("redirect", "HTTP 302"),
        ("forbidden", "RBAC denied"),
        ("large", "exceeds"),
    ] {
        let error = connector
            .invoke("k8s_get", json!({"resource":"pods","name":name}))
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains(expected), "{error}");
        assert!(!error.contains("sensitive backend"));
    }
    assert_eq!(requests.lock().unwrap().len(), 3);
    task.abort();
}
#[test]
fn invalid_names_and_remote_plaintext_are_refused() {
    for value in ["", "../pods", "UPPER", "a/b", "a?x=1", "-a", "a-", "a..b"] {
        assert!(name(value).is_err());
    }
    assert!(name("pod-a.example").is_ok());
    assert!(
        Connector::new(Kubernetes {
            namespace: "fixed".into(),
            deployment: None,
            api_server: "http://remote.example".into(),
            token_file: "unused".into(),
            ca_file: None,
            allow_logs: false,
            allow_cluster_health: false
        })
        .is_err()
    );
}

#[tokio::test]
async fn application_ownership_filters_neighbors_events_logs_and_replacements() {
    let (mut connector, _dir, _, old) = fixture().await;
    old.abort();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    connector.origin =
        reqwest::Url::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
    let config = Arc::make_mut(&mut connector.config);
    config.namespace = "pilot".into();
    config.deployment = Some("acme".into());
    let routes: Value = serde_json::from_str(include_str!(
        "../../../../../scripts/fixtures/pilot-kubernetes.json"
    ))
    .unwrap();
    let routes = Arc::new(Mutex::new(routes));
    let seen = Arc::new(Mutex::new(Vec::new()));
    let data = routes.clone();
    let captured = seen.clone();
    let task = tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let data = data.clone();
            let seen = captured.clone();
            tokio::spawn(async move {
                let service = service_fn(move |request: hyper::Request<hyper::body::Incoming>| {
                    assert_eq!(request.method(), hyper::Method::GET);
                    let path = request.uri().path().to_string();
                    seen.lock().unwrap().push(path.clone());
                    let value = data.lock().unwrap()[&path].clone();
                    async move {
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(if value.is_null() { 404 } else { 200 })
                                .body(Full::new(Bytes::from(
                                    value
                                        .as_str()
                                        .map(String::from)
                                        .unwrap_or_else(|| value.to_string()),
                                )))
                                .unwrap(),
                        )
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    let connector = connector.pin_application().await.unwrap();
    assert!(
        connector.definitions()[0]["description"]
            .as_str()
            .unwrap()
            .contains("deployment-1")
    );
    for (resource, expected) in [
        ("deployments", "acme"),
        ("replicasets", "acme-rs"),
        ("pods", "acme-pod"),
    ] {
        let value = connector
            .invoke("k8s_list", json!({"resource":resource}))
            .await
            .unwrap();
        assert_eq!(value["items"].as_array().unwrap().len(), 1);
        assert_eq!(value["items"][0]["name"], expected);
        assert!(!value.to_string().contains("DO-NOT-RETURN"));
    }
    let events = connector.invoke("k8s_events", json!({})).await.unwrap();
    assert_eq!(events["items"].as_array().unwrap().len(), 1);
    assert_eq!(events["items"][0]["name"], "acme-event");
    for name in ["neighbor-pod", "acme-spoof"] {
        assert!(
            connector
                .invoke("k8s_get", json!({"resource":"pods","name":name}))
                .await
                .is_err()
        );
        assert!(
            connector
                .invoke("k8s_pod_logs", json!({"pod":name}))
                .await
                .is_err()
        );
    }
    assert!(
        !seen
            .lock()
            .unwrap()
            .iter()
            .any(|p| p.ends_with("neighbor-pod/log") || p.ends_with("acme-spoof/log"))
    );
    let logs = connector
        .invoke("k8s_pod_logs", json!({"pod":"acme-pod"}))
        .await
        .unwrap();
    assert!(logs["logs"].as_str().unwrap().contains("503"));
    // Pod replacement between membership check and log response withholds output.
    routes.lock().unwrap()["/api/v1/namespaces/pilot/pods/acme-pod"]["metadata"]["uid"] =
        json!("replacement-pod");
    assert!(
        connector
            .invoke("k8s_pod_logs", json!({"pod":"acme-pod"}))
            .await
            .unwrap_err()
            .to_string()
            .contains("withheld")
    );
    assert!(
        connector
            .invoke(
                "k8s_list",
                json!({"resource":"pods","continue":"arbitrary"})
            )
            .await
            .is_err()
    );
    // Recreating the same named deployment must not inherit approved authority.
    routes.lock().unwrap()["/apis/apps/v1/namespaces/pilot/deployments/acme"]["metadata"]["uid"] =
        json!("replacement");
    assert!(
        connector
            .invoke("k8s_list", json!({"resource":"pods"}))
            .await
            .unwrap_err()
            .to_string()
            .contains("replaced")
    );
    task.abort();
}

/// A namespace shared with many other workloads, served by a fixture that
/// honours `limit`, `continue` and the events UID selector as the API does.
#[tokio::test]
async fn a_busy_namespace_is_still_readable_and_an_oversized_one_fails_closed() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let (mut connector, _dir, _, old) = fixture().await;
    old.abort();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    connector.origin =
        reqwest::Url::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
    let config = Arc::make_mut(&mut connector.config);
    config.namespace = "pilot".into();
    config.deployment = Some("acme".into());
    let neighbors = Arc::new(AtomicUsize::new(300));
    let heavy = Arc::new(AtomicUsize::new(0));
    // Per-object event requests being answered now, and the most at once.
    let (flying, most) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let (in_flight, peak) = (flying.clone(), most.clone());
    let selectors = Arc::new(Mutex::new(Vec::<String>::new()));
    let (count, seen, large) = (neighbors.clone(), selectors.clone(), heavy.clone());
    let task = tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let (count, seen, large) = (count.clone(), seen.clone(), large.clone());
            let (in_flight, peak) = (in_flight.clone(), peak.clone());
            tokio::spawn(async move {
                let service = service_fn(move |request: hyper::Request<hyper::body::Incoming>| {
                    let path = request.uri().path().to_string();
                    let query: std::collections::BTreeMap<String, String> =
                        url::form_urlencoded::parse(request.uri().query().unwrap_or("").as_bytes())
                            .into_owned()
                            .collect();
                    let owner = |kind: &str, uid: &str| json!([{"controller":true,"kind":kind,"name":"x","uid":uid}]);
                    let all: Vec<Value> = if path.ends_with("/deployments/acme") {
                        vec![]
                    } else if path.ends_with("/replicasets") {
                        vec![
                            json!({"metadata":{"name":"acme-rs","uid":"r1","ownerReferences":owner("Deployment","d1")}}),
                        ]
                    } else if path.ends_with("/pods") {
                        // Neighbours first, each as heavy as a real pod object.
                        (0..count.load(Ordering::SeqCst))
                            .map(|i| json!({"metadata":{"name":format!("neighbor-{i}"),"uid":format!("n{i}"),"managedFields":"m".repeat(12_000)},"status":{"phase":"Running"}}))
                            .chain((0..3).map(|i| json!({"metadata":{"name":format!("acme-pod-{i}"),"uid":format!("p{i}"),"ownerReferences":owner("ReplicaSet","r1")},"status":{"phase":"Running"}})))
                            .collect()
                    } else if path.ends_with("/events") {
                        let event = |name: String, kind: &str, object: String, uid: String| json!({"metadata":{"name":name},"involvedObject":{"namespace":"pilot","kind":kind,"name":object,"uid":uid},"reason":"BackOff","type":"Warning"});
                        let mut events: Vec<Value> = (0..1500)
                            .map(|i| {
                                event(
                                    format!("noise-{i}"),
                                    "Pod",
                                    format!("neighbor-{}", i % 300),
                                    format!("n{}", i % 300),
                                )
                            })
                            .collect();
                        events.push(event(
                            "acme-event-a".into(),
                            "Pod",
                            "acme-pod-1".into(),
                            "p1".into(),
                        ));
                        events.push(event(
                            "acme-event-b".into(),
                            "Pod",
                            "acme-pod-1".into(),
                            "p1".into(),
                        ));
                        // An incident: many long messages about one approved pod.
                        for i in 0..large.load(Ordering::SeqCst) {
                            let mut long = event(
                                format!("acme-heavy-{i:02}"),
                                "Pod",
                                "acme-pod-2".into(),
                                "p2".into(),
                            );
                            long["message"] = json!("x".repeat(20_000));
                            long["lastTimestamp"] = json!(format!("2026-11-29T00:{i:02}:00Z"));
                            events.push(long);
                        }
                        if let Some(selector) = query.get("fieldSelector") {
                            seen.lock().unwrap().push(selector.clone());
                            let uid = selector
                                .strip_prefix("involvedObject.uid=")
                                .unwrap()
                                .to_string();
                            events.retain(|e| e["involvedObject"]["uid"] == uid);
                        }
                        events
                    } else {
                        panic!("unexpected path {path}")
                    };
                    let body = if path.ends_with("/deployments/acme") {
                        json!({"metadata":{"name":"acme","uid":"d1"},"status":{}})
                    } else {
                        let limit: usize = query["limit"].parse().unwrap();
                        let start: usize = query.get("continue").map_or(0, |c| c.parse().unwrap());
                        let end = (start + limit).min(all.len());
                        json!({"items":all[start..end],"metadata":{"continue":if end < all.len() { end.to_string() } else { String::new() }}})
                    };
                    let selected = query.contains_key("fieldSelector");
                    let (in_flight, peak) = (in_flight.clone(), peak.clone());
                    async move {
                        if selected {
                            peak.fetch_max(
                                in_flight.fetch_add(1, Ordering::SeqCst) + 1,
                                Ordering::SeqCst,
                            );
                            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                            in_flight.fetch_sub(1, Ordering::SeqCst);
                        }
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(body.to_string()))))
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    let connector = connector.pin_application().await.unwrap();
    // 300 heavy neighbours: several megabytes of pods, read page by page.
    let pods = connector
        .invoke("k8s_list", json!({"resource":"pods"}))
        .await
        .unwrap();
    assert_eq!(pods["items"].as_array().unwrap().len(), 3);
    assert!(!pods.to_string().contains("neighbor"));
    // 1,502 events is more than one scan reads: asked per approved object.
    let events = connector.invoke("k8s_events", json!({})).await.unwrap();
    let names: Vec<_> = events["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["name"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(names, ["acme-event-a", "acme-event-b"]);
    assert!(events.get("events_truncated").is_none());
    let asked = selectors.lock().unwrap().clone();
    assert_eq!(asked.len(), 5, "deployment, replica set and three pods");
    assert!(asked.contains(&"involvedObject.uid=p1".to_string()));
    // Asked several at a time, so a slow API does not outlast the call.
    assert!(most.load(Ordering::SeqCst) > 1);
    assert_eq!(flying.load(Ordering::SeqCst), 0);
    // More event text than one reply holds: the newest fit, and it says so.
    heavy.store(50, Ordering::SeqCst);
    let events = connector.invoke("k8s_events", json!({})).await.unwrap();
    assert_eq!(events["events_truncated"], true);
    let items = events["items"].as_array().unwrap();
    assert!(items.len() > 30 && items.len() < 50, "{}", items.len());
    assert_eq!(items[0]["name"], "acme-heavy-49");
    let reply =
        json!({"content":[{"type":"text","text":events.to_string()}],"structuredContent":events});
    assert!(reply.to_string().len() < 3 * 1024 * 1024);
    heavy.store(0, Ordering::SeqCst);
    // More pods than a scan reads: membership is never guessed.
    neighbors.store(1100, Ordering::SeqCst);
    assert!(
        connector
            .invoke("k8s_list", json!({"resource":"pods"}))
            .await
            .unwrap_err()
            .to_string()
            .contains("dedicated namespace")
    );
    task.abort();
}

#[tokio::test]
async fn summary_includes_last_state_init_containers_and_events_v1_time_and_surfaces_400_reason() {
    let pod = json!({
        "kind": "Pod",
        "metadata": {"name": "checkout-1", "namespace": "prod", "uid": "p1"},
        "status": {
            "phase": "Running",
            "initContainerStatuses": [{
                "name": "migrate",
                "ready": true,
                "restartCount": 1,
                "image": "acme/migrate:v1",
                "imageID": "sha256:aaa",
                "state": {"terminated": {"exitCode": 0, "reason": "Completed"}},
                "lastState": {"terminated": {"exitCode": 1, "reason": "Error"}}
            }],
            "containerStatuses": [{
                "name": "api",
                "ready": false,
                "restartCount": 4,
                "image": "acme/api:v2",
                "imageID": "sha256:bbb",
                "state": {"waiting": {"reason": "CrashLoopBackOff"}},
                "lastState": {"terminated": {"exitCode": 137, "reason": "OOMKilled"}}
            }]
        }
    });
    let s = summary(&pod);
    assert_eq!(
        s["containers"][0]["lastState"]["terminated"]["reason"],
        "OOMKilled"
    );
    assert_eq!(
        s["containers"][0]["lastState"]["terminated"]["exitCode"],
        137
    );
    assert_eq!(s["initContainers"][0]["name"], "migrate");
    assert_eq!(
        s["initContainers"][0]["lastState"]["terminated"]["reason"],
        "Error"
    );

    let ev_v1 = json!({
        "kind": "Event",
        "metadata": {"name": "ev1", "namespace": "prod"},
        "involvedObject": {"kind": "Pod", "name": "checkout-1"},
        "type": "Warning",
        "reason": "BackOff",
        "message": "Back-off restarting",
        "lastTimestamp": null,
        "eventTime": "2026-12-01T08:15:00.123456Z",
        "series": {"lastObservedTime": "2026-12-01T08:25:00.000000Z"}
    });
    assert_eq!(
        summary(&ev_v1)["event"]["lastTimestamp"],
        "2026-12-01T08:25:00.000000Z"
    );
    // Mixed second- and microsecond-precision timestamps sort chronologically
    // (as raw strings 'Z' > '.', which would invert this order).
    let older = parse_rfc3339_sort_key("2026-12-01T08:25:00Z").unwrap();
    let newer = parse_rfc3339_sort_key("2026-12-01T08:25:00.123456Z").unwrap();
    let same_tz = parse_rfc3339_sort_key("2026-12-01T10:25:00.123456+02:00").unwrap();
    assert!(newer > older, "{newer:?} should be newer than {older:?}");
    assert_eq!(newer, same_tz);

    let msg = parse_k8s_bad_request(
        br#"{"kind":"Status","status":"Failure","message":"a container name must be specified for pod p1, choose one of: [api envoy] \u0073ecret-tok sec\u0000ret-tok\nline2","code":400}"#,
        "secret-tok",
    )
    .unwrap();
    assert!(msg.contains("choose one of: [api envoy]"), "{msg}");
    assert!(!msg.contains("secret-tok"), "{msg}");
    assert!(!msg.contains('\n'), "{msg}");
    assert!(parse_k8s_bad_request(b"not json", "tok").is_none());

    // Live HTTP 400 test against a loopback mock server
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let dir = tempfile::tempdir().unwrap();
    let token = dir.path().join("token");
    std::fs::write(&token, "my-sa-secret").unwrap();
    let task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let service = service_fn(|_req: hyper::Request<hyper::body::Incoming>| async move {
            let body = json!({
                "kind": "Status",
                "status": "Failure",
                "message": "a container name must be specified for pod demo, choose one of: [api envoy]",
                "code": 400
            })
            .to_string();
            Ok::<_, Infallible>(
                Response::builder()
                    .status(400)
                    .body(Full::new(Bytes::from(body)))
                    .unwrap(),
            )
        });
        let _ = hyper::server::conn::http1::Builder::new()
            .serve_connection(TokioIo::new(stream), service)
            .await;
    });
    let connector = Connector::new(Kubernetes {
        namespace: "prod".into(),
        deployment: None,
        api_server: origin,
        token_file: token,
        ca_file: None,
        allow_logs: true,
        allow_cluster_health: false,
    })
    .unwrap();
    let defs = connector.definitions();
    let logs_def = defs.iter().find(|d| d["name"] == "k8s_pod_logs").unwrap();
    assert!(
        logs_def["inputSchema"]["properties"]["container"]["description"]
            .as_str()
            .unwrap()
            .contains("more than one container")
    );
    let err = connector
        .invoke("k8s_pod_logs", json!({"pod": "demo"}))
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("choose one of: [api envoy]"), "{err}");
    task.abort();
}
