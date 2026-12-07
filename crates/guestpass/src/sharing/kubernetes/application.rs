//! Application scope follows controller ownership, never labels or name prefixes.
use super::*;

fn uid(value: &Value) -> Result<&str> {
    value["metadata"]["uid"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("Kubernetes object is missing its UID"))
}
fn owned_by(value: &Value, kind: &str, parents: &[Value]) -> bool {
    value["metadata"]["ownerReferences"]
        .as_array()
        .is_some_and(|refs| {
            refs.iter().any(|r| {
                r["controller"] == true
                    && r["kind"] == kind
                    && parents.iter().any(|p| {
                        r["uid"]
                            .as_str()
                            .is_some_and(|id| Some(id) == p["metadata"]["uid"].as_str())
                    })
            })
        })
}
impl Connector {
    async fn object(&self, resource: &str, object_name: &str) -> Result<Value> {
        let path = format!(
            "{}/namespaces/{}/{}/{}",
            resource_path(resource)?,
            self.config.namespace,
            resource,
            name(object_name)?
        );
        let (_, body) = self.get(&path, &[], MAX_BODY, false).await?;
        let mut value: Value = serde_json::from_str(&body)?;
        value["kind"] = json!(match resource {
            "deployments" => "Deployment",
            "pods" => "Pod",
            _ => "ReplicaSet",
        });
        Ok(value)
    }
    pub(super) async fn pin_application(mut self) -> Result<Self> {
        if let Some(deployment) = &self.config.deployment {
            let object = self.object("deployments", deployment).await?;
            self.deployment_uid = Some(uid(&object)?.to_string());
        }
        Ok(self)
    }
    async fn application_root(&self) -> Result<Value> {
        let deployment = self
            .config
            .deployment
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("missing application"))?;
        let root = self.object("deployments", deployment).await?;
        ensure!(
            Some(uid(&root)?) == self.deployment_uid.as_deref(),
            "Deployment was replaced; review and start a new session"
        );
        Ok(root)
    }
    /// One namespace listing, complete or not at all: `None` when it holds
    /// more than [`SCAN_PAGES`] pages. Work and memory are bounded, and
    /// membership is never cut short without saying so.
    async fn scan(&self, resource: &str, selector: Option<&str>) -> Result<Option<Vec<Value>>> {
        let path = format!(
            "{}/namespaces/{}/{}",
            resource_path(resource)?,
            self.config.namespace,
            resource
        );
        let mut items = Vec::new();
        let mut cursor = String::new();
        for _ in 0..SCAN_PAGES {
            let mut query = vec![("limit", SCAN_PAGE.to_string())];
            if let Some(selector) = selector {
                query.push(("fieldSelector", selector.to_string()));
            }
            if !cursor.is_empty() {
                query.push(("continue", cursor.clone()));
            }
            let (_, body) = self.get(&path, &query, MAX_LIST_BODY, false).await?;
            let value: Value = serde_json::from_str(&body)?;
            let page = value["items"]
                .as_array()
                .ok_or_else(|| anyhow::anyhow!("invalid Kubernetes list"))?;
            ensure!(page.len() <= SCAN_PAGE, "Kubernetes ignored page limit");
            items.extend(page.iter().cloned().map(|mut v| {
                v["kind"] = json!(match resource {
                    "replicasets" => "ReplicaSet",
                    "pods" => "Pod",
                    _ => "Event",
                });
                // Bookkeeping no summary reads; often most of an object.
                if let Some(meta) = v["metadata"].as_object_mut() {
                    meta.remove("managedFields");
                }
                v
            }));
            cursor = value["metadata"]["continue"].as_str().unwrap_or("").into();
            ensure!(cursor.len() <= 4096, "Kubernetes cursor too large");
            if cursor.is_empty() {
                return Ok(Some(items));
            }
        }
        Ok(None)
    }
    async fn objects(&self, resource: &str) -> Result<Vec<Value>> {
        self.scan(resource, None).await?.ok_or_else(|| {
            anyhow::anyhow!(
                "application scan exceeds 1000 namespace objects; use a dedicated namespace"
            )
        })
    }
    /// One page of the events that name `object` by UID, and whether the
    /// object has more.
    async fn object_events(&self, object: &Value) -> Result<(Vec<Value>, bool)> {
        let id = uid(object)?;
        ensure!(
            id.len() <= 64 && id.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-'),
            "unexpected Kubernetes UID"
        );
        let path = format!("api/v1/namespaces/{}/events", self.config.namespace);
        let query = [
            ("limit", SCAN_PAGE.to_string()),
            ("fieldSelector", format!("involvedObject.uid={id}")),
        ];
        let (_, body) = self.get(&path, &query, MAX_LIST_BODY, false).await?;
        let value: Value = serde_json::from_str(&body)?;
        let page = value["items"]
            .as_array()
            .ok_or_else(|| anyhow::anyhow!("invalid Kubernetes list"))?;
        ensure!(page.len() <= SCAN_PAGE, "Kubernetes ignored page limit");
        let more = value["metadata"]["continue"]
            .as_str()
            .is_some_and(|c| !c.is_empty());
        Ok((page.clone(), more))
    }
    /// Events for the approved objects. A quiet namespace is read whole. A
    /// busy one, where an incident fills it with events, is asked for each
    /// approved object's events by UID instead. Either way the caller keeps
    /// only events that reference an approved object exactly.
    async fn events(&self, objects: &[Value]) -> Result<(Vec<Value>, bool)> {
        if let Some(all) = self.scan("events", None).await? {
            return Ok((all, false));
        }
        ensure!(
            objects.len() <= EVENT_OBJECTS,
            "too many application objects to read events in a busy namespace; use a dedicated namespace"
        );
        let (mut events, mut truncated) = (Vec::new(), false);
        // A few at a time: one by one, a slow API would outlast the call.
        for batch in objects.chunks(EVENT_REQUESTS) {
            let answers =
                futures_util::future::join_all(batch.iter().map(|o| self.object_events(o))).await;
            for answer in answers {
                let (page, more) = answer?;
                truncated |= more;
                events.extend(page.into_iter().map(|mut v| {
                    v["kind"] = json!("Event");
                    v
                }));
            }
        }
        Ok((events, truncated))
    }
    async fn application_objects(&self) -> Result<Vec<Value>> {
        let root = self.application_root().await?;
        let roots = vec![root];
        let replicas: Vec<_> = self
            .objects("replicasets")
            .await?
            .into_iter()
            .filter(|v| owned_by(v, "Deployment", &roots))
            .collect();
        let pods: Vec<_> = self
            .objects("pods")
            .await?
            .into_iter()
            .filter(|v| owned_by(v, "ReplicaSet", &replicas))
            .collect();
        let objects: Vec<_> = roots.into_iter().chain(replicas).chain(pods).collect();
        for value in &objects {
            uid(value)?;
        }
        Ok(objects)
    }
    pub(super) async fn invoke_application(&self, tool: &str, args: &Value) -> Result<Value> {
        // Application lists are complete (bounded); guest cursors cannot widen scope.
        ensure!(
            args.get("continue").is_none(),
            "application lists do not accept cursors"
        );
        let kind = match tool {
            "k8s_list" | "k8s_get" => match args["resource"].as_str() {
                Some("deployments") => "Deployment",
                Some("replicasets") => "ReplicaSet",
                Some("pods") => "Pod",
                _ => bail!("application scope supports deployments, replicasets and pods only"),
            },
            "k8s_pod_logs" => "Pod",
            "k8s_events" => "Event",
            _ => bail!("tool outside application scope"),
        };
        let objects = self.application_objects().await?;
        let result = if tool == "k8s_pod_logs" || tool == "k8s_get" {
            let field = if tool == "k8s_get" { "name" } else { "pod" };
            let requested = name(args[field].as_str().unwrap_or(""))?;
            let object = objects
                .iter()
                .find(|v| v["kind"] == kind && v["metadata"]["name"] == requested)
                .ok_or_else(|| {
                    anyhow::anyhow!("resource outside approved application or unavailable")
                })?;
            if tool == "k8s_get" {
                summary(object)
            } else {
                let mut query = vec![
                    (
                        "tailLines",
                        number(args, "tail_lines", 200, 1000)?.to_string(),
                    ),
                    (
                        "sinceSeconds",
                        number(args, "since_seconds", 3600, 86400)?.to_string(),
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
                let path = format!(
                    "api/v1/namespaces/{}/pods/{requested}/log",
                    self.config.namespace
                );
                let (_, logs) = self.get(&path, &query, MAX_LOG, false).await?;
                // The log subresource has no UID precondition. Suppress output if
                // replacement/reparenting occurred across the read.
                let after = self.object("pods", requested).await?;
                ensure!(
                    uid(&after)? == uid(object)?
                        && after["metadata"]["ownerReferences"]
                            == object["metadata"]["ownerReferences"],
                    "pod changed during log read; output withheld"
                );
                json!({"namespace":self.config.namespace,"pod":requested,"logs":logs,"bounded":true,"max_bytes":MAX_LOG})
            }
        } else {
            let mut truncated = false;
            let selected = if tool == "k8s_events" {
                let (events, cut) = self.events(&objects).await?;
                truncated = cut;
                events
                    .into_iter()
                    .filter(|e| {
                        let r = &e["involvedObject"];
                        r["namespace"] == self.config.namespace
                            && objects.iter().any(|v| {
                                r["uid"]
                                    .as_str()
                                    .is_some_and(|id| Some(id) == v["metadata"]["uid"].as_str())
                                    && r["kind"] == v["kind"]
                                    && r["name"] == v["metadata"]["name"]
                            })
                    })
                    .collect::<Vec<_>>()
            } else {
                objects.into_iter().filter(|v| v["kind"] == kind).collect()
            };
            let mut items: Vec<Value> = selected.iter().map(summary).collect();
            if tool == "k8s_events" {
                // Newest first, then as many as one reply has room for.
                // Compare parsed RFC 3339 timestamps so mixed second- and
                // microsecond-precision events sort chronologically.
                items.sort_by(|a, b| {
                    let ta = a["event"]["lastTimestamp"].as_str();
                    let tb = b["event"]["lastTimestamp"].as_str();
                    let pa = ta.and_then(parse_rfc3339_sort_key);
                    let pb = tb.and_then(parse_rfc3339_sort_key);
                    pb.cmp(&pa).then_with(|| tb.cmp(&ta))
                });
                let mut used = 0;
                let fits = items
                    .iter()
                    .take_while(|item| {
                        used += item.to_string().len() + 1;
                        used <= EVENT_BYTES
                    })
                    .count();
                truncated |= fits < items.len();
                items.truncate(fits);
            }
            let mut result = json!({"namespace":self.config.namespace,"deployment":self.config.deployment,"items":items,"next_page":null});
            if truncated {
                // Said, never silent: an object had more events than one
                // page, or the events together more than one reply holds.
                result["events_truncated"] = json!(true);
            }
            result
        };
        self.application_root().await?;
        Ok(result)
    }
}
