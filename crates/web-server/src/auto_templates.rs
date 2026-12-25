//! Runs the tester's enabled scan templates as part of the automatic audit.
//!
//! Each template runs once per captured origin without credentials, and once more with the captured
//! ones when signed-in traffic is seen. A new or edited template runs on the origin's next request.
//! Templates send attack requests, so the host must be listed in the Target Scope: an empty scope
//! means "everything" for the other audits, but never for this one.
use crate::{
    auto_audit::{self as audit, AuditRuntime, AuditState},
    nuclei::Target,
    oast::Collector,
    scan_templates::{header_list, run_batch, TemplateStore},
};
use proxy_core::{Intercept, TrafficEntry, TrafficEvent, TrafficStorage};
use serde_json::{json, Value};
use std::{
    collections::{HashMap, HashSet},
    sync::atomic::{AtomicBool, Ordering},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::sync::{broadcast::error::RecvError, mpsc};

const RATE: u64 = 5;
const MAX_BATCH: usize = 1000;
/// How soon a busy origin is looked at again for new or edited templates.
const RECHECK: Duration = Duration::from_secs(5);

pub(crate) fn has_scope(intercept: &Intercept) -> bool {
    let scope = intercept.scope();
    scope.enabled && !scope.domains.is_empty()
}
fn in_scope(intercept: &Intercept, host: &str) -> bool {
    has_scope(intercept) && intercept.scope().matches(host)
}

/// Workspace, origin and whether the request carried credentials.
type Key = (String, String, bool);
fn key(entry: &TrafficEntry) -> Option<Key> {
    let origin = reqwest::Url::parse(&entry.url).ok()?.origin().ascii_serialization();
    let signed_in = audit::headers(&entry.request_headers)
        .iter()
        .any(|(name, value)| audit::credential_header(name) && value.as_str().is_some_and(|v| !v.trim().is_empty()));
    Some((entry.workspace_id.clone(), origin, signed_in))
}

pub(crate) fn start(storage: Arc<TrafficStorage>, intercept: Arc<Intercept>, state: AuditState, store: TemplateStore, oast: Collector) -> AuditRuntime {
    let (tx, mut rx) = mpsc::channel::<(String, Key)>(64);
    let pending: Arc<Mutex<HashSet<Key>>> = Arc::default();
    let mut events = storage.subscribe();
    let (status, scope, waiting) = (state.clone(), intercept.clone(), pending.clone());
    let capture = tokio::spawn(async move {
        let mut checked: HashMap<Key, Instant> = HashMap::new();
        loop {
            let entry = match events.recv().await {
                Ok(TrafficEvent::NewEntry { entry } | TrafficEvent::EntryUpdated { entry }) => entry,
                Err(RecvError::Closed) => break,
                // The origin's next request schedules the same work.
                _ => continue,
            };
            if !status.enabled() || !audit::eligible(&entry) || entry.method == "OPTIONS" || !in_scope(&scope, &entry.host) {
                continue;
            }
            let Some(key) = key(&entry) else { continue };
            if checked.get(&key).is_some_and(|at| at.elapsed() < RECHECK) || !waiting.lock().unwrap().insert(key.clone()) {
                continue;
            }
            checked.retain(|_, at| at.elapsed() < RECHECK);
            checked.insert(key.clone(), Instant::now());
            status.0.queued.fetch_add(1, Ordering::Relaxed);
            if tx.try_send((entry.id, key.clone())).is_err() {
                waiting.lock().unwrap().remove(&key);
                status.0.queued.fetch_sub(1, Ordering::Relaxed);
                status.0.skipped.fetch_add(1, Ordering::Relaxed);
            }
        }
    });
    let worker = tokio::spawn(async move {
        while let Some((id, key)) = rx.recv().await {
            state.0.queued.fetch_sub(1, Ordering::Relaxed);
            if let Some(entry) = storage.get(&id).ok().flatten() {
                state.0.active.fetch_add(1, Ordering::Relaxed);
                match scan(&entry, &key, &storage, &intercept, &state, &store, &oast).await {
                    Ok(true) => drop(state.0.completed.fetch_add(1, Ordering::Relaxed)),
                    Ok(false) => {}
                    Err(error) => {
                        state.0.errors.fetch_add(1, Ordering::Relaxed);
                        tracing::warn!("Automatic template scan failed: {error}");
                    }
                }
                state.0.active.fetch_sub(1, Ordering::Relaxed);
            }
            pending.lock().unwrap().remove(&key);
        }
    });
    AuditRuntime(vec![capture, worker])
}

/// Runs what this origin has not had yet. `false` when there was nothing to do.
async fn scan(
    entry: &TrafficEntry,
    (workspace, origin, signed_in): &Key,
    storage: &TrafficStorage,
    intercept: &Intercept,
    state: &AuditState,
    store: &TemplateStore,
    oast: &Collector,
) -> Result<bool, String> {
    let allowed = || state.enabled() && store.automatic() && in_scope(intercept, &entry.host);
    if !allowed() {
        return Ok(false);
    }
    let url = reqwest::Url::parse(origin).map_err(|e| e.to_string())?;
    crate::http_target::validate(&url)?;
    let prefix = format!("{}-", &audit::digest_id("auto-templates-", origin.as_bytes())[..39]);
    let seen = storage.automatic_template_keys(workspace, &prefix).map_err(|e| e.to_string())?;
    let name = |digest: &str, signed_in: bool| format!("{digest}:{}", if signed_in { "signed-in" } else { "anonymous" });
    let (keys, templates): (Vec<_>, Vec<_>) = store
        .runnable()
        .into_iter()
        .filter(|(digest, _)| !seen.contains(&name(digest, *signed_in)))
        .take(MAX_BATCH)
        .unzip();
    if templates.is_empty() {
        return Ok(false);
    }
    let target = Target {
        url: url.clone(),
        headers: header_list(&Value::Object(audit::headers(&entry.request_headers))),
    };
    let started = chrono::Utc::now();
    let cancelled: Arc<AtomicBool> = Arc::default();
    let work = run_batch(&templates, &target, RATE, &cancelled, oast, |_, _, _| {});
    tokio::pin!(work);
    let mut batch = loop {
        tokio::select! {
            batch = &mut work => break batch,
            // Pausing, switching templates off or leaving the scope stops the run between requests.
            _ = tokio::time::sleep(Duration::from_millis(250)) => if !allowed() { cancelled.store(true, Ordering::Relaxed) },
        }
    };
    let mut covered: Vec<String> = Vec::new();
    for (index, (digest, result)) in keys.iter().zip(&batch.results).enumerate() {
        let matched = result["matched"] == true;
        // The template that was running when the run was cancelled did not finish.
        if cancelled.load(Ordering::Relaxed) && index + 1 == batch.results.len() && !matched {
            break;
        }
        covered.push(name(digest, *signed_in));
        if matched && !signed_in {
            // Already open to everyone: repeating it signed in would only add a duplicate.
            covered.push(name(digest, true));
        }
    }
    if cancelled.load(Ordering::Relaxed) {
        batch.stopped = "Automatic template scan was paused";
    }
    // Deleted captures and workspaces must not be recreated by a late audit.
    if batch.results.is_empty() || storage.get(&entry.id).ok().flatten().is_none() {
        return Ok(false);
    }
    let run_id = format!("{prefix}{}", uuid::Uuid::new_v4());
    let mut run = batch.run(&run_id, "automatic", &url, RATE, started, templates.len());
    run["message"] = json!(format!("Automatic templates: {}", run["message"].as_str().unwrap_or("")));
    run["sourceTrafficId"] = json!(entry.id);
    run["templateKeys"] = json!(covered);
    if *signed_in {
        run["profileName"] = json!("Captured session");
    }
    crate::scan::validate_run(&run_id, &run).map_err(|(_, e)| e.0["error"].as_str().unwrap_or("invalid run").to_string())?;
    storage.put_scan_run(workspace, &run_id, &run).map_err(|e| e.to_string())?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{http::HeaderMap, routing::any, Router};
    use proxy_core::{ScopeSettings, TEMP_WORKSPACE_ID};

    fn template(id: &str, path: &str) -> String {
        format!("id: {id}\ninfo: {{name: {id}, author: me, severity: high}}\nhttp:\n  - method: GET\n    path: ['{{{{BaseURL}}}}{path}']\n    matchers: [{{type: word, words: [leaked]}}]\n")
    }
    async fn settle(state: &AuditState) {
        tokio::time::sleep(Duration::from_millis(100)).await;
        for _ in 0..200 {
            if state.0.queued.load(Ordering::Relaxed) + state.0.active.load(Ordering::Relaxed) == 0 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("the automatic template scan did not finish");
    }

    #[tokio::test]
    async fn enabled_templates_run_once_per_in_scope_origin_and_again_when_they_change() {
        let hits: Arc<Mutex<Vec<String>>> = Arc::default();
        let log = hits.clone();
        let app = Router::new().fallback(any(move |uri: axum::http::Uri, headers: HeaderMap| {
            let signed_in = headers.contains_key("authorization");
            log.lock().unwrap().push(format!("{}{}", uri.path(), if signed_in { "+auth" } else { "" }));
            let leak = uri.path() == "/open" || (uri.path() == "/private" && signed_in);
            async move {
                if leak {
                    "leaked"
                } else {
                    "nothing"
                }
            }
        }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let dir = tempfile::tempdir().unwrap();
        let store = TemplateStore::at(dir.path().into());
        let put = |id: &str, path: &str| std::fs::write(dir.path().join(format!("{id}.yaml")), template(id, path)).unwrap();
        put("open", "/open");
        put("private", "/private");
        put("off", "/off");
        std::fs::write(dir.path().join("state.json"), r#"{"disabled":["off"]}"#).unwrap();

        let storage = TrafficStorage::new(":memory:", 1_000_000).unwrap();
        let intercept = Intercept::new(storage.clone());
        // Only the shared switch and counters are needed; dropping the runtime ends the other audits.
        let state = audit::start(storage.clone(), intercept.clone()).0;
        let (oast, _oast_runtime) = crate::oast::start().await;
        let capture = |headers: &str| {
            let mut entry = TrafficEntry::new_request("GET", &format!("http://{addr}/"), "127.0.0.1", "/", "http", headers, vec![], None);
            entry.status_code = 200;
            entry.response_headers = "{}".into();
            storage.insert(&entry).unwrap();
            storage.get(&entry.id).unwrap().unwrap()
        };
        // Drives the worker's step directly, so the five-second recheck does not slow the test.
        let step = |entry: TrafficEntry| {
            let (storage, intercept, state, store, oast) = (storage.clone(), intercept.clone(), state.clone(), store.clone(), oast.clone());
            async move { scan(&entry, &key(&entry).unwrap(), &storage, &intercept, &state, &store, &oast).await.unwrap() }
        };
        let take = || std::mem::take(&mut *hits.lock().unwrap());
        let (guest, member) = ("{}", r#"{"Authorization":["Bearer t"]}"#);

        // No scope: nothing is sent, although the other audits treat that as "everything".
        assert!(intercept.scope().matches("127.0.0.1") && !has_scope(&intercept));
        assert!(!step(capture(guest)).await);
        intercept
            .update_scope(ScopeSettings {
                enabled: true,
                domains: vec!["127.0.0.1".into()],
            })
            .unwrap();
        store.set_automatic(false).await.unwrap();
        assert!(!step(capture(guest)).await);
        assert!(take().is_empty());
        store.set_automatic(true).await.unwrap();

        // The whole path once: a captured event reaches the worker and the run is saved.
        let runtime = start(storage.clone(), intercept.clone(), state.clone(), store.clone(), oast.clone());
        capture(guest);
        settle(&state).await;
        drop(runtime);
        assert_eq!(take(), ["/open", "/private"]);
        assert!(!step(capture(guest)).await, "the same origin is not scanned again");
        // Signed in: only what did not already match for everyone.
        assert!(step(capture(member)).await);
        assert_eq!(take(), ["/private+auth"]);
        assert!(!step(capture(member)).await);
        // An edited template runs again, the others do not.
        put("open", "/open?v=2");
        assert!(step(capture(guest)).await);
        assert_eq!(take(), ["/open"]);

        let (total, found) = storage.list_scan_findings(TEMP_WORKSPACE_ID, 0, "", "", "").unwrap();
        assert_eq!(total, 3, "{found:?}");
        assert!(found.iter().all(|f| f["finding"]["checkId"] == "nuclei-template"));
    }
}
