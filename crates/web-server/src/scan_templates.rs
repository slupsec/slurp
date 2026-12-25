//! The tester's own scan templates: Nuclei-format YAML files in `~/.slurp/scan-templates/`.
//!
//! They stay plain files named after the template id, so they can be copied to and from a Nuclei
//! template folder. Files dropped into the folder by hand show up as well.
use crate::nuclei::{self, Options, Outcome, Parsed, Target};
use axum::{
    extract::{Extension, Path, State},
    http::StatusCode,
    Json,
};
use proxy_core::{Intercept, TrafficStorage};
use serde_json::{json, Value};
use std::{
    collections::{BTreeSet, HashMap},
    path::PathBuf,
    sync::atomic::{AtomicBool, Ordering},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

type Failure = (StatusCode, Json<Value>);
const MAX_TEMPLATES: usize = 2000;
const MAX_EVIDENCE: usize = 8_000_000;

fn fail(status: StatusCode, message: impl Into<String>) -> Failure {
    (status, Json(json!({ "error": message.into() })))
}
fn bad(message: impl Into<String>) -> Failure {
    fail(StatusCode::BAD_REQUEST, message)
}
fn invalid((message, line): (String, Option<usize>)) -> Failure {
    (StatusCode::BAD_REQUEST, Json(json!({ "error": message, "line": line })))
}

#[derive(Clone)]
pub struct TemplateStore {
    dir: Option<PathBuf>,
    lock: Arc<tokio::sync::Mutex<()>>,
}
impl TemplateStore {
    pub fn load_default() -> Self {
        let home = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" });
        Self {
            dir: home.map(|h| PathBuf::from(h).join(".slurp").join("scan-templates")),
            lock: Arc::default(),
        }
    }
    pub fn at(dir: PathBuf) -> Self {
        Self {
            dir: Some(dir),
            lock: Arc::default(),
        }
    }
    fn dir(&self) -> Result<&PathBuf, Failure> {
        self.dir
            .as_ref()
            .ok_or_else(|| fail(StatusCode::SERVICE_UNAVAILABLE, "No home directory to keep templates in"))
    }
    /// File stem and path of every template, by name.
    fn files(&self) -> Vec<(String, PathBuf)> {
        let entries = self.dir().ok().and_then(|d| std::fs::read_dir(d).ok()).into_iter().flatten().flatten();
        let mut files: Vec<(String, PathBuf)> = entries
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x == "yaml" || x == "yml") && p.is_file())
            .filter_map(|p| Some((p.file_stem()?.to_str().filter(|n| nuclei::valid_id(n))?.to_string(), p)))
            .collect();
        files.sort_by_key(|(name, _)| name.to_lowercase());
        files.truncate(MAX_TEMPLATES);
        files
    }
    fn find(&self, name: &str) -> Option<PathBuf> {
        self.files().into_iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, p)| p)
    }
    fn read(&self, name: &str) -> Result<String, Failure> {
        let path = self.find(name).ok_or_else(|| fail(StatusCode::NOT_FOUND, "Template not found"))?;
        read_file(&path)
    }
    fn state(&self) -> Value {
        let bytes = self.dir().ok().and_then(|d| std::fs::read(d.join("state.json")).ok()).unwrap_or_default();
        serde_json::from_slice(&bytes).ok().filter(Value::is_object).unwrap_or_else(|| json!({}))
    }
    fn disabled(&self) -> BTreeSet<String> {
        self.state()["disabled"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_str().map(str::to_lowercase))
            .collect()
    }
    /// Whether the automatic audit runs the enabled templates; on until switched off.
    pub(crate) fn automatic(&self) -> bool {
        self.state()["automatic"] != false
    }
    pub(crate) async fn set_automatic(&self, on: bool) -> Result<(), Failure> {
        let _guard = self.lock.lock().await;
        let mut state = self.state();
        state["automatic"] = json!(on);
        self.write("state.json", state.to_string().as_bytes())
    }
    /// Enabled templates that can run, with a digest of their YAML.
    pub(crate) fn runnable(&self) -> Vec<(String, Parsed)> {
        let disabled = self.disabled();
        self.files()
            .into_iter()
            .filter(|(name, _)| !disabled.contains(&name.to_lowercase()))
            .filter_map(|(_, path)| {
                let yaml = read_file(&path).ok()?;
                let parsed = nuclei::parse(&yaml).ok().filter(|p| p.problems.is_empty())?;
                let digest = ring::digest::digest(&ring::digest::SHA256, yaml.as_bytes());
                Some((digest.as_ref().iter().take(16).map(|b| format!("{b:02x}")).collect(), parsed))
            })
            .collect()
    }
    fn write(&self, file: &str, bytes: &[u8]) -> Result<(), Failure> {
        let dir = self.dir()?;
        let run = || -> anyhow::Result<()> {
            proxy_core::private_files::directory(dir)?;
            let temporary = dir.join(format!("{file}.tmp"));
            let _ = std::fs::remove_file(&temporary);
            proxy_core::private_files::create(&temporary, bytes)?;
            std::fs::rename(&temporary, dir.join(file))?;
            Ok(())
        };
        run().map_err(|error| {
            tracing::error!("cannot save scan template: {error:#}");
            fail(StatusCode::INTERNAL_SERVER_ERROR, "Could not save the template")
        })
    }
    fn set_enabled(&self, name: &str, enabled: bool) -> Result<(), Failure> {
        let mut disabled = self.disabled();
        let changed = if enabled {
            disabled.remove(&name.to_lowercase())
        } else {
            disabled.insert(name.to_lowercase())
        };
        if changed {
            let mut state = self.state();
            state["disabled"] = json!(disabled);
            self.write("state.json", state.to_string().as_bytes())?;
        }
        Ok(())
    }
}
fn read_file(path: &std::path::Path) -> Result<String, Failure> {
    if std::fs::metadata(path).is_ok_and(|m| m.len() > nuclei::MAX_YAML as u64) {
        return Err(bad("This file is larger than 512 KB"));
    }
    std::fs::read_to_string(path).map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "This file cannot be read as text"))
}

fn describe(parsed: &Parsed) -> Value {
    let mut out = parsed.info.clone();
    out["id"] = json!(parsed.id);
    out["requests"] = json!(parsed.requests);
    out["problems"] = json!(parsed.problems);
    out["warnings"] = json!(parsed.warnings);
    out["oast"] = json!(parsed.template.oast);
    out["runnable"] = json!(parsed.problems.is_empty());
    out
}
fn summary(name: &str, yaml: Result<String, Failure>, enabled: bool) -> Value {
    let mut out = match yaml
        .map_err(|(_, e)| e.0["error"].as_str().unwrap_or("").to_string())
        .and_then(|y| nuclei::parse(&y).map_err(|e| e.0))
    {
        Ok(parsed) => describe(&parsed),
        Err(error) => json!({"id": name, "name": name, "severity": "unknown", "description": "", "authors": [], "tags": [], "references": [],
            "cwe": "", "cve": "", "cvss": "", "requests": 0, "problems": [error], "warnings": [], "oast": false, "runnable": false}),
    };
    out["file"] = json!(name);
    out["enabled"] = json!(enabled);
    out
}

/// `GET /api/scan-templates`
pub async fn list(Extension(store): Extension<TemplateStore>, Extension(oast): Extension<crate::oast::Collector>) -> Result<Json<Value>, Failure> {
    let disabled = store.disabled();
    let templates: Vec<Value> = store
        .files()
        .into_iter()
        .map(|(name, path)| summary(&name, read_file(&path), !disabled.contains(&name.to_lowercase())))
        .collect();
    Ok(Json(
        json!({ "directory": store.dir()?.display().to_string(), "oast": oast.available(), "templates": templates }),
    ))
}
/// `GET /api/scan-templates/:name`
pub async fn get(Extension(store): Extension<TemplateStore>, Path(name): Path<String>) -> Result<Json<Value>, Failure> {
    let yaml = store.read(&name)?;
    let mut out = summary(&name, Ok(yaml.clone()), !store.disabled().contains(&name.to_lowercase()));
    out["yaml"] = json!(yaml);
    Ok(Json(out))
}
fn yaml_of(body: &Value) -> Result<&str, Failure> {
    body["yaml"].as_str().filter(|s| !s.trim().is_empty()).ok_or_else(|| bad("yaml is required"))
}
/// `POST /api/scan-templates/validate`
pub async fn validate(Json(body): Json<Value>) -> Result<Json<Value>, Failure> {
    Ok(Json(describe(&nuclei::parse(yaml_of(&body)?).map_err(invalid)?)))
}
/// `POST /api/scan-templates` — add a template; `overwrite` replaces one with the same id.
pub async fn create(Extension(store): Extension<TemplateStore>, Json(body): Json<Value>) -> Result<Json<Value>, Failure> {
    let yaml = yaml_of(&body)?;
    let parsed = nuclei::parse(yaml).map_err(invalid)?;
    let _guard = store.lock.lock().await;
    let existing = store.find(&parsed.id);
    if existing.is_some() && body["overwrite"] != true {
        return Err(fail(StatusCode::CONFLICT, format!("A template with id {} already exists", parsed.id)));
    }
    if existing.is_none() && store.files().len() >= MAX_TEMPLATES {
        return Err(bad(format!("At most {MAX_TEMPLATES} templates")));
    }
    save(&store, &parsed.id, yaml, existing)
}
fn save(store: &TemplateStore, id: &str, yaml: &str, old: Option<PathBuf>) -> Result<Json<Value>, Failure> {
    let file = format!("{id}.yaml");
    store.write(&file, yaml.as_bytes())?;
    // The id or extension changed: the old file goes. Compared without case for macOS and Windows.
    if let Some(old) = old.filter(|p| !p.file_name().is_some_and(|n| n.eq_ignore_ascii_case(&file))) {
        let _ = std::fs::remove_file(old);
    }
    Ok(Json(summary(id, Ok(yaml.into()), !store.disabled().contains(&id.to_lowercase()))))
}
/// `PUT /api/scan-templates/:name` — change the YAML and/or `enabled`.
pub async fn update(Extension(store): Extension<TemplateStore>, Path(name): Path<String>, Json(body): Json<Value>) -> Result<Json<Value>, Failure> {
    let _guard = store.lock.lock().await;
    let old = store.find(&name).ok_or_else(|| fail(StatusCode::NOT_FOUND, "Template not found"))?;
    let mut current = name.clone();
    let was_enabled = !store.disabled().contains(&name.to_lowercase());
    if body.get("yaml").is_some() {
        let yaml = yaml_of(&body)?;
        let parsed = nuclei::parse(yaml).map_err(invalid)?;
        if !parsed.id.eq_ignore_ascii_case(&name) && store.find(&parsed.id).is_some() {
            return Err(fail(StatusCode::CONFLICT, format!("A template with id {} already exists", parsed.id)));
        }
        let _ = save(&store, &parsed.id, yaml, Some(old))?;
        current = parsed.id;
    }
    let enabled = body["enabled"].as_bool().unwrap_or(was_enabled);
    if !current.eq_ignore_ascii_case(&name) {
        store.set_enabled(&name, true)?;
    }
    store.set_enabled(&current, enabled)?;
    Ok(Json(summary(&current, store.read(&current), enabled)))
}
/// `DELETE /api/scan-templates/:name`
pub async fn delete(Extension(store): Extension<TemplateStore>, Path(name): Path<String>) -> Result<Json<Value>, Failure> {
    let _guard = store.lock.lock().await;
    let path = store.find(&name).ok_or_else(|| fail(StatusCode::NOT_FOUND, "Template not found"))?;
    std::fs::remove_file(path).map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "Could not delete the template"))?;
    store.set_enabled(&name, true)?;
    Ok(Json(json!({ "ok": true })))
}

fn target_url(raw: &Value, intercept: &Intercept) -> Result<reqwest::Url, Failure> {
    let text = raw
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 2000)
        .ok_or_else(|| bad("url is required"))?;
    let mut url = reqwest::Url::parse(text).map_err(|_| bad("url must be an http:// or https:// address"))?;
    crate::http_target::validate(&url).map_err(bad)?;
    if !intercept.scope().matches(url.host_str().unwrap_or("")) {
        return Err(bad("This host is outside the Target Scope. Add it in Scope & Filters first"));
    }
    url.set_query(None);
    url.set_fragment(None);
    Ok(url)
}
pub(crate) fn header_list(raw: &Value) -> Vec<(String, String)> {
    // Request-specific headers of a captured request do not belong on a template's own request.
    const SKIP: &[&str] = &[
        "host",
        "content-length",
        "content-type",
        "transfer-encoding",
        "connection",
        "accept-encoding",
        "if-none-match",
        "if-modified-since",
        "range",
        "origin",
        "referer",
    ];
    raw.as_object()
        .into_iter()
        .flatten()
        .filter(|(k, _)| !SKIP.contains(&k.to_ascii_lowercase().as_str()))
        .filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_string())))
        .take(100)
        .collect()
}
fn outcome_json(parsed: &Parsed, outcome: &Outcome) -> Value {
    json!({"id": parsed.id, "name": parsed.info["name"], "severity": parsed.info["severity"], "matched": outcome.matched, "sent": outcome.sent,
        "notes": outcome.notes, "exchanges": outcome.exchanges, "finding": outcome.matched.then(|| finding(parsed, outcome))})
}
/// The parts of a finding that come from the template; the caller adds ids and evidence links.
fn finding(parsed: &Parsed, outcome: &Outcome) -> Value {
    let info = &parsed.info;
    let text = |key: &str| info[key].as_str().unwrap_or("");
    let severity = match text("severity") {
        "unknown" => "info",
        other => other,
    };
    let mut excerpts: Vec<String> = outcome.reasons.iter().map(|r| format!("Matched: {r}")).collect();
    excerpts.extend(outcome.extracted.iter().map(|e| format!("Extracted: {e}")));
    excerpts.truncate(20);
    let mut summary = format!("Template {} matched {} {}.", parsed.id, outcome.method, outcome.url.chars().take(1500).collect::<String>());
    for part in [text("description"), text("impact")].iter().filter(|p| !p.is_empty()) {
        summary.push_str("\n\n");
        summary.push_str(part);
    }
    json!({
        "title": format!("[Nuclei] {}", text("name")), "severity": severity, "confidence": "medium", "status": "needs_review", "summary": summary, "excerpts": excerpts,
        "remediation": if text("remediation").is_empty() { "Review the matched evidence and the template's references, then update or reconfigure the affected component." } else { text("remediation") },
        "verification": {"method": "Nuclei template matchers", "outcome": "inconclusive", "reason": "A template match is a detection. Confirm the impact by hand before reporting it."},
        "template": {"id": parsed.id, "cwe": info["cwe"], "cve": info["cve"], "cvss": info["cvss"], "references": info["references"]}
    })
}

/// `POST /api/scan-templates/execute` — run one template (`name` or `yaml`) now and return its evidence.
/// Used by the Scan page, whose engine keeps the evidence.
pub async fn execute(
    Extension(store): Extension<TemplateStore>,
    Extension(intercept): Extension<Arc<Intercept>>,
    Extension(oast): Extension<crate::oast::Collector>,
    Json(body): Json<Value>,
) -> Result<Json<Value>, Failure> {
    let url = target_url(&body["url"], &intercept)?;
    let yaml = match body["name"].as_str() {
        Some(name) => store.read(name)?,
        None => yaml_of(&body)?.to_string(),
    };
    let parsed = nuclei::parse(&yaml).map_err(invalid)?;
    if !parsed.problems.is_empty() {
        return Err(bad(format!("{} cannot run: {}", parsed.id, parsed.problems.join("; "))));
    }
    let options = Options {
        timeout: Duration::from_millis(body["timeoutMs"].as_u64().unwrap_or(10_000).clamp(1000, 30_000)),
        delay: Duration::from_millis(body["delayMs"].as_u64().unwrap_or(100).min(60_000)),
        max_requests: body["maxRequests"].as_u64().unwrap_or(100).clamp(1, 500) as usize,
        deadline: Instant::now() + Duration::from_secs(120),
        cancelled: Arc::default(),
    };
    let target = Target {
        url,
        headers: header_list(&body["headers"]),
    };
    let outcome = nuclei::run(&parsed.id, &parsed.template, &target, &options, Some(&oast)).await;
    Ok(Json(outcome_json(&parsed, &outcome)))
}

struct Job {
    info: Value,
    cancelled: Arc<AtomicBool>,
}
/// One template run per workspace at a time.
#[derive(Clone, Default)]
pub struct TemplateJobs(Arc<Mutex<HashMap<String, Job>>>);
impl TemplateJobs {
    fn info(&self, workspace: &str) -> Value {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(workspace)
            .map(|j| j.info.clone())
            .unwrap_or(Value::Null)
    }
    fn set(&self, workspace: &str, patch: Value) {
        if let Some(job) = self.0.lock().unwrap_or_else(|e| e.into_inner()).get_mut(workspace) {
            for (key, value) in patch.as_object().into_iter().flatten() {
                job.info[key] = value.clone();
            }
        }
    }
}

/// Literal headers and cookies of an auth profile that apply to the target.
fn profile_headers(storage: &TrafficStorage, workspace: &str, wanted: &str, url: &reqwest::Url) -> Result<(String, Vec<(String, String)>), Failure> {
    let (_, raw) = storage.get_auth_profiles(workspace).map_err(|e| bad(e.to_string()))?;
    let document: Value = serde_json::from_str(&raw).unwrap_or(Value::Null);
    let profile = document["profiles"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|p| p["id"] == wanted || p["name"].as_str().is_some_and(|n| n.eq_ignore_ascii_case(wanted)))
        .ok_or_else(|| bad("Auth profile not found"))?;
    let name = profile["name"].as_str().unwrap_or(wanted).to_string();
    let origins: Vec<&str> = profile["origins"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
    if !origins.is_empty() && !origins.contains(&url.origin().ascii_serialization().as_str()) {
        return Err(bad(format!("Profile {name} is not allowed for this origin")));
    }
    let variables = &profile["variables"];
    let fill = |text: &str| {
        let mut out = text.to_string();
        for (key, value) in variables.as_object().into_iter().flatten() {
            if let Some(value) = value.as_str().or(value["value"].as_str()) {
                out = out.replace(&format!("{{{{{key}}}}}"), value);
            }
        }
        out
    };
    let mut headers: Vec<(String, String)> = header_list(&profile["headers"]).into_iter().map(|(k, v)| (k, fill(&v))).collect();
    let host = url.host_str().unwrap_or("").to_ascii_lowercase();
    let cookies: Vec<String> = profile["cookies"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|c| {
            let domain = c["domain"].as_str().unwrap_or("").trim_start_matches('.').to_ascii_lowercase();
            domain.is_empty() || domain == host || (c["hostOnly"] != true && host.ends_with(&format!(".{domain}")))
        })
        .filter(|c| c["secure"] != true || url.scheme() == "https")
        .filter_map(|c| Some(format!("{}={}", c["name"].as_str()?, c["value"].as_str()?)))
        .collect();
    if !cookies.is_empty() {
        headers.retain(|(k, _)| !k.eq_ignore_ascii_case("cookie"));
        headers.push(("Cookie".into(), cookies.join("; ")));
    }
    if let Some((header, _)) = headers.iter().find(|(_, v)| v.contains("{{")) {
        return Err(bad(format!("Profile {name} has an unresolved variable in {header}")));
    }
    Ok((name, headers))
}

/// `GET /api/workspaces/:id/scan-templates/run`
pub async fn job(Extension(jobs): Extension<TemplateJobs>, Path(workspace): Path<String>) -> Json<Value> {
    Json(jobs.info(&workspace))
}
/// `DELETE /api/workspaces/:id/scan-templates/run` — stop; what was found so far is still saved.
pub async fn stop(Extension(jobs): Extension<TemplateJobs>, Path(workspace): Path<String>) -> Json<Value> {
    if let Some(job) = jobs.0.lock().unwrap_or_else(|e| e.into_inner()).get(&workspace) {
        job.cancelled.store(true, Ordering::Relaxed);
    }
    Json(jobs.info(&workspace))
}
/// `POST /api/workspaces/:id/scan-templates/run` `{url, templates?, profile?, rate?}` — run templates against a
/// target in the background and save the result as a scan run.
pub async fn start(
    State(storage): State<Arc<TrafficStorage>>,
    Extension(store): Extension<TemplateStore>,
    Extension(jobs): Extension<TemplateJobs>,
    Extension(intercept): Extension<Arc<Intercept>>,
    Extension(oast): Extension<crate::oast::Collector>,
    Path(workspace): Path<String>,
    Json(body): Json<Value>,
) -> Result<Json<Value>, Failure> {
    let url = target_url(&body["url"], &intercept)?;
    storage.list_scan_runs(&workspace, 0).map_err(|e| bad(e.to_string()))?;
    if workspace != proxy_core::storage::TEMP_WORKSPACE_ID {
        storage.get_auth_profiles(&workspace).map_err(|e| fail(StatusCode::NOT_FOUND, e.to_string()))?;
    }
    let (profile, headers) = match body["profile"].as_str().map(str::trim).filter(|p| !p.is_empty()) {
        Some(wanted) => profile_headers(&storage, &workspace, wanted, &url).map(|(n, h)| (Some(n), h))?,
        None => (None, Vec::new()),
    };
    let mut templates = Vec::new();
    match body["templates"].as_array().filter(|a| !a.is_empty()) {
        Some(names) => {
            for name in names.iter().filter_map(Value::as_str) {
                let parsed = nuclei::parse(&store.read(name).map_err(|_| fail(StatusCode::NOT_FOUND, format!("Template {name} not found")))?).map_err(invalid)?;
                if !parsed.problems.is_empty() {
                    return Err(bad(format!("{} cannot run: {}", parsed.id, parsed.problems.join("; "))));
                }
                templates.push(parsed);
            }
        }
        None => {
            templates.extend(store.runnable().into_iter().map(|(_, parsed)| parsed));
        }
    }
    if templates.is_empty() {
        return Err(bad("No enabled template can run"));
    }
    if templates.len() > 1000 {
        return Err(bad("Run at most 1000 templates at once"));
    }
    let rate = body["rate"].as_u64().unwrap_or(10).clamp(1, 50);
    let started = chrono::Utc::now();
    let run_id = format!("templates-{}", uuid::Uuid::new_v4());
    let cancelled: Arc<AtomicBool> = Arc::default();
    let info = json!({"status": "running", "runId": run_id, "url": url.as_str(), "total": templates.len(), "done": 0, "sent": 0, "matched": 0,
        "current": templates[0].id, "profile": profile, "startedAt": started.to_rfc3339(), "results": [], "message": ""});
    {
        let mut running = jobs.0.lock().unwrap_or_else(|e| e.into_inner());
        if running.get(&workspace).is_some_and(|j| j.info["status"] == "running") {
            return Err(fail(StatusCode::CONFLICT, "Templates are already running in this workspace"));
        }
        running.insert(
            workspace.clone(),
            Job {
                info: info.clone(),
                cancelled: cancelled.clone(),
            },
        );
    }
    let work = Work {
        workspace,
        run_id,
        url,
        headers,
        profile,
        templates,
        rate,
        started,
        cancelled,
    };
    let (background, owner) = (jobs.clone(), work.workspace.clone());
    tokio::spawn(async move {
        let result = tokio::spawn(work.run(storage, jobs, oast)).await;
        let error = match result {
            Ok(Ok(())) => return,
            Ok(Err(error)) => error,
            Err(_) => "The run ended unexpectedly".into(),
        };
        background.set(&owner, json!({"status": "failed", "message": error, "current": null}));
    });
    Ok(Json(info))
}

struct Work {
    workspace: String,
    run_id: String,
    url: reqwest::Url,
    headers: Vec<(String, String)>,
    profile: Option<String>,
    templates: Vec<Parsed>,
    rate: u64,
    started: chrono::DateTime<chrono::Utc>,
    cancelled: Arc<AtomicBool>,
}
/// What running a list of templates against one target produced.
#[derive(Default)]
pub(crate) struct Batch {
    pub(crate) evidence: Vec<Value>,
    pub(crate) findings: Vec<Value>,
    pub(crate) checks: Vec<Value>,
    pub(crate) results: Vec<Value>,
    pub(crate) sent: usize,
    pub(crate) bytes: usize,
    /// Why the run ended early; empty when every template ran.
    pub(crate) stopped: &'static str,
}
impl Batch {
    /// The saved scan run, ready for `validate_run`.
    pub(crate) fn run(&self, id: &str, origin: &str, url: &reqwest::Url, rate: u64, started: chrono::DateTime<chrono::Utc>, total: usize) -> Value {
        let message = if self.stopped.is_empty() {
            format!("{} of {} templates matched", self.findings.len(), self.results.len())
        } else {
            format!("{}; {} of {total} templates ran", self.stopped, self.results.len())
        };
        json!({
            "version": 1, "id": id, "origin": origin, "startedAt": started.to_rfc3339(), "finishedAt": chrono::Utc::now().to_rfc3339(),
            "status": if self.stopped.is_empty() { "completed" } else { "stopped" }, "message": message,
            "plan": {"request": {"method": "GET", "url": url.as_str(), "headers": {}, "body": ""}, "mode": "active", "checks": ["nuclei-template"], "parameters": [], "allowSending": true,
                "baselineSamples": 1, "rate": rate, "delay": 0, "diffOptions": {}},
            "sent": self.sent, "bytes": self.bytes, "baselineStable": null, "baselineIds": [], "evidence": self.evidence, "findings": self.findings, "checks": self.checks
        })
    }
}
/// Run templates one after another. `progress` gets the number finished and the template about to run.
pub(crate) async fn run_batch(
    templates: &[Parsed],
    target: &Target,
    rate: u64,
    cancelled: &Arc<AtomicBool>,
    oast: &crate::oast::Collector,
    mut progress: impl FnMut(usize, Option<&str>, &Batch),
) -> Batch {
    let mut batch = Batch::default();
    let delay = Duration::from_millis(1000 / rate);
    let limit = Instant::now() + Duration::from_secs(3600);
    for (index, parsed) in templates.iter().enumerate() {
        if cancelled.load(Ordering::Relaxed) {
            break;
        } else if Instant::now() >= limit {
            batch.stopped = "One hour limit reached";
        } else if batch.bytes > MAX_EVIDENCE || batch.findings.len() >= 500 {
            batch.stopped = "Evidence limit reached";
        }
        if !batch.stopped.is_empty() {
            break;
        }
        progress(index, Some(&parsed.id), &batch);
        let options = Options {
            timeout: Duration::from_secs(10),
            delay,
            max_requests: 100,
            deadline: Instant::now() + Duration::from_secs(120),
            cancelled: cancelled.clone(),
        };
        let outcome = nuclei::run(&parsed.id, &parsed.template, target, &options, Some(oast)).await;
        batch.sent += outcome.sent;
        let mut ids = Vec::new();
        if outcome.matched {
            let mut item = finding(parsed, &outcome);
            let mut links = Vec::new();
            for exchange in &outcome.exchanges {
                let mut exchange = exchange.clone();
                let id = uuid::Uuid::new_v4().to_string();
                exchange["id"] = json!(id);
                batch.bytes += exchange.to_string().len();
                batch.evidence.push(exchange);
                links.push(id);
            }
            let id = uuid::Uuid::new_v4().to_string();
            item["id"] = json!(id);
            item["checkId"] = json!("nuclei-template");
            item["endpoint"] = json!(outcome.url);
            item["method"] = json!(outcome.method);
            item["evidenceIds"] = json!(links);
            item["fingerprint"] = json!(json!(["nuclei-template", target.url.origin().ascii_serialization(), parsed.id]).to_string());
            batch.findings.push(item);
            ids.push(id);
        }
        let notes = if outcome.notes.is_empty() {
            String::new()
        } else {
            format!(" — {}", outcome.notes.join("; "))
        };
        let state = if outcome.matched {
            "findings"
        } else if outcome.notes.is_empty() {
            "passed"
        } else {
            "inconclusive"
        };
        let message = format!("{}: {} ({} requests){notes}", parsed.id, if outcome.matched { "matched" } else { "no match" }, outcome.sent);
        batch
            .checks
            .push(json!({"checkId": "nuclei-template", "status": state, "message": message, "findingIds": ids}));
        batch.results.push(json!({"id": parsed.id, "name": parsed.info["name"], "severity": parsed.info["severity"], "matched": outcome.matched, "sent": outcome.sent, "notes": outcome.notes, "findingId": ids.first()}));
        progress(index + 1, None, &batch);
        tokio::time::sleep(delay).await;
    }
    if cancelled.load(Ordering::Relaxed) {
        batch.stopped = "Stopped by the user";
    }
    batch
}

impl Work {
    async fn run(self, storage: Arc<TrafficStorage>, jobs: TemplateJobs, oast: crate::oast::Collector) -> Result<(), String> {
        let target = Target {
            url: self.url.clone(),
            headers: self.headers.clone(),
        };
        let batch = run_batch(&self.templates, &target, self.rate, &self.cancelled, &oast, |done, current, batch| {
            jobs.set(
                &self.workspace,
                match current {
                    Some(id) => json!({"done": done, "current": id}),
                    None => json!({"done": done, "sent": batch.sent, "matched": batch.findings.len(), "results": batch.results}),
                },
            )
        })
        .await;
        let mut run = batch.run(&self.run_id, "templates", &self.url, self.rate, self.started, self.templates.len());
        if let Some(name) = &self.profile {
            run["profileName"] = json!(name);
        }
        crate::scan::validate_run(&self.run_id, &run).map_err(|(_, e)| format!("Could not save the run: {}", e.0["error"].as_str().unwrap_or("invalid")))?;
        storage
            .put_scan_run(&self.workspace, &self.run_id, &run)
            .map_err(|e| format!("Could not save the run: {e}"))?;
        jobs.set(&self.workspace, json!({"status": run["status"], "message": run["message"], "current": null}));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn yaml(id: &str) -> String {
        format!(
            "id: {id}\ninfo: {{name: Test, author: me, severity: low}}\nhttp:\n  - method: GET\n    path: ['{{{{BaseURL}}}}/x']\n    matchers: [{{type: status, status: [200]}}]\n"
        )
    }
    #[tokio::test]
    async fn stores_templates_as_files_named_after_the_id() {
        let dir = tempfile::tempdir().unwrap();
        let store = TemplateStore::at(dir.path().join("t"));
        let ext = || Extension(store.clone());
        let _ = create(ext(), Json(json!({"yaml": yaml("one")}))).await.unwrap();
        assert_eq!(create(ext(), Json(json!({"yaml": yaml("ONE")}))).await.unwrap_err().0, StatusCode::CONFLICT);
        let _ = create(ext(), Json(json!({"yaml": yaml("one"), "overwrite": true}))).await.unwrap();
        let _ = update(ext(), Path("one".into()), Json(json!({"enabled": false}))).await.unwrap();
        // Renaming keeps the switch and leaves one file.
        let renamed = update(ext(), Path("one".into()), Json(json!({"yaml": yaml("two")}))).await.unwrap().0;
        assert_eq!((renamed["id"].as_str(), renamed["enabled"].as_bool()), (Some("two"), Some(false)));
        assert!(!dir.path().join("t/one.yaml").exists());
        assert_eq!(std::fs::read_to_string(dir.path().join("t/two.yaml")).unwrap(), yaml("two"));
        // A file dropped in by hand is listed, even when it is broken.
        std::fs::write(dir.path().join("t/broken.yml"), "id: [").unwrap();
        let found = get(ext(), Path("broken".into())).await.unwrap().0;
        assert_eq!(found["runnable"], false);
        let _ = update(ext(), Path("broken".into()), Json(json!({"yaml": yaml("broken")}))).await.unwrap();
        assert!(!dir.path().join("t/broken.yml").exists() && dir.path().join("t/broken.yaml").exists());
        for name in ["../two", "/etc/passwd", "state"] {
            assert_eq!(get(ext(), Path(name.into())).await.unwrap_err().0, StatusCode::NOT_FOUND);
        }
        // The automatic switch and the disabled list share a file without losing each other.
        assert!(store.automatic());
        store.set_automatic(false).await.unwrap();
        assert!(store.disabled().contains("two"));
        assert_eq!(store.runnable().iter().map(|(_, p)| p.id.as_str()).collect::<Vec<_>>(), ["broken"]);
        let _ = delete(ext(), Path("two".into())).await.unwrap();
        assert!(!store.automatic());
        assert_eq!(store.files().len(), 1);
        assert!(store.disabled().is_empty());
    }
}
