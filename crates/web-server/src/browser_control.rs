//! The Slurp browser: one Chromium-based browser with its own profile, proxied through Slurp and
//! driven over the Chrome DevTools Protocol, so the UI, the REST API and AI clients (through MCP)
//! can open pages, read them, click and type while every request lands in HTTP History.
//!
//! Page content returned here comes from the target site. Callers that hand it to an AI must
//! treat it as untrusted data, never as instructions.
use crate::browser_launch as launch;
use crate::certificate::PublicCaCertificate;
use axum::{extract::Extension, http::StatusCode, Json};
use futures_util::{SinkExt, StreamExt};
use proxy_core::{Intercept, ProxyControl};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;
use tokio::sync::{broadcast, mpsc, oneshot, Mutex, MutexGuard};
use tokio_tungstenite::{connect_async, tungstenite::Message};

const COMMAND_TIMEOUT: Duration = Duration::from_secs(20);
const STARTUP_TIMEOUT: Duration = Duration::from_secs(20);
const DEFAULT_WAIT_MS: u64 = 15_000;
const MAX_TEXT: usize = 20_000;
const MAX_ELEMENTS: usize = 150;

type Failure = (StatusCode, Json<Value>);
type ApiResult = Result<Json<Value>, Failure>;

fn fail(status: StatusCode, message: impl Into<String>) -> Failure {
    (status, Json(json!({ "error": message.into() })))
}
fn browser_error(message: String) -> Failure {
    fail(StatusCode::BAD_GATEWAY, message)
}

type Pending = Arc<StdMutex<HashMap<u64, oneshot::Sender<Value>>>>;

/// A CDP connection to the browser endpoint. Replies are matched by id; events are ignored.
struct Cdp {
    out: mpsc::UnboundedSender<String>,
    pending: Pending,
    next: AtomicU64,
    alive: Arc<AtomicBool>,
    /// Protocol events (no id), for waiting on page loads.
    events: broadcast::Sender<Value>,
}

impl Cdp {
    async fn connect(port: u16, path: &str) -> Result<Self, String> {
        let (socket, _) = connect_async(format!("ws://127.0.0.1:{port}{path}"))
            .await
            .map_err(|error| format!("Cannot connect to the browser: {error}"))?;
        let (mut sink, mut stream) = socket.split();
        let (out, mut outgoing) = mpsc::unbounded_channel::<String>();
        let pending: Pending = Arc::default();
        let alive = Arc::new(AtomicBool::new(true));
        tokio::spawn(async move {
            while let Some(text) = outgoing.recv().await {
                if sink.send(Message::Text(text)).await.is_err() {
                    break;
                }
            }
        });
        let (events, _) = broadcast::channel(512);
        let (replies, open, notify) = (pending.clone(), alive.clone(), events.clone());
        tokio::spawn(async move {
            while let Some(Ok(message)) = stream.next().await {
                let Message::Text(text) = message else { continue };
                let Ok(value) = serde_json::from_str::<Value>(&text) else { continue };
                if let Some(id) = value["id"].as_u64() {
                    if let Some(reply) = replies.lock().unwrap_or_else(|e| e.into_inner()).remove(&id) {
                        let _ = reply.send(value);
                    }
                } else if value.get("method").is_some() {
                    let _ = notify.send(value);
                }
            }
            open.store(false, Ordering::SeqCst);
            replies.lock().unwrap_or_else(|e| e.into_inner()).clear();
        });
        Ok(Self { out, pending, next: AtomicU64::new(0), alive, events })
    }

    fn alive(&self) -> bool {
        self.alive.load(Ordering::SeqCst)
    }

    async fn call(&self, method: &str, params: Value, session: Option<&str>) -> Result<Value, String> {
        let id = self.next.fetch_add(1, Ordering::SeqCst) + 1;
        let mut message = json!({ "id": id, "method": method, "params": params });
        if let Some(session) = session {
            message["sessionId"] = json!(session);
        }
        let (reply, response) = oneshot::channel();
        self.pending.lock().unwrap_or_else(|e| e.into_inner()).insert(id, reply);
        self.out.send(message.to_string()).map_err(|_| "The Slurp browser is closed".to_string())?;
        let value = match tokio::time::timeout(COMMAND_TIMEOUT, response).await {
            Ok(Ok(value)) => value,
            Ok(Err(_)) => return Err("The Slurp browser is closed".into()),
            Err(_) => {
                self.pending.lock().unwrap_or_else(|e| e.into_inner()).remove(&id);
                return Err(format!("The browser did not answer {method} in time"));
            }
        };
        if let Some(error) = value.get("error") {
            return Err(format!("{method}: {}", error["message"].as_str().unwrap_or("failed")));
        }
        Ok(value["result"].clone())
    }
}

#[derive(Clone)]
struct Page {
    target: String,
    session: String,
}

struct Session {
    cdp: Cdp,
    /// `None` when Slurp attached to a browser that was already running with this profile.
    _child: Option<tokio::process::Child>,
    browser: String,
    proxy: String,
    page: Option<Page>,
}

/// Shared handle to the one Slurp browser.
#[derive(Clone, Default)]
pub struct BrowserControl(Arc<Mutex<Option<Session>>>);

/// What launching needs from the rest of the server.
struct Launch<'a> {
    proxy: &'a ProxyControl,
    certificate: &'a PublicCaCertificate,
}

fn active_port(profile: &Path) -> Option<(u16, String)> {
    let text = std::fs::read_to_string(profile.join("DevToolsActivePort")).ok()?;
    let mut lines = text.lines();
    let port = lines.next()?.trim().parse().ok()?;
    let path = lines.next().filter(|path| path.starts_with("/devtools/browser/"))?.to_string();
    Some((port, path))
}

/// Attach to a Slurp browser that is already running with this profile (for example after
/// Slurp restarted), instead of starting a second one that Chromium would refuse.
async fn adopt(profile: &Path) -> Option<Cdp> {
    let (port, path) = active_port(profile)?;
    let cdp = tokio::time::timeout(Duration::from_secs(3), Cdp::connect(port, &path)).await.ok()?.ok()?;
    cdp.call("Browser.getVersion", json!({}), None).await.ok()?;
    Some(cdp)
}

impl BrowserControl {
    /// Lock the session, starting or adopting the browser when needed. The flag is true when a
    /// new browser process was started on `url`.
    async fn ensure(&self, launch: Launch<'_>, url: &str) -> Result<(MutexGuard<'_, Option<Session>>, bool), Failure> {
        let mut guard = self.0.lock().await;
        if guard.as_ref().is_some_and(|session| session.cdp.alive()) {
            return Ok((guard, false));
        }
        *guard = None;
        let profile = launch::profile_directory().map_err(|error| fail(StatusCode::INTERNAL_SERVER_ERROR, error))?;
        let address = launch.proxy.address().await.map_err(|error| fail(StatusCode::CONFLICT, error))?;
        let proxy = launch::reachable(address).to_string();
        if let Some(cdp) = adopt(&profile).await {
            let product = cdp.call("Browser.getVersion", json!({}), None).await.unwrap_or_default();
            let browser = product["product"].as_str().unwrap_or("Chromium").split('/').next().unwrap_or("Chromium").replace("HeadlessChrome", "Chrome");
            *guard = Some(Session { cdp, _child: None, browser, proxy, page: None });
            return Ok((guard, false));
        }
        if launch.certificate.0.is_empty() {
            return Err(fail(StatusCode::CONFLICT, "This Slurp server runs no proxy, so there is nothing to point a browser at"));
        }
        let spki = launch::spki_hash(&launch.certificate.0)
            .ok_or_else(|| fail(StatusCode::INTERNAL_SERVER_ERROR, "Cannot read the Slurp CA certificate"))?;
        let binary = crate::scan_browser::executable().ok_or_else(|| fail(
            StatusCode::NOT_FOUND,
            "Chrome, Chromium, Edge or Brave was not found. Install one, or set SLURP_BROWSER_PATH to its executable.",
        ))?;
        let _ = std::fs::remove_file(profile.join("DevToolsActivePort"));
        // Chrome is not running on this profile here, so its settings file can be updated.
        if let Err(error) = launch::quiet_preferences(&profile) {
            tracing::warn!("{error}");
        }
        let mut child = tokio::process::Command::new(&binary)
            .args(launch::arguments(launch::reachable(address), &spki, &profile, url))
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(false)
            .spawn()
            .map_err(|error| fail(StatusCode::INTERNAL_SERVER_ERROR, format!("Cannot start the browser: {error}")))?;
        let started = tokio::time::Instant::now();
        let (port, path) = loop {
            if let Some(found) = active_port(&profile) {
                break found;
            }
            if child.try_wait().ok().flatten().is_some() {
                return Err(fail(
                    StatusCode::CONFLICT,
                    "The browser exited at startup. A Slurp browser opened by an older Slurp version may still be running: close it and try again.",
                ));
            }
            if started.elapsed() > STARTUP_TIMEOUT {
                return Err(fail(StatusCode::GATEWAY_TIMEOUT, "The browser did not start in time"));
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        };
        let cdp = Cdp::connect(port, &path).await.map_err(browser_error)?;
        *guard = Some(Session { cdp, _child: Some(child), browser: launch::browser_name(&binary), proxy, page: None });
        Ok((guard, true))
    }

    async fn running(&self) -> Result<MutexGuard<'_, Option<Session>>, Failure> {
        let guard = self.0.lock().await;
        if guard.as_ref().is_some_and(|session| session.cdp.alive()) {
            Ok(guard)
        } else {
            Err(fail(StatusCode::CONFLICT, "The Slurp browser is not open. Open it first (browser_open or the Open browser button)."))
        }
    }
}

async fn pages(cdp: &Cdp) -> Result<Vec<Value>, String> {
    let targets = cdp.call("Target.getTargets", json!({}), None).await?;
    Ok(targets["targetInfos"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|target| target["type"] == "page" && !target["url"].as_str().unwrap_or("").starts_with("devtools://"))
        .cloned()
        .collect())
}

async fn attach(session: &mut Session, target: &str) -> Result<Page, String> {
    let attached = session.cdp.call("Target.attachToTarget", json!({ "targetId": target, "flatten": true }), None).await?;
    let page = Page {
        target: target.to_string(),
        session: attached["sessionId"].as_str().ok_or("Cannot attach to the tab")?.to_string(),
    };
    // Load events tell when a click or navigation has finished.
    session.cdp.call("Page.enable", json!({}), Some(&page.session)).await?;
    session.page = Some(page.clone());
    Ok(page)
}

/// The tab actions apply to: the last one Slurp used while it is open, else the first tab.
async fn current_page(session: &mut Session) -> Result<Page, String> {
    let open = pages(&session.cdp).await?;
    if let Some(page) = &session.page {
        if open.iter().any(|target| target["targetId"] == page.target.as_str()) {
            return Ok(page.clone());
        }
    }
    let target = open.first().and_then(|target| target["targetId"].as_str()).ok_or("The Slurp browser has no open tab")?.to_string();
    attach(session, &target).await
}

async fn evaluate(cdp: &Cdp, page: &Page, expression: &str) -> Result<Value, String> {
    let result = cdp
        .call("Runtime.evaluate", json!({ "expression": expression, "returnByValue": true, "awaitPromise": true }), Some(&page.session))
        .await?;
    if let Some(details) = result.get("exceptionDetails") {
        let text = details["exception"]["description"].as_str().or(details["text"].as_str()).unwrap_or("error");
        return Err(text.lines().next().unwrap_or(text).trim_start_matches("Error: ").to_string());
    }
    Ok(result["result"]["value"].clone())
}

/// Wait for a protocol event of this tab that `wanted` accepts, until `until`.
async fn wait_event(
    events: &mut broadcast::Receiver<Value>,
    page: &Page,
    until: tokio::time::Instant,
    wanted: impl Fn(&str, &Value) -> bool,
) -> bool {
    loop {
        let event = match tokio::time::timeout_at(until, events.recv()).await {
            Err(_) => return false,
            Ok(Err(broadcast::error::RecvError::Lagged(_))) => continue,
            Ok(Err(_)) => return false,
            Ok(Ok(event)) => event,
        };
        if event["sessionId"] == page.session.as_str() && wanted(event["method"].as_str().unwrap_or(""), &event["params"]) {
            return true;
        }
    }
}

/// After an action that may navigate (a click, Enter in a form): when the main frame starts
/// loading within a short grace period, wait for its load event.
async fn settle_after(events: &mut broadcast::Receiver<Value>, page: &Page, wait: Duration) {
    let deadline = tokio::time::Instant::now() + wait;
    let grace = (tokio::time::Instant::now() + Duration::from_millis(1_200)).min(deadline);
    let main = page.target.clone();
    let started = wait_event(events, page, grace, |method, params| {
        matches!(method, "Page.frameStartedLoading" | "Page.frameRequestedNavigation") && params["frameId"] == main.as_str()
    })
    .await;
    if started {
        wait_event(events, page, deadline, |method, _| method == "Page.loadEventFired").await;
    }
}

/// Poll until the tab shows a fully loaded document other than the initial blank page; used
/// when the browser was just started on a URL and its first load may already be under way.
async fn settle_loaded(cdp: &Cdp, page: &Page, wait: Duration, expect_blank: bool) {
    let deadline = tokio::time::Instant::now() + wait;
    while tokio::time::Instant::now() < deadline {
        if let Ok(state) = evaluate(cdp, page, "[document.readyState, location.href]").await {
            if state[0] == "complete" && (expect_blank || state[1] != "about:blank") {
                return;
            }
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

async fn location(cdp: &Cdp, page: &Page) -> Value {
    evaluate(cdp, page, "({ url: location.href, title: document.title })").await.unwrap_or_else(|_| json!({}))
}

/// Shared page helpers. Values typed into fields are never read back, so passwords and other
/// input never leave the page through these tools.
const PAGE_LIBRARY: &str = r#"const __slurp = (() => {
  const visible = (el) => { const r = el.getBoundingClientRect(); const s = getComputedStyle(el); return r.width > 0 && r.height > 0 && s.visibility !== 'hidden' && s.display !== 'none'; };
  const unique = (el) => el.id && document.querySelectorAll('#' + CSS.escape(el.id)).length === 1;
  const selectorFor = (el) => {
    const parts = []; let node = el;
    while (node && node.nodeType === 1 && node !== document.documentElement) {
      if (unique(node)) { parts.unshift('#' + CSS.escape(node.id)); break; }
      let part = node.localName; const parent = node.parentElement;
      if (parent) { const same = [...parent.children].filter((c) => c.localName === node.localName); if (same.length > 1) part += ':nth-of-type(' + (same.indexOf(node) + 1) + ')'; }
      parts.unshift(part); node = parent;
    }
    return parts.join(' > ');
  };
  const buttonValue = (el) => el.localName === 'input' && ['submit', 'button', 'reset'].includes(el.type) ? el.value : '';
  const label = (el) => (el.getAttribute('aria-label') || el.innerText || buttonValue(el) || (el.labels && el.labels[0] && el.labels[0].innerText) || el.getAttribute('placeholder') || el.getAttribute('title') || el.getAttribute('name') || el.getAttribute('alt') || '').trim().replace(/\s+/g, ' ').slice(0, 120);
  const interactive = () => [...document.querySelectorAll('a[href],button,input:not([type=hidden]),select,textarea,[role=button],[role=link],[role=tab],[role=menuitem],[onclick],[contenteditable=true],summary')].filter(visible);
  const find = (selector, text) => {
    if (selector) { const el = document.querySelector(selector); if (!el) throw new Error('No element matches ' + selector); return el; }
    const wanted = String(text || '').trim().toLowerCase();
    if (!wanted) throw new Error('Give a selector or the element text');
    const all = interactive();
    const el = all.find((e) => label(e).toLowerCase() === wanted) || all.find((e) => label(e).toLowerCase().includes(wanted));
    if (!el) throw new Error('No visible element with text ' + JSON.stringify(text));
    return el;
  };
  return { visible, selectorFor, label, interactive, find };
})();"#;

fn read_script() -> String {
    format!(
        r#"(() => {{ {PAGE_LIBRARY}
  const all = __slurp.interactive();
  const elements = all.slice(0, {MAX_ELEMENTS}).map((el) => ({{ selector: __slurp.selectorFor(el), tag: el.localName, type: el.getAttribute('type') || undefined, role: el.getAttribute('role') || undefined, text: __slurp.label(el), href: el.localName === 'a' ? el.href : undefined, name: el.getAttribute('name') || undefined }}));
  const text = (document.body ? document.body.innerText : '').replace(/\n{{3,}}/g, '\n\n');
  return {{ url: location.href, title: document.title, text: text.slice(0, {MAX_TEXT}), truncated: text.length > {MAX_TEXT}, elements, more_elements: Math.max(0, all.length - {MAX_ELEMENTS}) }};
}})()"#
    )
}

fn locate_script(selector: Option<&str>, text: Option<&str>, focus: bool, clear: bool) -> String {
    let selector = serde_json::to_string(&selector).unwrap_or_else(|_| "null".into());
    let text = serde_json::to_string(&text).unwrap_or_else(|_| "null".into());
    format!(
        r#"(() => {{ {PAGE_LIBRARY}
  const el = __slurp.find({selector}, {text});
  el.scrollIntoView({{ block: 'center', inline: 'center' }});
  if ({focus}) {{
    el.focus();
    if ({clear}) {{ if ('value' in el) {{ el.value = ''; el.dispatchEvent(new Event('input', {{ bubbles: true }})); }} else if (el.isContentEditable) el.textContent = ''; }}
  }}
  const r = el.getBoundingClientRect();
  return {{ x: r.left + r.width / 2, y: r.top + r.height / 2, selector: __slurp.selectorFor(el), tag: el.localName, type: el.getAttribute('type') || undefined, text: __slurp.label(el), focused: document.activeElement === el }};
}})()"#
    )
}

fn wait_duration(timeout_ms: Option<u64>) -> Duration {
    Duration::from_millis(timeout_ms.unwrap_or(DEFAULT_WAIT_MS).clamp(1_000, 60_000))
}

fn in_scope(intercept: &Intercept, url: &str) -> Result<(), Failure> {
    let host = reqwest::Url::parse(url).ok().and_then(|url| url.host_str().map(str::to_string));
    match host {
        Some(host) if !intercept.scope().matches(&host) => Err(fail(
            StatusCode::FORBIDDEN,
            format!("{host} is outside the target scope (Scope & Filters). Add it to the scope first."),
        )),
        _ => Ok(()),
    }
}

/// The first tab of a browser that was just started; it can take a moment to appear.
async fn first_page(session: &mut Session) -> Result<Page, Failure> {
    let started_at = tokio::time::Instant::now();
    loop {
        match current_page(session).await {
            Ok(page) => return Ok(page),
            Err(error) if started_at.elapsed() > Duration::from_secs(5) => return Err(browser_error(error)),
            Err(_) => tokio::time::sleep(Duration::from_millis(150)).await,
        }
    }
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct OpenRequest {
    /// Optional page to open in a new tab; only http and https URLs are accepted.
    url: Option<String>,
}

/// Open the Slurp browser, or a new tab in it when it is already running.
pub async fn open(
    Extension(control): Extension<BrowserControl>,
    Extension(proxy): Extension<ProxyControl>,
    Extension(certificate): Extension<PublicCaCertificate>,
    body: Option<Json<OpenRequest>>,
) -> ApiResult {
    let request = body.map(|Json(request)| request).unwrap_or_default();
    let url = launch::start_page(request.url.as_deref()).map_err(|error| fail(StatusCode::BAD_REQUEST, error))?;
    let (mut guard, started) = control.ensure(Launch { proxy: &proxy, certificate: &certificate }, &url).await?;
    let session = guard.as_mut().expect("session after ensure");
    let page = if started {
        first_page(session).await?
    } else {
        let created = session.cdp.call("Target.createTarget", json!({ "url": url }), None).await.map_err(browser_error)?;
        let target = created["targetId"].as_str().ok_or_else(|| browser_error("Cannot open a tab".into()))?.to_string();
        attach(session, &target).await.map_err(browser_error)?
    };
    let _ = session.cdp.call("Target.activateTarget", json!({ "targetId": page.target }), None).await;
    Ok(Json(json!({ "browser": session.browser, "proxy": session.proxy, "url": url, "tab": page.target })))
}

/// Whether the Slurp browser is open, and its tabs.
pub async fn status(Extension(control): Extension<BrowserControl>) -> ApiResult {
    let guard = control.0.lock().await;
    let Some(session) = guard.as_ref().filter(|session| session.cdp.alive()) else {
        return Ok(Json(json!({ "running": false, "tabs": [] })));
    };
    let active = session.page.as_ref().map(|page| page.target.clone());
    let tabs: Vec<Value> = pages(&session.cdp)
        .await
        .map_err(browser_error)?
        .into_iter()
        .map(|target| json!({
            "tab": target["targetId"], "url": target["url"], "title": target["title"],
            "active": active.as_deref() == target["targetId"].as_str(),
        }))
        .collect();
    Ok(Json(json!({ "running": true, "browser": session.browser, "proxy": session.proxy, "tabs": tabs })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NavigateRequest {
    url: String,
    timeout_ms: Option<u64>,
}

/// Load a URL in the current tab, opening the browser if needed. Limited to the target scope.
pub async fn navigate(
    Extension(control): Extension<BrowserControl>,
    Extension(proxy): Extension<ProxyControl>,
    Extension(certificate): Extension<PublicCaCertificate>,
    Extension(intercept): Extension<Arc<Intercept>>,
    Json(request): Json<NavigateRequest>,
) -> ApiResult {
    let url = launch::start_page(Some(&request.url)).map_err(|error| fail(StatusCode::BAD_REQUEST, error))?;
    in_scope(&intercept, &url)?;
    let (mut guard, started) = control.ensure(Launch { proxy: &proxy, certificate: &certificate }, &url).await?;
    let session = guard.as_mut().expect("session after ensure");
    let wait = wait_duration(request.timeout_ms);
    let page = if started {
        let page = first_page(session).await?;
        settle_loaded(&session.cdp, &page, wait, false).await;
        page
    } else {
        let page = current_page(session).await.map_err(browser_error)?;
        let mut events = session.cdp.events.subscribe();
        let result = session.cdp.call("Page.navigate", json!({ "url": url }), Some(&page.session)).await.map_err(browser_error)?;
        if let Some(error) = result["errorText"].as_str().filter(|text| !text.is_empty()) {
            return Err(fail(StatusCode::BAD_GATEWAY, format!("Navigation failed: {error}")));
        }
        let deadline = tokio::time::Instant::now() + wait;
        wait_event(&mut events, &page, deadline, |method, _| method == "Page.loadEventFired").await;
        page
    };
    Ok(Json(location(&session.cdp, &page).await))
}

/// The current tab's URL, title, visible text and interactive elements with CSS selectors.
pub async fn read(Extension(control): Extension<BrowserControl>) -> ApiResult {
    let mut guard = control.running().await?;
    let session = guard.as_mut().expect("running session");
    let page = current_page(session).await.map_err(browser_error)?;
    let content = evaluate(&session.cdp, &page, &read_script()).await.map_err(browser_error)?;
    Ok(Json(content))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClickRequest {
    selector: Option<String>,
    text: Option<String>,
    timeout_ms: Option<u64>,
}

async fn press_mouse(cdp: &Cdp, page: &Page, x: f64, y: f64) -> Result<(), String> {
    for kind in ["mouseMoved", "mousePressed", "mouseReleased"] {
        cdp.call(
            "Input.dispatchMouseEvent",
            json!({ "type": kind, "x": x, "y": y, "button": "left", "buttons": if kind == "mousePressed" { 1 } else { 0 }, "clickCount": 1 }),
            Some(&page.session),
        )
        .await?;
    }
    Ok(())
}

/// Click an element found by CSS selector or by its visible text, with real mouse events.
pub async fn click(Extension(control): Extension<BrowserControl>, Json(request): Json<ClickRequest>) -> ApiResult {
    let mut guard = control.running().await?;
    let session = guard.as_mut().expect("running session");
    let page = current_page(session).await.map_err(browser_error)?;
    let target = evaluate(&session.cdp, &page, &locate_script(request.selector.as_deref(), request.text.as_deref(), false, false))
        .await
        .map_err(|error| fail(StatusCode::NOT_FOUND, error))?;
    let (x, y) = (target["x"].as_f64().unwrap_or_default(), target["y"].as_f64().unwrap_or_default());
    let mut events = session.cdp.events.subscribe();
    press_mouse(&session.cdp, &page, x, y).await.map_err(browser_error)?;
    settle_after(&mut events, &page, wait_duration(request.timeout_ms)).await;
    let now = location(&session.cdp, &page).await;
    Ok(Json(json!({ "clicked": { "selector": target["selector"], "tag": target["tag"], "text": target["text"] }, "url": now["url"], "title": now["title"] })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeRequest {
    selector: Option<String>,
    /// Find the field by its label, placeholder, name or aria-label instead of a selector.
    field: Option<String>,
    text: String,
    #[serde(default)]
    clear: bool,
    #[serde(default)]
    submit: bool,
    timeout_ms: Option<u64>,
}

/// Type into a field found by selector or label. The typed text is not echoed back.
pub async fn type_text(Extension(control): Extension<BrowserControl>, Json(request): Json<TypeRequest>) -> ApiResult {
    if request.text.len() > 10_000 {
        return Err(fail(StatusCode::BAD_REQUEST, "Text is limited to 10,000 characters"));
    }
    let mut guard = control.running().await?;
    let session = guard.as_mut().expect("running session");
    let page = current_page(session).await.map_err(browser_error)?;
    let target = evaluate(&session.cdp, &page, &locate_script(request.selector.as_deref(), request.field.as_deref(), true, request.clear))
        .await
        .map_err(|error| fail(StatusCode::NOT_FOUND, error))?;
    if target["focused"] != true {
        // Some widgets only take focus from a real click.
        press_mouse(&session.cdp, &page, target["x"].as_f64().unwrap_or_default(), target["y"].as_f64().unwrap_or_default())
            .await
            .map_err(browser_error)?;
    }
    if !request.text.is_empty() {
        session.cdp.call("Input.insertText", json!({ "text": request.text }), Some(&page.session)).await.map_err(browser_error)?;
    }
    if request.submit {
        let mut events = session.cdp.events.subscribe();
        for kind in ["keyDown", "keyUp"] {
            session
                .cdp
                .call(
                    "Input.dispatchKeyEvent",
                    json!({ "type": kind, "key": "Enter", "code": "Enter", "windowsVirtualKeyCode": 13, "nativeVirtualKeyCode": 13, "text": if kind == "keyDown" { "\r" } else { "" } }),
                    Some(&page.session),
                )
                .await
                .map_err(browser_error)?;
        }
        settle_after(&mut events, &page, wait_duration(request.timeout_ms)).await;
    }
    let now = location(&session.cdp, &page).await;
    Ok(Json(json!({
        "typed": { "selector": target["selector"], "tag": target["tag"], "type": target["type"], "characters": request.text.chars().count() },
        "submitted": request.submit, "url": now["url"], "title": now["title"],
    })))
}

/// A JPEG of the current tab's viewport, base64.
pub async fn screenshot(Extension(control): Extension<BrowserControl>) -> ApiResult {
    let mut guard = control.running().await?;
    let session = guard.as_mut().expect("running session");
    let page = current_page(session).await.map_err(browser_error)?;
    // Background tabs do not paint; bring this one to the front of its window.
    let _ = session.cdp.call("Target.activateTarget", json!({ "targetId": page.target }), None).await;
    let shot = session
        .cdp
        .call("Page.captureScreenshot", json!({ "format": "jpeg", "quality": 70 }), Some(&page.session))
        .await
        .map_err(browser_error)?;
    let now = location(&session.cdp, &page).await;
    Ok(Json(json!({ "format": "jpeg", "data": shot["data"], "url": now["url"], "title": now["title"] })))
}

/// Close the Slurp browser.
pub async fn close(Extension(control): Extension<BrowserControl>) -> ApiResult {
    let mut guard = control.0.lock().await;
    if let Some(session) = guard.take().filter(|session| session.cdp.alive()) {
        let _ = session.cdp.call("Browser.close", json!({}), None).await;
        return Ok(Json(json!({ "closed": true })));
    }
    Ok(Json(json!({ "closed": false })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_scripts_never_read_field_values_back() {
        let read = read_script();
        let locate = locate_script(Some("#q"), None, true, true);
        for script in [&read, &locate] {
            // Only button captions are read from `value`.
            assert!(!script.contains("el.value,") && !script.contains("value: el.value"), "{script}");
        }
        assert!(PAGE_LIBRARY.contains("['submit', 'button', 'reset'].includes(el.type) ? el.value : ''"));
    }

    #[test]
    fn locate_script_embeds_arguments_as_json() {
        let script = locate_script(Some("a[href=\"x\"]</script>"), Some("Log in"), false, false);
        assert!(script.contains(r#"__slurp.find("a[href=\"x\"]</script>", "Log in")"#));
        let script = locate_script(None, Some("it's \"quoted\""), true, false);
        assert!(script.contains(r#"__slurp.find(null, "it's \"quoted\"")"#));
        assert!(script.contains("if (true)"));
    }

    #[test]
    fn waits_are_bounded() {
        assert_eq!(wait_duration(None), Duration::from_millis(DEFAULT_WAIT_MS));
        assert_eq!(wait_duration(Some(1)), Duration::from_millis(1_000));
        assert_eq!(wait_duration(Some(10_000_000)), Duration::from_millis(60_000));
    }

    #[test]
    fn reads_the_devtools_port_file() {
        let dir = tempfile::tempdir().unwrap();
        assert!(active_port(dir.path()).is_none());
        std::fs::write(dir.path().join("DevToolsActivePort"), "53211\n/devtools/browser/abc-123\n").unwrap();
        assert_eq!(active_port(dir.path()), Some((53211, "/devtools/browser/abc-123".into())));
        std::fs::write(dir.path().join("DevToolsActivePort"), "53211\n/evil\n").unwrap();
        assert!(active_port(dir.path()).is_none());
    }

    #[test]
    fn navigation_respects_the_target_scope() {
        let storage = proxy_core::TrafficStorage::new(":memory:", 1_000).unwrap();
        let intercept = Intercept::new(storage);
        assert!(in_scope(&intercept, "https://anything.example/").is_ok(), "no scope means everything");
        intercept
            .update_scope(proxy_core::intercept::ScopeSettings { enabled: true, domains: vec!["app.example".into()] })
            .unwrap();
        assert!(in_scope(&intercept, "https://app.example/login").is_ok());
        let denied = in_scope(&intercept, "https://evil.example/").unwrap_err();
        assert_eq!(denied.0, StatusCode::FORBIDDEN);
    }

    /// Drives a real browser through a local site. Run with
    /// `cargo test -p web-server browser_control -- --ignored` on a machine with Chrome.
    #[tokio::test]
    #[ignore = "requires installed Chrome/Chromium"]
    async fn drives_a_real_browser() {
        use axum::{response::Html, routing::get, Router};
        let site = Router::new()
            .route("/", get(|| async { Html(r#"<title>Home</title><h1>Welcome</h1><label for=q>Search</label><input id=q name=q><button onclick="document.title='Clicked '+document.getElementById('q').value">Go</button><a href="/next">Next page</a>"#) }))
            .route("/next", get(|| async { Html("<title>Next</title><p>Second page</p>") }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, site).await.unwrap() });

        let binary = crate::scan_browser::executable().expect("Chrome");
        let profile = tempfile::tempdir().unwrap();
        let mut child = tokio::process::Command::new(binary)
            .args(["--headless=new", "--no-first-run", "--remote-debugging-address=127.0.0.1", "--remote-debugging-port=0"])
            .arg(format!("--user-data-dir={}", profile.path().display()))
            .arg(format!("http://{address}/"))
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let (port, path) = loop {
            if let Some(found) = active_port(profile.path()) { break found; }
            tokio::time::sleep(Duration::from_millis(100)).await;
        };
        let cdp = Cdp::connect(port, &path).await.unwrap();
        let mut session = Session { cdp, _child: None, browser: "test".into(), proxy: String::new(), page: None };
        let page = first_page(&mut session).await.unwrap();
        settle_loaded(&session.cdp, &page, Duration::from_secs(10), false).await;

        let content = evaluate(&session.cdp, &page, &read_script()).await.unwrap();
        assert_eq!(content["title"], "Home");
        assert!(content["text"].as_str().unwrap().contains("Welcome"));
        let texts: Vec<&str> = content["elements"].as_array().unwrap().iter().filter_map(|e| e["text"].as_str()).collect();
        assert!(texts.contains(&"Go") && texts.contains(&"Next page") && texts.contains(&"Search"), "{texts:?}");

        let field = evaluate(&session.cdp, &page, &locate_script(None, Some("Search"), true, true)).await.unwrap();
        assert_eq!(field["focused"], true);
        session.cdp.call("Input.insertText", json!({ "text": "slurp" }), Some(&page.session)).await.unwrap();
        let button = evaluate(&session.cdp, &page, &locate_script(None, Some("go"), false, false)).await.unwrap();
        press_mouse(&session.cdp, &page, button["x"].as_f64().unwrap(), button["y"].as_f64().unwrap()).await.unwrap();
        assert_eq!(location(&session.cdp, &page).await["title"], "Clicked slurp");

        let link = evaluate(&session.cdp, &page, &locate_script(None, Some("Next"), false, false)).await.unwrap();
        let mut events = session.cdp.events.subscribe();
        press_mouse(&session.cdp, &page, link["x"].as_f64().unwrap(), link["y"].as_f64().unwrap()).await.unwrap();
        settle_after(&mut events, &page, Duration::from_secs(10)).await;
        assert_eq!(location(&session.cdp, &page).await["title"], "Next");

        let missing = evaluate(&session.cdp, &page, &locate_script(None, Some("does not exist"), false, false)).await.unwrap_err();
        assert!(missing.contains("No visible element"), "{missing}");
        let shot = session.cdp.call("Page.captureScreenshot", json!({ "format": "jpeg", "quality": 70 }), Some(&page.session)).await.unwrap();
        assert!(shot["data"].as_str().unwrap().len() > 100);
        let _ = child.kill().await;
    }
}
