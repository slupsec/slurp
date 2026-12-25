//! Active checks for access control, SQL injection and business logic.
//!
//! Each check sends its own controls and records every request as evidence. Checks that change
//! server state (repeating a purchase, sending wrong passwords, racing a transfer) only run when
//! the caller passes `allow_state_change`, and the access checks only replay GET/HEAD requests.
use crate::scan::{check_result, finding, header_value, mutate, percent_decode, select_target, sent_evidence, Sender, Target};
use anyhow::Result;
use serde_json::{json, Map, Value};

/// Checks that only read: they replay GET/HEAD requests (or a request the caller allowed).
pub const SAFE_CHECKS: &[&str] = &["sql-boolean", "idor", "auth-access", "token-type"];
/// Checks that repeat or alter a state-changing request; they need `allow_state_change`.
pub const STATEFUL_CHECKS: &[&str] = &["business-negative", "business-duplicate", "race-condition", "ssrf-url", "rate-limit"];

/// Credentials of an auth profile. Values are sent but never stored in evidence.
#[derive(Clone, Debug, Default)]
pub struct Profile {
    pub name: String,
    pub headers: Vec<(String, String)>,
    pub cookies: Vec<(String, String)>,
}

/// A token seen in a captured response, e.g. the refresh or 2FA token of a login.
#[derive(Clone, Debug)]
pub struct FoundToken {
    pub key: String,
    pub source: String,
    pub token: String,
}

#[derive(Clone, Debug, Default)]
pub struct Context {
    pub allow_state_change: bool,
    pub profile: Option<Profile>,
    pub tokens: Vec<FoundToken>,
    pub race_count: usize,
    /// A request replayed before each probe that consumes state (e.g. add to cart before checkout).
    pub setup: Option<Value>,
}

pub struct Outcome {
    pub status: &'static str,
    pub message: String,
    pub findings: Vec<Value>,
}

fn outcome(status: &'static str, message: impl Into<String>, findings: Vec<Value>) -> Outcome {
    Outcome {
        status,
        message: message.into(),
        findings,
    }
}

/// Shared state of one run: the evidence list, request count and budget.
pub struct Probe<'a, S: Sender> {
    pub sender: &'a S,
    pub evidence: &'a mut Vec<Value>,
    pub sent: &'a mut usize,
    pub max_requests: usize,
}

impl<S: Sender> Probe<'_, S> {
    fn left(&self) -> usize {
        self.max_requests.saturating_sub(*self.sent)
    }
    /// Sends a request and records it. `stored` is what the evidence shows (credentials redacted).
    async fn send_as(&mut self, id: &str, label: &str, request: &Value, stored: &Value) -> Result<Value> {
        let result = self.sender.send(request, 15000).await?;
        *self.sent += 1;
        self.evidence.push(sent_evidence(id, label, stored, &result));
        Ok(result)
    }
    async fn send(&mut self, id: &str, label: &str, request: &Value) -> Result<Value> {
        self.send_as(id, label, request, request).await
    }
}

fn body(result: &Value) -> &str {
    result["responseBody"].as_str().unwrap_or_default()
}

fn status(result: &Value) -> u64 {
    if result["ok"] == true {
        result["status"].as_u64().unwrap_or(0)
    } else {
        0
    }
}

fn success(result: &Value) -> bool {
    (200..300).contains(&status(result))
}

/// Digits change between otherwise equal responses (timestamps, ids), so they are folded.
fn normalize(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut digit = false;
    for c in text.chars() {
        if c.is_ascii_digit() {
            if !digit {
                out.push('0');
            }
            digit = true;
        } else {
            digit = false;
            out.push(c);
        }
    }
    out
}

fn words(text: &str) -> std::collections::HashSet<&str> {
    text.split(|c: char| !c.is_alphanumeric() && c != '_').filter(|w| !w.is_empty()).collect()
}

/// Same status and nearly the same body.
pub(crate) fn similar(a: &Value, b: &Value) -> bool {
    if status(a) != status(b) || status(a) == 0 {
        return false;
    }
    let (x, y) = (normalize(body(a)), normalize(body(b)));
    if x == y {
        return true;
    }
    let (lx, ly) = (x.len() as f64, y.len() as f64);
    if (lx - ly).abs() > lx.max(ly) * 0.03 + 8.0 {
        return false;
    }
    let (wx, wy) = (words(&x), words(&y));
    let union = wx.union(&wy).count().max(1) as f64;
    wx.intersection(&wy).count() as f64 / union >= 0.95
}

const REFUSAL: &[&str] = &[
    "error",
    "invalid",
    "denied",
    "forbidden",
    "not allowed",
    "not found",
    "unauthori",
    "must be",
    "cannot",
    "can't",
    "failed",
    "rejected",
    "blocked",
    "not permitted",
    "insufficient",
    "positive",
    "too many",
];

/// A 2xx answer that does not read as a refusal.
fn accepted(result: &Value) -> bool {
    if !success(result) {
        return false;
    }
    let lower = body(result).to_ascii_lowercase();
    !REFUSAL.iter().any(|word| lower.contains(word))
}

fn method(request: &Value) -> String {
    request["method"].as_str().unwrap_or("GET").to_ascii_uppercase()
}

fn read_only(request: &Value) -> bool {
    matches!(method(request).as_str(), "GET" | "HEAD" | "OPTIONS")
}

fn path(request: &Value) -> String {
    reqwest::Url::parse(request["url"].as_str().unwrap_or_default())
        .map(|u| u.path().to_ascii_lowercase())
        .unwrap_or_default()
}

const SENSITIVE_PATHS: &[&str] = &[
    "admin",
    "manage",
    "internal",
    "staff",
    "support",
    "audit",
    "settings",
    "config",
    "users",
    "report",
    "export",
    "billing",
    "seller",
    "superuser",
    "impersonat",
    "debug",
];

fn sensitive(request: &Value) -> bool {
    let path = path(request);
    SENSITIVE_PATHS.iter().any(|word| path.contains(word))
}

fn with_remediation(mut item: Value, text: &str) -> Value {
    item["remediation"] = json!(text);
    item
}

fn confirmed(mut item: Value, reason: &str) -> Value {
    item["status"] = json!("verified");
    item["confidence"] = json!("high");
    item["verification"]["outcome"] = json!("confirmed");
    item["verification"]["reason"] = json!(reason);
    item
}

fn target_value(request: &Value, target: &Target) -> Option<String> {
    match target {
        Target::Query { name, .. } => reqwest::Url::parse(request["url"].as_str()?)
            .ok()?
            .query_pairs()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.to_string()),
        Target::Form { name, .. } => request["body"]
            .as_str()?
            .split('&')
            .find(|s| percent_decode(s.split('=').next().unwrap_or_default()) == *name)
            .map(|s| percent_decode(s.split_once('=').map(|(_, v)| v).unwrap_or_default())),
        Target::Json { field } => serde_json::from_str::<Value>(request["body"].as_str()?).ok()?.get(field)?.as_str().map(str::to_string),
    }
}

fn skipped_write(check: &str) -> Outcome {
    outcome(
        "skipped",
        format!(
            "{check} replays this {} request; pass allow_state_change to run it on a request that may change data.",
            "non-GET"
        ),
        vec![],
    )
}

fn budget() -> Outcome {
    outcome("inconclusive", "The request budget was reached before the check finished; raise max_requests.", vec![])
}

// ---------------------------------------------------------------------------------------------
// SQL injection: boolean pairs, then error-based, then a DBMS fingerprint.

const SQL_ERRORS: &[&str] = &[
    "sql syntax",
    "sqlstate",
    "sqlite",
    "syntax error",
    "unterminated",
    "unclosed quotation",
    "ora-0",
    "pg::",
    "psql",
    "mysql",
    "odbc",
    "jdbc",
    "quoted string not properly terminated",
];

async fn sql_boolean<S: Sender>(p: &mut Probe<'_, S>, ctx: &Context, request: &Value, wanted: Option<&str>, baseline: &Value) -> Result<Outcome> {
    let check = "sql-boolean";
    if !read_only(request) && !ctx.allow_state_change {
        return Ok(skipped_write(check));
    }
    let Ok(target) = select_target(request, wanted) else {
        return Ok(outcome("skipped", "No query, form or JSON string parameter to test.", vec![]));
    };
    let value = target_value(request, &target).unwrap_or_default();
    if p.left() < 6 {
        return Ok(budget());
    }
    let again = p.send("sql-boolean-baseline-2", "SQL: second baseline", request).await?;
    if !similar(baseline, &again) {
        return Ok(outcome(
            "inconclusive",
            "The response changes between two identical requests, so a boolean comparison is unreliable.",
            vec![],
        ));
    }
    let numeric = !value.is_empty() && value.chars().all(|c| c.is_ascii_digit());
    let mut pairs: Vec<(&str, String, String)> = vec![
        ("quote", format!("{value}' AND '1'='1"), format!("{value}' AND '1'='2")),
        ("quote-comment", format!("{value}' AND 1=1-- -"), format!("{value}' AND 1=2-- -")),
        ("double-quote", format!("{value}\" AND \"1\"=\"1"), format!("{value}\" AND \"1\"=\"2")),
    ];
    if numeric {
        pairs.insert(0, ("numeric", format!("{value} AND 1=1"), format!("{value} AND 1=2")));
    }
    for (index, (kind, yes, no)) in pairs.iter().enumerate() {
        if p.left() < 4 {
            return Ok(budget());
        }
        let id = format!("sql-boolean-{index}");
        let true_request = mutate(request, &target, yes)?;
        let false_request = mutate(request, &target, no)?;
        let t1 = p.send(&format!("{id}-true"), "SQL: true condition", &true_request).await?;
        let f1 = p.send(&format!("{id}-false"), "SQL: false condition", &false_request).await?;
        if !similar(&t1, baseline) || similar(&f1, baseline) {
            continue;
        }
        let t2 = p.send(&format!("{id}-true-repeat"), "SQL: true condition repeat", &true_request).await?;
        let f2 = p.send(&format!("{id}-false-repeat"), "SQL: false condition repeat", &false_request).await?;
        if !(similar(&t2, baseline) && similar(&f1, &f2) && !similar(&f2, baseline)) {
            continue;
        }
        let dbms = fingerprint(p, request, &target, &value, kind, baseline).await?;
        let mut excerpts = vec![
            format!("Location: {target:?}"),
            format!("True condition (same as baseline): {yes}"),
            format!("False condition (different, status {}): {no}", status(&f1)),
        ];
        if let Some(name) = &dbms {
            excerpts.push(format!("Database: {name} (fingerprint condition matched the baseline)"));
        }
        let item = finding(
            check,
            &id,
            &format!("SQL injection (boolean-based){}", dbms.as_ref().map(|n| format!(", {n}")).unwrap_or_default()),
            "Appending an always-true SQL condition kept the original response while an always-false condition changed it, twice each, against a stable baseline. The input is concatenated into a SQL query; an attacker can read the database one condition at a time.",
            &["baseline-1", "sql-boolean-baseline-2", &format!("{id}-true"), &format!("{id}-false"), &format!("{id}-true-repeat"), &format!("{id}-false-repeat")],
            excerpts,
            "critical",
            "high",
            "repeated true/false condition pair against a stable baseline",
        );
        let item = confirmed(item, "True and false conditions reproduced twice with opposite results while the baseline stayed stable.");
        return Ok(outcome(
            "findings",
            "A true/false SQL condition pair controlled the response.",
            vec![with_remediation(
                item,
                "Use parameterized queries or prepared statements for every value placed in SQL; never build queries by string concatenation.",
            )],
        ));
    }
    // Error-based: a lone quote breaks the query, a doubled quote does not.
    if p.left() < 2 {
        return Ok(budget());
    }
    let broken_request = mutate(request, &target, &format!("{value}'"))?;
    let escaped_request = mutate(request, &target, &format!("{value}''"))?;
    let broken = p.send("sql-error-quote", "SQL: single quote", &broken_request).await?;
    let escaped = p.send("sql-error-escaped", "SQL: doubled quote", &escaped_request).await?;
    let lower = body(&broken).to_ascii_lowercase();
    let marker = SQL_ERRORS.iter().find(|m| lower.contains(*m) && !body(baseline).to_ascii_lowercase().contains(*m));
    let breaks = status(&broken) >= 500 || marker.is_some();
    if breaks && status(&escaped) < 500 && status(&escaped) != 0 {
        let item = finding(
            check,
            "sql-error",
            "Possible SQL injection (quote breaks the query)",
            "A single quote produced a server error or database message while a doubled quote did not. This is typical of a value concatenated into SQL; confirm with a boolean or UNION payload.",
            &["baseline-1", "sql-error-quote", "sql-error-escaped"],
            vec![
                format!("Location: {target:?}"),
                format!("{value}' → status {}{}", status(&broken), marker.map(|m| format!(", marker '{m}'")).unwrap_or_default()),
                format!("{value}'' → status {}", status(&escaped)),
            ],
            "high",
            "medium",
            "quote / doubled-quote differential",
        );
        return Ok(outcome(
            "findings",
            "A lone quote broke the request while a doubled quote did not.",
            vec![with_remediation(item, "Use parameterized queries and return generic errors.")],
        ));
    }
    Ok(outcome("passed", "No true/false condition pair or quote error changed the response.", vec![]))
}

async fn fingerprint<S: Sender>(p: &mut Probe<'_, S>, request: &Value, target: &Target, value: &str, kind: &str, baseline: &Value) -> Result<Option<String>> {
    let tests = [
        ("SQLite", "(SELECT sqlite_version()) IS NOT NULL"),
        ("PostgreSQL", "(SELECT current_setting('server_version')) IS NOT NULL"),
        ("MySQL/MariaDB", "@@version_comment IS NOT NULL"),
        ("Microsoft SQL Server", "@@SERVERNAME IS NOT NULL"),
        ("Oracle", "(SELECT banner FROM v$version WHERE ROWNUM=1) IS NOT NULL"),
    ];
    for (index, (name, condition)) in tests.iter().enumerate() {
        if p.left() < 2 {
            return Ok(None);
        }
        let payload = match kind {
            "numeric" => format!("{value} AND {condition}"),
            "quote-comment" => format!("{value}' AND {condition}-- -"),
            "double-quote" => format!("{value}\" AND {condition} AND \"1\"=\"1"),
            _ => format!("{value}' AND {condition} AND '1'='1"),
        };
        let candidate = mutate(request, target, &payload)?;
        let result = p.send(&format!("sql-dbms-{index}"), &format!("SQL: {name} fingerprint"), &candidate).await?;
        if similar(&result, baseline) {
            return Ok(Some(name.to_string()));
        }
    }
    Ok(None)
}

// ---------------------------------------------------------------------------------------------
// IDOR: neighbouring numeric ids with the same credentials.

const OWNER_KEYS: &[&str] = &[
    "user_id",
    "userId",
    "owner_id",
    "ownerId",
    "customer_id",
    "customerId",
    "account_id",
    "accountId",
    "seller_id",
    "created_by",
    "author_id",
    "member_id",
];

fn owner(text: &str) -> Option<(String, String)> {
    let value: Value = serde_json::from_str(text).ok()?;
    let object = value.as_object()?;
    let pick = |o: &Map<String, Value>| OWNER_KEYS.iter().find_map(|k| o.get(*k).filter(|v| !v.is_null()).map(|v| (k.to_string(), v.to_string())));
    pick(object).or_else(|| object.values().find_map(|v| v.as_object().and_then(pick)))
}

fn json_keys(text: &str) -> Option<std::collections::HashSet<String>> {
    Some(serde_json::from_str::<Value>(text).ok()?.as_object()?.keys().cloned().collect())
}

fn id_candidates(request: &Value) -> Vec<(String, u64, Value)> {
    let Ok(url) = reqwest::Url::parse(request["url"].as_str().unwrap_or_default()) else {
        return vec![];
    };
    let mut out = vec![];
    let segments: Vec<String> = url.path_segments().map(|s| s.map(str::to_string).collect()).unwrap_or_default();
    for (index, segment) in segments.iter().enumerate().rev() {
        if let Ok(number) = segment.parse::<u64>() {
            let build = |n: u64| {
                let mut next = url.clone();
                let mut parts = segments.clone();
                parts[index] = n.to_string();
                next.set_path(&format!("/{}", parts.join("/")));
                next.to_string()
            };
            out.push((
                format!("path segment {}", index + 1),
                number,
                json!({"kind": "path", "urls": [build(number.saturating_sub(1)), build(number + 1)]}),
            ));
        }
    }
    for (name, value) in url.query_pairs() {
        let lower = name.to_ascii_lowercase();
        if (lower == "id" || lower.ends_with("_id") || lower.ends_with("id")) && value.parse::<u64>().is_ok() {
            let number: u64 = value.parse().unwrap();
            let build = |n: u64| {
                let mut next = url.clone();
                let pairs: Vec<(String, String)> = url
                    .query_pairs()
                    .map(|(k, v)| (k.to_string(), if k == name { n.to_string() } else { v.to_string() }))
                    .collect();
                next.query_pairs_mut().clear().extend_pairs(pairs);
                next.to_string()
            };
            out.push((
                format!("query {name}"),
                number,
                json!({"kind": "query", "urls": [build(number.saturating_sub(1)), build(number + 1)]}),
            ));
        }
    }
    out.truncate(2);
    out
}

async fn idor<S: Sender>(p: &mut Probe<'_, S>, request: &Value, baseline: &Value) -> Result<Outcome> {
    let check = "idor";
    if !read_only(request) {
        return Ok(outcome(
            "skipped",
            "IDOR probing only replays GET/HEAD requests; it never changes another user's data.",
            vec![],
        ));
    }
    if !success(baseline) {
        return Ok(outcome("skipped", "The baseline is not a successful response.", vec![]));
    }
    let candidates = id_candidates(request);
    if candidates.is_empty() {
        return Ok(outcome("skipped", "No numeric id in the path or an id-like query parameter.", vec![]));
    }
    let base_owner = owner(body(baseline));
    let base_keys = json_keys(body(baseline));
    let mut found = vec![];
    for (ci, (location, number, plan)) in candidates.iter().enumerate() {
        for (ui, url) in plan["urls"].as_array().into_iter().flatten().enumerate() {
            let url = url.as_str().unwrap_or_default();
            if (ui == 0 && *number == 0) || url == request["url"].as_str().unwrap_or_default() {
                continue;
            }
            if p.left() < 1 {
                return Ok(budget());
            }
            let mut next = request.clone();
            next["url"] = json!(url);
            let id = format!("idor-{ci}-{ui}");
            let result = p.send(&id, &format!("IDOR: neighbouring id via {location}"), &next).await?;
            if !accepted(&result) || body(&result) == body(baseline) {
                continue;
            }
            let neighbour = if ui == 0 { number.saturating_sub(1) } else { number + 1 };
            let names_neighbour = serde_json::from_str::<Value>(body(&result))
                .ok()
                .is_some_and(|v| v["id"].as_u64() == Some(neighbour) || v["id"].as_str() == Some(&neighbour.to_string()));
            let other_keys = json_keys(body(&result));
            let same_shape = match (&base_keys, &other_keys) {
                (Some(a), Some(b)) => a.intersection(b).count() * 5 >= a.len().max(1) * 4,
                _ => status(&result) == status(baseline),
            };
            if !same_shape {
                continue;
            }
            let other_owner = owner(body(&result));
            let different_owner = matches!((&base_owner, &other_owner), (Some((_, a)), Some((_, b))) if a != b);
            let same_owner = matches!((&base_owner, &other_owner), (Some((_, a)), Some((_, b))) if a == b);
            // Another object of the caller's own is expected; without owner fields, an object that
            // names the neighbouring id is reported for review.
            if same_owner || (!different_owner && !names_neighbour) {
                continue;
            }
            let mut excerpts = vec![format!("Location: {location}"), format!("{} → status {}", url, status(&result))];
            if let (Some((key, a)), Some((_, b))) = (&base_owner, &other_owner) {
                excerpts.push(format!("{key}: captured {a}, neighbour {b}"));
            }
            let item = finding(
                check,
                &id,
                if different_owner {
                    "IDOR: another user's object returned"
                } else {
                    "Possible IDOR: neighbouring object returned"
                },
                if different_owner {
                    "Changing the id to a neighbouring value returned an object of the same type that belongs to a different owner, with the same credentials. The server does not check that the caller owns the object."
                } else {
                    "Changing the id to a neighbouring value returned a different object of the same type with the same credentials. Check whether the caller is allowed to read it."
                },
                &["baseline-1", &id],
                excerpts,
                if different_owner { "high" } else { "medium" },
                if different_owner { "high" } else { "medium" },
                "neighbouring id replay with the captured credentials",
            );
            let item = if different_owner {
                confirmed(item, "The neighbouring object carries a different owner id than the caller's own object.")
            } else {
                item
            };
            found.push(with_remediation(
                item,
                "Authorize every object access on the server: load the object and check it belongs to (or is shared with) the caller before returning or changing it.",
            ));
            break;
        }
    }
    Ok(if found.is_empty() {
        outcome("passed", "Neighbouring ids were refused or returned nothing comparable.", vec![])
    } else {
        outcome("findings", "A neighbouring id returned another object.", found)
    })
}

// ---------------------------------------------------------------------------------------------
// Access control: credentials removed, and the request replayed as another auth profile.

const CREDENTIAL_HEADERS: &[&str] = &[
    "authorization",
    "cookie",
    "x-api-key",
    "api-key",
    "x-auth-token",
    "x-access-token",
    "x-session-token",
    "x-csrf-token",
    "x-xsrf-token",
    "proxy-authorization",
];
const CREDENTIAL_QUERY: &[&str] = &["token", "access_token", "api_key", "apikey", "key", "session", "sid", "jwt", "auth"];

pub(crate) fn strip_credentials(request: &Value) -> (Value, Vec<String>) {
    let mut out = request.clone();
    let mut removed = vec![];
    if let Some(headers) = out["headers"].as_object_mut() {
        let names: Vec<String> = headers.keys().filter(|k| CREDENTIAL_HEADERS.contains(&k.to_ascii_lowercase().as_str())).cloned().collect();
        for name in names {
            headers.remove(&name);
            removed.push(format!("header {name}"));
        }
    }
    if let Ok(mut url) = reqwest::Url::parse(request["url"].as_str().unwrap_or_default()) {
        let pairs: Vec<(String, String)> = url.query_pairs().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        let kept: Vec<_> = pairs
            .iter()
            .filter(|(k, _)| !CREDENTIAL_QUERY.contains(&k.to_ascii_lowercase().as_str()))
            .cloned()
            .collect();
        if kept.len() != pairs.len() {
            for (k, _) in pairs.iter().filter(|(k, _)| CREDENTIAL_QUERY.contains(&k.to_ascii_lowercase().as_str())) {
                removed.push(format!("query {k}"));
            }
            if kept.is_empty() {
                url.set_query(None);
            } else {
                url.query_pairs_mut().clear().extend_pairs(kept);
            }
            out["url"] = json!(url.to_string());
        }
    }
    (out, removed)
}

/// The request with the profile's credentials, and the copy stored as evidence.
fn as_profile(request: &Value, profile: &Profile) -> (Value, Value) {
    let (mut sent, _) = strip_credentials(request);
    let mut stored = sent.clone();
    for (name, value) in &profile.headers {
        sent["headers"][name] = json!(value);
        stored["headers"][name] = json!(format!("<profile {}>", profile.name));
    }
    if !profile.cookies.is_empty() {
        let cookie = profile.cookies.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("; ");
        sent["headers"]["Cookie"] = json!(cookie);
        stored["headers"]["Cookie"] = json!(profile
            .cookies
            .iter()
            .map(|(k, _)| format!("{k}=<profile {}>", profile.name))
            .collect::<Vec<_>>()
            .join("; "));
    }
    (sent, stored)
}

async fn auth_access<S: Sender>(p: &mut Probe<'_, S>, ctx: &Context, request: &Value, baseline: &Value) -> Result<Outcome> {
    let check = "auth-access";
    if !read_only(request) && !ctx.allow_state_change {
        return Ok(skipped_write(check));
    }
    if !success(baseline) {
        return Ok(outcome(
            "skipped",
            "The baseline is not a successful response, so there is nothing to compare access with.",
            vec![],
        ));
    }
    let mut found = vec![];
    let mut notes = vec![];
    let (anonymous, removed) = strip_credentials(request);
    if removed.is_empty() {
        notes.push("the request carries no credentials, so anonymous access was not compared".to_string());
    } else {
        if p.left() < 1 {
            return Ok(budget());
        }
        let result = p.send("auth-anonymous", "Access: credentials removed", &anonymous).await?;
        if similar(&result, baseline) && accepted(&result) {
            let item = finding(
                check,
                "anonymous",
                "Authentication not enforced",
                "The same response came back after removing every credential from the request. Anyone can call this endpoint.",
                &["baseline-1", "auth-anonymous"],
                vec![format!("Removed: {}", removed.join(", ")), format!("Status {} with the same body", status(&result))],
                if sensitive(request) { "critical" } else { "high" },
                "high",
                "credential-free replay compared with the authenticated baseline",
            );
            found.push(with_remediation(
                confirmed(item, "The anonymous replay matched the authenticated response."),
                "Require authentication on this route on the server side.",
            ));
        } else {
            notes.push(format!("anonymous replay refused (status {})", status(&result)));
        }
    }
    if let Some(profile) = &ctx.profile {
        if p.left() < 1 {
            return Ok(budget());
        }
        let (sent, stored) = as_profile(request, profile);
        let result = p.send_as("auth-profile", &format!("Access: as profile {}", profile.name), &sent, &stored).await?;
        if accepted(&result) && similar(&result, baseline) {
            let item = finding(
                check,
                "profile",
                &format!("Profile '{}' gets the same response", profile.name),
                &format!(
                    "Replaying the request with the credentials of profile '{}' returned the same data as the captured (privileged) request. If '{}' should not reach this endpoint, access control is missing.{}",
                    profile.name,
                    profile.name,
                    if sensitive(request) { " The path looks administrative." } else { "" }
                ),
                &["baseline-1", "auth-profile"],
                vec![format!("Profile: {}", profile.name), format!("Status {} with the same body", status(&result))],
                if sensitive(request) { "high" } else { "medium" },
                "medium",
                "replay with another auth profile compared with the captured response",
            );
            found.push(with_remediation(
                item,
                "Check the caller's role or permissions on the server for every route, not only in the UI.",
            ));
        } else if accepted(&result) {
            notes.push(format!("profile {} reached the endpoint with different content (status {})", profile.name, status(&result)));
        } else {
            notes.push(format!("profile {} was refused (status {})", profile.name, status(&result)));
        }
    } else {
        notes.push("pass profile to compare with a lower-privileged user".into());
    }
    Ok(if found.is_empty() {
        outcome(
            if removed.is_empty() && ctx.profile.is_none() { "skipped" } else { "passed" },
            format!("No access-control gap: {}.", notes.join("; ")),
            vec![],
        )
    } else {
        outcome("findings", "The endpoint answered without the expected credentials.", found)
    })
}

// ---------------------------------------------------------------------------------------------
// Token type confusion: refresh, ID or 2FA tokens accepted where an access token is expected.

const ACCESS_KEYS: &[&str] = &["access_token", "accesstoken", "token", "jwt", "auth_token", "authtoken", "bearer"];

pub(crate) fn jwt_claims(token: &str) -> Option<Value> {
    let mut parts = token.split('.');
    let header = parts.next()?;
    let payload = parts.next()?;
    parts.next()?;
    let header: Value = serde_json::from_slice(&crate::scan::b64url_decode(header)?).ok()?;
    header.get("alg")?;
    serde_json::from_slice(&crate::scan::b64url_decode(payload)?).ok()
}

/// Bearer JWTs in a JSON response body, keyed by the field that held them.
pub(crate) fn tokens_in(body: &str, source: &str) -> Vec<FoundToken> {
    fn walk(value: &Value, key: &str, source: &str, out: &mut Vec<FoundToken>) {
        match value {
            Value::Object(map) => map.iter().for_each(|(k, v)| walk(v, k, source, out)),
            Value::Array(items) => items.iter().for_each(|v| walk(v, key, source, out)),
            Value::String(text) if text.len() < 8192 && jwt_claims(text).is_some() => out.push(FoundToken {
                key: key.to_string(),
                source: source.to_string(),
                token: text.clone(),
            }),
            _ => {}
        }
    }
    let mut out = vec![];
    if let Ok(value) = serde_json::from_str::<Value>(body) {
        walk(&value, "", source, &mut out);
    }
    out
}

fn claim_summary(token: &str) -> String {
    let Some(claims) = jwt_claims(token) else { return "opaque".into() };
    let names: Vec<String> = claims.as_object().map(|o| o.keys().cloned().collect()).unwrap_or_default();
    let mut text = format!("claims: {}", names.join(", "));
    for key in ["kind", "typ", "type", "token_type", "scope", "purpose", "aud"] {
        if let Some(v) = claims.get(key).and_then(Value::as_str) {
            text.push_str(&format!("; {key}={v}"));
        }
    }
    text
}

fn bearer(request: &Value) -> Option<(String, String)> {
    request["headers"]
        .as_object()?
        .iter()
        .find(|(k, v)| k.eq_ignore_ascii_case("authorization") && v.as_str().is_some_and(|v| v.to_ascii_lowercase().starts_with("bearer ")))
        .map(|(k, v)| (k.clone(), v.as_str().unwrap()[7..].trim().to_string()))
}

async fn token_type<S: Sender>(p: &mut Probe<'_, S>, ctx: &Context, request: &Value, baseline: &Value) -> Result<Outcome> {
    let check = "token-type";
    if !read_only(request) && !ctx.allow_state_change {
        return Ok(skipped_write(check));
    }
    let Some((header, current)) = bearer(request) else {
        return Ok(outcome("skipped", "The request has no Bearer token to swap.", vec![]));
    };
    if !success(baseline) {
        return Ok(outcome("skipped", "The baseline is not a successful response.", vec![]));
    }
    let mut seen = std::collections::HashSet::new();
    let candidates: Vec<&FoundToken> = ctx
        .tokens
        .iter()
        .filter(|t| t.token != current && !ACCESS_KEYS.contains(&t.key.to_ascii_lowercase().as_str()) && seen.insert(t.key.to_ascii_lowercase()))
        .take(6)
        .collect();
    if candidates.is_empty() {
        return Ok(outcome(
            "skipped",
            "No refresh, ID or 2FA token was found in captured responses of this host (capture a login first).",
            vec![],
        ));
    }
    if p.left() < 1 + candidates.len() {
        return Ok(budget());
    }
    let (anonymous, _) = strip_credentials(request);
    let control = p.send("token-anonymous", "Token: no credentials (control)", &anonymous).await?;
    if accepted(&control) {
        return Ok(outcome("skipped", "The endpoint answers without credentials, so swapping tokens proves nothing.", vec![]));
    }
    let mut found = vec![];
    for (index, token) in candidates.iter().enumerate() {
        let mut next = request.clone();
        next["headers"][&header] = json!(format!("Bearer {}", token.token));
        let mut stored = next.clone();
        stored["headers"][&header] = json!(format!("Bearer <{} from {}>", token.key, token.source));
        let id = format!("token-{index}");
        let result = p.send_as(&id, &format!("Token: {} as access token", token.key), &next, &stored).await?;
        if !accepted(&result) {
            continue;
        }
        let lower = token.key.to_ascii_lowercase();
        let second_factor =
            ["2fa", "mfa", "otp", "twofa", "challenge", "temp", "pending", "verify"].iter().any(|w| lower.contains(w)) || claim_summary(&token.token).contains("2fa");
        let item = finding(
            check,
            &id,
            &if second_factor {
                format!("2FA bypass: '{}' accepted as an access token", token.key)
            } else {
                format!("'{}' accepted as an access token", token.key)
            },
            &if second_factor {
                format!(
                    "The '{}' issued before the second factor is checked was accepted as a Bearer access token. An attacker with the password alone can skip 2FA.",
                    token.key
                )
            } else {
                format!("The '{}' was accepted as a Bearer access token. Tokens of other types (refresh, ID) should be rejected by API routes; a leaked long-lived token then grants direct API access.", token.key)
            },
            &["baseline-1", "token-anonymous", &id],
            vec![
                format!("Token field: {} (from {})", token.key, token.source),
                claim_summary(&token.token),
                format!("No credentials → {}; with this token → {}", status(&control), status(&result)),
            ],
            if second_factor { "high" } else { "medium" },
            "high",
            "token swap with a credential-free control",
        );
        found.push(with_remediation(
            confirmed(item, "The anonymous control was refused and the swapped token was accepted."),
            "Give each token type its own audience or 'typ' claim and check it on every API route; accept only access tokens there.",
        ));
    }
    Ok(if found.is_empty() {
        outcome("passed", format!("{} other token(s) were refused as access tokens.", candidates.len()), vec![])
    } else {
        outcome("findings", "A non-access token was accepted as an access token.", found)
    })
}

// ---------------------------------------------------------------------------------------------
// Business logic on JSON bodies (state-changing).

fn json_body(request: &Value) -> Option<Map<String, Value>> {
    serde_json::from_str::<Value>(request["body"].as_str()?).ok()?.as_object().cloned()
}

fn with_json(request: &Value, object: &Map<String, Value>) -> Value {
    let mut out = request.clone();
    out["body"] = json!(Value::Object(object.clone()).to_string());
    out
}

const PRICE_WORDS: &[&str] = &["price", "amount", "cost", "total", "fee", "subtotal", "value", "sum"];
const QUANTITY_WORDS: &[&str] = &["quantity", "qty", "count", "units", "points", "credit", "credits", "tickets", "seats", "items"];

async fn business_negative<S: Sender>(p: &mut Probe<'_, S>, ctx: &Context, request: &Value, baseline: &Value) -> Result<Outcome> {
    let check = "business-negative";
    if !ctx.allow_state_change {
        return Ok(outcome(
            "skipped",
            "Sends altered amounts to a request that may change data; pass allow_state_change.",
            vec![],
        ));
    }
    let Some(object) = json_body(request) else {
        return Ok(outcome("skipped", "Needs a JSON object body.", vec![]));
    };
    if !success(baseline) {
        return Ok(outcome("skipped", "The baseline is not a successful response.", vec![]));
    }
    let fields: Vec<(String, bool)> = object
        .iter()
        .filter(|(_, v)| v.is_number())
        .filter_map(|(k, _)| {
            let lower = k.to_ascii_lowercase();
            let price = PRICE_WORDS.iter().any(|w| lower.contains(w));
            let quantity = QUANTITY_WORDS.iter().any(|w| lower.contains(w));
            (price || quantity).then(|| (k.clone(), price))
        })
        .take(4)
        .collect();
    if fields.is_empty() {
        return Ok(outcome("skipped", "No numeric price, amount or quantity field in the body.", vec![]));
    }
    let mut found = vec![];
    for (fi, (field, price)) in fields.iter().enumerate() {
        let mut values: Vec<(&str, Value)> = vec![("negative", json!(-1)), ("zero", json!(0))];
        if *price {
            values.push(("one cent", json!(1)));
        }
        for (vi, (label, value)) in values.iter().enumerate() {
            if p.left() < 1 {
                return Ok(if found.is_empty() {
                    budget()
                } else {
                    outcome("findings", "Altered amounts were accepted.", found)
                });
            }
            let mut altered = object.clone();
            if altered.get(field) == Some(value) {
                continue;
            }
            altered.insert(field.clone(), value.clone());
            let next = with_json(request, &altered);
            let id = format!("business-negative-{fi}-{vi}");
            let result = p.send(&id, &format!("Business: {field} = {value}"), &next).await?;
            if !accepted(&result) {
                continue;
            }
            let echoed = serde_json::from_str::<Value>(body(&result))
                .ok()
                .map(|v| v.to_string().contains(&format!("\"{field}\":{value}")))
                .unwrap_or(false);
            let item = finding(
                check,
                &id,
                &format!("{} {field} accepted ({label})", if *price { "Client-controlled" } else { "Unchecked" }),
                &if *price {
                    format!("The server accepted {field} = {value} from the client. If the server uses this value when charging, an attacker sets their own price.")
                } else {
                    format!("The server accepted {field} = {value}. Negative or zero quantities can turn a charge into a credit or bypass stock limits.")
                },
                &["baseline-1", &id],
                vec![
                    format!("{field}: {} → {value}", object[field]),
                    format!("Status {}{}", status(&result), if echoed { ", value echoed in the response" } else { "" }),
                ],
                if *price || *label == "negative" { "high" } else { "medium" },
                if echoed { "high" } else { "medium" },
                "altered numeric field replay",
            );
            found.push(with_remediation(
                item,
                "Compute prices on the server from the product catalogue and reject non-positive amounts and quantities.",
            ));
            break;
        }
    }
    Ok(if found.is_empty() {
        outcome("passed", "Altered amounts were refused.", vec![])
    } else {
        outcome("findings", "Altered amounts were accepted.", found)
    })
}

fn numbers(text: &str) -> Vec<(String, f64)> {
    let mut out = vec![];
    if let Ok(value) = serde_json::from_str::<Value>(text) {
        fn walk(v: &Value, key: &str, out: &mut Vec<(String, f64)>) {
            match v {
                Value::Object(m) => m.iter().for_each(|(k, v)| walk(v, k, out)),
                Value::Number(n) if !key.is_empty() => {
                    let lower = key.to_ascii_lowercase();
                    if ["discount", "total", "subtotal", "amount", "price", "balance", "points", "credit", "due"]
                        .iter()
                        .any(|w| lower.contains(w))
                    {
                        out.push((key.to_string(), n.as_f64().unwrap_or(0.0)));
                    }
                }
                _ => {}
            }
        }
        walk(&value, "", &mut out);
    }
    out
}

async fn business_duplicate<S: Sender>(p: &mut Probe<'_, S>, ctx: &Context, request: &Value) -> Result<Outcome> {
    let check = "business-duplicate";
    if !ctx.allow_state_change {
        return Ok(outcome("skipped", "Repeats a request that may change data; pass allow_state_change.", vec![]));
    }
    let Some(object) = json_body(request) else {
        return Ok(outcome("skipped", "Needs a JSON object body.", vec![]));
    };
    let Some((field, first)) = object.iter().find_map(|(k, v)| {
        v.as_array()
            .and_then(|a| a.first())
            .filter(|f| f.is_string() || f.is_number())
            .map(|f| (k.clone(), f.clone()))
    }) else {
        return Ok(outcome("skipped", "No non-empty array of codes or ids in the body (e.g. coupon codes).", vec![]));
    };
    let mut single = object.clone();
    single.insert(field.clone(), json!([first.clone()]));
    let mut repeated = object.clone();
    repeated.insert(field.clone(), json!(vec![first.clone(); 5]));
    let needed = if ctx.setup.is_some() { 4 } else { 2 };
    if p.left() < needed {
        return Ok(budget());
    }
    if let Some(setup) = &ctx.setup {
        p.send("business-duplicate-setup-1", "Business: setup before one copy", setup).await?;
    }
    let one = p.send("business-duplicate-once", &format!("Business: {field} once"), &with_json(request, &single)).await?;
    if let Some(setup) = &ctx.setup {
        p.send("business-duplicate-setup-2", "Business: setup before five copies", setup).await?;
    }
    let five = p
        .send("business-duplicate-five", &format!("Business: {field} five times"), &with_json(request, &repeated))
        .await?;
    if !success(&one) || !success(&five) {
        return Ok(outcome(
            "inconclusive",
            format!(
                "The request was refused (status {} / {}); prepare a state where it succeeds, or pass setup_traffic_id (e.g. the add-to-cart request) to replay before each copy.",
                status(&one),
                status(&five)
            ),
            vec![],
        ));
    }
    let a = numbers(body(&one));
    let b = numbers(body(&five));
    let changed: Vec<String> = a
        .iter()
        .filter_map(|(k, x)| {
            b.iter()
                .find(|(k2, _)| k2 == k)
                .filter(|(_, y)| (x - y).abs() > f64::EPSILON)
                .map(|(_, y)| format!("{k}: {x} → {y}"))
        })
        .collect();
    if changed.is_empty() {
        return Ok(outcome("passed", format!("Repeating the {field} entry did not change any amount."), vec![]));
    }
    let item = finding(
        check,
        "duplicate",
        &format!("Repeated '{field}' entry applied several times"),
        &format!("Sending the same {field} value five times changed the computed amounts compared with sending it once. Discounts or codes can be stacked by repeating them."),
        &["business-duplicate-once", "business-duplicate-five"],
        changed,
        "high",
        "high",
        "single vs repeated list entry",
    );
    Ok(outcome(
        "findings",
        "A repeated list entry was applied more than once.",
        vec![with_remediation(
            confirmed(item, "Amounts differ between one and five copies of the same entry."),
            "De-duplicate codes on the server and enforce per-order and per-user usage limits.",
        )],
    ))
}

// ---------------------------------------------------------------------------------------------
// Race condition: the same request sent N times at once (last-byte sync).

const SINGLE_USE: &[&str] = &[
    "transfer", "withdraw", "redeem", "coupon", "voucher", "refund", "callback", "pay", "checkout", "order", "vote", "claim", "apply", "gift", "bonus", "topup", "top-up",
    "wallet", "invite", "reward", "like", "follow", "cancel",
];

async fn race<S: Sender>(p: &mut Probe<'_, S>, ctx: &Context, request: &Value) -> Result<Outcome> {
    let check = "race-condition";
    if !ctx.allow_state_change {
        return Ok(outcome(
            "skipped",
            "Sends the request many times at once and may repeat its effect; pass allow_state_change.",
            vec![],
        ));
    }
    let count = ctx.race_count.clamp(2, 30);
    if p.left() < count {
        return Ok(budget());
    }
    let requests = vec![request.clone(); count];
    let group = p.sender.send_group(&requests, 15000).await?;
    let results: Vec<Value> = group["results"].as_array().cloned().unwrap_or_default();
    if results.is_empty() {
        return Ok(outcome(
            "inconclusive",
            format!("The group send failed: {}", group["error"].as_str().unwrap_or("no results")),
            vec![],
        ));
    }
    *p.sent += results.len();
    let mut ids = vec![];
    for (index, result) in results.iter().enumerate() {
        let id = format!("race-{index}");
        p.evidence.push(sent_evidence(&id, &format!("Race: copy {}", index + 1), request, result));
        ids.push(id);
    }
    let wins = results.iter().filter(|r| accepted(r)).count();
    let spread = group["spreadMicros"].as_u64();
    if wins <= 1 {
        return Ok(outcome("passed", format!("{wins} of {count} simultaneous copies succeeded."), vec![]));
    }
    let single_use = SINGLE_USE.iter().any(|w| path(request).contains(w));
    let refs: Vec<&str> = ids.iter().map(String::as_str).collect();
    let item = finding(
        check,
        "parallel",
        &format!("{wins} of {count} simultaneous requests succeeded"),
        &format!(
            "The same request sent {count} times at once (last-byte sync{}) succeeded {wins} times. If the action should happen once (a transfer from one balance, a one-time code, a refund), the server lacks locking and the effect was applied several times. Compare balances or records before and after to confirm.",
            spread.map(|s| format!(", spread {s} µs")).unwrap_or_default()
        ),
        &refs,
        vec![format!("{} {} ×{count}", method(request), request["url"].as_str().unwrap_or_default()), format!("Successful: {wins}")],
        if single_use { "high" } else { "medium" },
        if single_use { "medium" } else { "low" },
        "simultaneous last-byte-synchronized group send",
    );
    Ok(outcome(
        "findings",
        "Several simultaneous copies succeeded.",
        vec![with_remediation(
            item,
            "Serialize the operation: lock the row (SELECT … FOR UPDATE), use an atomic conditional update (UPDATE … WHERE balance >= amount), or an idempotency key.",
        )],
    ))
}

// ---------------------------------------------------------------------------------------------
// SSRF: URL-valued fields accepting internal destinations (state-changing: they are usually saved).

const INTERNAL_URLS: &[&str] = &[
    "http://127.0.0.1:1/slurp-ssrf",
    "http://169.254.169.254/latest/meta-data/",
    "http://[::1]/slurp-ssrf",
    "http://localhost/slurp-ssrf",
    "file:///etc/passwd",
];

fn url_fields(request: &Value) -> Vec<Target> {
    let mut out = vec![];
    let looks = |v: &str| v.starts_with("http://") || v.starts_with("https://");
    if let Ok(url) = reqwest::Url::parse(request["url"].as_str().unwrap_or_default()) {
        for (k, v) in url.query_pairs() {
            if looks(&v) {
                out.push(Target::Query {
                    name: k.to_string(),
                    occurrence: 0,
                });
            }
        }
    }
    if let Some(object) = json_body(request) {
        for (k, v) in &object {
            if v.as_str().is_some_and(looks) {
                out.push(Target::Json { field: k.clone() });
            }
        }
    } else if crate::scan::is_form(request) {
        for segment in request["body"].as_str().unwrap_or_default().split('&') {
            if let Some((k, v)) = segment.split_once('=') {
                if looks(&percent_decode(v)) {
                    out.push(Target::Form {
                        name: percent_decode(k),
                        occurrence: 0,
                    });
                }
            }
        }
    }
    out.truncate(2);
    out
}

fn mutate_any(request: &Value, target: &Target, value: &str) -> Result<Value> {
    // `mutate` only replaces JSON string fields, which URL fields are.
    match target {
        Target::Query { name, .. } => {
            let mut out = request.clone();
            let mut url = reqwest::Url::parse(request["url"].as_str().unwrap_or_default())?;
            let pairs: Vec<(String, String)> = url
                .query_pairs()
                .map(|(k, v)| (k.to_string(), if k == *name { value.to_string() } else { v.to_string() }))
                .collect();
            url.query_pairs_mut().clear().extend_pairs(pairs);
            out["url"] = json!(url.to_string());
            Ok(out)
        }
        _ => mutate(request, target, value),
    }
}

async fn ssrf<S: Sender>(p: &mut Probe<'_, S>, ctx: &Context, request: &Value) -> Result<Outcome> {
    let check = "ssrf-url";
    if !ctx.allow_state_change {
        return Ok(outcome(
            "skipped",
            "Submits internal URLs to a field that is usually saved (webhooks, imports); pass allow_state_change.",
            vec![],
        ));
    }
    let fields = url_fields(request);
    if fields.is_empty() {
        return Ok(outcome("skipped", "No query, form or JSON field holds an http(s) URL.", vec![]));
    }
    let oast = p.sender.oast_issue().await;
    let mut found = vec![];
    let mut callbacks = vec![];
    for (fi, target) in fields.iter().enumerate() {
        let mut accepted_urls = vec![];
        let mut ids = vec![];
        let mut payloads: Vec<String> = INTERNAL_URLS.iter().map(|s| s.to_string()).collect();
        if let Some((_, url)) = &oast {
            payloads.insert(0, url.clone());
        }
        for (ui, payload) in payloads.iter().enumerate() {
            if p.left() < 1 {
                break;
            }
            let next = mutate_any(request, target, payload)?;
            let id = format!("ssrf-{fi}-{ui}");
            let result = p.send(&id, &format!("SSRF: {payload}"), &next).await?;
            if accepted(&result) {
                accepted_urls.push(payload.clone());
                ids.push(id);
            }
        }
        if let Some((probe, _)) = &oast {
            tokio::time::sleep(std::time::Duration::from_secs(3)).await;
            callbacks = p.sender.oast_events(probe).await;
        }
        let internal: Vec<&String> = accepted_urls.iter().filter(|u| INTERNAL_URLS.contains(&u.as_str())).collect();
        if internal.is_empty() && callbacks.is_empty() {
            continue;
        }
        let mut refs: Vec<&str> = vec!["baseline-1"];
        refs.extend(ids.iter().map(String::as_str));
        let mut excerpts = vec![format!("Field: {target:?}")];
        excerpts.extend(internal.iter().map(|u| format!("Accepted: {u}")));
        excerpts.extend(
            callbacks
                .iter()
                .take(4)
                .map(|e| format!("Callback: {} from {}", e["detail"].as_str().unwrap_or_default(), e["peer"].as_str().unwrap_or_default())),
        );
        let item = finding(
            check,
            &format!("ssrf-{fi}"),
            if callbacks.is_empty() {
                "Internal URLs accepted (possible SSRF)"
            } else {
                "SSRF: the server fetched an attacker URL"
            },
            if callbacks.is_empty() {
                "The field accepted loopback, link-local metadata and file URLs without validation. When the server later calls this URL (webhook, import, preview), it reaches internal services. Re-check the OAST collector after triggering the event."
            } else {
                "The out-of-band collector received a request from the target after the URL was submitted. The server fetches attacker-controlled URLs."
            },
            &refs,
            excerpts,
            if callbacks.is_empty() { "medium" } else { "high" },
            if callbacks.is_empty() { "medium" } else { "high" },
            "internal and out-of-band URL submission",
        );
        let item = if callbacks.is_empty() {
            item
        } else {
            confirmed(item, "An out-of-band callback arrived from the target.")
        };
        found.push(with_remediation(
            item,
            "Allow only https URLs to public hosts; resolve the host and reject private, loopback and link-local addresses at request time (also after redirects).",
        ));
    }
    Ok(if found.is_empty() {
        outcome("passed", "Internal URLs were refused.", vec![])
    } else {
        outcome("findings", "A URL field accepted internal destinations.", found)
    })
}

// ---------------------------------------------------------------------------------------------
// Rate limiting on credential and code checks (state-changing: may lock the account).

const SECRET_FIELDS: &[&str] = &["password", "passwd", "pass", "pwd", "otp", "code", "pin", "totp", "mfa_code", "verification_code", "answer"];
const THROTTLED: &[&str] = &["too many", "rate limit", "locked", "try again later", "captcha", "slow down", "temporarily"];

async fn rate_limit<S: Sender>(p: &mut Probe<'_, S>, ctx: &Context, request: &Value) -> Result<Outcome> {
    let check = "rate-limit";
    if !ctx.allow_state_change {
        return Ok(outcome(
            "skipped",
            "Sends repeated wrong passwords or codes and may lock the account; pass allow_state_change.",
            vec![],
        ));
    }
    let target = if let Some(object) = json_body(request) {
        object
            .keys()
            .find(|k| SECRET_FIELDS.contains(&k.to_ascii_lowercase().as_str()))
            .map(|k| Target::Json { field: k.clone() })
    } else if crate::scan::is_form(request) {
        request["body"]
            .as_str()
            .unwrap_or_default()
            .split('&')
            .map(|s| percent_decode(s.split('=').next().unwrap_or_default()))
            .find(|k| SECRET_FIELDS.contains(&k.to_ascii_lowercase().as_str()))
            .map(|name| Target::Form { name, occurrence: 0 })
    } else {
        None
    };
    let Some(target) = target else {
        return Ok(outcome("skipped", "No password, OTP or code field in the body.", vec![]));
    };
    let attempts = 12usize;
    if p.left() < attempts {
        return Ok(budget());
    }
    let mut statuses = vec![];
    let mut ids = vec![];
    for index in 0..attempts {
        let wrong = format!("SlurpWrong{index}x{}", 900000 + index);
        let next = match mutate(request, &target, &wrong) {
            Ok(next) => next,
            Err(_) => return Ok(outcome("skipped", "The secret field is not a string.", vec![])),
        };
        let id = format!("rate-{index}");
        let result = p.send(&id, &format!("Rate limit: wrong value {}", index + 1), &next).await?;
        let lower = body(&result).to_ascii_lowercase();
        if status(&result) == 429 || header_value(&result, "retry-after").is_some() || THROTTLED.iter().any(|w| lower.contains(w)) {
            return Ok(outcome(
                "passed",
                format!("Throttled after {} wrong attempts (status {}).", index + 1, status(&result)),
                vec![],
            ));
        }
        statuses.push(status(&result));
        ids.push(id);
    }
    let refs: Vec<&str> = ids.iter().map(String::as_str).collect();
    let item = finding(
        check,
        "no-throttle",
        &format!("No rate limiting after {attempts} wrong attempts"),
        "Twelve consecutive wrong values were all processed with no 429 status, Retry-After header, lockout or CAPTCHA. Passwords, OTPs and 2FA codes can be brute-forced.",
        &refs,
        vec![format!("Field: {target:?}"), format!("Statuses: {statuses:?}")],
        "medium",
        "high",
        "consecutive wrong attempts without throttling",
    );
    Ok(outcome(
        "findings",
        "Wrong attempts were not throttled.",
        vec![with_remediation(
            confirmed(item, "All attempts were answered normally."),
            "Limit attempts per account and per IP, add exponential back-off or lockout, and expire OTPs after a few failures.",
        )],
    ))
}

/// Runs one check of this module.
pub async fn run<S: Sender>(check: &str, p: &mut Probe<'_, S>, ctx: &Context, request: &Value, wanted: Option<&str>, baseline: &Value) -> Result<Outcome> {
    match check {
        "sql-boolean" => sql_boolean(p, ctx, request, wanted, baseline).await,
        "idor" => idor(p, request, baseline).await,
        "auth-access" => auth_access(p, ctx, request, baseline).await,
        "token-type" => token_type(p, ctx, request, baseline).await,
        "business-negative" => business_negative(p, ctx, request, baseline).await,
        "business-duplicate" => business_duplicate(p, ctx, request).await,
        "race-condition" => race(p, ctx, request).await,
        "ssrf-url" => ssrf(p, ctx, request).await,
        "rate-limit" => rate_limit(p, ctx, request).await,
        other => Ok(outcome("skipped", format!("Unknown check {other}"), vec![])),
    }
}

pub fn result(check: &str, outcome: &Outcome) -> Value {
    check_result(check, outcome.status, &outcome.message, &outcome.findings)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::run_active;

    fn b64(data: &str) -> String {
        const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let bytes = data.as_bytes();
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let n = (chunk[0] as u32) << 16 | (*chunk.get(1).unwrap_or(&0) as u32) << 8 | *chunk.get(2).unwrap_or(&0) as u32;
            for i in 0..=chunk.len() {
                out.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
            }
        }
        out
    }
    fn jwt(claims: &str) -> String {
        format!("{}.{}.sig", b64(r#"{"alg":"HS256","typ":"JWT"}"#), b64(claims))
    }

    /// A small shop with the same flaws as the tested app; `secure` fixes all of them.
    struct Shop {
        secure: bool,
    }
    fn reply(status: u64, body: &str) -> Value {
        json!({"ok": true, "status": status, "responseHeaders": {"content-type": "application/json"}, "responseBody": body, "duration": 1, "size": body.len()})
    }
    impl Shop {
        fn answer(&self, request: &Value) -> Value {
            let url = reqwest::Url::parse(request["url"].as_str().unwrap()).unwrap();
            let auth = request["headers"]
                .as_object()
                .and_then(|h| h.iter().find(|(k, _)| k.eq_ignore_ascii_case("authorization")))
                .and_then(|(_, v)| v.as_str())
                .unwrap_or("")
                .to_string();
            let token = auth.strip_prefix("Bearer ").unwrap_or("");
            let claims = jwt_claims(token).unwrap_or(Value::Null);
            let role = claims["role"].as_str().unwrap_or("").to_string();
            let kind = claims["kind"].as_str().unwrap_or("access").to_string();
            let user = claims["uid"].as_u64().unwrap_or(0);
            let logged_in = user > 0 && (!self.secure || kind == "access");
            let body: Value = serde_json::from_str(request["body"].as_str().unwrap_or("")).unwrap_or(Value::Null);
            match url.path() {
                "/api/report" => {
                    let name = url.query_pairs().find(|(k, _)| k == "name").map(|(_, v)| v.to_string()).unwrap_or_default();
                    if self.secure {
                        return reply(
                            200,
                            if name == "Widget" {
                                r#"{"report":[{"name":"Widget","revenue":10}]}"#
                            } else {
                                r#"{"report":[]}"#
                            },
                        );
                    }
                    // name is placed inside WHERE name = '<name>'
                    let sql = format!("'{name}'");
                    if sql.matches('\'').count() % 2 == 1 {
                        return reply(500, r#"{"error":"internal error"}"#);
                    }
                    let truthy = sql.starts_with("'Widget'")
                        && !sql.contains("'1'='2")
                        && !sql.contains("1=2")
                        && (sql == "'Widget'" || sql.contains("'1'='1") || sql.contains("sqlite_version"));
                    reply(200, if truthy { r#"{"report":[{"name":"Widget","revenue":10}]}"# } else { r#"{"report":[]}"# })
                }
                "/api/admin/users" => {
                    if !logged_in || (self.secure && role != "admin") {
                        return reply(401, r#"{"error":"access denied"}"#);
                    }
                    reply(200, r#"{"users":[{"id":1,"email":"root@shop.test"},{"id":2,"email":"a@shop.test"}]}"#)
                }
                p if p.starts_with("/api/orders/") => {
                    if !logged_in {
                        return reply(401, r#"{"error":"unauthorized"}"#);
                    }
                    let id: u64 = p.rsplit('/').next().unwrap().parse().unwrap_or(0);
                    let owner = if id.is_multiple_of(2) { user } else { user + 1 };
                    if self.secure && owner != user {
                        return reply(404, r#"{"error":"order not found"}"#);
                    }
                    reply(200, &format!(r#"{{"id":{id},"user_id":{owner},"status":"paid","total":{}}}"#, id * 100))
                }
                "/api/cart/items" => {
                    let bad = body["quantity"].as_i64().unwrap_or(1) <= 0 || body["price"].as_i64().unwrap_or(1) <= 0;
                    if self.secure && (bad || body.get("price").is_some_and(|p| p != 5990)) {
                        return reply(400, r#"{"error":"invalid quantity or price"}"#);
                    }
                    reply(201, r#"{"ok":true}"#)
                }
                "/api/checkout" => {
                    let codes = body["coupon_codes"].as_array().cloned().unwrap_or_default();
                    let applied = if self.secure {
                        codes.iter().collect::<std::collections::HashSet<_>>().len()
                    } else {
                        codes.len()
                    };
                    let discount = applied as u64 * 1000;
                    reply(201, &format!(r#"{{"subtotal":10000,"discount":{discount},"total":{}}}"#, 10000 - discount.min(10000)))
                }
                "/api/webhooks" => {
                    let target = body["url"].as_str().unwrap_or("");
                    let internal = ["127.0.0.1", "169.254", "[::1]", "localhost", "file:"].iter().any(|w| target.contains(w));
                    if self.secure && internal {
                        return reply(400, r#"{"error":"url not allowed"}"#);
                    }
                    reply(201, r#"{"ok":true}"#)
                }
                "/api/login" => reply(401, r#"{"error":"invalid credentials"}"#),
                "/api/transfer" => reply(200, r#"{"ok":true}"#),
                _ => reply(404, r#"{"error":"not found"}"#),
            }
        }
    }
    impl Sender for Shop {
        async fn send(&self, request: &Value, _timeout: u64) -> Result<Value> {
            Ok(self.answer(request))
        }
        async fn send_group(&self, requests: &[Value], _timeout: u64) -> Result<Value> {
            let results: Vec<Value> = requests
                .iter()
                .enumerate()
                .map(|(i, r)| {
                    if self.secure && i > 0 {
                        reply(409, r#"{"error":"insufficient balance"}"#)
                    } else {
                        self.answer(r)
                    }
                })
                .collect();
            Ok(json!({"ok": true, "spreadMicros": 120, "results": results}))
        }
    }

    fn entry(method: &str, url: &str, headers: Value, body: &str, shop: &Shop) -> Value {
        let request = json!({"method": method, "url": url, "headers": headers, "body": body});
        let response = shop.answer(&request);
        json!({
            "id": "e1", "method": method, "url": url, "request_headers": headers.to_string(),
            "request_body": body.as_bytes().iter().map(|b| json!(b)).collect::<Vec<_>>(),
            "status_code": response["status"], "response_headers": "{}",
            "response_body": response["responseBody"].as_str().unwrap().as_bytes().iter().map(|b| json!(b)).collect::<Vec<_>>(),
            "response_size": 10, "duration_ms": 1
        })
    }

    fn customer() -> String {
        jwt(r#"{"uid":11,"role":"customer","kind":"access"}"#)
    }
    fn bearer_headers() -> Value {
        json!({"Authorization": format!("Bearer {}", customer()), "Content-Type": "application/json"})
    }

    async fn scan(shop: &Shop, entry: &Value, checks: &[&str], ctx: &Context) -> Value {
        let checks: Vec<String> = checks.iter().map(|c| c.to_string()).collect();
        let run = run_active("mcp-test", entry, &checks, None, 120, shop, ctx).await.unwrap();
        web_server::scan::validate_run("mcp-test", &run).unwrap();
        run
    }
    fn titles(run: &Value) -> Vec<String> {
        run["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| format!("{} [{}]", f["title"].as_str().unwrap(), f["severity"].as_str().unwrap()))
            .collect()
    }
    fn statuses(run: &Value) -> Vec<String> {
        run["checks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| format!("{}={}", c["checkId"].as_str().unwrap(), c["status"].as_str().unwrap()))
            .collect()
    }

    #[tokio::test]
    async fn boolean_sql_injection_is_confirmed_and_fingerprinted() {
        for secure in [false, true] {
            let shop = Shop { secure };
            let e = entry("GET", "http://shop.test/api/report?name=Widget", bearer_headers(), "", &shop);
            let run = scan(&shop, &e, &["sql-boolean"], &Context::default()).await;
            if secure {
                assert!(run["findings"].as_array().unwrap().is_empty(), "{:?}", titles(&run));
                assert_eq!(statuses(&run), ["sql-boolean=passed"]);
            } else {
                let found = titles(&run);
                assert_eq!(found, ["SQL injection (boolean-based), SQLite [critical]"], "{found:?}");
                assert_eq!(run["findings"][0]["status"], "verified");
            }
        }
    }

    #[tokio::test]
    async fn idor_reports_objects_of_another_owner_only() {
        for secure in [false, true] {
            let shop = Shop { secure };
            let e = entry("GET", "http://shop.test/api/orders/20", bearer_headers(), "", &shop);
            let run = scan(&shop, &e, &["idor"], &Context::default()).await;
            if secure {
                assert!(run["findings"].as_array().unwrap().is_empty(), "{:?}", titles(&run));
            } else {
                // orders/19 belongs to another user; orders/21 too. orders/18 would be the caller's own.
                assert_eq!(titles(&run), ["IDOR: another user's object returned [high]"]);
                assert!(run["findings"][0]["excerpts"].to_string().contains("user_id: captured 11, neighbour 12"));
            }
        }
    }

    #[tokio::test]
    async fn auth_access_compares_a_lower_profile_without_storing_its_secret() {
        let admin = jwt(r#"{"uid":2,"role":"admin","kind":"access"}"#);
        let ctx = Context {
            profile: Some(Profile {
                name: "Customer".into(),
                headers: vec![("Authorization".into(), format!("Bearer {}", customer()))],
                cookies: vec![],
            }),
            ..Default::default()
        };
        for secure in [false, true] {
            let shop = Shop { secure };
            let e = entry("GET", "http://shop.test/api/admin/users", json!({"Authorization": format!("Bearer {admin}")}), "", &shop);
            let run = scan(&shop, &e, &["auth-access"], &ctx).await;
            if secure {
                assert!(run["findings"].as_array().unwrap().is_empty(), "{:?}", titles(&run));
            } else {
                assert_eq!(titles(&run), ["Profile 'Customer' gets the same response [high]"]);
            }
            let stored = run["evidence"].to_string();
            assert!(!stored.contains(&customer()), "profile credentials must not be stored");
            assert!(stored.contains("<profile Customer>"));
        }
    }

    #[tokio::test]
    async fn second_factor_and_refresh_tokens_are_rejected_as_access_tokens() {
        let login = format!(
            r#"{{"access_token":"{}","refresh_token":"{}","twofa_token":"{}"}}"#,
            customer(),
            jwt(r#"{"uid":11,"role":"customer","kind":"refresh"}"#),
            jwt(r#"{"uid":11,"role":"customer","kind":"2fa"}"#)
        );
        let tokens = tokens_in(&login, "/api/login");
        assert_eq!(tokens.iter().map(|t| t.key.as_str()).collect::<Vec<_>>(), ["access_token", "refresh_token", "twofa_token"]);
        let ctx = Context { tokens, ..Default::default() };
        for secure in [false, true] {
            let shop = Shop { secure };
            let e = entry("GET", "http://shop.test/api/orders/20", bearer_headers(), "", &shop);
            let run = scan(&shop, &e, &["token-type"], &ctx).await;
            if secure {
                assert!(run["findings"].as_array().unwrap().is_empty(), "{:?}", titles(&run));
            } else {
                let found = titles(&run);
                assert!(found.contains(&"2FA bypass: 'twofa_token' accepted as an access token [high]".to_string()), "{found:?}");
                assert!(found.contains(&"'refresh_token' accepted as an access token [medium]".to_string()), "{found:?}");
                assert!(!run["findings"].to_string().contains("sig"), "tokens are summarized by claims, not copied");
            }
        }
    }

    #[tokio::test]
    async fn state_changing_checks_need_explicit_permission() {
        let shop = Shop { secure: false };
        let e = entry(
            "POST",
            "http://shop.test/api/cart/items",
            bearer_headers(),
            r#"{"product_id":2,"quantity":1,"price":5990}"#,
            &shop,
        );
        let run = scan(&shop, &e, &["business-negative", "race-condition", "sql-boolean", "idor"], &Context::default()).await;
        assert!(run["findings"].as_array().unwrap().is_empty());
        assert!(statuses(&run).iter().all(|s| s.ends_with("=skipped")), "{:?}", statuses(&run));
        // Only the baseline and the restore were sent.
        assert_eq!(run["sent"], 2);
        // With no checks named, only read-only checks run.
        let defaults = run_active("mcp-test", &e, &[], None, 120, &shop, &Context::default()).await.unwrap();
        assert!(!statuses(&defaults).iter().any(|s| STATEFUL_CHECKS.iter().any(|c| s.starts_with(c))));
    }

    #[tokio::test]
    async fn business_logic_checks_find_price_quantity_coupon_and_race_flaws() {
        let ctx = Context {
            allow_state_change: true,
            race_count: 10,
            ..Default::default()
        };
        for secure in [false, true] {
            let shop = Shop { secure };
            let cart = entry(
                "POST",
                "http://shop.test/api/cart/items",
                bearer_headers(),
                r#"{"product_id":2,"quantity":1,"price":5990}"#,
                &shop,
            );
            let run = scan(&shop, &cart, &["business-negative"], &ctx).await;
            let found = titles(&run);
            if secure {
                assert!(found.is_empty(), "{found:?}");
            } else {
                assert!(found.iter().any(|t| t.starts_with("Unchecked quantity accepted (negative)")), "{found:?}");
                assert!(found.iter().any(|t| t.starts_with("Client-controlled price accepted")), "{found:?}");
            }
            let checkout = entry(
                "POST",
                "http://shop.test/api/checkout",
                bearer_headers(),
                r#"{"coupon_codes":["WELCOME10"],"shipping_address":"x"}"#,
                &shop,
            );
            let run = scan(&shop, &checkout, &["business-duplicate"], &ctx).await;
            assert_eq!(run["findings"].as_array().unwrap().len(), usize::from(!secure), "{:?}", titles(&run));
            let with_setup = Context {
                setup: Some(json!({"method":"POST","url":"http://shop.test/api/cart/items","headers":{},"body":"{\"product_id\":2,\"quantity\":1}"})),
                ..ctx.clone()
            };
            let run = scan(&shop, &checkout, &["business-duplicate"], &with_setup).await;
            assert_eq!(run["sent"], 5, "baseline, then setup before each copy; no restore replay");
            let transfer = entry("POST", "http://shop.test/api/transfer", bearer_headers(), r#"{"email":"b@shop.test","amount":100}"#, &shop);
            let run = scan(&shop, &transfer, &["race-condition"], &ctx).await;
            if secure {
                assert!(run["findings"].as_array().unwrap().is_empty());
            } else {
                assert_eq!(titles(&run), ["10 of 10 simultaneous requests succeeded [high]"]);
                assert_eq!(run["sent"], 11, "baseline and ten copies; no restore replay");
            }
        }
    }

    #[tokio::test]
    async fn ssrf_and_rate_limit_checks() {
        let ctx = Context {
            allow_state_change: true,
            ..Default::default()
        };
        for secure in [false, true] {
            let shop = Shop { secure };
            let hook = entry(
                "POST",
                "http://shop.test/api/webhooks",
                bearer_headers(),
                r#"{"url":"https://example.com/hook","event":"order.created"}"#,
                &shop,
            );
            let run = scan(&shop, &hook, &["ssrf-url"], &ctx).await;
            assert_eq!(run["findings"].as_array().unwrap().len(), usize::from(!secure), "{:?}", titles(&run));
        }
        let shop = Shop { secure: false };
        let login = entry(
            "POST",
            "http://shop.test/api/login",
            json!({"Content-Type": "application/json"}),
            r#"{"email":"a@shop.test","password":"x"}"#,
            &shop,
        );
        let run = scan(&shop, &login, &["rate-limit"], &ctx).await;
        assert_eq!(titles(&run), ["No rate limiting after 12 wrong attempts [medium]"]);
    }

    #[test]
    fn uploaded_svg_served_inline_without_csp_is_stored_xss() {
        let case = |url: &str, headers: Value, body: &str| {
            let e = json!({"id":"e1","method":"GET","url":url,"request_headers":"{}","request_body":[],"status_code":200,
                "response_headers":headers.to_string(),"response_body":body.as_bytes().iter().map(|b| json!(b)).collect::<Vec<_>>(),"response_size":body.len(),"duration_ms":1});
            let run = crate::scan::run_passive("mcp-passive", &e, &["active-content".to_string()]).unwrap();
            web_server::scan::validate_run("mcp-passive", &run).unwrap();
            titles(&run)
        };
        let svg = r#"<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>"#;
        assert_eq!(
            case("http://shop.test/uploads/avatars/a.svg", json!({"content-type":"image/svg+xml"}), svg),
            ["Stored XSS: scriptable file served inline [high]"]
        );
        assert!(case(
            "http://shop.test/uploads/avatars/a.svg",
            json!({"content-type":"image/svg+xml","content-security-policy":"sandbox"}),
            svg
        )
        .is_empty());
        assert!(case(
            "http://shop.test/uploads/avatars/a.svg",
            json!({"content-type":"image/svg+xml","content-disposition":"attachment; filename=a.svg"}),
            svg
        )
        .is_empty());
        assert!(case(
            "http://shop.test/products",
            json!({"content-type":"text/html","content-security-policy":"default-src 'self'"}),
            "<html><button onclick =\"x()\">"
        )
        .is_empty());
        assert_eq!(
            case("http://shop.test/files/report.html", json!({"content-type":"text/html"}), "<h1>hi</h1>"),
            ["Uploaded markup served inline without CSP [medium]"]
        );
    }

    #[tokio::test]
    async fn the_callers_own_neighbouring_objects_are_not_reported() {
        // Odd ids belong to the caller here, so both neighbours of 21 (20 and 22) are their own.
        struct Own;
        impl Sender for Own {
            async fn send(&self, request: &Value, _timeout: u64) -> Result<Value> {
                let id: u64 = request["url"].as_str().unwrap().rsplit('/').next().unwrap().parse().unwrap();
                Ok(reply(200, &format!(r#"{{"id":{id},"user_id":11}}"#)))
            }
        }
        let e = entry("GET", "http://shop.test/api/orders/21", bearer_headers(), "", &Shop { secure: false });
        let run = run_active("mcp-test", &e, &["idor".to_string()], None, 40, &Own, &Context::default()).await.unwrap();
        assert!(run["findings"].as_array().unwrap().is_empty(), "{:?}", titles(&run));
    }

    #[tokio::test]
    async fn one_token_per_field_is_tried() {
        let shop = Shop { secure: false };
        let mut tokens = tokens_in(&format!(r#"{{"refresh_token":"{}"}}"#, jwt(r#"{"uid":11,"kind":"refresh"}"#)), "/a");
        tokens.extend(tokens_in(&format!(r#"{{"refresh_token":"{}"}}"#, jwt(r#"{"uid":12,"kind":"refresh"}"#)), "/b"));
        let e = entry("GET", "http://shop.test/api/orders/20", bearer_headers(), "", &shop);
        let run = scan(&shop, &e, &["token-type"], &Context { tokens, ..Default::default() }).await;
        assert_eq!(titles(&run), ["'refresh_token' accepted as an access token [medium]"]);
    }

    #[test]
    fn similarity_ignores_numbers_but_not_content() {
        assert!(similar(&reply(200, r#"{"t":1798165072,"items":[1,2]}"#), &reply(200, r#"{"t":1798165999,"items":[1,2]}"#)));
        assert!(!similar(&reply(200, r#"{"report":[{"name":"Widget"}]}"#), &reply(200, r#"{"report":[]}"#)));
        assert!(!similar(&reply(200, "ok"), &reply(401, "ok")));
    }

    #[test]
    fn credentials_are_stripped_from_headers_and_query() {
        let request = json!({"method":"GET","url":"http://shop.test/a?token=abc&page=2","headers":{"Authorization":"Bearer x","Cookie":"sid=1","Accept":"*/*"},"body":""});
        let (out, removed) = strip_credentials(&request);
        assert_eq!(out["headers"], json!({"Accept":"*/*"}));
        assert_eq!(out["url"], "http://shop.test/a?page=2");
        assert_eq!(removed.len(), 3);
    }
}
