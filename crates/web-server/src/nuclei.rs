//! Runs HTTP templates written in the Nuclei YAML format.
//!
//! Templates are parsed strictly: anything this engine cannot honour is reported as a problem and
//! the template is not run, so a copied template never silently tests something else. Requests
//! only ever go to the target's own host.
use crate::nuclei_dsl::{self as dsl, Expr, Val, Vars};
use serde_json::{json, Map, Value};
use std::{
    collections::BTreeMap,
    sync::atomic::{AtomicBool, Ordering},
    sync::Arc,
    time::{Duration, Instant},
};

pub(crate) const MAX_YAML: usize = 512_000;
const METHODS: &[&str] = &["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE"];
const SEVERITIES: &[&str] = &["info", "low", "medium", "high", "critical", "unknown"];
const BODY_PREVIEW: usize = 32_000;
const USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36";

enum Test {
    Status(Vec<i64>),
    Size(Vec<i64>),
    Word { words: Vec<String>, insensitive: bool },
    Regex(Vec<regex_automata::meta::Regex>),
    Binary(Vec<Vec<u8>>),
    Dsl(Vec<(String, Expr)>),
}
struct Matcher {
    test: Test,
    part: String,
    all: bool,
    negative: bool,
    internal: bool,
    name: String,
}
enum Extract {
    Regex(Vec<(regex_automata::meta::Regex, usize)>),
    Kval(Vec<String>),
    Json(Vec<Vec<Step>>),
    Dsl(Vec<Expr>),
}
enum Step {
    Key(String),
    Index(usize),
    Each,
}
struct Extractor {
    kind: Extract,
    part: String,
    name: String,
    internal: bool,
}
enum Source {
    Path(String),
    Raw(String),
}
struct Block {
    sources: Vec<Source>,
    method: String,
    headers: Vec<(String, String)>,
    body: String,
    payloads: Vec<(String, Vec<String>)>,
    pitchfork: bool,
    matchers: Vec<Matcher>,
    all: bool,
    extractors: Vec<Extractor>,
    max_redirects: usize,
    cookies: bool,
    strict: bool,
    /// Matchers look at several responses at once (`status_code_2`, `body_1`), so they run last.
    multi: bool,
}
pub(crate) struct Template {
    blocks: Vec<Block>,
    variables: Vec<(String, String)>,
    pub(crate) oast: bool,
}
/// A parsed document. `problems` is empty exactly when the template can run.
pub(crate) struct Parsed {
    pub(crate) id: String,
    pub(crate) info: Value,
    pub(crate) requests: usize,
    pub(crate) problems: Vec<String>,
    pub(crate) warnings: Vec<String>,
    pub(crate) template: Template,
}

fn list(value: &Value) -> Vec<String> {
    match value {
        Value::Array(items) => items.iter().filter_map(scalar).collect(),
        other => scalar(other).into_iter().collect(),
    }
}
fn scalar(value: &Value) -> Option<String> {
    match value {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}
fn words(value: &Value) -> Vec<String> {
    list(value)
        .iter()
        .flat_map(|s| s.split(',').map(|t| t.trim().to_string()).collect::<Vec<_>>())
        .filter(|t| !t.is_empty())
        .collect()
}
fn numbers(value: &Value) -> Vec<i64> {
    list(value).iter().filter_map(|s| s.parse().ok()).collect()
}
fn clip(text: &str, max: usize) -> String {
    text.chars().take(max).collect()
}
pub(crate) fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 120 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') && id.as_bytes()[0].is_ascii_alphanumeric()
}

fn matcher(raw: &Value) -> Result<Matcher, String> {
    let kind = raw["type"].as_str().unwrap_or("");
    let need = |key: &str| {
        let values = list(&raw[key]);
        if values.is_empty() {
            Err(format!("{kind} matcher has no {key}"))
        } else {
            Ok(values)
        }
    };
    let test = match kind {
        "status" | "size" => {
            let values = numbers(&raw[kind]);
            if values.is_empty() || values.len() != list(&raw[kind]).len() {
                return Err(format!("{kind} matcher needs a list of numbers"));
            }
            if kind == "status" {
                Test::Status(values)
            } else {
                Test::Size(values)
            }
        }
        "word" => {
            let mut words = need("words")?;
            if raw["encoding"] == "hex" {
                words = words
                    .iter()
                    .map(|w| dsl::unhex(w).map(|b| String::from_utf8_lossy(&b).into_owned()))
                    .collect::<Result<_, _>>()?;
            }
            Test::Word {
                words,
                insensitive: raw["case-insensitive"] == true,
            }
        }
        "regex" => Test::Regex(need("regex")?.iter().map(|p| dsl::regex(p)).collect::<Result<_, _>>()?),
        "binary" => Test::Binary(need("binary")?.iter().map(|p| dsl::unhex(p)).collect::<Result<_, _>>()?),
        "dsl" => Test::Dsl(need("dsl")?.into_iter().map(|text| dsl::parse(&text).map(|e| (text, e))).collect::<Result<_, _>>()?),
        "" => return Err("matcher has no type".into()),
        other => return Err(format!("{other} matchers are not supported")),
    };
    let condition = raw["condition"].as_str().unwrap_or("or").to_ascii_lowercase();
    if !["and", "or"].contains(&condition.as_str()) {
        return Err(format!("unknown matcher condition {condition}"));
    }
    Ok(Matcher {
        test,
        part: part(raw),
        all: condition == "and",
        negative: raw["negative"] == true,
        internal: raw["internal"] == true,
        name: raw["name"].as_str().map(|s| clip(s, 100)).unwrap_or_default(),
    })
}
fn part(raw: &Value) -> String {
    let name = raw["part"].as_str().unwrap_or("body").to_ascii_lowercase().replace('-', "_");
    let (base, suffix) = match name.rsplit_once('_') {
        Some((base, n)) if !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) => (base.to_string(), format!("_{n}")),
        _ => (name, String::new()),
    };
    let base = match base.as_str() {
        "header" | "headers" | "all_headers" => "all_headers",
        "all" | "raw" | "response" => "response",
        other => other,
    };
    format!("{base}{suffix}")
}
fn json_path(text: &str) -> Result<Vec<Step>, String> {
    let bad = || format!("json extractor supports simple paths such as .data.token or .[0].id, not: {}", clip(text, 80));
    let mut rest = text.trim().strip_prefix('.').ok_or_else(bad)?;
    let mut steps = Vec::new();
    while !rest.is_empty() {
        if let Some(inner) = rest.strip_prefix('[') {
            let (index, after) = inner.split_once(']').ok_or_else(bad)?;
            steps.push(match index.trim() {
                "" => Step::Each,
                n if n.starts_with('"') && n.ends_with('"') && n.len() > 1 => Step::Key(n[1..n.len() - 1].into()),
                n => Step::Index(n.parse().map_err(|_| bad())?),
            });
            rest = after;
        } else {
            rest = rest.strip_prefix('.').unwrap_or(rest);
            let (key, after) = match rest.strip_prefix('"') {
                Some(quoted) => quoted.split_once('"').ok_or_else(bad)?,
                None => rest.split_at(rest.find(['.', '[']).unwrap_or(rest.len())),
            };
            if key.is_empty() || key.contains(|c: char| c.is_whitespace() || "|()".contains(c)) {
                return Err(bad());
            }
            steps.push(Step::Key(key.into()));
            rest = after;
        }
    }
    Ok(steps)
}
fn walk(value: &Value, steps: &[Step], out: &mut Vec<String>) {
    match steps.split_first() {
        None if value.is_null() => {}
        None => out.push(scalar(value).unwrap_or_else(|| value.to_string())),
        Some((Step::Key(key), rest)) => walk(&value[key.as_str()], rest, out),
        Some((Step::Index(index), rest)) => walk(&value[*index], rest, out),
        Some((Step::Each, rest)) => value.as_array().into_iter().flatten().take(100).for_each(|v| walk(v, rest, out)),
    }
}
fn extractor(raw: &Value) -> Result<Extractor, String> {
    let kind = raw["type"].as_str().unwrap_or("");
    let need = |key: &str| {
        let values = list(&raw[key]);
        if values.is_empty() {
            Err(format!("{kind} extractor has no {key}"))
        } else {
            Ok(values)
        }
    };
    let kind = match kind {
        "regex" => {
            let group = raw["group"].as_u64().unwrap_or(0) as usize;
            Extract::Regex(need("regex")?.iter().map(|p| dsl::regex(p).map(|r| (r, group))).collect::<Result<_, _>>()?)
        }
        "kval" => Extract::Kval(need("kval")?.iter().map(|k| k.to_ascii_lowercase().replace('-', "_")).collect()),
        "json" => Extract::Json(need("json")?.iter().map(|p| json_path(p)).collect::<Result<_, _>>()?),
        "dsl" => Extract::Dsl(need("dsl")?.iter().map(|t| dsl::parse(t)).collect::<Result<_, _>>()?),
        "" => return Err("extractor has no type".into()),
        other => return Err(format!("{other} extractors are not supported")),
    };
    Ok(Extractor {
        kind,
        part: part(raw),
        name: raw["name"].as_str().map(|s| clip(s, 100)).unwrap_or_default(),
        internal: raw["internal"] == true,
    })
}

fn block(raw: &Value, problems: &mut Vec<String>, warnings: &mut Vec<String>) -> Block {
    for (key, reason) in [
        ("unsafe", "unsafe (malformed) requests are not supported"),
        ("race", "race requests are not supported; use a Replay send group"),
        ("pipeline", "pipelined requests are not supported"),
        ("fuzzing", "fuzzing templates are not supported"),
        ("self-contained", "self-contained templates are not supported"),
        ("pre-condition", "pre-condition is not supported"),
        ("digest-username", "digest authentication is not supported"),
        ("signature", "request signing is not supported"),
    ] {
        if raw.get(key).is_some_and(|v| !v.is_null() && *v != false) {
            problems.push(reason.into());
        }
    }
    let mut sources: Vec<Source> = list(&raw["raw"]).into_iter().map(Source::Raw).collect();
    if sources.is_empty() {
        sources = list(&raw["path"]).into_iter().map(Source::Path).collect();
    }
    if sources.is_empty() {
        problems.push("a request needs path or raw".into());
    }
    for source in &sources {
        if let Source::Raw(text) = source {
            let first = text.lines().find(|l| !l.trim().is_empty() && !l.starts_with('@')).unwrap_or("");
            let method = first.split_whitespace().next().unwrap_or("");
            if !method.contains("{{") && !METHODS.contains(&method) {
                problems.push(format!("raw request starts with an unsupported method: {}", clip(first, 60)));
            }
            if text.lines().any(|l| l.starts_with("@Host") || l.starts_with("@tls-sni") || l.starts_with("@once")) {
                problems.push("@Host, @tls-sni and @once annotations are not supported".into());
            }
        }
    }
    let method = raw["method"].as_str().unwrap_or("GET").trim_matches(['{', '}']).to_ascii_uppercase();
    if !METHODS.contains(&method.as_str()) {
        problems.push(format!("unsupported method {method}"));
    }
    let mut payloads = Vec::new();
    match &raw["payloads"] {
        Value::Null => {}
        Value::Object(map) => {
            for (name, values) in map {
                if values.is_string() {
                    problems.push(format!("payload {name} uses a wordlist file; put the values in the template as a list"));
                }
                payloads.push((name.clone(), list(values)));
            }
        }
        _ => problems.push("payloads must be a map of lists".into()),
    }
    let attack = raw["attack"].as_str().unwrap_or("batteringram").to_ascii_lowercase();
    if !["batteringram", "pitchfork", "clusterbomb"].contains(&attack.as_str()) {
        problems.push(format!("unknown attack type {attack}"));
    }
    if attack == "batteringram" && payloads.len() > 1 {
        warnings.push("several payload lists without an attack type are used in parallel (pitchfork)".into());
    }
    let parsed = |key: &str| raw[key].as_array().cloned().unwrap_or_default();
    let matchers: Vec<Matcher> = parsed("matchers").iter().filter_map(|m| matcher(m).map_err(|e| problems.push(e)).ok()).collect();
    let extractors: Vec<Extractor> = parsed("extractors").iter().filter_map(|m| extractor(m).map_err(|e| problems.push(e)).ok()).collect();
    let condition = raw["matchers-condition"].as_str().unwrap_or("or").to_ascii_lowercase();
    if !["and", "or"].contains(&condition.as_str()) {
        problems.push(format!("unknown matchers-condition {condition}"));
    }
    let redirects = raw["redirects"] == true || raw["host-redirects"] == true;
    let multi = raw["req-condition"] == true || {
        let indexed = |name: &str| {
            name.rsplit_once('_')
                .is_some_and(|(base, n)| !base.starts_with("randstr") && !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        };
        matchers.iter().any(|m| match &m.test {
            Test::Dsl(list) => list.iter().any(|(_, e)| variables(e).iter().any(|v| indexed(v))),
            _ => indexed(&m.part),
        })
    };
    Block {
        sources,
        method,
        headers: raw["headers"]
            .as_object()
            .into_iter()
            .flatten()
            .filter_map(|(k, v)| Some((k.clone(), scalar(v)?)))
            .collect(),
        body: raw["body"].as_str().unwrap_or("").into(),
        payloads,
        pitchfork: attack != "clusterbomb",
        matchers,
        all: condition == "and",
        extractors,
        max_redirects: if redirects { raw["max-redirects"].as_u64().unwrap_or(10).min(10) as usize } else { 0 },
        cookies: raw["disable-cookie"] != true,
        strict: raw["skip-variables-check"] != true,
        multi,
    }
}
fn variables(expr: &Expr) -> Vec<&str> {
    match expr {
        Expr::Var(name) => vec![name],
        Expr::Lit(_) => vec![],
        Expr::Call(_, args) => args.iter().flat_map(variables).collect(),
        Expr::Not(e) | Expr::Neg(e) => variables(e),
        Expr::Bin(_, a, b) => variables(a).into_iter().chain(variables(b)).collect(),
    }
}

/// `Err` is `(message, line)`: the text is not a template at all. Everything else is in `problems`.
pub(crate) fn parse(yaml: &str) -> Result<Parsed, (String, Option<usize>)> {
    let fail = |message: &str| (message.to_string(), None);
    if yaml.len() > MAX_YAML {
        return Err(fail("A template can be at most 512 KB"));
    }
    let mut documents = Vec::new();
    for document in serde_yaml_ng::Deserializer::from_str(yaml) {
        let value = <Value as serde::Deserialize>::deserialize(document).map_err(|e| (format!("Invalid YAML: {e}"), e.location().map(|l| l.line())))?;
        if !value.is_null() {
            documents.push(value);
        }
        if documents.len() > 1 {
            return Err(fail("Put one template in each file (found more than one YAML document)"));
        }
    }
    let raw = documents.pop().filter(Value::is_object).ok_or_else(|| fail("A template needs id, info and http"))?;
    let id = raw["id"].as_str().map(str::trim).unwrap_or("").to_string();
    if id.is_empty() {
        return Err(fail("The template has no id"));
    }
    if !valid_id(&id) {
        return Err(fail("id may only contain letters, digits, - and _ (at most 120 characters)"));
    }
    let info = &raw["info"];
    if !info.is_object() {
        return Err(fail("The template has no info section"));
    }
    let (mut problems, mut warnings) = (Vec::new(), Vec::new());
    let severity = info["severity"].as_str().unwrap_or("unknown").trim().to_ascii_lowercase();
    if !SEVERITIES.contains(&severity.as_str()) {
        warnings.push(format!("unknown severity {}; treated as info", clip(&severity, 40)));
    }
    let class = &info["classification"];
    let cvss = class["cvss-metrics"].as_str().unwrap_or("").trim();
    let details = json!({
        "name": info["name"].as_str().filter(|s| !s.trim().is_empty()).map(|s| clip(s.trim(), 200)).unwrap_or_else(|| id.clone()),
        "severity": if SEVERITIES.contains(&severity.as_str()) { severity.as_str() } else { "unknown" },
        "description": info["description"].as_str().map(|s| clip(s.trim(), 4000)).unwrap_or_default(),
        "impact": info["impact"].as_str().map(|s| clip(s.trim(), 4000)).unwrap_or_default(),
        "remediation": info["remediation"].as_str().map(|s| clip(s.trim(), 4000)).unwrap_or_default(),
        "authors": words(&info["author"]),
        "tags": words(&info["tags"]).into_iter().take(40).collect::<Vec<_>>(),
        "references": list(&info["reference"]).iter().flat_map(|s| s.lines().map(|l| clip(l.trim(), 500)).collect::<Vec<_>>()).filter(|s| !s.is_empty()).take(20).collect::<Vec<_>>(),
        "cwe": words(&class["cwe-id"]).first().cloned().unwrap_or_default(),
        "cve": words(&class["cve-id"]).first().cloned().unwrap_or_default(),
        "cvss": clip(cvss, 100),
    });
    for key in [
        "flow",
        "workflows",
        "code",
        "javascript",
        "headless",
        "network",
        "tcp",
        "dns",
        "ssl",
        "websocket",
        "whois",
        "file",
        "self-contained",
    ] {
        if raw.get(key).is_some_and(|v| !v.is_null() && *v != false) {
            problems.push(format!("{key} is not supported; only http templates run in Slurp"));
        }
    }
    let requests = raw["http"].as_array().or_else(|| raw["requests"].as_array()).cloned().unwrap_or_default();
    if requests.is_empty() {
        problems.push("the template has no http requests".into());
    }
    let blocks: Vec<Block> = requests.iter().map(|r| block(r, &mut problems, &mut warnings)).collect();
    if !blocks.iter().any(|b| b.matchers.iter().any(|m| !m.internal) || b.extractors.iter().any(|e| !e.internal)) && problems.is_empty() {
        problems.push("the template has no matchers, so it can never report anything".into());
    }
    let count = blocks
        .iter()
        .map(|b| {
            let sizes = b.payloads.iter().map(|(_, v)| v.len());
            let combinations = if b.payloads.is_empty() {
                1
            } else if b.pitchfork {
                sizes.min().unwrap_or(1)
            } else {
                sizes.fold(1usize, |a, n| a.saturating_mul(n))
            };
            b.sources.len().saturating_mul(combinations)
        })
        .fold(0usize, usize::saturating_add);
    problems.dedup();
    Ok(Parsed {
        id,
        info: details,
        requests: count,
        problems,
        warnings,
        template: Template {
            blocks,
            variables: raw["variables"]
                .as_object()
                .into_iter()
                .flatten()
                .filter_map(|(k, v)| Some((k.clone(), scalar(v)?)))
                .collect(),
            oast: yaml.contains("interactsh"),
        },
    })
}

pub(crate) struct Target {
    pub(crate) url: reqwest::Url,
    /// Sent with every request unless the template sets the same header (authentication).
    pub(crate) headers: Vec<(String, String)>,
}
pub(crate) struct Options {
    pub(crate) timeout: Duration,
    /// Pause between requests.
    pub(crate) delay: Duration,
    pub(crate) max_requests: usize,
    pub(crate) deadline: Instant,
    pub(crate) cancelled: Arc<AtomicBool>,
}
#[derive(Default)]
pub(crate) struct Outcome {
    pub(crate) matched: bool,
    /// What matched, in words.
    pub(crate) reasons: Vec<String>,
    pub(crate) extracted: Vec<String>,
    /// The requests behind the match, or the last one sent.
    pub(crate) exchanges: Vec<Value>,
    pub(crate) url: String,
    pub(crate) method: String,
    pub(crate) sent: usize,
    /// Requests that were not sent or failed.
    pub(crate) notes: Vec<String>,
}
impl Outcome {
    fn note(&mut self, text: String) {
        if self.notes.len() < 10 && !self.notes.contains(&text) {
            self.notes.push(clip(&text, 300));
        }
    }
}

struct Prepared {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    body: String,
    timeout: Option<Duration>,
}
fn authority(url: &reqwest::Url) -> String {
    let host = url.host_str().unwrap_or("");
    url.port().map(|p| format!("{host}:{p}")).unwrap_or_else(|| host.into())
}
/// Split an absolute URL without normalizing its path, and refuse any other host.
fn target_of(text: &str, base: &reqwest::Url, prefix: bool) -> Result<String, String> {
    let text = text.trim();
    let raw = if let Some(at) = text.find("://").filter(|_| text.starts_with("http")) {
        let rest = &text[at + 3..];
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let origin = reqwest::Url::parse(&text[..at + 3 + end]).map_err(|_| format!("invalid URL {}", clip(text, 100)))?;
        if origin.origin() != base.origin() || !origin.username().is_empty() {
            return Err(format!("{} is not the target host, so the request was not sent", authority(&origin)));
        }
        rest[end..].to_string()
    } else if prefix && text.starts_with('/') {
        format!("{}{text}", base.path().trim_end_matches('/'))
    } else {
        text.to_string()
    };
    let raw = raw.split('#').next().unwrap_or("");
    let mut out = if raw.starts_with('/') { String::new() } else { "/".to_string() };
    for byte in raw.bytes() {
        if byte <= b' ' || byte >= 0x7f {
            out.push_str(&format!("%{byte:02X}"));
        } else {
            out.push(byte as char);
        }
    }
    Ok(out)
}
fn prepare(block: &Block, source: &Source, vars: &Vars, base: &reqwest::Url) -> Result<Prepared, String> {
    let fill = |text: &str| dsl::interpolate(text, vars, block.strict);
    match source {
        Source::Path(path) => Ok(Prepared {
            method: block.method.clone(),
            target: target_of(&fill(path)?, base, false)?,
            headers: block.headers.iter().map(|(k, v)| Ok((fill(k)?, fill(v)?))).collect::<Result<_, String>>()?,
            body: fill(&block.body)?,
            timeout: None,
        }),
        Source::Raw(raw) => {
            let text = fill(raw)?.replace("\r\n", "\n");
            let mut timeout = None;
            let mut rest = text.trim_start();
            while let Some(line) = rest.strip_prefix('@') {
                let (annotation, after) = line.split_once('\n').unwrap_or((line, ""));
                if let Some(value) = annotation.strip_prefix("timeout:") {
                    timeout = value.trim().trim_end_matches('s').parse::<u64>().ok().map(|s| Duration::from_secs(s.clamp(1, 60)));
                }
                rest = after.trim_start();
            }
            let (head, body) = rest.split_once("\n\n").unwrap_or((rest, ""));
            let mut lines = head.lines();
            let first = lines.next().unwrap_or("").trim();
            let (method, target) = first.split_once(' ').ok_or("raw request has no request line")?;
            let target = target.rfind(" HTTP/").map(|at| &target[..at]).unwrap_or(target);
            let method = method.to_ascii_uppercase();
            if !METHODS.contains(&method.as_str()) {
                return Err(format!("unsupported method {}", clip(&method, 20)));
            }
            let headers: Vec<(String, String)> = lines.filter_map(|l| l.split_once(':')).map(|(k, v)| (k.trim().to_string(), v.trim().to_string())).collect();
            let multipart = headers
                .iter()
                .any(|(k, v)| k.eq_ignore_ascii_case("content-type") && v.to_ascii_lowercase().starts_with("multipart/"));
            Ok(Prepared {
                method,
                target: target_of(target, base, true)?,
                headers,
                body: if multipart { body.replace('\n', "\r\n") } else { body.trim_end_matches('\n').into() },
                timeout,
            })
        }
    }
}

fn combinations(block: &Block, limit: usize) -> Vec<Vec<(String, String)>> {
    if block.payloads.is_empty() {
        return vec![Vec::new()];
    }
    let pick = |indexes: &[usize]| block.payloads.iter().zip(indexes).map(|((name, values), i)| (name.clone(), values[*i].clone())).collect();
    if block.pitchfork {
        let count = block.payloads.iter().map(|(_, v)| v.len()).min().unwrap_or(0).min(limit);
        return (0..count).map(|i| pick(&vec![i; block.payloads.len()])).collect();
    }
    let total = block.payloads.iter().fold(1usize, |a, (_, v)| a.saturating_mul(v.len())).min(limit);
    (0..total)
        .map(|mut n| {
            let mut indexes = vec![0; block.payloads.len()];
            for (slot, (_, values)) in indexes.iter_mut().zip(&block.payloads).rev() {
                *slot = n % values.len();
                n /= values.len();
            }
            pick(&indexes)
        })
        .collect()
}

fn canonical(name: &str) -> String {
    name.split('-')
        .map(|p| p.chars().next().map(|c| c.to_ascii_uppercase().to_string() + &p[c.len_utf8()..]).unwrap_or_default())
        .collect::<Vec<_>>()
        .join("-")
}
/// Expose a response to matchers, extractors and later requests; `index` adds `body_1` style names.
fn expose(vars: &mut Vars, response: &Value, index: Option<usize>) {
    let mut headers = format!("HTTP/1.1 {} {}\r\n", response["status"], response["statusText"].as_str().unwrap_or(""));
    let mut fields: BTreeMap<String, Val> = BTreeMap::new();
    for (name, value) in response["responseHeaders"].as_object().into_iter().flatten() {
        let value = value.as_str().unwrap_or("");
        fields.insert(name.to_ascii_lowercase().replace('-', "_"), Val::str(value));
        if name != "set-cookie" {
            headers.push_str(&format!("{}: {value}\r\n", canonical(name)));
        }
    }
    for cookie in response["setCookies"].as_array().into_iter().flatten().filter_map(Value::as_str) {
        headers.push_str(&format!("Set-Cookie: {cookie}\r\n"));
    }
    let body = response["responseBody"].as_str().unwrap_or("");
    fields.insert("response".into(), Val::str(format!("{headers}\r\n{body}")));
    fields.insert("raw".into(), fields["response"].clone());
    fields.insert("all_headers".into(), Val::str(&headers));
    fields.insert("header".into(), fields["all_headers"].clone());
    fields.insert("status_code".into(), Val::Num(response["status"].as_f64().unwrap_or(0.0)));
    fields.insert("content_length".into(), Val::Num(body.len() as f64));
    fields.insert("duration".into(), Val::Num(response["duration"].as_f64().unwrap_or(0.0) / 1000.0));
    fields.entry("content_type".into()).or_insert_with(|| Val::str(""));
    fields.entry("location".into()).or_insert_with(|| Val::str(""));
    fields.entry("server".into()).or_insert_with(|| Val::str(""));
    fields.insert("body".into(), Val::str(body));
    for (name, value) in fields {
        if let Some(index) = index {
            vars.insert(format!("{name}_{index}"), value.clone());
        }
        vars.insert(name, value);
    }
}

fn check(matcher: &Matcher, vars: &Vars) -> (bool, String) {
    let source = vars.get(&matcher.part).map(Val::text).unwrap_or_default();
    let number = |name: &str| vars.get(name).and_then(|v| v.text().parse::<i64>().ok()).unwrap_or(-1);
    // Every test yields one result per listed value; `condition` combines them.
    let results: Vec<(bool, String)> = match &matcher.test {
        Test::Status(codes) => {
            let status = number(
                &matcher
                    .part
                    .rsplit_once('_')
                    .filter(|(_, n)| n.bytes().all(|b| b.is_ascii_digit()))
                    .map(|(_, n)| format!("status_code_{n}"))
                    .unwrap_or_else(|| "status_code".into()),
            );
            vec![(codes.contains(&status), format!("status {status}"))]
        }
        Test::Size(sizes) => vec![(sizes.contains(&(source.len() as i64)), format!("size {}", source.len()))],
        Test::Word { words, insensitive } => {
            let haystack = if *insensitive { source.to_lowercase() } else { source };
            words
                .iter()
                .map(|word| {
                    let word = dsl::interpolate(word, vars, false).unwrap_or_else(|_| word.clone());
                    (
                        haystack.contains(&if *insensitive { word.to_lowercase() } else { word.clone() }),
                        format!("{} contains \"{}\"", matcher.part, clip(&word, 200)),
                    )
                })
                .collect()
        }
        Test::Regex(patterns) => patterns
            .iter()
            .map(|re| match re.find(source.as_bytes()) {
                Some(m) => (true, format!("{} matches \"{}\"", matcher.part, clip(&source[m.range()], 200))),
                None => (false, String::new()),
            })
            .collect(),
        Test::Binary(values) => values
            .iter()
            .map(|bytes| {
                (
                    !bytes.is_empty() && source.as_bytes().windows(bytes.len()).any(|w| w == bytes),
                    format!("{} contains bytes {}", matcher.part, clip(&dsl::hex(bytes), 80)),
                )
            })
            .collect(),
        Test::Dsl(list) => list.iter().map(|(text, expr)| (dsl::eval(expr, vars).is_ok_and(|v| v.truthy()), clip(text, 200))).collect(),
    };
    let hit = if matcher.all { results.iter().all(|r| r.0) } else { results.iter().any(|r| r.0) };
    if matcher.negative {
        return (!hit, format!("{} does not match the excluded pattern", matcher.part));
    }
    (hit, results.into_iter().filter(|r| r.0).map(|r| r.1).collect::<Vec<_>>().join("; "))
}
fn extract(extractor: &Extractor, vars: &Vars) -> Vec<String> {
    let source = || vars.get(&extractor.part).map(Val::text).unwrap_or_default();
    let mut out = Vec::new();
    match &extractor.kind {
        Extract::Regex(patterns) => {
            let source = source();
            for (re, group) in patterns {
                for captures in re.captures_iter(source.as_bytes()).take(20) {
                    out.extend(captures.get_group(*group).map(|s| source[s.range()].to_string()));
                }
            }
        }
        Extract::Kval(keys) => {
            for key in keys {
                let cookie = || {
                    let headers = vars.get("all_headers").map(Val::text).unwrap_or_default();
                    let found = headers
                        .lines()
                        .filter_map(|l| l.strip_prefix("Set-Cookie: ")?.split(';').next()?.split_once('='))
                        .find(|(k, _)| k.to_ascii_lowercase().replace('-', "_") == *key);
                    found.map(|(_, v)| v.to_string())
                };
                out.extend(vars.get(key).map(Val::text).filter(|v| !v.is_empty()).or_else(cookie));
            }
        }
        Extract::Json(paths) => {
            if let Ok(value) = serde_json::from_str::<Value>(&source()) {
                paths.iter().for_each(|steps| walk(&value, steps, &mut out));
            }
        }
        Extract::Dsl(list) => out.extend(list.iter().filter_map(|e| dsl::eval(e, vars).ok()).map(|v| v.text())),
    }
    let mut seen = std::collections::HashSet::new();
    out.retain(|v| !v.is_empty() && seen.insert(v.clone()));
    out.truncate(20);
    out
}

fn evidence(target: &Target, request: &Prepared, headers: &[(String, String)], label: &str, result: &Result<Value, String>) -> Value {
    let mut fields = Map::new();
    for (name, value) in headers {
        fields.insert(name.clone(), json!(value));
    }
    let mut out = json!({
        "label": clip(label, 190), "timestamp": chrono::Utc::now().to_rfc3339(),
        "request": {"method": request.method, "url": format!("{}://{}{}", target.url.scheme(), authority(&target.url), request.target), "headers": fields, "body": request.body},
        "setCookies": [], "duration": 0, "size": 0, "truncated": false
    });
    match result {
        Ok(response) => {
            let body = response["responseBody"].as_str().unwrap_or("");
            let mut end = body.len().min(BODY_PREVIEW);
            while !body.is_char_boundary(end) {
                end -= 1;
            }
            out["response"] = json!({"status": response["status"], "responseHeaders": response["responseHeaders"], "responseBody": &body[..end]});
            out["duration"] = response["duration"].clone();
            out["size"] = json!(response["size"].as_u64().unwrap_or(0).min(2_000_000));
            out["setCookies"] = response["setCookies"].clone();
            out["truncated"] = json!(end < body.len());
        }
        Err(error) => out["error"] = json!(clip(error, 1000)),
    }
    out
}

struct Session<'a> {
    id: &'a str,
    target: &'a Target,
    options: &'a Options,
    jar: BTreeMap<String, String>,
    outcome: Outcome,
}
impl Session<'_> {
    fn halted(&mut self) -> bool {
        if self.options.cancelled.load(Ordering::Relaxed) {
            self.outcome.note("stopped".into());
        } else if Instant::now() >= self.options.deadline {
            self.outcome.note("time limit reached".into());
        } else if self.outcome.sent >= self.options.max_requests {
            self.outcome.note(format!("limit of {} requests reached", self.options.max_requests));
        } else {
            return false;
        }
        true
    }
    async fn send(&mut self, block: &Block, mut request: Prepared) -> Option<(Value, Result<Value, String>)> {
        let mut redirects = 0;
        loop {
            if self.halted() {
                return None;
            }
            let mut headers = request.headers.clone();
            let has = |headers: &[(String, String)], name: &str| headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(name));
            // The template's own Host is only kept when it differs from the target.
            headers.retain(|(k, v)| !(k.eq_ignore_ascii_case("host") && *v == authority(&self.target.url)));
            for (name, value) in &self.target.headers {
                if !has(&headers, name) {
                    headers.push((name.clone(), value.clone()));
                }
            }
            if !has(&headers, "user-agent") {
                headers.push(("User-Agent".into(), USER_AGENT.into()));
            }
            if block.cookies && !self.jar.is_empty() {
                let stored = self.jar.iter().map(|(k, v)| format!("{k}={v}"));
                match headers.iter_mut().find(|(k, _)| k.eq_ignore_ascii_case("cookie")) {
                    Some((_, value)) => {
                        let own: Vec<String> = value.split(';').map(|p| p.trim().to_string()).filter(|p| !p.is_empty()).collect();
                        let names: Vec<&str> = own.iter().map(|p| p.split('=').next().unwrap_or("")).collect();
                        let extra: Vec<String> = stored.filter(|p| !names.contains(&p.split('=').next().unwrap_or(""))).collect();
                        *value = own.iter().cloned().chain(extra).collect::<Vec<_>>().join("; ");
                    }
                    None => headers.push(("Cookie".into(), stored.collect::<Vec<_>>().join("; "))),
                }
            }
            if request.target.len() + self.target.url.as_str().len() > 4000 || request.body.len() > 1_000_000 {
                self.outcome.note("request is too large".into());
                return None;
            }
            if self.outcome.sent > 0 && !self.options.delay.is_zero() {
                tokio::time::sleep(self.options.delay).await;
            }
            let left = self.options.deadline.saturating_duration_since(Instant::now());
            let timeout = request.timeout.unwrap_or(self.options.timeout).min(left.max(Duration::from_millis(1)));
            self.outcome.sent += 1;
            let result = crate::race_sender::send_exact(&self.target.url, &request.method, &request.target, &headers, &request.body, timeout).await;
            let shown = evidence(self.target, &request, &headers, &format!("Nuclei {} #{}", self.id, self.outcome.sent), &result);
            self.outcome.url = shown["request"]["url"].as_str().unwrap_or("").into();
            self.outcome.method = request.method.clone();
            let Ok(response) = &result else {
                self.outcome.note(format!("request failed: {}", result.as_ref().unwrap_err()));
                return Some((shown, result));
            };
            for cookie in response["setCookies"].as_array().into_iter().flatten().filter_map(Value::as_str) {
                if let Some((name, value)) = cookie.split(';').next().and_then(|p| p.split_once('=')) {
                    self.jar.insert(name.trim().into(), value.trim().into());
                }
            }
            let location = response["responseHeaders"]["location"]
                .as_str()
                .filter(|_| matches!(response["status"].as_u64(), Some(301 | 302 | 303 | 307 | 308)));
            let next = location.filter(|_| redirects < block.max_redirects).and_then(|l| {
                let current = reqwest::Url::parse(&self.outcome.url).ok()?;
                target_of(current.join(l).ok()?.as_str(), &self.target.url, false).ok()
            });
            let Some(next) = next else { return Some((shown, result)) };
            redirects += 1;
            request.target = next;
            if !matches!(response["status"].as_u64(), Some(307 | 308)) && request.method != "HEAD" {
                request.method = "GET".into();
                request.body = String::new();
                request.headers.retain(|(k, _)| !k.eq_ignore_ascii_case("content-type"));
            }
        }
    }
}

pub(crate) async fn run(id: &str, template: &Template, target: &Target, options: &Options, oast: Option<&crate::oast::Collector>) -> Outcome {
    let mut session = Session {
        id,
        target,
        options,
        jar: BTreeMap::new(),
        outcome: Outcome::default(),
    };
    let base = target.url.as_str().split(['?', '#']).next().unwrap_or("").trim_end_matches('/').to_string();
    let host = target.url.host_str().unwrap_or("").to_string();
    let mut vars = Vars::new();
    for (name, value) in [
        ("BaseURL", base),
        ("RootURL", format!("{}://{}", target.url.scheme(), authority(&target.url))),
        ("Hostname", authority(&target.url)),
        ("Host", host.clone()),
        ("FQDN", host),
        ("Port", target.url.port_or_known_default().unwrap_or(80).to_string()),
        ("Path", target.url.path().trim_end_matches('/').to_string()),
        ("Scheme", target.url.scheme().to_string()),
        ("randstr", dsl::random_text(27)),
    ] {
        vars.insert(name.into(), Val::str(value));
    }
    for n in 0..10 {
        vars.insert(format!("randstr_{n}"), Val::str(dsl::random_text(27)));
    }
    vars.insert("rand_int".into(), Val::Num(chrono::Utc::now().timestamp_subsec_micros() as f64));
    let mut callback = None;
    if template.oast {
        match oast.filter(|o| o.available()).and_then(|o| o.issue_url().ok()) {
            Some((probe, url)) => {
                vars.insert("interactsh-url".into(), Val::str(url.split_once("://").map(|(_, u)| u).unwrap_or(&url)));
                callback = Some(probe);
            }
            None => {
                session
                    .outcome
                    .note("needs an out-of-band callback server (interactsh); Slurp's OAST collector is not enabled".into());
                return session.outcome;
            }
        }
    }
    // Variables may use each other in any order; keep resolving while it makes progress.
    let mut pending: Vec<&(String, String)> = template.variables.iter().collect();
    loop {
        let before = pending.len();
        pending.retain(|(name, text)| match dsl::interpolate(text, &vars, true) {
            Ok(value) => {
                vars.insert(name.clone(), Val::str(value));
                false
            }
            Err(_) => true,
        });
        if pending.is_empty() || pending.len() == before {
            break;
        }
    }
    let mut history: Vec<Value> = Vec::new();
    for block in &template.blocks {
        let mut shown: Vec<Value> = Vec::new();
        let mut index = 0;
        for combination in combinations(block, options.max_requests) {
            let mut vars_now = vars.clone();
            for (name, value) in &combination {
                vars_now.insert(name.clone(), Val::str(dsl::interpolate(value, &vars_now, false).unwrap_or_else(|_| value.clone())));
            }
            if block.multi {
                index = 0;
                shown.clear();
            }
            for (at, source) in block.sources.iter().enumerate() {
                let request = match prepare(block, source, &vars_now, &target.url) {
                    Ok(request) => request,
                    Err(error) => {
                        session.outcome.note(error);
                        continue;
                    }
                };
                let Some((exchange, result)) = session.send(block, request).await else {
                    return finish(session, history, shown);
                };
                index += 1;
                if !block.multi {
                    shown.clear();
                }
                shown.push(exchange);
                let Ok(response) = result else { continue };
                expose(&mut vars_now, &response, Some(index));
                if let (Some(probe), Some(collector)) = (&callback, oast) {
                    // Give the target a moment to call back.
                    let mut lines = collector.callbacks(probe);
                    for _ in 0..6 {
                        if !lines.is_empty() || options.cancelled.load(Ordering::Relaxed) {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(500)).await;
                        lines = collector.callbacks(probe);
                    }
                    let lines = Val::str(lines.join("\n"));
                    vars_now.insert("interactsh_protocol".into(), lines.clone());
                    vars_now.insert("interactsh_request".into(), lines);
                }
                let mut extracted = Vec::new();
                for extractor in &block.extractors {
                    let values = extract(extractor, &vars_now);
                    if let Some(first) = values.first().filter(|_| !extractor.name.is_empty()) {
                        vars_now.insert(extractor.name.clone(), Val::str(first));
                        vars.insert(extractor.name.clone(), Val::str(first));
                    }
                    if !extractor.internal {
                        extracted.extend(values.into_iter().map(|v| {
                            if extractor.name.is_empty() {
                                clip(&v, 500)
                            } else {
                                format!("{}: {}", extractor.name, clip(&v, 500))
                            }
                        }));
                    }
                }
                if block.multi && at + 1 < block.sources.len() {
                    session.outcome.extracted.extend(extracted);
                    continue;
                }
                let results: Vec<(bool, String)> = block.matchers.iter().map(|m| check(m, &vars_now)).collect();
                let hit = if block.matchers.is_empty() {
                    !extracted.is_empty()
                } else if block.all {
                    results.iter().all(|r| r.0)
                } else {
                    results.iter().any(|r| r.0)
                };
                let internal = !block.matchers.is_empty() && block.matchers.iter().all(|m| m.internal);
                if hit && !internal {
                    for (matcher, (_, why)) in block.matchers.iter().zip(&results).filter(|(_, r)| r.0) {
                        session
                            .outcome
                            .reasons
                            .push(if matcher.name.is_empty() { why.clone() } else { format!("{}: {why}", matcher.name) });
                    }
                    if !combination.is_empty() {
                        session.outcome.reasons.push(format!(
                            "payload {}",
                            combination.iter().map(|(k, v)| format!("{k}={}", clip(v, 200))).collect::<Vec<_>>().join(", ")
                        ));
                    }
                    session.outcome.extracted.extend(extracted);
                    session.outcome.matched = true;
                    return finish(session, history, shown);
                }
            }
        }
        // Later requests may use this block's responses.
        history.extend(shown.pop());
    }
    finish(session, history, Vec::new())
}
fn finish(mut session: Session<'_>, mut history: Vec<Value>, shown: Vec<Value>) -> Outcome {
    if !session.outcome.matched {
        session.outcome.extracted.clear();
    }
    history.extend(shown);
    let skip = history.len().saturating_sub(6);
    session.outcome.exchanges = history.split_off(skip);
    session.outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Answers with the raw request it received, except for a few special paths.
    async fn server() -> (reqwest::Url, Arc<std::sync::Mutex<Vec<String>>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = reqwest::Url::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        let seen: Arc<std::sync::Mutex<Vec<String>>> = Arc::default();
        let log = seen.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut buffer = vec![0; 16384];
                let n = stream.read(&mut buffer).await.unwrap();
                let request = String::from_utf8_lossy(&buffer[..n]).into_owned();
                let line = request.lines().next().unwrap_or("").to_string();
                log.lock().unwrap().push(request.clone());
                let (status, headers, body) = match line.split(' ').nth(1).unwrap_or("") {
                    "/static/../../etc/passwd" => ("200 OK", "", "root:x:0:0:root:/root:/bin/sh".to_string()),
                    "/login" if request.contains("user=admin&pass=letmein") => ("302 Found", "Location: /home\r\nSet-Cookie: sid=s3cr3t; Path=/\r\n", String::new()),
                    "/token" => ("200 OK", "Content-Type: application/json\r\n", r#"{"data":{"csrf":"abc123"}}"#.into()),
                    "/admin" if request.contains("X-Csrf: abc123") => ("200 OK", "", "Admin panel".into()),
                    "/home" if request.contains("Cookie: sid=s3cr3t") => ("200 OK", "", "Welcome back".into()),
                    "/away" => ("302 Found", "Location: http://evil.test/x\r\n", String::new()),
                    _ => ("404 Not Found", "X-Powered-By: Slurp Lab\r\n", "missing".into()),
                };
                let _ = stream
                    .write_all(format!("HTTP/1.1 {status}\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes())
                    .await;
            }
        });
        (url, seen)
    }
    async fn go(yaml: &str, url: &reqwest::Url) -> Outcome {
        let parsed = parse(yaml).unwrap();
        assert!(parsed.problems.is_empty(), "{:?}", parsed.problems);
        let target = Target {
            url: url.clone(),
            headers: vec![],
        };
        let options = Options {
            timeout: Duration::from_secs(5),
            delay: Duration::ZERO,
            max_requests: 50,
            deadline: Instant::now() + Duration::from_secs(20),
            cancelled: Arc::default(),
        };
        run(&parsed.id, &parsed.template, &target, &options, None).await
    }
    const HEAD: &str = "id: t\ninfo: {name: T, author: a, severity: high}\nhttp:\n";

    #[tokio::test]
    async fn keeps_dot_segments_and_matches_and_conditions() {
        let (url, seen) = server().await;
        let out = go(
            &format!("{HEAD}  - method: GET\n    path: ['{{{{BaseURL}}}}/no', '{{{{BaseURL}}}}/static/../../etc/passwd']\n    matchers-condition: and\n    matchers:\n      - {{type: status, status: [200]}}\n      - {{type: regex, regex: ['root:.*:0:0:']}}\n"),
            &url,
        )
        .await;
        assert!(out.matched);
        assert_eq!(out.sent, 2);
        assert!(out.url.ends_with("/static/../../etc/passwd"));
        assert_eq!(out.exchanges.len(), 1);
        assert!(out.reasons.iter().any(|r| r.contains("root:x:0:0:")), "{:?}", out.reasons);
        assert!(seen.lock().unwrap()[1].starts_with("GET /static/../../etc/passwd HTTP/1.1\r\n"));
    }
    #[tokio::test]
    async fn raw_requests_with_clusterbomb_payloads_cookies_and_redirects() {
        let (url, _) = server().await;
        let out = go(
            &format!("{HEAD}  - raw:\n      - |\n        POST /login HTTP/1.1\n        Host: {{{{Hostname}}}}\n        Content-Type: application/x-www-form-urlencoded\n\n        user={{{{user}}}}&pass={{{{pass}}}}\n    attack: clusterbomb\n    payloads:\n      user: [root, admin]\n      pass: ['123', letmein]\n    redirects: true\n    matchers:\n      - {{type: word, words: [welcome], case-insensitive: true}}\n"),
            &url,
        )
        .await;
        assert!(out.matched, "{:?}", out.notes);
        assert_eq!(out.sent, 5, "four logins and one redirect");
        assert!(out.reasons.iter().any(|r| r.contains("pass=letmein, user=admin")), "{:?}", out.reasons);
    }
    #[tokio::test]
    async fn extractors_feed_later_requests_and_indexed_dsl() {
        let (url, _) = server().await;
        let chained = go(
            &format!("{HEAD}  - method: GET\n    path: ['{{{{BaseURL}}}}/token']\n    extractors:\n      - {{type: json, name: csrf, internal: true, json: ['.data.csrf']}}\n  - method: GET\n    path: ['{{{{BaseURL}}}}/admin']\n    headers: {{X-Csrf: '{{{{csrf}}}}'}}\n    matchers:\n      - {{type: word, words: [Admin panel]}}\n"),
            &url,
        )
        .await;
        assert!(chained.matched);
        assert_eq!(chained.exchanges.len(), 2, "evidence includes the step that gave the token");
        let indexed = go(
            &format!("{HEAD}  - method: GET\n    path: ['{{{{BaseURL}}}}/token', '{{{{BaseURL}}}}/none']\n    matchers:\n      - {{type: dsl, dsl: ['status_code_1 == 200 && status_code_2 == 404 && contains(x_powered_by_2, \"Slurp\")']}}\n"),
            &url,
        )
        .await;
        assert!(indexed.matched);
        assert_eq!(indexed.exchanges.len(), 2);
    }
    #[tokio::test]
    async fn never_leaves_the_target_host() {
        let (url, seen) = server().await;
        let out = go(&format!("{HEAD}  - method: GET\n    path: ['http://evil.test/x', '{{{{BaseURL}}}}.evil.test/x', '{{{{BaseURL}}}}@evil.test/', '{{{{BaseURL}}}}/{{{{missing}}}}']\n    matchers: [{{type: status, status: [200]}}]\n"), &url).await;
        assert_eq!(out.sent, 0);
        assert!(out.notes.iter().any(|n| n.contains("not the target host")), "{:?}", out.notes);
        assert!(out.notes.iter().any(|n| n.contains("missing")));
        let away = go(
            &format!("{HEAD}  - method: GET\n    path: ['{{{{BaseURL}}}}/away']\n    redirects: true\n    matchers: [{{type: status, status: [302]}}]\n"),
            &url,
        )
        .await;
        assert!(away.matched && away.sent == 1);
        assert_eq!(seen.lock().unwrap().len(), 1);
    }
    #[test]
    fn reports_why_a_template_cannot_run() {
        for (yaml, wanted) in [
            ("  - raw: ['GET / HTTP/1.1']\n    unsafe: true\n    matchers: [{type: status, status: [200]}]\n", "unsafe"),
            ("  - path: ['{{BaseURL}}']\n    matchers: [{type: xpath, xpath: ['//a']}]\n", "xpath"),
            ("  - path: ['{{BaseURL}}']\n    matchers: [{type: dsl, dsl: ['jarm(\"x\")']}]\n", "jarm"),
            (
                "  - path: ['{{BaseURL}}']\n    payloads: {p: words.txt}\n    matchers: [{type: status, status: [200]}]\n",
                "wordlist",
            ),
            ("  - path: ['{{BaseURL}}']\n", "no matchers"),
        ] {
            let parsed = parse(&format!("{HEAD}{yaml}")).unwrap();
            assert!(parsed.problems.iter().any(|p| p.contains(wanted)), "{wanted}: {:?}", parsed.problems);
        }
        assert!(parse("id: x\ninfo: {name: a}\ndns: [{name: a}]\n").unwrap().problems[0].contains("dns"));
        let (message, line) = parse("id: x\ninfo:\n  name: a\n bad: [\n").err().unwrap();
        assert!(message.contains("Invalid YAML") && line.is_some());
        assert!(parse("id: ../../x\ninfo: {name: a}\n").is_err());
        assert!(parse("- a\n").is_err());
    }
    #[test]
    fn reads_nuclei_metadata() {
        let parsed = parse("id: CVE-2021-43798\ninfo:\n  name: Grafana LFI\n  author: z0ne,dhiyaneshDk\n  severity: high\n  tags: cve,grafana,lfi\n  reference:\n    - https://example.test/a\n  classification:\n    cvss-metrics: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N\n    cve-id: CVE-2021-43798\n    cwe-id: CWE-22\nhttp:\n  - method: GET\n    path: ['{{BaseURL}}/a']\n    matchers: [{type: status, status: 200}]\n# digest: abc\n").unwrap();
        assert_eq!(parsed.info["authors"], json!(["z0ne", "dhiyaneshDk"]));
        assert_eq!(parsed.info["cwe"], "CWE-22");
        assert_eq!(parsed.info["tags"].as_array().unwrap().len(), 3);
        assert_eq!(parsed.requests, 1);
    }
}
