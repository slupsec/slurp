//! Report builder: collects findings from the Scan Dashboard, the AI agents' Report writer, MCP clients
//! and manual entry into one list of report items per workspace, and renders each item in the
//! HackerOne or Bugcrowd submission format, or all of them as one Markdown document.
//!
//! Items are snapshots: importing copies the finding, its redacted evidence and a suggested CWE,
//! CVSS v3.1 vector and Bugcrowd VRT category, so later edits never touch the scan run. Secrets in
//! requests and responses are redacted the same way the AI agents redact them.

use crate::agents::{clip, cvss31, exchange, rating, redact_text, split_url, truncate};
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use proxy_core::{TrafficStorage, WorkspaceError};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::sync::Arc;

type Error = (StatusCode, Json<Value>);

fn fail(status: StatusCode, message: impl Into<String>) -> Error {
    (status, Json(json!({ "error": message.into() })))
}
fn bad(message: impl Into<String>) -> Error {
    fail(StatusCode::BAD_REQUEST, message)
}
fn storage_error(error: WorkspaceError) -> Error {
    match error {
        WorkspaceError::NotFound => fail(StatusCode::NOT_FOUND, "Workspace not found"),
        other => fail(StatusCode::INTERNAL_SERVER_ERROR, other.to_string()),
    }
}

const MAX_ITEMS: usize = 500;
const MAX_IMPORT: usize = 50;
const SEVERITIES: &[&str] = &["none", "low", "medium", "high", "critical"];
const STATUSES: &[&str] = &["draft", "ready", "submitted", "triaged", "duplicate", "informative", "not_applicable", "resolved"];
const PLATFORMS: &[&str] = &["hackerone", "bugcrowd"];
static DOCUMENT_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

// ------------------------------------------------------------------------------------------------
// Classification: suggested CWE, Bugcrowd VRT category and priority, default CVSS vector and impact.

pub(crate) struct Class {
    pub cwe: Option<u32>,
    pub weakness: &'static str,
    pub vrt: &'static str,
    pub priority: &'static str,
    /// Base vector without the PR metric, which depends on whether the request carried credentials.
    pub vector: Option<&'static str>,
    pub impact: &'static str,
}

const fn class(cwe: Option<u32>, weakness: &'static str, vrt: &'static str, priority: &'static str, vector: Option<&'static str>, impact: &'static str) -> Class {
    Class {
        cwe,
        weakness,
        vrt,
        priority,
        vector,
        impact,
    }
}

/// The first rule whose keyword occurs in the check id (or, failing that, the title) wins.
pub(crate) fn classify(check_id: &str, title: &str) -> Class {
    let id = check_id.to_ascii_lowercase();
    let title = title.to_ascii_lowercase();
    let has = |words: &[&str]| words.iter().any(|w| id.contains(w));
    let says = |words: &[&str]| words.iter().any(|w| title.contains(w));
    if has(&["nosql"]) {
        return class(
            Some(943),
            "Improper Neutralization of Special Elements in Data Query Logic",
            "Server-Side Injection",
            "P2",
            Some("AV:N/AC:L/UI:N/S:U/C:H/I:H/A:N"),
            "An attacker can alter database queries to read or modify records they are not allowed to access.",
        );
    }
    if has(&["sql"]) {
        return class(Some(89), "SQL Injection", "Server-Side Injection > SQL Injection", "P1", Some("AV:N/AC:L/UI:N/S:U/C:H/I:H/A:H"),
            "An attacker can run their own SQL against the application database: read every table (users, password hashes, business data), modify or delete records, and bypass the application's access checks.");
    }
    if has(&["command", "code-injection", "el-injection", "react2shell", "php2shell", "http2shell"]) {
        return class(
            Some(78),
            "OS Command Injection",
            "Server-Side Injection > Remote Code Execution (RCE)",
            "P1",
            Some("AV:N/AC:L/UI:N/S:C/C:H/I:H/A:H"),
            "An attacker can execute commands on the server with the application's privileges, read its secrets and data, and use the host to reach internal systems.",
        );
    }
    if has(&["ssti", "template-injection", "twig"]) {
        return class(
            Some(1336),
            "Improper Neutralization of Special Elements Used in a Template Engine",
            "Server-Side Injection > Server-Side Template Injection (SSTI)",
            "P1",
            Some("AV:N/AC:L/UI:N/S:C/C:H/I:H/A:H"),
            "Input is evaluated by the server-side template engine; template injection commonly leads to reading server data and remote code execution.",
        );
    }
    if has(&["xxe", "xml-entity", "svg-entity"]) {
        return class(
            Some(611),
            "Improper Restriction of XML External Entity Reference",
            "Server-Side Injection > XML External Entity Injection (XXE)",
            "P1",
            Some("AV:N/AC:L/UI:N/S:U/C:H/I:N/A:L"),
            "An attacker can make the XML parser read local files and reach internal services.",
        );
    }
    if has(&["path-traversal", "file-inclusion", "lfi", "traversal"]) {
        return class(
            Some(22),
            "Path Traversal",
            "Server-Side Injection > File Inclusion > Local",
            "P1",
            Some("AV:N/AC:L/UI:N/S:U/C:H/I:N/A:N"),
            "An attacker can read files outside the intended directory, such as configuration files with credentials and system files.",
        );
    }
    if has(&["ssrf", "url-fetch"]) {
        return class(
            Some(918),
            "Server-Side Request Forgery (SSRF)",
            "Broken Access Control (BAC) > Server-Side Request Forgery (SSRF)",
            "P2",
            Some("AV:N/AC:L/UI:N/S:C/C:L/I:L/A:N"),
            "An attacker can make the server send requests to internal addresses, such as cloud metadata endpoints and internal admin services.",
        );
    }
    if has(&["active-content"]) || (has(&["xss"]) && says(&["stored"])) {
        return class(
            Some(79),
            "Cross-site Scripting (XSS) - Stored",
            "Cross-Site Scripting (XSS) > Stored > Non-Privileged User to Anyone",
            "P2",
            Some("AV:N/AC:L/UI:R/S:C/C:L/I:L/A:N"),
            "Script stored by one user runs in other users' browsers on the application's origin, where it can act as them and read their data.",
        );
    }
    if has(&["xss", "dom-xss", "prototype-xss", "postmessage"]) {
        return class(
            Some(79),
            "Cross-site Scripting (XSS) - Reflected",
            "Cross-Site Scripting (XSS) > Reflected > Non-Self",
            "P3",
            Some("AV:N/AC:L/UI:R/S:C/C:L/I:L/A:N"),
            "A crafted link runs attacker script in the victim's browser on the application's origin, where it can act as the victim and read their data.",
        );
    }
    if has(&["redirect"]) {
        return class(
            Some(601),
            "Open Redirect",
            "Unvalidated Redirects and Forwards > Open Redirect > GET-Based",
            "P4",
            Some("AV:N/AC:L/UI:R/S:C/C:L/I:L/A:N"),
            "Links on the trusted domain can send users to an attacker's site, which helps phishing and can leak OAuth codes or tokens.",
        );
    }
    if has(&["idor"]) {
        return class(
            Some(639),
            "Insecure Direct Object Reference (IDOR)",
            "Broken Access Control (BAC) > Insecure Direct Object References (IDOR)",
            "P2",
            Some("AV:N/AC:L/UI:N/S:U/C:H/I:N/A:N"),
            "Any signed-in user can read other users' records by changing the identifier in the request.",
        );
    }
    if has(&["jwt"]) {
        return class(
            Some(347),
            "Improper Verification of Cryptographic Signature",
            "Broken Authentication and Session Management > Authentication Bypass",
            "P1",
            Some("AV:N/AC:L/UI:N/S:U/C:H/I:H/A:N"),
            "An attacker can forge tokens for any user, including administrators, and act as them.",
        );
    }
    if has(&["token-type"]) {
        return class(
            Some(287),
            "Improper Authentication",
            "Broken Authentication and Session Management",
            "P3",
            Some("AV:N/AC:H/UI:N/S:U/C:L/I:L/A:N"),
            "Tokens meant for another purpose (refresh, second factor, identity) grant API access, which defeats their shorter lifetime or the second factor.",
        );
    }
    if has(&["rate-limit"]) {
        return class(
            Some(307),
            "Improper Restriction of Excessive Authentication Attempts",
            "Server Security Misconfiguration > No Rate Limiting on Form > Login",
            "P4",
            Some("AV:N/AC:L/UI:N/S:U/C:L/I:N/A:N"),
            "An attacker can guess passwords or codes without being slowed down or locked out.",
        );
    }
    if has(&["auth-access", "noauthen", "referer-access", "client-ip", "url-override", "forbidden", "bypass", "access"]) {
        if says(&["without recognized credentials", "authentication not enforced", "noauthen", "without credentials"]) {
            return class(
                Some(306),
                "Missing Authentication for Critical Function",
                "Broken Authentication and Session Management > Authentication Bypass",
                "P1",
                Some("AV:N/AC:L/UI:N/S:U/C:H/I:N/A:N"),
                "Anyone on the internet can call this endpoint and receive data that should require signing in.",
            );
        }
        return class(
            Some(285),
            "Improper Authorization",
            "Broken Access Control (BAC)",
            "P2",
            Some("AV:N/AC:L/UI:N/S:U/C:H/I:L/A:N"),
            "A lower-privileged user can perform an action or read data reserved for a more privileged role.",
        );
    }
    if has(&["race"]) {
        return class(
            Some(362),
            "Race Condition",
            "Server Security Misconfiguration > Race Condition",
            "P3",
            Some("AV:N/AC:H/UI:N/S:U/C:N/I:H/A:N"),
            "Sending the request several times at once performs a one-time action more than once, for example redeeming a code or spending a balance twice.",
        );
    }
    if has(&["business"]) {
        return class(
            Some(840),
            "Business Logic Errors",
            "Other",
            "P3",
            Some("AV:N/AC:L/UI:N/S:U/C:N/I:H/A:N"),
            "The server trusts values it should compute or validate itself, so a user can change prices, quantities or discounts in their favour.",
        );
    }
    if has(&["cors"]) {
        return class(
            Some(942),
            "Permissive Cross-domain Policy with Untrusted Domains",
            "Server Security Misconfiguration > Unsafe Cross-Origin Resource Sharing",
            "P3",
            Some("AV:N/AC:L/UI:R/S:U/C:H/I:N/A:N"),
            "A malicious website visited by a signed-in user can read that user's data from the API.",
        );
    }
    if has(&["graphql-batching"]) {
        return class(
            Some(770),
            "Allocation of Resources Without Limits or Throttling",
            "Server Security Misconfiguration",
            "P5",
            None,
            "Many operations fit in one request, which bypasses per-request rate limits (for example on login or code checks).",
        );
    }
    if has(&["graphql"]) {
        return class(
            Some(200),
            "Information Disclosure",
            "Sensitive Data Exposure",
            "P5",
            None,
            "The API schema, including types and fields not used by the client, is disclosed to anyone, which makes further attacks easier.",
        );
    }
    if has(&["secret", "js-secrets", "key-material", "rsa-material", "nginx-ui-secret"]) {
        return class(
            Some(798),
            "Use of Hard-coded Credentials",
            "Sensitive Data Exposure > Disclosure of Secrets > For Publicly Accessible Asset",
            "P1",
            Some("AV:N/AC:L/UI:N/S:U/C:H/I:L/A:N"),
            "Credentials published to every visitor can be used directly against the services they unlock.",
        );
    }
    if has(&["crlf", "response-splitting"]) {
        return class(
            Some(93),
            "CRLF Injection",
            "Server-Side Injection > HTTP Response Manipulation > Response Splitting (CRLF)",
            "P3",
            Some("AV:N/AC:L/UI:R/S:C/C:L/I:L/A:N"),
            "An attacker can inject headers into the response, which enables cookie injection and cache poisoning.",
        );
    }
    if has(&["upload"]) {
        return class(
            Some(434),
            "Unrestricted Upload of File with Dangerous Type",
            "Server Security Misconfiguration > Unsafe File Upload",
            "P3",
            Some("AV:N/AC:L/UI:N/S:U/C:L/I:L/A:N"),
            "Files with dangerous types are accepted and served, which can lead to stored XSS or code execution.",
        );
    }
    if has(&["cache"]) {
        return class(
            Some(349),
            "Web Cache Poisoning",
            "Server Security Misconfiguration > Web Cache Poisoning",
            "P2",
            Some("AV:N/AC:H/UI:N/S:C/C:L/I:L/A:N"),
            "A poisoned cached response is served to other users.",
        );
    }
    if has(&["host-header"]) {
        return class(
            Some(644),
            "Improper Neutralization of HTTP Headers for Scripting Syntax",
            "Server Security Misconfiguration",
            "P4",
            Some("AV:N/AC:H/UI:R/S:U/C:L/I:L/A:N"),
            "The application trusts the Host header, which can poison password-reset links or caches.",
        );
    }
    if has(&["error", "disclosure", "input-errors", "stack"]) {
        return class(
            Some(209),
            "Generation of Error Message Containing Sensitive Information",
            "Server Security Misconfiguration",
            "P5",
            None,
            "Error messages reveal internal details (stack traces, SQL, file paths) that help an attacker plan further attacks.",
        );
    }
    if has(&["cookie"]) {
        return class(
            Some(614),
            "Sensitive Cookie Without Secure or HttpOnly Attribute",
            "Server Security Misconfiguration",
            "P5",
            None,
            "Session cookies are easier to steal over plain HTTP or through script.",
        );
    }
    if has(&["header", "policy", "passive-audit", "clickjack"]) {
        return class(
            Some(693),
            "Protection Mechanism Failure",
            "Server Security Misconfiguration > Lack of Security Headers",
            "P5",
            None,
            "Missing browser protections make other attacks, such as clickjacking or script injection, easier to exploit.",
        );
    }
    if has(&["dependency", "cve", "nuclei", "component"]) {
        return class(
            Some(1395),
            "Dependency on Vulnerable Third-Party Component",
            "Using Components with Known Vulnerabilities",
            "P3",
            None,
            "A component with a published vulnerability is exposed; impact depends on that vulnerability.",
        );
    }
    class(None, "", "Other", "", None, "")
}

/// Classification of a free-text title (manual items). Access-control wording wins over the
/// technology named in the title, and only specific weakness classes are suggested.
pub(crate) fn classify_title(title: &str) -> Class {
    let lower = title.to_ascii_lowercase();
    if ["privilege", "role", "admin", "authoriz", "access control", "permission"].iter().any(|w| lower.contains(w)) && !lower.contains("idor") {
        return classify("auth-access", "");
    }
    let found = classify(&lower.replace(' ', "-"), &lower);
    match found.cwe {
        Some(200 | 209 | 614 | 693 | 770) | None => class(None, "", "", "", None, ""),
        _ => found,
    }
}

fn template_cwe(template: &Value) -> Option<u64> {
    template["cwe"].as_str()?.trim().to_ascii_uppercase().strip_prefix("CWE-")?.parse().ok()
}
/// A template finding is classed by the CWE the template states, else by its title.
fn classify_template(template: &Value, title: &str) -> Class {
    let check = match template_cwe(template) {
        Some(22 | 23 | 35 | 36 | 73 | 98) => "path-traversal",
        Some(77 | 78 | 94 | 95) => "command-injection",
        Some(79 | 80) => "xss",
        Some(89) => "sql-injection",
        Some(943) => "nosql-injection",
        Some(1336) => "ssti",
        Some(611) => "xxe",
        Some(918) => "oast-ssrf",
        Some(601) => "open-redirect",
        Some(639) => "idor",
        Some(284 | 285 | 287 | 288 | 306 | 862 | 863) => "auth-access",
        Some(434) => "file-upload",
        Some(200 | 209) => "error-disclosure",
        Some(_) => "nuclei",
        None => {
            let found = classify_title(title.trim_start_matches("[Nuclei] "));
            return if found.cwe.is_some() { found } else { classify("nuclei", "") };
        }
    };
    classify(check, "")
}

/// Complete CVSS vector for a class: PR is N when the evidence request carried no credentials.
fn vector_for(class: &Class, authenticated: bool) -> Option<String> {
    class.vector.map(|rest| {
        let (av_ac, tail) = rest.split_once("/UI:").unwrap_or((rest, ""));
        format!("CVSS:3.1/{av_ac}/PR:{}/UI:{tail}", if authenticated { "L" } else { "N" })
    })
}

fn has_credentials(request: &Value) -> bool {
    request["headers"].as_object().is_some_and(|h| {
        h.iter().any(|(name, value)| {
            let name = name.to_ascii_lowercase();
            (name == "authorization" || name == "cookie" || name.contains("api-key") || name.contains("token")) && value.as_str().is_some_and(|v| !v.trim().is_empty())
        })
    })
}

// ------------------------------------------------------------------------------------------------
// Document

fn empty_document() -> Value {
    json!({ "version": 1, "program": { "name": "", "platform": "hackerone", "researcher": "", "policyUrl": "" }, "items": [] })
}

pub(crate) fn load(storage: &TrafficStorage, workspace: &str) -> Result<Value, WorkspaceError> {
    let mut document = empty_document();
    if let Some(raw) = storage.get_report_document(workspace)? {
        if let Ok(Value::Object(stored)) = serde_json::from_str::<Value>(&raw) {
            for (key, value) in stored {
                document[key] = value;
            }
        }
    }
    Ok(document)
}

fn store(storage: &TrafficStorage, workspace: &str, document: &Value) -> Result<(), WorkspaceError> {
    storage.put_report_document(workspace, &document.to_string())
}

fn now() -> String {
    chrono::Utc::now().to_rfc3339()
}

fn items(document: &mut Value) -> &mut Vec<Value> {
    if !document["items"].is_array() {
        document["items"] = json!([]);
    }
    document["items"].as_array_mut().unwrap()
}

/// Key that identifies where an item came from, so importing the same finding twice updates it.
fn source_key(item: &Value) -> Option<String> {
    let source = &item["source"];
    match (source["runId"].as_str(), source["findingId"].as_str()) {
        (Some(run), Some(finding)) => Some(format!("{run}:{finding}")),
        _ => None,
    }
}

// ------------------------------------------------------------------------------------------------
// Import

struct Loaded {
    run: Value,
    finding: Value,
}

fn load_finding(storage: &TrafficStorage, workspace: &str, run_id: &str, finding_id: &str) -> Result<Loaded, String> {
    let run = storage
        .get_scan_run(workspace, run_id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("Scan run {run_id} not found"))?;
    let finding = run["findings"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|f| f["id"] == finding_id)
        .cloned()
        .ok_or_else(|| format!("Finding {finding_id} not found in run {run_id}"))?;
    Ok(Loaded { run, finding })
}

fn parameter_name(parameter: &Value) -> String {
    parameter["name"].as_str().or(parameter["pointer"].as_str()).unwrap_or("").to_string()
}

/// Builds a report item from a saved scan finding, without AI: the text comes from the finding and
/// the classification table, the evidence from the scan run.
fn item_from_finding(loaded: &Loaded, run_id: &str, verification_override: Option<&Value>) -> Value {
    let (run, finding) = (&loaded.run, &loaded.finding);
    let check_id = finding["checkId"].as_str().unwrap_or("");
    let title = clip(&finding["title"], 300);
    let class = match finding["template"].as_object() {
        Some(_) => classify_template(&finding["template"], &title),
        None => classify(check_id, &title),
    };
    let evidence: Vec<&Value> = finding["evidenceIds"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|id| run["evidence"].as_array().into_iter().flatten().find(|e| e["id"] == *id))
        .take(4)
        .collect();
    let endpoint = finding["endpoint"].as_str().or(run["plan"]["request"]["url"].as_str()).unwrap_or("").to_string();
    let method = finding["method"].as_str().or(run["plan"]["request"]["method"].as_str()).unwrap_or("GET").to_string();
    let (host, _) = split_url(&endpoint);
    let scheme = endpoint.split_once("://").map(|(s, _)| s).unwrap_or("https");
    // Missing authentication is exploited without credentials, whatever the captured request carried.
    let authenticated = class.cwe != Some(306)
        && evidence
            .first()
            .map(|e| has_credentials(&e["request"]))
            .unwrap_or_else(|| has_credentials(&run["plan"]["request"]));
    let vector = vector_for(&class, authenticated);
    let score = vector.as_deref().and_then(cvss31);
    let scanner_severity = finding["severity"].as_str().filter(|s| SEVERITIES.contains(s)).unwrap_or("medium");
    let severity = match score {
        Some(score) => rating(score).to_string(),
        None => scanner_severity.to_string(),
    };
    let parameter = parameter_name(&finding["parameter"]);
    let path = split_url(&redact_text(&endpoint)).1;
    let verification = verification_override.unwrap_or(&finding["verification"]);
    let verified = verification["outcome"] == "confirmed" || finding["status"] == "verified";

    let mut summary = clip(&finding["summary"], 3000);
    if summary.is_empty() {
        summary = title.clone();
    }
    let location = if parameter.is_empty() {
        format!("`{method} {path}`")
    } else {
        format!("the `{parameter}` parameter of `{method} {path}`")
    };
    let summary = format!(
        "{} was found in {location} on {scheme}://{host}.\n\n{summary}{}",
        if class.weakness.is_empty() { title.clone() } else { class.weakness.to_string() },
        if verified {
            ""
        } else {
            "\n\n_Not yet confirmed by hand: the scanner reported this with limited certainty; reproduce it before submitting._"
        }
    );

    let mut steps = Vec::new();
    for (index, e) in evidence.iter().enumerate() {
        let label = clip(&e["label"], 200);
        let status = e["response"]["status"].as_u64().map(|s| format!(" The server answers HTTP {s}.")).unwrap_or_default();
        steps.push(format!(
            "Send request {} below{}.{status}",
            index + 1,
            if label.is_empty() { String::new() } else { format!(" ({})", label.replace('`', "'")) }
        ));
    }
    if steps.is_empty() {
        steps.push(format!(
            "Send `{method} {path}`{}.",
            if parameter.is_empty() {
                String::new()
            } else {
                format!(" with the payload in `{parameter}`")
            }
        ));
    }
    let observed: Vec<String> = finding["excerpts"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .take(6)
        .map(|e| truncate(&redact_text(e), 400))
        .collect();
    if let Some(first) = observed.first() {
        steps.push(format!("Observe in the response: `{}`", first.replace('`', "'")));
    }
    let steps = steps.iter().enumerate().map(|(i, s)| format!("{}. {s}", i + 1)).collect::<Vec<_>>().join("\n");

    let exchanges: Vec<Value> = evidence
        .iter()
        .filter_map(|e| exchange(e))
        .map(|x| json!({ "request": x.request, "response": x.response, "curl": x.curl }))
        .collect();
    let verification_text = if verification["method"].is_string() {
        format!(
            "{} — {} ({})",
            clip(&verification["method"], 200),
            clip(&verification["outcome"], 40),
            clip(&verification["reason"], 400)
        )
    } else {
        String::new()
    };
    let remediation = {
        let text = clip(&finding["remediation"], 3000);
        if text.is_empty() {
            String::new()
        } else {
            text
        }
    };
    let mut item = json!({
        "id": uuid::Uuid::new_v4().to_string(),
        "status": "draft",
        "title": title,
        "asset": format!("{scheme}://{host}"),
        "endpoint": redact_text(&endpoint),
        "method": method,
        "parameter": parameter,
        "severity": severity,
        "cvss": { "vector": vector, "score": score },
        "weakness": { "cwe": class.cwe, "name": class.weakness },
        "vrt": { "category": class.vrt, "priority": class.priority },
        "summary": summary,
        "steps": steps,
        "impact": class.impact,
        "remediation": remediation,
        "references": class.cwe.map(|n| format!("- https://cwe.mitre.org/data/definitions/{n}.html")).unwrap_or_default(),
        "evidence": exchanges,
        "observed": observed,
        "verification": verification_text,
        "notes": "",
        "source": {
            "kind": "scan",
            "runId": run_id,
            "findingId": finding["id"],
            "checkId": check_id,
            "confidence": finding["confidence"],
            "findingStatus": finding["status"],
            "label": format!("Scan: {check_id}"),
        },
        "fingerprint": finding["fingerprint"],
    });
    apply_template(&mut item, &finding["template"]);
    item
}

/// A Nuclei template states its own CWE, CVSS vector and references; they beat the generic guess.
fn apply_template(item: &mut Value, template: &Value) {
    if !template.is_object() {
        return;
    }
    let cwe = template_cwe(template);
    let mut references: Vec<String> = Vec::new();
    if let Some(cwe) = cwe {
        let name = match cwe {
            22 => "Path Traversal",
            77 | 78 => "OS Command Injection",
            79 => "Cross-site Scripting",
            89 => "SQL Injection",
            94 => "Code Injection",
            200 => "Information Disclosure",
            284 => "Improper Access Control",
            287 => "Improper Authentication",
            306 => "Missing Authentication for Critical Function",
            352 => "Cross-Site Request Forgery",
            434 => "Unrestricted Upload of File with Dangerous Type",
            502 => "Deserialization of Untrusted Data",
            601 => "Open Redirect",
            611 => "XML External Entity Reference",
            639 => "Authorization Bypass Through User-Controlled Key",
            798 => "Use of Hard-coded Credentials",
            862 => "Missing Authorization",
            863 => "Incorrect Authorization",
            918 => "Server-Side Request Forgery",
            1321 => "Prototype Pollution",
            1336 => "Server-Side Template Injection",
            _ => "",
        };
        item["weakness"] = json!({ "cwe": cwe, "name": name });
        references.push(format!("- https://cwe.mitre.org/data/definitions/{cwe}.html"));
    }
    if let Some((vector, score)) = template["cvss"].as_str().and_then(|v| cvss31(v).map(|s| (v.trim(), s))) {
        item["cvss"] = json!({ "vector": vector, "score": score });
        item["severity"] = json!(rating(score));
    }
    if let Some(cve) = template["cve"].as_str().filter(|c| c.to_ascii_uppercase().starts_with("CVE-")) {
        references.push(format!("- https://nvd.nist.gov/vuln/detail/{}", cve.to_ascii_uppercase()));
    }
    let links = template["references"].as_array().into_iter().flatten().filter_map(Value::as_str);
    references.extend(links.filter(|l| l.starts_with("http")).take(15).map(|l| format!("- {}", truncate(l, 400))));
    references.dedup();
    if !references.is_empty() {
        item["references"] = json!(references.join("\n"));
    }
}

/// Markdown sections of an agent report, keyed by lowercase heading.
fn sections(markdown: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for line in markdown.lines() {
        if let Some(heading) = line.strip_prefix("## ") {
            out.push((heading.trim().trim_end_matches(':').to_ascii_lowercase(), String::new()));
        } else if let Some((_, body)) = out.last_mut() {
            body.push_str(line);
            body.push('\n');
        }
    }
    out.into_iter().map(|(k, v)| (k, v.trim().to_string())).collect()
}

/// References listed under "**References**" in the agent's Supporting Material section.
fn agent_references(supporting: &str) -> String {
    supporting
        .split("**References**")
        .nth(1)
        .map(|rest| rest.lines().filter(|l| l.trim_start().starts_with("- ")).collect::<Vec<_>>().join("\n"))
        .unwrap_or_default()
}

/// Overlays an AI Report writer draft on an item built from the same finding.
fn apply_agent_report(item: &mut Value, report: &Value) {
    let parts = sections(report["markdown"].as_str().unwrap_or(""));
    let get = |name: &str| parts.iter().find(|(k, _)| k.starts_with(name)).map(|(_, v)| v.clone()).filter(|v| !v.is_empty());
    let title = clip(&report["title"], 300);
    if !title.is_empty() {
        item["title"] = json!(title);
    }
    if let Some(summary) = get("summary") {
        item["summary"] = json!(summary);
    }
    if let Some(steps) = get("steps") {
        item["steps"] = json!(steps);
    }
    if let Some(impact) = get("impact") {
        item["impact"] = json!(impact);
    }
    if let Some(remediation) = get("remediation") {
        item["remediation"] = json!(remediation);
    }
    if let Some(references) = get("supporting").map(|s| agent_references(&s)).filter(|r| !r.is_empty()) {
        let cwe = item["references"].as_str().unwrap_or("").to_string();
        item["references"] = json!(if cwe.is_empty() || references.contains(&cwe) {
            references
        } else {
            format!("{references}\n{cwe}")
        });
    }
    if report["weakness"]["cwe"].is_u64() {
        item["weakness"] = json!({ "cwe": report["weakness"]["cwe"], "name": clip(&report["weakness"]["name"], 200) });
    }
    if let Some(vector) = report["cvss"]["vector"].as_str() {
        if let Some(score) = cvss31(vector) {
            item["cvss"] = json!({ "vector": vector, "score": score });
            item["severity"] = json!(rating(score));
        }
    }
    item["source"]["kind"] = json!("agent");
    item["source"]["agent"] = report["agent"].clone();
    item["source"]["label"] = json!(format!("AI Report writer: {}", item["source"]["checkId"].as_str().unwrap_or("finding")));
}

// ------------------------------------------------------------------------------------------------
// Validation of edits and manual items

fn string_field(patch: &Map<String, Value>, key: &str, max: usize) -> Result<Option<String>, Error> {
    match patch.get(key) {
        None => Ok(None),
        Some(Value::String(s)) if s.chars().count() <= max => Ok(Some(s.clone())),
        Some(Value::Null) => Ok(Some(String::new())),
        _ => Err(bad(format!("{key} must be text of at most {max} characters"))),
    }
}

/// Applies the editable fields of `patch` to `item`. Unknown keys are refused.
fn apply_patch(item: &mut Value, patch: &Map<String, Value>) -> Result<(), Error> {
    const EDITABLE: &[&str] = &[
        "status",
        "title",
        "asset",
        "endpoint",
        "method",
        "parameter",
        "severity",
        "cvss",
        "weakness",
        "vrt",
        "summary",
        "steps",
        "impact",
        "remediation",
        "references",
        "evidence",
        "observed",
        "verification",
        "notes",
    ];
    if let Some(key) = patch.keys().find(|k| !EDITABLE.contains(&k.as_str())) {
        return Err(bad(format!("{key} cannot be changed")));
    }
    for (key, max) in [
        ("title", 300),
        ("asset", 500),
        ("endpoint", 2000),
        ("method", 20),
        ("parameter", 300),
        ("summary", 20_000),
        ("steps", 20_000),
        ("impact", 20_000),
        ("remediation", 20_000),
        ("references", 5000),
        ("verification", 2000),
        ("notes", 20_000),
    ] {
        if let Some(value) = string_field(patch, key, max)? {
            item[key] = json!(value);
        }
    }
    if let Some(status) = string_field(patch, "status", 40)? {
        if !STATUSES.contains(&status.as_str()) {
            return Err(bad(format!("status must be one of {}", STATUSES.join(", "))));
        }
        item["status"] = json!(status);
    }
    if let Some(severity) = string_field(patch, "severity", 20)? {
        if !SEVERITIES.contains(&severity.as_str()) {
            return Err(bad("severity must be none, low, medium, high or critical"));
        }
        item["severity"] = json!(severity);
    }
    if let Some(cvss) = patch.get("cvss") {
        let vector = cvss["vector"].as_str().unwrap_or("").trim();
        if vector.is_empty() {
            item["cvss"] = json!({ "vector": null, "score": null });
        } else {
            let score = cvss31(vector).ok_or_else(|| bad("cvss.vector must be a complete CVSS:3.1 base vector"))?;
            item["cvss"] = json!({ "vector": vector, "score": score });
            if !patch.contains_key("severity") {
                item["severity"] = json!(rating(score));
            }
        }
    }
    if let Some(weakness) = patch.get("weakness") {
        let cwe = match &weakness["cwe"] {
            Value::Null => None,
            Value::Number(n) => Some(n.as_u64().filter(|n| *n > 0 && *n < 10_000).ok_or_else(|| bad("weakness.cwe must be a CWE number"))?),
            Value::String(s) if s.trim().is_empty() => None,
            Value::String(s) => Some(s.trim().trim_start_matches("CWE-").parse::<u64>().map_err(|_| bad("weakness.cwe must be a CWE number"))?),
            _ => return Err(bad("weakness.cwe must be a CWE number")),
        };
        let name = weakness["name"].as_str().unwrap_or("");
        if name.chars().count() > 300 {
            return Err(bad("weakness.name is too long"));
        }
        item["weakness"] = json!({ "cwe": cwe, "name": name });
    }
    if let Some(vrt) = patch.get("vrt") {
        let category = vrt["category"].as_str().unwrap_or("");
        let priority = vrt["priority"].as_str().unwrap_or("");
        if category.chars().count() > 300 || !(priority.is_empty() || matches!(priority, "P1" | "P2" | "P3" | "P4" | "P5")) {
            return Err(bad("vrt needs a category of at most 300 characters and a priority P1-P5"));
        }
        item["vrt"] = json!({ "category": category, "priority": priority });
    }
    if let Some(evidence) = patch.get("evidence") {
        let valid = evidence.as_array().is_some_and(|list| {
            list.len() <= 10
                && list.iter().all(|e| {
                    e["request"].as_str().is_some_and(|s| s.len() <= 20_000)
                        && (e["response"].is_null() || e["response"].as_str().is_some_and(|s| s.len() <= 20_000))
                        && (e["curl"].is_null() || e["curl"].as_str().is_some_and(|s| s.len() <= 20_000))
                })
        });
        if !valid {
            return Err(bad("evidence must be at most 10 entries of request, response and curl text"));
        }
        item["evidence"] = evidence.clone();
    }
    if let Some(observed) = patch.get("observed") {
        if !observed
            .as_array()
            .is_some_and(|l| l.len() <= 20 && l.iter().all(|o| o.as_str().is_some_and(|s| s.len() <= 2000)))
        {
            return Err(bad("observed must be at most 20 short strings"));
        }
        item["observed"] = observed.clone();
    }
    Ok(())
}

fn manual_item(fields: &Value, via: &str) -> Result<Value, Error> {
    let fields = fields.as_object().ok_or_else(|| bad("manual must be an object of report fields"))?;
    let mut item = json!({
        "id": uuid::Uuid::new_v4().to_string(),
        "status": "draft", "title": "", "asset": "", "endpoint": "", "method": "", "parameter": "",
        "severity": "medium", "cvss": { "vector": null, "score": null }, "weakness": { "cwe": null, "name": "" },
        "vrt": { "category": "", "priority": "" }, "summary": "", "steps": "", "impact": "", "remediation": "",
        "references": "", "evidence": [], "observed": [], "verification": "", "notes": "",
        "source": { "kind": "manual", "label": if via == "mcp" { "MCP client" } else { "Manual" } },
    });
    apply_patch(&mut item, fields)?;
    if item["title"].as_str().unwrap_or("").trim().is_empty() {
        return Err(bad("A manual report item needs a title"));
    }
    // Suggest CWE and VRT from the title when the caller gave none.
    let class = classify_title(item["title"].as_str().unwrap_or(""));
    if item["weakness"]["cwe"].is_null() && item["weakness"]["name"] == "" && class.cwe.is_some() {
        item["weakness"] = json!({ "cwe": class.cwe, "name": class.weakness });
    }
    if item["vrt"]["category"] == "" {
        item["vrt"]["category"] = json!(class.vrt);
        if item["vrt"]["priority"] == "" {
            item["vrt"]["priority"] = json!(class.priority);
        }
    }
    Ok(item)
}

// ------------------------------------------------------------------------------------------------
// Rendering

fn title_case(severity: &str) -> String {
    let mut chars = severity.chars();
    chars.next().map(|c| c.to_uppercase().collect::<String>() + chars.as_str()).unwrap_or_default()
}

fn severity_line(item: &Value) -> String {
    let severity = title_case(item["severity"].as_str().unwrap_or("medium"));
    match (item["cvss"]["score"].as_f64(), item["cvss"]["vector"].as_str()) {
        (Some(score), Some(vector)) => format!("{severity} ({score:.1}) — `{vector}`"),
        _ => severity,
    }
}

fn weakness_line(item: &Value) -> String {
    let name = item["weakness"]["name"].as_str().unwrap_or("");
    match item["weakness"]["cwe"].as_u64() {
        Some(cwe) if name.is_empty() => format!("CWE-{cwe}"),
        Some(cwe) => format!("CWE-{cwe}: {name}"),
        None => name.to_string(),
    }
}

fn location_line(item: &Value) -> String {
    let method = item["method"].as_str().unwrap_or("");
    let endpoint = item["endpoint"].as_str().unwrap_or("");
    let parameter = item["parameter"].as_str().unwrap_or("");
    let base = format!("{method} {endpoint}").trim().to_string();
    if parameter.is_empty() {
        base
    } else {
        format!("{base} (parameter `{parameter}`)")
    }
}

fn fence(text: &str, lang: &str) -> String {
    let ticks = if text.contains("```") { "````" } else { "```" };
    format!("{ticks}{lang}\n{}\n{ticks}\n", text.trim_end())
}

/// Requests, responses, cURL commands, observed excerpts and verification.
fn proof(item: &Value) -> String {
    let mut out = String::new();
    let evidence = item["evidence"].as_array().cloned().unwrap_or_default();
    for (index, e) in evidence.iter().enumerate() {
        let label = if evidence.len() > 1 { format!(" {}", index + 1) } else { String::new() };
        if let Some(request) = e["request"].as_str() {
            out.push_str(&format!("\n**Request{label}**\n\n{}", fence(request, "http")));
        }
        if let Some(response) = e["response"].as_str() {
            out.push_str(&format!("\n**Response{label}** (excerpt)\n\n{}", fence(response, "http")));
        }
        if let Some(curl) = e["curl"].as_str() {
            out.push_str(&format!("\n**cURL{label}**\n\n{}", fence(curl, "bash")));
        }
    }
    let observed: Vec<&str> = item["observed"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
    if !observed.is_empty() {
        out.push_str("\n**Observed**\n\n");
        for o in observed {
            out.push_str(&format!("- `{}`\n", o.replace('`', "'")));
        }
    }
    let verification = item["verification"].as_str().unwrap_or("");
    if !verification.is_empty() {
        out.push_str(&format!("\n**Verification:** {verification}\n"));
    }
    out
}

/// One field of a platform's submission form, for copy buttons in the UI.
fn field(label: &str, value: impl Into<String>) -> Value {
    json!({ "label": label, "value": value.into() })
}

pub(crate) fn render_hackerone(item: &Value) -> Value {
    let s = |k: &str| item[k].as_str().unwrap_or("").trim().to_string();
    let mut description = format!(
        "## Summary:\n{}\n\n## Steps To Reproduce:\n{}\n\n## Supporting Material/References:\n",
        s("summary"),
        s("steps")
    );
    let proof = proof(item);
    description.push_str(if proof.trim().is_empty() { "None attached.\n" } else { proof.trim_start() });
    let references = s("references");
    if !references.is_empty() {
        description.push_str(&format!("\n**References**\n\n{references}\n"));
    }
    let remediation = s("remediation");
    if !remediation.is_empty() {
        description.push_str(&format!("\n**Suggested fix**\n\n{remediation}\n"));
    }
    let impact = s("impact");
    let markdown = format!(
        "# {}\n\n| Field | Value |\n|---|---|\n| Asset | {} |\n| Weakness | {} |\n| Severity | {} |\n| Location | {} |\n\n{}\n## Impact\n{}\n",
        s("title"),
        s("asset"),
        weakness_line(item),
        severity_line(item),
        location_line(item).replace('|', "\\|"),
        description.trim_end(),
        impact
    );
    json!({
        "format": "hackerone",
        "title": s("title"),
        "fields": [
            field("Title", s("title")),
            field("Asset", s("asset")),
            field("Weakness", weakness_line(item)),
            field("Severity (CVSS v3.1)", item["cvss"]["vector"].as_str().unwrap_or(&title_case(item["severity"].as_str().unwrap_or("")))),
            field("Description", description.trim_end()),
            field("Impact", impact),
        ],
        "markdown": markdown,
    })
}

pub(crate) fn render_bugcrowd(item: &Value) -> Value {
    let s = |k: &str| item[k].as_str().unwrap_or("").trim().to_string();
    let vrt = s_obj(item, "vrt", "category");
    let priority = s_obj(item, "vrt", "priority");
    let vrt_line = if priority.is_empty() { vrt.clone() } else { format!("{vrt} (suggested {priority})") };
    let mut details = format!("## Description\n{}\n", s("summary"));
    let weakness = weakness_line(item);
    if !weakness.is_empty() {
        details.push_str(&format!("\n**Weakness:** {weakness}  \n**CVSS v3.1:** {}\n", severity_line(item)));
    }
    details.push_str(&format!("\n## Steps to Reproduce\n{}\n", s("steps")));
    let proof = proof(item);
    if !proof.trim().is_empty() {
        details.push_str(&format!("\n## Proof of Concept\n{}", proof.trim_start()));
    }
    details.push_str(&format!("\n## Demonstrated Impact\n{}\n", s("impact")));
    let remediation = s("remediation");
    if !remediation.is_empty() {
        details.push_str(&format!("\n## Suggested Remediation\n{remediation}\n"));
    }
    let references = s("references");
    if !references.is_empty() {
        details.push_str(&format!("\n## References\n{references}\n"));
    }
    let markdown = format!(
        "# {}\n\n| Field | Value |\n|---|---|\n| Target | {} |\n| VRT | {} |\n| URL / Location | {} |\n\n{}",
        s("title"),
        s("asset"),
        vrt_line,
        location_line(item).replace('|', "\\|"),
        details
    );
    json!({
        "format": "bugcrowd",
        "title": s("title"),
        "fields": [
            field("Summary title", s("title")),
            field("Target", s("asset")),
            field("Vulnerability type (VRT)", vrt_line),
            field("URL / Location of vulnerability", location_line(item)),
            field("Description", details.trim_end()),
        ],
        "markdown": markdown,
    })
}

fn s_obj(item: &Value, outer: &str, inner: &str) -> String {
    item[outer][inner].as_str().unwrap_or("").trim().to_string()
}

fn render(item: &Value, format: &str) -> Value {
    if format == "bugcrowd" {
        render_bugcrowd(item)
    } else {
        render_hackerone(item)
    }
}

const SEVERITY_ORDER: &[&str] = &["critical", "high", "medium", "low", "none"];

/// All chosen items as one Markdown document: a summary table, then each item in the platform format.
pub(crate) fn render_bundle(document: &Value, ids: Option<&[String]>, format: &str) -> String {
    let mut chosen: Vec<&Value> = document["items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|i| ids.is_none_or(|ids| ids.iter().any(|id| i["id"] == id.as_str())))
        .collect();
    chosen.sort_by_key(|i| SEVERITY_ORDER.iter().position(|s| i["severity"] == *s).unwrap_or(9));
    let program = &document["program"];
    let name = program["name"].as_str().filter(|n| !n.is_empty()).unwrap_or("Security assessment");
    let mut out = format!("# {name} — vulnerability report\n\n");
    let researcher = program["researcher"].as_str().unwrap_or("");
    out.push_str(&format!(
        "- Format: {}\n- Date: {}\n{}- Findings: {}\n",
        if format == "bugcrowd" { "Bugcrowd" } else { "HackerOne" },
        chrono::Utc::now().format("%Y-%m-%d"),
        if researcher.is_empty() {
            String::new()
        } else {
            format!("- Researcher: {researcher}\n")
        },
        chosen.len()
    ));
    let counts: Vec<String> = SEVERITY_ORDER
        .iter()
        .filter_map(|s| {
            let n = chosen.iter().filter(|i| i["severity"] == *s).count();
            (n > 0).then(|| format!("{n} {s}"))
        })
        .collect();
    if !counts.is_empty() {
        out.push_str(&format!("- By severity: {}\n", counts.join(", ")));
    }
    out.push_str(&format!(
        "\n| # | Title | Severity | {} | Asset | Status |\n|---|---|---|---|---|---|\n",
        if format == "bugcrowd" { "VRT" } else { "Weakness" }
    ));
    for (index, item) in chosen.iter().enumerate() {
        let class = if format == "bugcrowd" { s_obj(item, "vrt", "category") } else { weakness_line(item) };
        out.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} |\n",
            index + 1,
            item["title"].as_str().unwrap_or("").replace('|', "\\|"),
            severity_line(item).split(" — ").next().unwrap_or(""),
            class.replace('|', "\\|"),
            item["asset"].as_str().unwrap_or(""),
            item["status"].as_str().unwrap_or("draft").replace('_', " ")
        ));
    }
    for (index, item) in chosen.iter().enumerate() {
        let rendered = render(item, format);
        let body = rendered["markdown"].as_str().unwrap_or("");
        out.push_str(&format!("\n---\n\n{}", body.replacen("# ", &format!("# {}. ", index + 1), 1)));
    }
    out
}

// ------------------------------------------------------------------------------------------------
// HTTP handlers

/// `GET /api/workspaces/:id/reports`
pub async fn get_document(State(storage): State<Arc<TrafficStorage>>, Path(workspace): Path<String>) -> Result<Json<Value>, Error> {
    Ok(Json(load(&storage, &workspace).map_err(storage_error)?))
}

/// `PUT /api/workspaces/:id/reports` with `{ "program": { name, platform, researcher, policyUrl } }`.
pub async fn put_program(State(storage): State<Arc<TrafficStorage>>, Path(workspace): Path<String>, Json(body): Json<Value>) -> Result<Json<Value>, Error> {
    let program = body["program"].as_object().ok_or_else(|| bad("program is required"))?;
    if let Some(key) = program.keys().find(|k| !["name", "platform", "researcher", "policyUrl"].contains(&k.as_str())) {
        return Err(bad(format!("program.{key} is not a setting")));
    }
    let _guard = DOCUMENT_LOCK.lock().await;
    let mut document = load(&storage, &workspace).map_err(storage_error)?;
    for (key, max) in [("name", 200), ("researcher", 200), ("policyUrl", 1000)] {
        if let Some(value) = string_field(program, key, max)? {
            document["program"][key] = json!(value);
        }
    }
    if let Some(platform) = string_field(program, "platform", 20)? {
        if !PLATFORMS.contains(&platform.as_str()) {
            return Err(bad("platform must be hackerone or bugcrowd"));
        }
        document["program"]["platform"] = json!(platform);
    }
    store(&storage, &workspace, &document).map_err(storage_error)?;
    Ok(Json(document))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FindingRef {
    #[serde(rename = "runId")]
    run_id: String,
    #[serde(rename = "findingId")]
    finding_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddRequest {
    /// Who added the items: `ui` (default), `mcp` or `agent`.
    #[serde(default)]
    via: Option<String>,
    /// Saved scan findings (Scan Dashboard, automatic scans, MCP scans).
    #[serde(default)]
    findings: Vec<FindingRef>,
    /// Ids of AI Report writer drafts (`runId:findingId`).
    #[serde(default, rename = "agentReports")]
    agent_reports: Vec<String>,
    /// A report written by hand or by an MCP client.
    #[serde(default)]
    manual: Option<Value>,
}

/// `POST /api/workspaces/:id/reports/items`: import findings, agent drafts or a manual item.
/// Importing something already in the report refreshes its evidence and keeps the tester's edits
/// only if the item was edited; an agent draft always replaces the generated text.
pub async fn add_items(State(storage): State<Arc<TrafficStorage>>, Path(workspace): Path<String>, Json(request): Json<AddRequest>) -> Result<Json<Value>, Error> {
    let via = request.via.as_deref().unwrap_or("ui");
    if !["ui", "mcp", "agent"].contains(&via) {
        return Err(bad("via must be ui, mcp or agent"));
    }
    let total = request.findings.len() + request.agent_reports.len() + usize::from(request.manual.is_some());
    if total == 0 {
        return Err(bad("Give findings, agentReports or manual"));
    }
    if total > MAX_IMPORT {
        return Err(bad(format!("At most {MAX_IMPORT} items per request")));
    }
    let agents = crate::agents::load(&storage, &workspace).map_err(storage_error)?;
    let mut built: Vec<Value> = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    for reference in &request.findings {
        match load_finding(&storage, &workspace, &reference.run_id, &reference.finding_id) {
            Ok(loaded) => built.push(item_from_finding(
                &loaded,
                &reference.run_id,
                verifier_verdict(&agents, &reference.run_id, &reference.finding_id).as_ref(),
            )),
            Err(error) => errors.push(error),
        }
    }
    for id in &request.agent_reports {
        let Some(report) = agents["reports"].as_array().into_iter().flatten().find(|r| r["id"] == id.as_str()) else {
            errors.push(format!("AI report {id} not found"));
            continue;
        };
        let (run_id, finding_id) = (report["runId"].as_str().unwrap_or(""), report["findingId"].as_str().unwrap_or(""));
        match load_finding(&storage, &workspace, run_id, finding_id) {
            Ok(loaded) => {
                let mut item = item_from_finding(&loaded, run_id, verifier_verdict(&agents, run_id, finding_id).as_ref());
                apply_agent_report(&mut item, report);
                built.push(item);
            }
            Err(error) => errors.push(error),
        }
    }
    if let Some(manual) = &request.manual {
        built.push(manual_item(manual, via)?);
    }

    let _guard = DOCUMENT_LOCK.lock().await;
    let mut document = load(&storage, &workspace).map_err(storage_error)?;
    let (mut added, mut updated) = (Vec::new(), Vec::new());
    let stamp = now();
    for mut item in built {
        item["addedVia"] = json!(via);
        item["updatedAt"] = json!(stamp);
        let list = items(&mut document);
        let key = source_key(&item);
        if let Some(existing) = key.as_ref().and_then(|k| list.iter_mut().find(|i| source_key(i).as_ref() == Some(k))) {
            let from_agent = item["source"]["kind"] == "agent";
            item["id"] = existing["id"].clone();
            item["createdAt"] = existing["createdAt"].clone();
            item["addedVia"] = existing["addedVia"].clone();
            item["status"] = existing["status"].clone();
            item["notes"] = existing["notes"].clone();
            if existing["edited"] == true && !from_agent {
                // Keep the tester's text, refresh only the evidence from the scan run.
                existing["evidence"] = item["evidence"].clone();
                existing["observed"] = item["observed"].clone();
                existing["updatedAt"] = json!(stamp);
            } else {
                *existing = item;
            }
            updated.push(existing["id"].clone());
        } else {
            if list.len() >= MAX_ITEMS {
                errors.push(format!("The report already holds {MAX_ITEMS} items"));
                break;
            }
            item["createdAt"] = json!(stamp);
            item["edited"] = json!(false);
            added.push(item["id"].clone());
            list.insert(0, item);
        }
    }
    store(&storage, &workspace, &document).map_err(storage_error)?;
    Ok(Json(json!({ "added": added, "updated": updated, "errors": errors })))
}

/// The Verifier agent's conclusion for a finding, in the scan verification shape.
fn verifier_verdict(agents: &Value, run_id: &str, finding_id: &str) -> Option<Value> {
    let key = format!("{run_id}:{finding_id}");
    agents["verifications"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|v| v["id"] == key.as_str() && v["status"] == "done")
        .map(|check| {
            let verdict = check["verdict"].as_str().unwrap_or("needs_review");
            json!({
                "method": format!("Slurp Verifier, {} request(s)", check["requests"].as_u64().unwrap_or(0)),
                "outcome": match verdict { "verified" => "confirmed", "false_positive" => "refuted", _ => "inconclusive" },
                "reason": check["reason"],
            })
        })
}

/// `PUT /api/workspaces/:id/reports/items/:item` with any editable fields.
pub async fn update_item(State(storage): State<Arc<TrafficStorage>>, Path((workspace, id)): Path<(String, String)>, Json(patch): Json<Value>) -> Result<Json<Value>, Error> {
    let patch = patch.as_object().ok_or_else(|| bad("Send an object of fields"))?.clone();
    let _guard = DOCUMENT_LOCK.lock().await;
    let mut document = load(&storage, &workspace).map_err(storage_error)?;
    let item = items(&mut document)
        .iter_mut()
        .find(|i| i["id"] == id.as_str())
        .ok_or_else(|| fail(StatusCode::NOT_FOUND, "Report item not found"))?;
    apply_patch(item, &patch)?;
    if patch.keys().any(|k| k != "status" && k != "notes") {
        item["edited"] = json!(true);
    }
    item["updatedAt"] = json!(now());
    let item = item.clone();
    store(&storage, &workspace, &document).map_err(storage_error)?;
    Ok(Json(item))
}

/// `DELETE /api/workspaces/:id/reports/items/:item`
pub async fn delete_item(State(storage): State<Arc<TrafficStorage>>, Path((workspace, id)): Path<(String, String)>) -> Result<StatusCode, Error> {
    let _guard = DOCUMENT_LOCK.lock().await;
    let mut document = load(&storage, &workspace).map_err(storage_error)?;
    let list = items(&mut document);
    let before = list.len();
    list.retain(|i| i["id"] != id.as_str());
    if list.len() == before {
        return Err(fail(StatusCode::NOT_FOUND, "Report item not found"));
    }
    store(&storage, &workspace, &document).map_err(storage_error)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct RenderQuery {
    format: Option<String>,
    /// Comma-separated item ids for the bundle; all items when absent.
    items: Option<String>,
}

fn format_of(query: &RenderQuery, document: &Value) -> Result<String, Error> {
    let format = query
        .format
        .clone()
        .unwrap_or_else(|| document["program"]["platform"].as_str().unwrap_or("hackerone").to_string());
    if !PLATFORMS.contains(&format.as_str()) {
        return Err(bad("format must be hackerone or bugcrowd"));
    }
    Ok(format)
}

/// `GET /api/workspaces/:id/reports/items/:item/render?format=hackerone|bugcrowd`
pub async fn render_item(
    State(storage): State<Arc<TrafficStorage>>,
    Path((workspace, id)): Path<(String, String)>,
    Query(query): Query<RenderQuery>,
) -> Result<Json<Value>, Error> {
    let document = load(&storage, &workspace).map_err(storage_error)?;
    let format = format_of(&query, &document)?;
    let item = document["items"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|i| i["id"] == id.as_str())
        .ok_or_else(|| fail(StatusCode::NOT_FOUND, "Report item not found"))?;
    Ok(Json(render(item, &format)))
}

/// `GET /api/workspaces/:id/reports/export?format=...&items=a,b` → `{ format, markdown }`.
pub async fn export(State(storage): State<Arc<TrafficStorage>>, Path(workspace): Path<String>, Query(query): Query<RenderQuery>) -> Result<Json<Value>, Error> {
    let document = load(&storage, &workspace).map_err(storage_error)?;
    let format = format_of(&query, &document)?;
    let ids: Option<Vec<String>> = query
        .items
        .as_ref()
        .map(|s| s.split(',').map(str::trim).filter(|s| !s.is_empty()).map(String::from).collect());
    Ok(Json(json!({ "format": format, "markdown": render_bundle(&document, ids.as_deref(), &format) })))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run() -> Value {
        json!({
            "version": 1, "id": "run-1", "plan": { "request": { "method": "GET", "url": "http://shop.test/api/tasks?project_id=1", "headers": {}, "body": "" } },
            "evidence": [{
                "id": "e1", "label": "True condition",
                "request": { "method": "GET", "url": "http://shop.test/api/tasks?project_id=1%20AND%201=1", "headers": { "Authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOjF9.c2lnbmF0dXJlLXZhbHVl" }, "body": "" },
                "response": { "status": 200, "responseHeaders": { "Content-Type": "application/json" }, "responseBody": "{\"tasks\":[1,2]}" }
            }],
            "findings": [{
                "id": "f1", "fingerprint": "sql:project_id", "checkId": "sql-boolean", "title": "SQL injection (boolean-based), SQLite", "severity": "critical",
                "confidence": "high", "status": "verified", "summary": "True and false conditions return different results.", "evidenceIds": ["e1"],
                "excerpts": ["{\"tasks\":[1,2]}"], "remediation": "Use parameterized queries.", "parameter": { "kind": "query", "name": "project_id" },
                "verification": { "method": "repeated pairs", "outcome": "confirmed", "reason": "Stable differential" }
            }]
        })
    }

    #[test]
    fn classifies_common_checks() {
        assert_eq!(classify("sql-boolean", "").cwe, Some(89));
        assert_eq!(classify("command-injection", "").vrt, "Server-Side Injection > Remote Code Execution (RCE)");
        assert_eq!(classify("idor", "").cwe, Some(639));
        assert_eq!(classify("auth-access", "Authentication not enforced").cwe, Some(306));
        assert_eq!(classify("auth-access", "Profile 'Guest' gets the same response").cwe, Some(285));
        assert_eq!(classify("graphql-introspection", "").priority, "P5");
        assert!(classify("unknown-check", "").cwe.is_none());
    }

    #[test]
    fn builds_item_from_finding_with_redacted_evidence_and_scored_vector() {
        let run = run();
        let finding = run["findings"][0].clone();
        let item = item_from_finding(&Loaded { run, finding }, "run-1", None);
        assert_eq!(item["weakness"]["cwe"], 89);
        assert_eq!(item["cvss"]["vector"], "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H");
        assert_eq!(item["cvss"]["score"], 8.8);
        assert_eq!(item["severity"], "high");
        assert_eq!(item["parameter"], "project_id");
        assert_eq!(item["asset"], "http://shop.test");
        let request = item["evidence"][0]["request"].as_str().unwrap();
        assert!(request.contains("Bearer <redacted>") && !request.contains("c2lnbmF0dXJl"), "{request}");
        assert!(item["steps"].as_str().unwrap().starts_with("1. Send request 1 below (True condition)."));
    }

    #[test]
    fn renders_both_platform_formats() {
        let run = run();
        let finding = run["findings"][0].clone();
        let item = item_from_finding(&Loaded { run, finding }, "run-1", None);
        let h1 = render_hackerone(&item);
        let md = h1["markdown"].as_str().unwrap();
        for section in [
            "## Summary:",
            "## Steps To Reproduce:",
            "## Supporting Material/References:",
            "## Impact",
            "CWE-89: SQL Injection",
            "```http",
        ] {
            assert!(md.contains(section), "missing {section}");
        }
        assert_eq!(h1["fields"].as_array().unwrap().len(), 6);
        let bc = render_bugcrowd(&item);
        let md = bc["markdown"].as_str().unwrap();
        for section in [
            "| VRT | Server-Side Injection > SQL Injection (suggested P1) |",
            "## Steps to Reproduce",
            "## Proof of Concept",
            "## Demonstrated Impact",
        ] {
            assert!(md.contains(section), "missing {section}");
        }
    }

    #[test]
    fn applies_agent_report_sections() {
        let run = run();
        let finding = run["findings"][0].clone();
        let mut item = item_from_finding(&Loaded { run, finding }, "run-1", None);
        let report = json!({
            "title": "SQL injection in project_id lets any member read every task",
            "weakness": { "cwe": 89, "name": "SQL Injection" }, "cvss": { "vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", "score": 6.5 },
            "agent": { "provider": "x" },
            "markdown": "## Summary\nAgent summary\n\n## Steps To Reproduce\n1. Do it\n\n## Supporting Material/References\n\n**References**\n\n- https://owasp.org/x\n\n## Impact\nAgent impact\n",
        });
        apply_agent_report(&mut item, &report);
        assert_eq!(item["summary"], "Agent summary");
        assert_eq!(item["steps"], "1. Do it");
        assert_eq!(item["impact"], "Agent impact");
        assert_eq!(item["severity"], "medium");
        assert!(item["references"].as_str().unwrap().contains("owasp.org"));
        assert_eq!(item["source"]["kind"], "agent");
    }

    #[test]
    fn patch_validates_and_rescores() {
        let mut item = manual_item(&json!({ "title": "Stored XSS in comments" }), "mcp").unwrap();
        assert_eq!(item["weakness"]["cwe"], 79);
        let role = manual_item(
            &json!({ "title": "GraphQL setRole mutation lets any user become admin", "vrt": { "category": "", "priority": "P1" } }),
            "mcp",
        )
        .unwrap();
        assert_eq!(role["weakness"]["cwe"], 285);
        assert_eq!(role["vrt"]["priority"], "P1");
        assert_eq!(manual_item(&json!({ "title": "GraphQL introspection" }), "ui").unwrap()["weakness"]["cwe"], Value::Null);
        assert_eq!(item["source"]["label"], "MCP client");
        let patch = json!({ "cvss": { "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" } });
        apply_patch(&mut item, patch.as_object().unwrap()).unwrap();
        assert_eq!(item["severity"], "critical");
        assert!(apply_patch(&mut item, json!({ "cvss": { "vector": "CVSS:3.1/AV:N" } }).as_object().unwrap()).is_err());
        assert!(apply_patch(&mut item, json!({ "status": "won" }).as_object().unwrap()).is_err());
        assert!(apply_patch(&mut item, json!({ "id": "x" }).as_object().unwrap()).is_err());
        assert!(manual_item(&json!({ "summary": "no title" }), "ui").is_err());
    }

    #[test]
    fn bundle_orders_by_severity() {
        let mut low = manual_item(&json!({ "title": "Missing security headers", "severity": "low" }), "ui").unwrap();
        low["id"] = json!("a");
        let mut high = manual_item(&json!({ "title": "IDOR on orders", "severity": "high" }), "ui").unwrap();
        high["id"] = json!("b");
        let document = json!({ "program": { "name": "Acme", "platform": "hackerone", "researcher": "" }, "items": [low, high] });
        let md = render_bundle(&document, None, "hackerone");
        assert!(md.find("IDOR on orders").unwrap() < md.find("Missing security headers").unwrap());
        assert!(md.contains("# Acme — vulnerability report") && md.contains("# 1. IDOR on orders"));
        let only = render_bundle(&document, Some(&["a".to_string()]), "bugcrowd");
        assert!(!only.contains("IDOR on orders"));
    }

    #[test]
    fn a_nuclei_template_brings_its_own_classification() {
        let mut item = json!({"weakness": {"cwe": 1395, "name": "x"}, "cvss": {"vector": null, "score": null}, "severity": "info", "references": ""});
        apply_template(&mut item, &json!({"id": "a", "cwe": "cwe-22", "cve": "CVE-2021-43798", "cvss": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "references": ["https://example.test/a", "javascript:x"]}));
        assert_eq!(item["weakness"], json!({"cwe": 22, "name": "Path Traversal"}));
        assert_eq!((item["severity"].as_str(), item["cvss"]["score"].as_f64()), (Some("high"), Some(7.5)));
        let references = item["references"].as_str().unwrap();
        assert!(references.contains("CVE-2021-43798") && references.contains("example.test/a") && !references.contains("javascript"));
        for (cwe, title, wanted) in [
            ("CWE-22", "[Nuclei] Files", Some(22)),
            ("CWE-306", "[Nuclei] Users", Some(285)),
            ("", "[Nuclei] Projects - SQL Injection", Some(89)),
            ("", "[Nuclei] Grafana version template", Some(1395)),
            ("CWE-1104", "[Nuclei] Old library", Some(1395)),
        ] {
            assert_eq!(classify_template(&json!({"cwe": cwe}), title).cwe, wanted, "{cwe} {title}");
        }
        let before = item.clone();
        apply_template(&mut item, &Value::Null);
        assert_eq!(item, before);
    }
}
