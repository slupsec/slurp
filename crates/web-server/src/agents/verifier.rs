//! The Verifier agent: confirm or refute one scan finding with a few targeted requests.
//!
//! Each round the model proposes experiments (edits to the original or evidence request, another
//! auth profile, repeats, an OAST callback); Slurp applies them to the real request, which the
//! model never sees unredacted, asks the user to approve them, sends them through the Replay
//! sender, and reports measured results back. The model then runs another round or concludes.
use super::request_edit::{self, Change};
use super::{agent_label, ask, clip, clip_list, one_of, redact_body, redact_json, truncate, update, upsert, Context, FindingRef};
use crate::ai_settings::{Resolved, Tool};
use serde_json::{json, Value};
use std::collections::BTreeSet;

const MAX_ROUNDS: usize = 3;
const MAX_EXPERIMENTS: usize = 5;
const MAX_REQUESTS: usize = 15;
const READ_ONLY: &[&str] = &["GET", "HEAD", "OPTIONS"];
pub(crate) const VERDICTS: &[&str] = &["verified", "false_positive", "needs_review"];

const SYSTEM: &str = "You are the Verifier agent of Slurp, an API security testing tool used by authorized testers and bug bounty hunters. \
Decide whether one scanner finding is real. Scanners raise false positives, so look for an independent confirmation: \
repeat the original to rule out noise, compare with a harmless control value of the same shape, use a second technique \
(boolean pairs, a short time delay against a control, a unique canary that must be reflected, an out-of-band callback with {{oast}}), \
or for access control compare the same request across auth profiles and @anonymous. \
Propose few, precise experiments; each request goes to a real system and the user approves them. Prefer read-only requests. \
Never propose destructive, disruptive or denial-of-service payloads, and keep any time delay at 5 seconds or less. \
When the evidence is enough, conclude: verified (reproduced and the impact is real), false_positive (the behaviour is explained by something harmless), \
or needs_review (cannot be settled automatically). Explain the decisive observation.";

fn tool() -> Tool {
    Tool {
        name: "submit_step".into(),
        description: "Run experiments, or conclude".into(),
        parameters: json!({
            "type": "object",
            "properties": {
                "decision": { "type": "string", "enum": ["run_experiments", "conclude"] },
                "rationale": { "type": "string" },
                "experiments": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "label": { "type": "string" },
                            "base": { "type": "string", "description": "original, or evidence-1, evidence-2…" },
                            "changes": {
                                "type": "array",
                                "items": {
                                    "type": "object",
                                    "properties": {
                                        "op": { "type": "string", "enum": ["set", "remove"] },
                                        "location": { "type": "string", "enum": ["query", "path", "json", "form", "header", "cookie"] },
                                        "name": { "type": "string", "description": "Parameter name, JSON pointer (/a/b), path segment number (1-based), header or cookie name" },
                                        "value": { "type": "string", "description": "New value; {{oast}} is replaced by a full http(s) out-of-band callback URL" },
                                        "valueType": { "type": "string", "enum": ["string", "number", "boolean", "null", "json"] }
                                    },
                                    "required": ["op", "location", "name"]
                                }
                            },
                            "profile": { "type": "string", "description": "Auth profile name, or @anonymous; empty keeps the request's own credentials" },
                            "repeat": { "type": "integer", "description": "1-3" },
                            "match": { "type": "string", "description": "Text whose presence in the response matters" },
                            "expect": { "type": "string", "description": "What result confirms the finding and what refutes it" }
                        },
                        "required": ["label", "base", "changes", "expect"]
                    }
                },
                "verdict": { "type": "string", "enum": VERDICTS },
                "confidence": { "type": "string", "enum": ["low", "medium", "high"] },
                "reason": { "type": "string" }
            },
            "required": ["decision", "rationale"]
        }),
    }
}

/// Word-level Jaccard similarity of two bodies, 0 to 1.
pub(crate) fn similarity(a: &str, b: &str) -> f64 {
    let words = |text: &str| -> BTreeSet<String> { text.split(|c: char| !c.is_alphanumeric()).filter(|w| !w.is_empty()).map(str::to_lowercase).collect() };
    let (a, b) = (words(a), words(b));
    if a.is_empty() && b.is_empty() {
        return 1.0;
    }
    let shared = a.intersection(&b).count() as f64;
    ((shared / a.union(&b).count() as f64) * 100.0).round() / 100.0
}

/// The text form of a request for the model, credentials redacted.
pub(crate) fn request_text(request: &Value) -> String {
    let (host, path) = super::split_url(&super::redact_text(request["url"].as_str().unwrap_or("")));
    let mut out = format!("{} {path} HTTP/1.1\nHost: {host}\n", request["method"].as_str().unwrap_or("GET"));
    for (name, value) in request["headers"].as_object().into_iter().flatten() {
        out.push_str(&format!("{name}: {}\n", super::redact_header(name, value.as_str().unwrap_or(""))));
    }
    let body = request["body"].as_str().unwrap_or("");
    if !body.is_empty() {
        out.push('\n');
        out.push_str(&truncate(&redact_body(body), 1500));
    }
    out
}

struct Base {
    name: String,
    request: Value,
    /// The stored response body, when there is one, to compare against.
    response: Option<String>,
    status: Option<u64>,
}

#[cfg_attr(test, derive(Debug))]
struct Planned {
    label: String,
    expect: String,
    matcher: String,
    repeat: usize,
    base: usize,
    request: Value,
    summary: Vec<String>,
    profile: String,
    oast: bool,
}

fn plan_experiment(raw: &Value, bases: &[Base], profiles: &Value) -> Result<Planned, String> {
    let base_name = raw["base"].as_str().unwrap_or("original").trim();
    let base = bases.iter().position(|b| b.name == base_name).ok_or_else(|| format!("Unknown base {base_name}"))?;
    let mut request = bases[base].request.clone();
    let mut summary = vec![];
    let mut oast = false;
    for change in raw["changes"].as_array().into_iter().flatten().take(8) {
        let change = Change::from_value(change)?;
        if let Some(reason) = request_edit::unsafe_reason(&change.value) {
            return Err(format!("Blocked a {reason} value"));
        }
        oast |= change.value.contains("{{oast}}");
        summary.push(change.summary());
        request = request_edit::apply(&request, &change)?;
    }
    let profile = raw["profile"].as_str().unwrap_or("").trim().to_string();
    if !profile.is_empty() {
        request = request_edit::apply_profile(&request, profiles, &profile)?;
        summary.push(format!("as {profile}"));
    }
    if summary.is_empty() {
        summary.push("unchanged".into());
    }
    Ok(Planned {
        label: clip(&raw["label"], 120),
        expect: clip(&raw["expect"], 300),
        matcher: clip(&raw["match"], 200),
        repeat: raw["repeat"].as_u64().unwrap_or(1).clamp(1, 3) as usize,
        base,
        request,
        summary,
        profile,
        oast,
    })
}

/// What the user approves: no credentials, just where requests go and what changes.
fn pending_view(finding_title: &str, round: usize, planned: &[Planned]) -> Value {
    json!({
        "kind": "verify",
        "title": format!("Verify \"{finding_title}\" — round {round}"),
        "requests": planned.iter().map(|p| p.repeat).sum::<usize>(),
        "experiments": planned.iter().map(|p| json!({
            "label": p.label,
            "method": p.request["method"],
            "url": super::redact_text(p.request["url"].as_str().unwrap_or("")),
            "changes": p.summary,
            "repeat": p.repeat,
            "stateChanging": !READ_ONLY.contains(&p.request["method"].as_str().unwrap_or("")),
            "oast": p.oast,
        })).collect::<Vec<_>>(),
    })
}

async fn run_experiment(context: &Context, planned: &Planned, bases: &[Base], first: &mut Option<String>) -> Value {
    let mut request = planned.request.clone();
    let mut probe = None;
    if planned.oast {
        match context.oast.issue_url() {
            Ok((id, url)) => {
                let host = url.as_str();
                let text = request
                    .to_string()
                    .replace("{{oast}}", host)
                    .replace("%7B%7Boast%7D%7D", host)
                    .replace("%7b%7boast%7d%7d", host);
                request = serde_json::from_str(&text).unwrap_or(request);
                probe = Some(id);
            }
            Err(error) => return json!({ "label": planned.label, "error": error }),
        }
    }
    request["timeout"] = json!(15_000);
    let base = &bases[planned.base];
    let mut attempts = vec![];
    for _ in 0..planned.repeat {
        let reply = crate::http_sender::send(axum::Json(request.clone())).await.0;
        if reply["ok"] != true {
            attempts.push(json!({ "error": clip(&reply["error"], 300) }));
            continue;
        }
        let body = reply["responseBody"].as_str().unwrap_or("");
        // Compare with the stored response, else with the round's first response (the replayed original).
        let reference = base.response.clone().or_else(|| first.clone());
        if first.is_none() {
            *first = Some(body.to_string());
        }
        let mut attempt = json!({
            "status": reply["status"], "ms": reply["duration"], "bytes": reply["size"],
            "similarityToBase": reference.map(|r| json!(similarity(&r, body))).unwrap_or(Value::Null),
            "excerpt": truncate(&redact_body(body), 600),
        });
        if !planned.matcher.is_empty() {
            attempt["matched"] = json!(body.contains(&planned.matcher));
        }
        attempts.push(attempt);
    }
    let mut result = json!({ "label": planned.label, "changes": planned.summary, "expect": planned.expect, "attempts": attempts });
    if !planned.profile.is_empty() {
        result["profile"] = json!(planned.profile);
    }
    if let Some(id) = probe {
        let mut callbacks = vec![];
        for _ in 0..10 {
            callbacks = context.oast.callbacks(&id);
            if !callbacks.is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        }
        result["oastCallbacks"] = json!(callbacks);
    }
    result
}

pub(crate) async fn verify(context: &Context, model: &Resolved, reference: &FindingRef) -> Result<String, String> {
    let document = super::load(&context.storage, &context.workspace).map_err(|e| e.to_string())?;
    let run = context
        .storage
        .get_scan_run(&context.workspace, &reference.run_id)
        .map_err(|e| e.to_string())?
        .ok_or("Scan run not found")?;
    let finding = run["findings"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|f| f["id"] == reference.finding_id.as_str())
        .cloned()
        .ok_or("Finding not found")?;
    let title = clip(&finding["title"], 200);
    let mut bases = vec![];
    if let Some(request) = request_edit::from_scan(&run["plan"]["request"]) {
        bases.push(Base {
            name: "original".into(),
            request,
            response: None,
            status: None,
        });
    }
    for (index, id) in finding["evidenceIds"].as_array().into_iter().flatten().take(3).enumerate() {
        let Some(evidence) = run["evidence"].as_array().into_iter().flatten().find(|e| e["id"] == *id) else {
            continue;
        };
        if let Some(request) = request_edit::from_scan(&evidence["request"]) {
            let response = evidence["response"]["responseBody"].as_str().map(str::to_string);
            bases.push(Base {
                name: format!("evidence-{}", index + 1),
                request,
                response,
                status: evidence["response"]["status"].as_u64(),
            });
        }
    }
    if bases.is_empty() {
        return Err("This finding has no request to verify".into());
    }
    if bases[0].name != "original" {
        bases[0].name = "original".into();
    }
    let hosts = clip_list(&document["hosts"], 50, 253);
    for base in &bases {
        let host = request_edit::host_of(&base.request).unwrap_or_default();
        if !context.allows_host(&hosts, &host) {
            return Err(format!("{host} is outside the engagement's hosts and Scope"));
        }
    }
    let profiles = context
        .storage
        .get_auth_profiles(&context.workspace)
        .ok()
        .and_then(|(_, raw)| serde_json::from_str::<Value>(&raw).ok())
        .unwrap_or(json!({ "profiles": [] }));
    let profile_names = super::profile_names(&context.storage, &context.workspace);
    let auto_read_only = document["autoApprove"] == "read-only";
    let id = format!("{}:{}", reference.run_id, reference.finding_id);
    let started = chrono::Utc::now().to_rfc3339();
    let mut facts = json!({});
    for key in ["checkId", "title", "severity", "confidence", "status", "summary", "parameter", "verification", "excerpts"] {
        facts[key] = finding[key].clone();
    }
    redact_json(&mut facts);
    let base_text: String = bases
        .iter()
        .map(|b| {
            let response = b.response.as_deref().map(|r| truncate(&redact_body(r), 1200)).unwrap_or_else(|| "(not stored)".into());
            format!(
                "[{}]\n{}\n\nStored response (status {}):\n{response}\n",
                b.name,
                request_text(&b.request),
                b.status.map(|s| s.to_string()).unwrap_or_else(|| "?".into())
            )
        })
        .collect::<Vec<_>>()
        .join("\n---\n");
    let point_text: String = request_edit::points(&bases[0].request)
        .iter()
        .map(|p| format!("- {}\n", request_edit::describe_point(p)))
        .collect();
    let mut rounds: Vec<Value> = vec![];
    let mut sent = 0usize;
    let mut verdict: Option<(String, String, String)> = None;
    let save = |rounds: &Vec<Value>, verdict: &Option<(String, String, String)>, status: &str| {
        let (v, confidence, reason) = verdict.clone().unwrap_or_default();
        json!({
            "id": id, "runId": reference.run_id, "findingId": reference.finding_id, "title": title,
            "status": status, "verdict": if v.is_empty() { Value::Null } else { json!(v) },
            "confidence": if confidence.is_empty() { Value::Null } else { json!(confidence) }, "reason": reason,
            "rounds": rounds, "requests": rounds.iter().map(|r| r["requests"].as_u64().unwrap_or(0)).sum::<u64>(),
            "agent": agent_label(model), "startedAt": started, "finishedAt": if status == "running" { Value::Null } else { json!(chrono::Utc::now().to_rfc3339()) },
        })
    };
    for round in 1..=MAX_ROUNDS {
        context.log(format!("Verifier: planning round {round} for \"{title}\" ({} · {})", model.provider_name, model.model));
        let history = if rounds.is_empty() {
            "None yet.".to_string()
        } else {
            serde_json::to_string_pretty(&rounds).unwrap_or_default()
        };
        let prompt = format!(
            "Tester's notes:\n{}\n\nFinding:\n{}\n\nRequests you can base experiments on (credentials redacted; Slurp sends the real ones):\n<target-data>\n{base_text}\n</target-data>\n\n\
             Insertion points of the original request:\n<target-data>\n{point_text}</target-data>\n\nAuth profiles: {}\nOut-of-band callbacks ({{{{oast}}}}): {}\n\
             Request budget left: {} of {MAX_REQUESTS}. Round {round} of {MAX_ROUNDS}{}.\n\nPrevious rounds and measured results:\n<target-data>\n{history}\n</target-data>",
            clip(&document["notes"], 5000),
            serde_json::to_string_pretty(&facts).unwrap_or_default(),
            if profile_names.is_empty() { "none (only @anonymous)".to_string() } else { format!("{}, @anonymous", profile_names.join(", ")) },
            if context.oast.available() { "available" } else { "not configured" },
            MAX_REQUESTS - sent,
            if round == MAX_ROUNDS { "; this is the last round, so conclude after it if you can" } else { "" },
        );
        let step = ask(model, SYSTEM, prompt, tool()).await?;
        let wants_experiments = step["decision"] == "run_experiments" && step["experiments"].as_array().is_some_and(|e| !e.is_empty());
        if !wants_experiments || sent >= MAX_REQUESTS {
            verdict = Some((
                one_of(&step["verdict"], VERDICTS, "needs_review"),
                one_of(&step["confidence"], &["low", "medium", "high"], "low"),
                clip(&step["reason"], 1500),
            ));
            break;
        }
        let mut planned = vec![];
        let mut rejected = vec![];
        if round == 1 {
            planned.push(Planned {
                label: "Replay the original request".into(),
                expect: "Same behaviour as when the scanner saw it".into(),
                matcher: String::new(),
                repeat: 1,
                base: 0,
                request: bases[0].request.clone(),
                summary: vec!["unchanged".into()],
                profile: String::new(),
                oast: false,
            });
        }
        for raw in step["experiments"].as_array().into_iter().flatten().take(MAX_EXPERIMENTS) {
            match plan_experiment(raw, &bases, &profiles) {
                Ok(p) => planned.push(p),
                Err(error) => rejected.push(json!({ "label": clip(&raw["label"], 120), "error": error })),
            }
        }
        // Stay inside the request budget.
        let mut budget = MAX_REQUESTS - sent;
        planned.retain(|p| {
            let fits = p.repeat <= budget;
            if fits {
                budget -= p.repeat;
            }
            fits
        });
        if planned.is_empty() {
            rounds.push(json!({ "round": round, "rationale": clip(&step["rationale"], 1000), "results": rejected, "requests": 0 }));
            continue;
        }
        let read_only = planned.iter().all(|p| READ_ONLY.contains(&p.request["method"].as_str().unwrap_or("")));
        let pending = pending_view(&title, round, &planned);
        update(&context.storage, &context.workspace, |d| upsert(d, "verifications", save(&rounds, &None, "running"), 50)).await?;
        let approved = if auto_read_only && read_only {
            context.log(format!("Verifier: round {round} sends {} read-only request(s); auto-approved", pending["requests"]));
            true
        } else {
            context.log(format!("Verifier: waiting for approval to send {} request(s)", pending["requests"]));
            context.approval(pending).await
        };
        if !approved {
            context.log("Verifier: requests not approved");
            rounds.push(json!({ "round": round, "rationale": clip(&step["rationale"], 1000), "results": [], "requests": 0, "declined": true }));
            verdict = Some(("needs_review".into(), "low".into(), "The verification requests were not approved.".into()));
            break;
        }
        let mut results = vec![];
        let mut first = None;
        for experiment in &planned {
            context.log(format!("Verifier: {}", experiment.label));
            results.push(run_experiment(context, experiment, &bases, &mut first).await);
        }
        let requests: usize = planned.iter().map(|p| p.repeat).sum();
        sent += requests;
        results.extend(rejected);
        rounds.push(json!({ "round": round, "rationale": clip(&step["rationale"], 1000), "results": results, "requests": requests }));
        update(&context.storage, &context.workspace, |d| upsert(d, "verifications", save(&rounds, &None, "running"), 50)).await?;
    }
    let verdict = verdict.unwrap_or_else(|| ("needs_review".into(), "low".into(), "No conclusion within the round limit.".into()));
    let label = verdict.0.replace('_', " ");
    let record = save(&rounds, &Some(verdict), "done");
    update(&context.storage, &context.workspace, |d| upsert(d, "verifications", record, 50)).await?;
    context.log(format!("Verifier: {label} after {sent} request(s)"));
    Ok(format!("{title}: {label} ({sent} request(s))"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn similarity_compares_words() {
        assert_eq!(similarity("{\"id\":1,\"owner\":10}", "{\"id\":1,\"owner\":10}"), 1.0);
        assert_eq!(similarity("", ""), 1.0);
        assert!(similarity("{\"id\":1,\"owner\":10}", "{\"id\":2,\"owner\":11}") < 0.5);
    }

    #[test]
    fn experiments_are_built_from_the_real_request_and_checked() {
        let original = json!({"method": "GET", "url": "https://shop.test/api/orders/2", "headers": {"Authorization": "Bearer real"}, "body": ""});
        let bases = vec![Base {
            name: "original".into(),
            request: original,
            response: None,
            status: None,
        }];
        let profiles = json!({"profiles": [{"name": "bob", "origins": [], "headers": {"Authorization": "Bearer bob"}, "cookies": []}]});
        let planned = plan_experiment(
            &json!({"label": "bob reads 1", "base": "original", "changes": [{"op": "set", "location": "path", "name": "3", "value": "1"}], "profile": "bob", "repeat": 9}),
            &bases,
            &profiles,
        )
        .unwrap();
        assert_eq!(planned.request["url"], "https://shop.test/api/orders/1");
        assert_eq!(planned.request["headers"]["Authorization"], "Bearer bob");
        assert_eq!(planned.repeat, 3);
        assert_eq!(planned.summary, vec!["path 3 = 1", "as bob"]);
        let view = pending_view("IDOR", 1, &[planned]);
        assert!(!view.to_string().contains("Bearer"));
        assert_eq!(view["requests"], 3);
        assert!(plan_experiment(&json!({"label": "x", "base": "evidence-9", "changes": []}), &bases, &profiles).is_err());
        assert!(plan_experiment(
            &json!({"label": "x", "base": "original", "changes": [{"op": "set", "location": "query", "name": "q", "value": "1; DROP TABLE users"}]}),
            &bases,
            &profiles
        )
        .unwrap_err()
        .contains("destructive"));
        let oast = plan_experiment(
            &json!({"label": "ssrf", "base": "original", "changes": [{"op": "set", "location": "query", "name": "url", "value": "http://{{oast}}/x"}]}),
            &bases,
            &profiles,
        )
        .unwrap();
        assert!(oast.oast);
    }
}
