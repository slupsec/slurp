//! The Payload Analyst agent: read where a request takes input, how the stored response reflects
//! it and whether a filter sits in front, then prepare small payload sets with an oracle that tells
//! success from failure. It sends nothing; the user loads a set into Intruder, Replay or a send group.
use super::request_edit;
use super::{agent_label, ask, clip, one_of, redact_json, update, upsert, Context, FindingRef};
use crate::ai_settings::{Resolved, Tool};
use serde_json::{json, Value};

const MAX_SETS: usize = 8;
const MAX_PAYLOADS: usize = 30;
const TECHNIQUES: &[&str] = &["intruder", "replay", "send-group"];
const ENCODINGS: &[&str] = &["none", "url", "base64", "hex", "html"];
const ORACLES: &[&str] = &["status", "contains", "absent", "time", "diff", "oast", "count"];

pub(crate) const SYSTEM: &str = "You are the Payload Analyst agent of Slurp, an API security testing tool used by authorized testers and bug bounty hunters. \
For one request and test goal, choose the insertion points worth attacking and prepare small, context-aware payload sets: \
match the data type and encoding layers of each point, the context the value is reflected in, and any filter or WAF hints. \
Prefer a few precise proof payloads over long generic lists, and pair every set with an oracle that distinguishes success from failure \
(a status code, text that must or must not appear, a response-time difference against a control, a body difference, an out-of-band callback via {{oast}}, \
or for send-group the number of successful responses). Use `send-group` for race conditions (identical parallel requests; give count), \
`intruder` for lists against one point and `replay` for a handful of hand-checked variants. \
Payloads must only prove the issue: canaries, arithmetic in templates, short delays (5 seconds or less), reading harmless files such as /etc/hostname, \
or {{oast}}, which the tester replaces with a full http(s) callback URL. Never write destructive, data-changing, denial-of-service or reverse-shell payloads.";

pub(crate) fn tool() -> Tool {
    Tool {
        name: "submit_payloads".into(),
        description: "Submit payload sets".into(),
        parameters: json!({
            "type": "object",
            "properties": {
                "summary": { "type": "string", "description": "What the analysis found, 2-4 sentences" },
                "sets": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "point": { "type": "string", "description": "Insertion point id such as query:id or json:/user/role" },
                            "goal": { "type": "string" },
                            "technique": { "type": "string", "enum": TECHNIQUES },
                            "encoding": { "type": "string", "enum": ENCODINGS, "description": "Applied by Intruder to every payload" },
                            "payloads": { "type": "array", "items": { "type": "object", "properties": { "value": { "type": "string" }, "purpose": { "type": "string" } }, "required": ["value"] } },
                            "count": { "type": "integer", "description": "send-group only: parallel copies, 2-30" },
                            "oracle": {
                                "type": "object",
                                "properties": { "type": { "type": "string", "enum": ORACLES }, "value": { "type": "string" }, "explanation": { "type": "string" } },
                                "required": ["type", "explanation"]
                            },
                            "matchText": { "type": "string", "description": "Text Intruder should flag in responses" }
                        },
                        "required": ["point", "goal", "technique", "payloads", "oracle"]
                    }
                }
            },
            "required": ["summary", "sets"]
        }),
    }
}

/// Where a reflected value lands in a response body.
pub(crate) fn reflection(body: &str, content_type: &str, value: &str) -> Option<&'static str> {
    if value.chars().count() < 3 {
        return None;
    }
    let at = body.find(value)?;
    if content_type.to_ascii_lowercase().contains("json") {
        return Some("json");
    }
    let before = &body[..at];
    let lower = before.to_ascii_lowercase();
    let in_script = lower.rfind("<script").is_some_and(|open| lower.rfind("</script").is_none_or(|close| close < open));
    if in_script {
        let quotes = before[lower.rfind("<script").unwrap_or(0)..].chars().filter(|c| *c == '"' || *c == '\'').count();
        return Some(if quotes % 2 == 1 { "js-string" } else { "js" });
    }
    let in_tag = before.rfind('<').is_some_and(|open| before.rfind('>').is_none_or(|close| close < open));
    if in_tag {
        let trimmed = before.trim_end();
        return Some(if trimmed.ends_with("=\"") || trimmed.ends_with("='") {
            "html-attribute-quoted"
        } else {
            "html-attribute"
        });
    }
    if lower.contains("<html") || lower.contains("<body") || lower.contains("<div") || content_type.contains("html") {
        return Some("html-text");
    }
    Some("text")
}

/// Signs of a WAF or input filter in a stored response.
pub(crate) fn filter_hints(status: u64, headers: &[(String, String)], body: &str) -> Vec<String> {
    let mut hints = vec![];
    for (name, value) in headers {
        let (name, value) = (name.to_ascii_lowercase(), value.to_ascii_lowercase());
        for (needle, label) in [
            ("cloudflare", "Cloudflare"),
            ("akamai", "Akamai"),
            ("sucuri", "Sucuri"),
            ("incapsula", "Imperva Incapsula"),
            ("awselb", "AWS ELB"),
            ("x-amzn-waf", "AWS WAF"),
            ("f5", "F5 BIG-IP"),
            ("barracuda", "Barracuda"),
        ] {
            if (name.contains(needle) || value.contains(needle)) && !hints.contains(&label.to_string()) {
                hints.push(label.to_string());
            }
        }
    }
    let lower = body.to_ascii_lowercase();
    for (needle, label) in [
        ("mod_security", "ModSecurity"),
        ("request blocked", "request blocked page"),
        ("web application firewall", "WAF block page"),
        ("access denied", "access denied page"),
        ("attention required", "Cloudflare challenge"),
    ] {
        if lower.contains(needle) && !hints.contains(&label.to_string()) {
            hints.push(label.to_string());
        }
    }
    if [403, 406, 419, 429, 501].contains(&status) && !hints.is_empty() {
        hints.push(format!("blocked with {status}"));
    }
    hints
}

pub(crate) struct Target {
    pub(crate) id: String,
    pub(crate) label: String,
    pub(crate) goal: String,
    pub(crate) request: Value,
    pub(crate) status: u64,
    pub(crate) response_headers: Vec<(String, String)>,
    pub(crate) response_body: String,
    pub(crate) response_type: String,
    pub(crate) reference: Value,
}

pub(crate) fn from_testcase(context: &Context, document: &Value, id: &str) -> Result<Target, String> {
    let testcase = document["plan"]["testcases"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|t| t["id"] == id)
        .cloned()
        .ok_or("Testcase not found")?;
    let sample = testcase["sampleId"].as_str().ok_or("That testcase has no sample request")?;
    let entry = context
        .storage
        .get(sample)
        .map_err(|e| e.to_string())?
        .ok_or("The sample request is no longer in History")?;
    let mut goal = json!({});
    for key in ["title", "category", "hypothesis", "steps", "expected", "vulnerableIf", "technique", "checks"] {
        goal[key] = testcase[key].clone();
    }
    Ok(Target {
        id: format!("testcase:{id}"),
        label: format!("{id} {}", clip(&testcase["title"], 150)),
        goal: serde_json::to_string_pretty(&goal).unwrap_or_default(),
        request: request_edit::from_entry(&entry)?,
        status: entry.status_code as u64,
        response_headers: super::header_map(&entry.response_headers),
        response_body: String::from_utf8_lossy(&entry.response_body[..entry.response_body.len().min(500_000)]).into_owned(),
        response_type: entry.response_content_type.clone().unwrap_or_default(),
        reference: json!({ "kind": "testcase", "testcaseId": id, "sampleId": sample }),
    })
}

pub(crate) fn from_finding(context: &Context, document: &Value, reference: &FindingRef) -> Result<Target, String> {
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
    let request = request_edit::from_scan(&run["plan"]["request"]).ok_or("The finding has no request")?;
    let evidence = finding["evidenceIds"][0]
        .as_str()
        .and_then(|id| run["evidence"].as_array().into_iter().flatten().find(|e| e["id"] == id))
        .cloned()
        .unwrap_or(Value::Null);
    let mut goal = json!({});
    for key in ["checkId", "title", "summary", "parameter", "excerpts", "verification"] {
        goal[key] = finding[key].clone();
    }
    let id = format!("{}:{}", reference.run_id, reference.finding_id);
    if let Some(verification) = document["verifications"].as_array().into_iter().flatten().find(|v| v["id"] == id.as_str()) {
        goal["verifier"] = json!({ "verdict": verification["verdict"], "reason": verification["reason"] });
    }
    redact_json(&mut goal);
    let headers = super::header_pairs(&evidence["response"]["responseHeaders"]);
    let response_type = headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case("content-type"))
        .map(|(_, v)| v.clone())
        .unwrap_or_default();
    Ok(Target {
        id: format!("finding:{id}"),
        label: clip(&finding["title"], 150),
        goal: serde_json::to_string_pretty(&goal).unwrap_or_default(),
        request,
        status: evidence["response"]["status"].as_u64().unwrap_or(0),
        response_headers: headers,
        response_body: evidence["response"]["responseBody"].as_str().unwrap_or("").to_string(),
        response_type,
        reference: json!({ "kind": "finding", "runId": reference.run_id, "findingId": reference.finding_id }),
    })
}

/// Validate the model's sets: known points, bounded lists, and no unsafe payload.
pub(crate) fn clean_sets(raw: &Value, points: &[Value]) -> (Vec<Value>, Vec<Value>) {
    let mut sets = vec![];
    let mut removed = vec![];
    for set in raw["sets"].as_array().into_iter().flatten().take(MAX_SETS) {
        let point = set["point"].as_str().unwrap_or("").trim();
        let Some(known) = points.iter().find(|p| p["id"] == point) else { continue };
        let technique = one_of(&set["technique"], TECHNIQUES, "replay");
        let mut payloads = vec![];
        for payload in set["payloads"].as_array().into_iter().flatten() {
            let value = payload["value"].as_str().map(str::to_string).unwrap_or_else(|| payload.as_str().unwrap_or("").to_string());
            if value.is_empty() && technique != "send-group" {
                continue;
            }
            if value.contains('§') {
                removed.push(json!({ "value": clip(&json!(value), 120), "reason": "contains the § marker" }));
                continue;
            }
            if let Some(reason) = request_edit::unsafe_reason(&value) {
                removed.push(json!({ "value": clip(&json!(value), 120), "reason": reason }));
                continue;
            }
            if payloads.len() < MAX_PAYLOADS {
                payloads.push(json!({ "value": value, "purpose": clip(&payload["purpose"], 200) }));
            }
        }
        if technique == "send-group" && payloads.is_empty() {
            payloads.push(json!({ "value": known["value"], "purpose": "original value, sent in parallel" }));
        }
        if payloads.is_empty() {
            continue;
        }
        let mut clean = json!({
            "id": format!("S{}", sets.len() + 1),
            "point": point,
            "location": known["location"], "name": known["name"],
            "goal": clip(&set["goal"], 300),
            "technique": technique,
            "encoding": one_of(&set["encoding"], ENCODINGS, "none"),
            "payloads": payloads,
            "oracle": { "type": one_of(&set["oracle"]["type"], ORACLES, "diff"), "value": clip(&set["oracle"]["value"], 200), "explanation": clip(&set["oracle"]["explanation"], 400) },
            "matchText": clip(&set["matchText"], 200),
        });
        if technique == "send-group" {
            clean["count"] = json!(set["count"].as_u64().unwrap_or(10).clamp(2, 30));
        }
        sets.push(clean);
    }
    (sets, removed)
}

pub(crate) async fn analyse(context: &Context, model: &Resolved, testcase: Option<&str>, finding: Option<&FindingRef>) -> Result<String, String> {
    analyse_as(context, model, SYSTEM, None, testcase, finding).await
}

/// The analysis, by the built-in agent or by a tester-defined one (`owner` = its id and name).
pub(crate) async fn analyse_as(
    context: &Context,
    model: &Resolved,
    system: &str,
    owner: Option<(&str, &str)>,
    testcase: Option<&str>,
    finding: Option<&FindingRef>,
) -> Result<String, String> {
    let document = super::load(&context.storage, &context.workspace).map_err(|e| e.to_string())?;
    let target = match (testcase, finding) {
        (Some(id), _) => from_testcase(context, &document, id)?,
        (None, Some(reference)) => from_finding(context, &document, reference)?,
        _ => return Err("Choose one testcase or one finding".into()),
    };
    let who = owner.map_or("Payload analyst", |(_, name)| name);
    context.log(format!("{who}: reading {} ({} · {})", target.label, model.provider_name, model.model));
    let mut points = request_edit::points(&target.request);
    for point in &mut points {
        let value = point["value"].as_str().unwrap_or("").to_string();
        if let Some(context) = reflection(&target.response_body, &target.response_type, &value) {
            point["reflected"] = json!(context);
        } else if target.response_headers.iter().any(|(_, v)| value.chars().count() >= 3 && v.contains(&value)) {
            point["reflected"] = json!("response-header");
        }
    }
    let filters = filter_hints(target.status, &target.response_headers, &target.response_body);
    let point_text: String = points
        .iter()
        .map(|p| {
            format!(
                "- {}{}\n",
                request_edit::describe_point(p),
                p["reflected"].as_str().map(|r| format!(" reflected={r}")).unwrap_or_default()
            )
        })
        .collect();
    let response_excerpt = super::truncate(&super::redact_body(&target.response_body), 1500);
    let prompt = format!(
        "Tester's notes:\n{}\n\nTest goal:\n{}\n\nRequest:\n<target-data>\n{} {}\n</target-data>\n\nInsertion points (sensitive values hidden):\n<target-data>\n{point_text}</target-data>\n\n\
         Stored response: status {}, type {}, filter hints: {}\n<target-data>\n{response_excerpt}\n</target-data>\n\nOut-of-band callbacks ({{{{oast}}}}): {}\n\nPrepare at most {MAX_SETS} sets of at most {MAX_PAYLOADS} payloads.",
        clip(&document["notes"], 5000),
        target.goal,
        target.request["method"].as_str().unwrap_or("GET"),
        super::redact_text(target.request["url"].as_str().unwrap_or("")),
        target.status,
        if target.response_type.is_empty() { "unknown" } else { &target.response_type },
        if filters.is_empty() { "none".to_string() } else { filters.join(", ") },
        if context.oast.available() { "available (the UI replaces {{oast}} with a fresh callback URL)" } else { "not configured" },
    );
    let raw = ask(model, system, prompt, tool()).await?;
    let (sets, removed) = clean_sets(&raw, &points);
    if sets.is_empty() {
        return Err(format!("{} returned no usable payload sets", model.provider_name));
    }
    let count = sets.len();
    let payload_count: usize = sets.iter().map(|s| s["payloads"].as_array().map_or(0, Vec::len)).sum();
    let (id, label) = match owner {
        Some((agent, name)) => (format!("{agent}:{}", target.id), format!("{name} · {}", target.label)),
        None => (target.id.clone(), target.label.clone()),
    };
    let analysis = json!({
        "id": id,
        "target": { "label": label, "reference": target.reference },
        "request": { "method": target.request["method"], "url": super::redact_text(target.request["url"].as_str().unwrap_or("")) },
        "points": points.iter().map(|p| json!({ "id": p["id"], "location": p["location"], "name": p["name"], "kind": p["kind"], "reflected": p["reflected"] })).collect::<Vec<_>>(),
        "filters": filters,
        "summary": clip(&raw["summary"], 1500),
        "sets": sets,
        "removed": removed,
        "agent": agent_label(model),
        "generatedAt": chrono::Utc::now().to_rfc3339(),
    });
    update(&context.storage, &context.workspace, |d| upsert(d, "payloads", analysis, 30)).await?;
    let blocked = if removed.is_empty() {
        String::new()
    } else {
        format!(", {} unsafe payload(s) removed", removed.len())
    };
    context.log(format!("{who}: {count} set(s), {payload_count} payload(s){blocked}"));
    Ok(format!("Prepared {count} payload set(s){blocked}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_the_reflection_context() {
        assert_eq!(reflection("{\"q\":\"canary1\"}", "application/json", "canary1"), Some("json"));
        assert_eq!(reflection("<html><body><p>canary1</p>", "text/html", "canary1"), Some("html-text"));
        assert_eq!(reflection("<html><input value=\"canary1\">", "text/html", "canary1"), Some("html-attribute-quoted"));
        assert_eq!(reflection("<html><script>var q = 'canary1';</script>", "text/html", "canary1"), Some("js-string"));
        assert_eq!(reflection("<html><script>f();</script><b>canary1</b>", "text/html", "canary1"), Some("html-text"));
        assert_eq!(reflection("nothing", "text/html", "canary1"), None);
        assert_eq!(reflection("ab", "text/html", "ab"), None);
    }

    #[test]
    fn spots_filters() {
        let hints = filter_hints(403, &[("Server".into(), "cloudflare".into())], "<title>Attention Required!</title>");
        assert_eq!(hints, vec!["Cloudflare", "Cloudflare challenge", "blocked with 403"]);
        assert!(filter_hints(200, &[("Server".into(), "nginx".into())], "ok").is_empty());
    }

    #[test]
    fn sets_are_bounded_tied_to_points_and_filtered() {
        let points = vec![
            json!({"id": "query:id", "location": "query", "name": "id", "value": "5", "kind": "int"}),
            json!({"id": "json:/coupon", "location": "json", "name": "/coupon", "value": "SAVE", "kind": "text"}),
        ];
        let raw = json!({"sets": [
            {"point": "query:id", "goal": "SQLi", "technique": "intruder", "encoding": "url", "payloads": [{"value": "5'"}, {"value": "5 AND SLEEP(5)"}, {"value": "5; DROP TABLE orders"}, {"value": "5 AND SLEEP(60)"}, {"value": "§x§"}], "oracle": {"type": "time", "explanation": "delay"}},
            {"point": "query:nope", "goal": "x", "technique": "replay", "payloads": [{"value": "a"}], "oracle": {"type": "diff", "explanation": "x"}},
            {"point": "json:/coupon", "goal": "race", "technique": "send-group", "payloads": [], "count": 99, "oracle": {"type": "count", "explanation": "more than one 200"}}
        ]});
        let (sets, removed) = clean_sets(&raw, &points);
        assert_eq!(sets.len(), 2);
        let values: Vec<&str> = sets[0]["payloads"].as_array().unwrap().iter().map(|p| p["value"].as_str().unwrap()).collect();
        assert_eq!(values, vec!["5'", "5 AND SLEEP(5)"]);
        assert_eq!(removed.len(), 3);
        assert_eq!(sets[0]["encoding"], "url");
        assert_eq!(sets[1]["count"], 30);
        assert_eq!(sets[1]["payloads"][0]["value"], "SAVE");
        assert_eq!(sets[1]["id"], "S2");
    }
}
