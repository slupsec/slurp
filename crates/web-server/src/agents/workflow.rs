//! Tester-defined workflows: phases of steps, each step run by any agent (built-in or custom).
//!
//! A workflow is `{phases: [{id, name, steps: [{id, name, agent, enabled, target}]}]}`.
//! Phases run in order, steps in order inside a phase. A step that reads testcases or findings
//! picks them with its `target` filter when it runs, so it sees what earlier steps produced.
use super::{custom, payloads, verifier, Context, FindingRef};
use crate::ai_settings::{CustomAgent, Resolved, AGENTS};
use serde_json::{json, Value};
use std::collections::BTreeMap;

pub(crate) const MAX_PHASES: usize = 12;
pub(crate) const MAX_STEPS: usize = 40;
pub(crate) const MAX_ITEMS: u64 = 20;
const TESTCASE_STATUSES: &[&str] = &["todo", "in-progress", "vulnerable", "not-vulnerable", "blocked"];
const PRIORITIES: &[&str] = &["high", "medium", "low"];
const FINDING_STATUSES: &[&str] = &["suspected", "verified", "needs_review", "false_positive"];
const SEVERITIES: &[&str] = &["critical", "high", "medium", "low", "info"];

/// What a step's agent works on: nothing to choose, testcases, or findings.
pub(crate) fn target_kind(agent: &str, custom: Option<&CustomAgent>) -> &'static [&'static str] {
    match agent {
        "recon" | "planner" => &["none"],
        "verifier" | "reporter" => &["findings"],
        "payloads" => &["testcases", "findings"],
        _ => match custom.map(|c| c.input.as_str()) {
            Some("testcase") => &["testcases"],
            Some("finding") => &["findings"],
            _ => &["none"],
        },
    }
}

/// The starting workflow; the tester can change or delete all of it.
pub(crate) fn template() -> Value {
    json!({ "phases": [
        { "id": "p-recon", "name": "Recon", "steps": [
            { "id": "s-recon", "name": "Map the application", "agent": "recon", "enabled": true, "target": { "kind": "none" } }
        ]},
        { "id": "p-plan", "name": "Plan", "steps": [
            { "id": "s-plan", "name": "Write the test plan", "agent": "planner", "enabled": true, "target": { "kind": "none" } },
            { "id": "s-payloads", "name": "Payloads for high-priority testcases", "agent": "payloads", "enabled": false,
              "target": { "kind": "testcases", "priority": ["high"], "limit": 5, "skipDone": true } }
        ]},
        { "id": "p-verify", "name": "Verify", "steps": [
            { "id": "s-verify", "name": "Verify suspected findings", "agent": "verifier", "enabled": true,
              "target": { "kind": "findings", "status": ["suspected", "needs_review"], "limit": 5, "skipDone": true } }
        ]},
        { "id": "p-report", "name": "Report", "steps": [
            { "id": "s-report", "name": "Report verified findings", "agent": "reporter", "enabled": true,
              "target": { "kind": "findings", "status": ["verified"], "limit": 10, "skipDone": true } }
        ]}
    ]})
}

fn id_ok(value: &Value) -> bool {
    value
        .as_str()
        .is_some_and(|s| !s.is_empty() && s.len() <= 60 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'))
}

fn name_ok(value: &Value) -> bool {
    value
        .as_str()
        .is_some_and(|s| !s.trim().is_empty() && s.chars().count() <= 120 && !s.chars().any(char::is_control))
}

fn all_in(value: &Value, allowed: &[&str]) -> bool {
    value.is_null()
        || value
            .as_array()
            .is_some_and(|a| a.len() <= 10 && a.iter().all(|v| v.as_str().is_some_and(|s| allowed.contains(&s))))
}

/// Check a workflow's shape and that every step's agent exists and can read its target.
pub(crate) fn validate(workflow: &Value, customs: &BTreeMap<String, CustomAgent>) -> Result<(), String> {
    let phases = workflow["phases"].as_array().ok_or("A workflow has a list of phases")?;
    if phases.len() > MAX_PHASES {
        return Err(format!("At most {MAX_PHASES} phases"));
    }
    let mut ids = std::collections::HashSet::new();
    let mut steps = 0;
    for phase in phases {
        if !id_ok(&phase["id"]) || !name_ok(&phase["name"]) || !ids.insert(phase["id"].as_str().unwrap_or("").to_string()) {
            return Err("Every phase needs a unique id and a name of at most 120 characters".into());
        }
        for step in phase["steps"].as_array().ok_or("A phase has a list of steps")? {
            steps += 1;
            let name = step["name"].as_str().unwrap_or("");
            if !id_ok(&step["id"]) || !name_ok(&step["name"]) || !ids.insert(step["id"].as_str().unwrap_or("").to_string()) {
                return Err("Every step needs a unique id and a name of at most 120 characters".into());
            }
            let agent = step["agent"].as_str().unwrap_or("");
            let custom = customs.get(agent);
            if !AGENTS.iter().any(|(id, _)| *id == agent) && custom.is_none() {
                return Err(format!("Step \"{name}\" uses an agent that does not exist"));
            }
            if !step["enabled"].is_boolean() {
                return Err(format!("Step \"{name}\" must be enabled or disabled"));
            }
            let target = &step["target"];
            let kind = target["kind"].as_str().unwrap_or("");
            if !target_kind(agent, custom).contains(&kind) {
                return Err(format!("Step \"{name}\": its agent cannot read {kind}"));
            }
            let ids_ok = target["ids"].is_null()
                || target["ids"]
                    .as_array()
                    .is_some_and(|a| a.len() <= 50 && a.iter().all(|v| v.as_str().is_some_and(|s| !s.is_empty() && s.len() <= 400)));
            let limit_ok = target["limit"].is_null() || target["limit"].as_u64().is_some_and(|l| (1..=MAX_ITEMS).contains(&l));
            let filters_ok = all_in(&target["status"], if kind == "testcases" { TESTCASE_STATUSES } else { FINDING_STATUSES })
                && all_in(&target["priority"], PRIORITIES)
                && all_in(&target["severity"], SEVERITIES)
                && (target["skipDone"].is_null() || target["skipDone"].is_boolean());
            if !ids_ok || !limit_ok || !filters_ok {
                return Err(format!("Step \"{name}\" has an invalid target"));
            }
        }
    }
    if steps > MAX_STEPS {
        return Err(format!("At most {MAX_STEPS} steps"));
    }
    Ok(())
}

/// The enabled steps to run: all of them, one phase's, or one step (even when disabled).
pub(crate) fn selected(workflow: &Value, phase: Option<&str>, step: Option<&str>) -> Result<Vec<(String, Value)>, String> {
    let mut out = vec![];
    for p in workflow["phases"].as_array().into_iter().flatten() {
        if phase.is_some_and(|id| p["id"] != id) {
            continue;
        }
        for s in p["steps"].as_array().into_iter().flatten() {
            let chosen = match step {
                Some(id) => s["id"] == id,
                None => s["enabled"] == true,
            };
            if chosen {
                out.push((p["name"].as_str().unwrap_or("").to_string(), s.clone()));
            }
        }
    }
    if out.is_empty() {
        return Err(match (phase, step) {
            (_, Some(_)) => "No such step".into(),
            (Some(_), None) => "That phase has no enabled steps".into(),
            _ => "The workflow has no enabled steps".into(),
        });
    }
    Ok(out)
}

fn strings(value: &Value) -> Vec<String> {
    value.as_array().into_iter().flatten().filter_map(|v| v.as_str().map(str::to_string)).collect()
}

/// Whether a target already has this agent's result.
fn done(document: &Value, agent: &str, kind: &str, id: &str) -> bool {
    let has = |list: &str, key: &str| document[list].as_array().into_iter().flatten().any(|v| v["id"] == key && v["status"] != "running");
    match (agent, kind) {
        ("verifier", _) => has("verifications", id),
        ("reporter", _) => has("reports", id),
        ("payloads", "testcases") => has("payloads", &format!("testcase:{id}")),
        ("payloads", _) => has("payloads", &format!("finding:{id}")),
        (custom, kind) => {
            let key = if kind == "testcases" {
                format!("{custom}:testcase:{id}")
            } else {
                format!("{custom}:finding:{id}")
            };
            has("payloads", &key)
                || document["outputs"].as_array().into_iter().flatten().any(|o| o["agentId"] == custom && o["targetId"] == id)
                || document["plan"]["testcases"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .any(|t| t["addedBy"]["id"] == custom && t["addedBy"]["from"] == id)
        }
    }
}

/// Testcase ids a step works on, chosen now from the current plan.
pub(crate) fn pick_testcases(document: &Value, agent: &str, needs_sample: bool, target: &Value) -> Vec<String> {
    let ids = strings(&target["ids"]);
    let status = strings(&target["status"]);
    let priority = strings(&target["priority"]);
    let skip = target["skipDone"].as_bool().unwrap_or(true);
    let limit = target["limit"].as_u64().unwrap_or(10).clamp(1, MAX_ITEMS) as usize;
    document["plan"]["testcases"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|t| {
            let id = t["id"].as_str().unwrap_or("");
            (ids.is_empty() || ids.iter().any(|i| i == id))
                && (status.is_empty() || status.iter().any(|s| t["status"] == s.as_str()))
                && (priority.is_empty() || priority.iter().any(|p| t["priority"] == p.as_str()))
                && (!needs_sample || t["sampleId"].is_string())
                && !(skip && done(document, agent, "testcases", id))
        })
        .filter_map(|t| t["id"].as_str().map(str::to_string))
        .take(limit)
        .collect()
}

/// Scan findings a step works on, as `(runId, findingId)`.
pub(crate) fn pick_findings(context: &Context, document: &Value, agent: &str, target: &Value) -> Result<Vec<FindingRef>, String> {
    let ids = strings(&target["ids"]);
    let status = strings(&target["status"]);
    let severity = strings(&target["severity"]);
    let skip = target["skipDone"].as_bool().unwrap_or(true);
    let limit = target["limit"].as_u64().unwrap_or(10).clamp(1, MAX_ITEMS) as usize;
    let mut out = vec![];
    let mut offset = 0;
    while out.len() < limit && offset < 2000 {
        let (total, page) = context.storage.list_scan_findings(&context.workspace, offset, "", "", "").map_err(|e| e.to_string())?;
        if page.is_empty() {
            break;
        }
        offset += page.len();
        for row in page {
            let (Some(run), Some(finding)) = (row["runId"].as_str(), row["finding"]["id"].as_str()) else {
                continue;
            };
            let key = format!("{run}:{finding}");
            let state = row["finding"]["status"].as_str().unwrap_or("");
            let wanted = (ids.is_empty() || ids.contains(&key))
                && (if status.is_empty() {
                    state != "false_positive" || !ids.is_empty()
                } else {
                    status.iter().any(|s| s == state)
                })
                && (severity.is_empty() || severity.iter().any(|s| row["finding"]["severity"] == s.as_str()))
                && !(skip && done(document, agent, "findings", &key));
            if wanted && out.len() < limit {
                out.push(FindingRef {
                    run_id: run.to_string(),
                    finding_id: finding.to_string(),
                });
            }
        }
        if offset >= total {
            break;
        }
    }
    Ok(out)
}

fn set_status(document: &mut Value, step: &str, status: &str, message: &str) {
    if !document["stepStatus"].is_object() {
        document["stepStatus"] = json!({});
    }
    document["stepStatus"][step] = json!({ "status": status, "message": message, "at": chrono::Utc::now().to_rfc3339() });
}

/// Run one step; `Ok` carries a short summary.
async fn run_step(context: &Context, models: &BTreeMap<String, Resolved>, customs: &BTreeMap<String, CustomAgent>, step: &Value) -> Result<String, String> {
    let agent = step["agent"].as_str().unwrap_or("");
    let model = models.get(agent).ok_or("The step's agent has no model")?;
    let custom = customs.get(agent);
    let target = &step["target"];
    let document = super::load(&context.storage, &context.workspace).map_err(|e| e.to_string())?;
    match target["kind"].as_str().unwrap_or("none") {
        "none" => match agent {
            "recon" => super::recon(context, model).await,
            "planner" => super::plan(context, model).await,
            _ => custom::run(context, model, agent, custom.ok_or("Unknown agent")?, None, None).await,
        },
        "testcases" => {
            let needs_sample = agent == "payloads" || custom.is_some_and(|c| c.output == "payloads");
            let items = pick_testcases(&document, agent, needs_sample, target);
            if items.is_empty() {
                return Ok("No testcases matched".into());
            }
            let mut done = 0;
            let mut errors = vec![];
            for id in &items {
                let outcome = match custom {
                    Some(definition) => custom::run(context, model, agent, definition, Some(id), None).await,
                    None => payloads::analyse(context, model, Some(id), None).await,
                };
                match outcome {
                    Ok(_) => done += 1,
                    Err(error) => {
                        context.log(format!("{id}: {error}"));
                        errors.push(error);
                    }
                }
            }
            summarize(done, items.len(), errors, "testcase")
        }
        _ => {
            let items = pick_findings(context, &document, agent, target)?;
            if items.is_empty() {
                return Ok("No findings matched".into());
            }
            if agent == "reporter" {
                let batch: Vec<FindingRef> = items.into_iter().take(super::MAX_REPORT_FINDINGS).collect();
                return super::report(context, model, &batch).await;
            }
            let mut done = 0;
            let mut errors = vec![];
            for item in &items {
                let outcome = match (agent, custom) {
                    ("verifier", _) => verifier::verify(context, model, item).await,
                    ("payloads", _) => payloads::analyse(context, model, None, Some(item)).await,
                    (_, Some(definition)) => custom::run(context, model, agent, definition, None, Some(item)).await,
                    _ => Err("Unknown agent".into()),
                };
                match outcome {
                    Ok(_) => done += 1,
                    Err(error) => {
                        context.log(format!("{}:{}: {error}", item.run_id, item.finding_id));
                        errors.push(error);
                    }
                }
            }
            summarize(done, items.len(), errors, "finding")
        }
    }
}

fn summarize(done: usize, total: usize, errors: Vec<String>, what: &str) -> Result<String, String> {
    if done == 0 {
        return Err(errors.into_iter().next().unwrap_or_else(|| "Nothing was done".into()));
    }
    let plural = if total == 1 { "" } else { "s" };
    Ok(if errors.is_empty() {
        format!("{done} {what}{plural} done")
    } else {
        format!("{done} of {total} {what}{plural} done, {} failed", errors.len())
    })
}

/// Run the chosen steps in order; stops at the first step that fails.
pub(crate) async fn run(context: &Context, models: &BTreeMap<String, Resolved>, customs: &BTreeMap<String, CustomAgent>, steps: Vec<(String, Value)>) -> Result<String, String> {
    let total = steps.len();
    for (index, (phase, step)) in steps.iter().enumerate() {
        let id = step["id"].as_str().unwrap_or("").to_string();
        let name = step["name"].as_str().unwrap_or("").to_string();
        context.log(format!("[{}/{total}] {phase} › {name}", index + 1));
        super::update(&context.storage, &context.workspace, |d| set_status(d, &id, "running", "")).await?;
        let outcome = run_step(context, models, customs, step).await;
        let (status, message) = match &outcome {
            Ok(message) => ("done", message.clone()),
            Err(error) => ("failed", error.clone()),
        };
        super::update(&context.storage, &context.workspace, |d| set_status(d, &id, status, &message)).await?;
        context.log(format!("{name}: {message}"));
        if let Err(error) = outcome {
            return Err(format!("{phase} › {name}: {error}"));
        }
    }
    Ok(format!("{total} step{} finished", if total == 1 { "" } else { "s" }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn customs() -> BTreeMap<String, CustomAgent> {
        let mut map = BTreeMap::new();
        map.insert(
            "custom-a".into(),
            CustomAgent {
                name: "A".into(),
                description: String::new(),
                input: "finding".into(),
                output: "markdown".into(),
            },
        );
        map
    }

    #[test]
    fn the_template_is_valid_and_steps_are_selected() {
        let workflow = template();
        validate(&workflow, &BTreeMap::new()).unwrap();
        let all = selected(&workflow, None, None).unwrap();
        assert_eq!(
            all.iter().map(|(_, s)| s["id"].as_str().unwrap()).collect::<Vec<_>>(),
            vec!["s-recon", "s-plan", "s-verify", "s-report"]
        );
        assert_eq!(selected(&workflow, Some("p-plan"), None).unwrap().len(), 1);
        assert_eq!(selected(&workflow, None, Some("s-payloads")).unwrap()[0].1["agent"], "payloads");
        assert!(selected(&workflow, None, Some("nope")).is_err());
    }

    #[test]
    fn invalid_workflows_are_rejected() {
        let step = |agent: &str, target: Value| json!({ "phases": [{ "id": "p", "name": "P", "steps": [{ "id": "s", "name": "S", "agent": agent, "enabled": true, "target": target }] }] });
        assert!(validate(&step("custom-a", json!({"kind": "findings", "status": ["verified"], "limit": 3})), &customs()).is_ok());
        assert!(validate(&step("custom-a", json!({"kind": "testcases"})), &customs()).is_err());
        assert!(validate(&step("custom-x", json!({"kind": "none"})), &customs()).is_err());
        assert!(validate(&step("recon", json!({"kind": "findings"})), &customs()).is_err());
        assert!(validate(&step("verifier", json!({"kind": "findings", "limit": 99})), &customs()).is_err());
        assert!(validate(&step("verifier", json!({"kind": "findings", "status": ["todo"]})), &customs()).is_err());
        assert!(validate(&step("payloads", json!({"kind": "testcases", "priority": ["high"]})), &customs()).is_ok());
        let duplicate = json!({ "phases": [{ "id": "p", "name": "P", "steps": [] }, { "id": "p", "name": "Q", "steps": [] }] });
        assert!(validate(&duplicate, &customs()).is_err());
        assert!(validate(&json!({ "phases": [{ "id": "bad id", "name": "P", "steps": [] }] }), &customs()).is_err());
    }

    #[test]
    fn testcases_are_picked_by_filter_and_skip_done_work() {
        let document = json!({
            "plan": { "testcases": [
                { "id": "TC-001", "priority": "high", "status": "todo", "sampleId": "a" },
                { "id": "TC-002", "priority": "high", "status": "todo", "sampleId": null },
                { "id": "TC-003", "priority": "low", "status": "todo", "sampleId": "b" },
                { "id": "TC-004", "priority": "high", "status": "vulnerable", "sampleId": "c" }
            ]},
            "payloads": [{ "id": "testcase:TC-004" }]
        });
        let target = json!({ "kind": "testcases", "priority": ["high"] });
        assert_eq!(pick_testcases(&document, "payloads", true, &target), vec!["TC-001"]);
        assert_eq!(
            pick_testcases(&document, "payloads", true, &json!({ "priority": ["high"], "skipDone": false })),
            vec!["TC-001", "TC-004"]
        );
        assert_eq!(
            pick_testcases(&document, "custom-a", false, &json!({ "ids": ["TC-002", "TC-003"], "limit": 1 })),
            vec!["TC-002"]
        );
        // A custom agent's earlier Markdown note or added testcase counts as done for that item.
        let mut seen = document.clone();
        seen["outputs"] = json!([{ "agentId": "custom-a", "targetId": "TC-001" }]);
        seen["plan"]["testcases"][2]["addedBy"] = json!({ "id": "custom-a", "from": "TC-003" });
        assert_eq!(pick_testcases(&seen, "custom-a", false, &json!({})), vec!["TC-002", "TC-004"]);
    }
}
