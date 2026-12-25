//! MCP tools for Slurp's workspace features beyond History and Replay: scan results, AI Agents
//! and workflows, Intruder, Flows, the Authorization Matrix, auth profiles, Intercept, Scope,
//! WebSocket history and Replay send groups. Every tool goes through the Slurp REST API, so the
//! server keeps enforcing its own validation and limits.
use crate::{workspace_arg, Backend};
use anyhow::{anyhow, Result};
use reqwest::Method;
use serde_json::{json, Map, Value};

/// Longest text a tool returns; bigger results are cut with a note.
const MAX_OUTPUT: usize = 60_000;
const BUILT_IN_AGENTS: &[(&str, &str)] = &[
    ("recon", "recon"),
    ("planner", "plan"),
    ("recon+planner", "pipeline"),
    ("verifier", "verify"),
    ("payloads", "payloads"),
    ("reporter", "report"),
];
const APPROVAL: &str =
    "The Verifier is waiting for approval of the requests listed in job.pending. Only the user can approve them, on the AI Agents page in Slurp; then call get_agent_job again.";

fn workspace_prop() -> Value {
    json!({"type":"string","description":"Saved workspace name or id (see list_workspaces)"})
}

fn tool(name: &str, description: &str, properties: Value, required: &[&str], read_only: bool, open_world: bool) -> Value {
    let mut props = properties.as_object().cloned().unwrap_or_default();
    let mut required: Vec<&str> = required.to_vec();
    if !matches!(
        name,
        "list_agents" | "get_intercept" | "set_intercept" | "set_scope" | "forward_intercepted" | "drop_intercepted" | "forward_all_intercepted"
            | "list_scan_templates" | "get_scan_template" | "save_scan_template" | "delete_scan_template"
    ) {
        props.insert("workspace".into(), workspace_prop());
        required.insert(0, "workspace");
    }
    json!({
        "name": name, "description": description,
        "inputSchema": {"type":"object","properties":props,"required":required},
        "annotations": {"readOnlyHint": read_only, "destructiveHint": !read_only && open_world, "openWorldHint": open_world}
    })
}

pub(crate) fn definitions() -> Vec<Value> {
    let finding = json!({"type":"object","properties":{"run_id":{"type":"string"},"finding_id":{"type":"string"}},"required":["run_id","finding_id"]});
    vec![
        // Scan results
        tool("list_scan_findings", "List scan findings saved in a workspace (from the Scan Dashboard, automatic scans and scan_passive/scan_active), newest first, 50 per page. Each row has the run id and finding id other tools need.",
            json!({"offset":{"type":"integer","minimum":0},"search":{"type":"string","description":"Text in title, endpoint or evidence"},
                   "status":{"type":"string","enum":["suspected","verified","needs_review","false_positive"]},
                   "severity":{"type":"string","enum":["info","low","medium","high","critical"]}}), &[], true, false),
        tool("list_scan_runs", "List saved scan runs in a workspace (50 per page) with target URL, status and finding count.",
            json!({"offset":{"type":"integer","minimum":0}}), &[], true, false),
        tool("get_scan_run", "Read one saved scan run: its plan, every check's outcome and the findings with evidence (long evidence is shortened).",
            json!({"run_id":{"type":"string"}}), &["run_id"], true, false),
        // Scan templates
        tool("list_scan_templates", "List the tester's scan templates (Nuclei-format YAML files on the Templates page): id, severity, tags, whether each is enabled and can run, and why not. Filter with search.",
            json!({"search":{"type":"string","description":"Text in id, name, tags or CVE"}}), &[], true, false),
        tool("get_scan_template", "Read one scan template with its YAML.", json!({"template":{"type":"string","description":"Template id"}}), &["template"], true, false),
        tool("save_scan_template", "Add or replace a scan template. yaml is one Nuclei HTTP template: id, info (name, author, severity, tags, reference, classification) and http with method/path or raw requests, payloads, matchers (status, word, regex, size, binary, dsl) and extractors (regex, kval, json, dsl). The file is named after id. An existing id is only replaced with overwrite. dry_run checks the YAML without saving. The result lists problems that stop it from running. Write matchers specific enough that an ordinary page cannot match. Unless enabled is false, the automatic audit also runs the template on captured hosts listed in the Target Scope.",
            json!({"yaml":{"type":"string"},"overwrite":{"type":"boolean"},"enabled":{"type":"boolean"},"dry_run":{"type":"boolean"}}), &["yaml"], false, false),
        tool("delete_scan_template", "Delete a scan template file.", json!({"template":{"type":"string"}}), &["template"], false, true),
        tool("run_scan_templates", "Run scan templates against one base URL and wait for the result (default 25 s; call get_template_run if it is still running). Sends requests to the target, so only use targets the user is authorized to test. Defaults to every enabled template. profile names an auth profile whose headers and cookies are sent. Matches are saved to the Scan Dashboard.",
            json!({"url":{"type":"string","description":"Base URL, e.g. https://app.example.com"},"templates":{"type":"array","items":{"type":"string"},"description":"Template ids"},"profile":{"type":"string"},"rate":{"type":"integer","minimum":1,"maximum":50,"description":"Requests per second (default 10)"},"wait_seconds":{"type":"integer","minimum":0,"maximum":30}}), &["url"], false, true),
        tool("get_template_run", "Read the current or last template run of a workspace: progress, matches and notes. stop ends it; what was found so far is saved.",
            json!({"stop":{"type":"boolean"},"wait_seconds":{"type":"integer","minimum":0,"maximum":30}}), &[], false, false),
        // AI Agents
        tool("list_agents", "List Slurp's AI Agents: built-in (recon, planner, verifier, payloads, reporter) and the tester's custom agents, with what each reads and produces and its model. Never includes API keys.",
            json!({}), &[], true, false),
        tool("get_agents", "Read the AI Agents state of a workspace: the tester's workflow (phases and steps) with each step's last result, the current job, and counts of what agents produced (model, testcases, verifications, payload sets, documents, reports).",
            json!({}), &[], true, false),
        tool("get_agent_results", "Read what the agents produced: model (application model), plan (testcases), verifications, payloads (payload sets), outputs (custom agent documents) or reports (HackerOne-style). Give id to read one entry in full; lists are summarized.",
            json!({"kind":{"type":"string","enum":["model","plan","verifications","payloads","outputs","reports"]},"id":{"type":"string"}}), &["kind"], true, false),
        tool("run_agent", "Run one AI Agent and wait for it (default 60 s). agent is recon, planner, recon+planner, verifier, payloads, reporter or a custom agent id from list_agents. planner needs the application model (run recon first); reporter takes 1-10 findings; verifier exactly one finding; payloads one testcase (with a sample) or one finding; custom agents take what list_agents says. Agents call the configured AI provider. Only the Verifier sends requests, and only after the user approves them in Slurp.",
            json!({"agent":{"type":"string"},"testcase":{"type":"string","description":"Testcase id such as TC-003"},"findings":{"type":"array","items":finding,"maxItems":10},
                   "wait_seconds":{"type":"integer","minimum":0,"maximum":120}}), &["agent"], false, true),
        tool("save_workflow", "Replace the workspace's agent workflow (read it with get_agents first and keep what the user did not ask to change). Phases run in order, then their steps. A step is {id?, name, agent, enabled?, target?}; keep existing ids, new ones get an id. target.kind: none (recon, planner, custom agents reading the model or plan), testcases (payloads, custom agents reading a testcase) or findings (verifier, reporter, payloads, custom agents reading a finding). For testcases/findings filter with status, priority (testcases: high, medium, low), severity (findings), ids (TC-001 or runId:findingId), limit 1-20 and skipDone (default true). At most 12 phases and 40 steps.",
            json!({"phases":{"type":"array","items":{"type":"object","properties":{"id":{"type":"string"},"name":{"type":"string"},
                   "steps":{"type":"array","items":{"type":"object","properties":{"id":{"type":"string"},"name":{"type":"string"},"agent":{"type":"string"},"enabled":{"type":"boolean"},"target":{"type":"object"}},"required":["name","agent"]}}},"required":["name","steps"]}}}),
            &["phases"], false, false),
        tool("run_workflow", "Run the agent workflow and wait for it (default 60 s): every enabled step, or one phase (phase id), or one step (step id, even if disabled). Steps run in order and stop at the first failure. The Verifier still waits for the user's approval in Slurp.",
            json!({"phase":{"type":"string"},"step":{"type":"string"},"wait_seconds":{"type":"integer","minimum":0,"maximum":120}}), &[], false, true),
        tool("get_agent_job", "Read the current agent job (running, waiting for approval, done, failed or cancelled) and its log. wait_seconds (up to 120) waits for it to finish.",
            json!({"wait_seconds":{"type":"integer","minimum":0,"maximum":120}}), &[], true, false),
        tool("cancel_agent_job", "Stop the workspace's running agent job.", json!({}), &[], false, false),
        // Intruder, Flows, Matrix, Profiles
        tool("get_intruder", "Read the workspace's Intruder configuration (request template with §markers§, attack type, payload sets, options) and its revision. Attacks are started from the Intruder page in Slurp.",
            json!({}), &[], true, false),
        tool("save_intruder", "Replace the Intruder configuration with document (same shape get_intruder returns; Slurp validates it). Read it first and change only what the user asked. Does not start an attack.",
            json!({"document":{"type":"object"}}), &["document"], false, false),
        tool("list_intruder_runs", "List Intruder attack runs in a workspace (50 per page).", json!({"offset":{"type":"integer","minimum":0}}), &[], true, false),
        tool("get_intruder_results", "Read one Intruder run and a page of its results (payloads, status, length, time, matches). Filter by search text, status, matched or errors; sort by e.g. status, length or time.",
            json!({"run_id":{"type":"string"},"offset":{"type":"integer","minimum":0},"search":{"type":"string"},"status":{"type":"integer"},"matched":{"type":"boolean"},"errors":{"type":"boolean"},"sort":{"type":"string"}}),
            &["run_id"], true, false),
        tool("get_flows", "Read the workspace's Flows (multi-step request chains with extractors and variables). Flows are run from the Flows page in Slurp.", json!({}), &[], true, false),
        tool("save_flows", "Replace the workspace's Flows document (same shape get_flows returns; Slurp validates it). Read it first and change only what the user asked.",
            json!({"document":{"type":"object"}}), &["document"], false, false),
        tool("list_flow_runs", "List Flow runs in a workspace (50 per page).", json!({"offset":{"type":"integer","minimum":0}}), &[], true, false),
        tool("get_flow_run", "Read one Flow run with each step's request, response and extracted variables.", json!({"run_id":{"type":"string"}}), &["run_id"], true, false),
        tool("list_matrix_runs", "List Authorization Matrix runs (the same requests replayed as each auth profile) in a workspace.", json!({"offset":{"type":"integer","minimum":0}}), &[], true, false),
        tool("get_matrix_run", "Read one Authorization Matrix run: which profile could reach which endpoint, with status and size per cell.", json!({"run_id":{"type":"string"}}), &["run_id"], true, false),
        tool("list_profiles", "List the workspace's auth profiles (used by the Matrix, Replay and the Verifier): id, name, origins and the NAMES of their headers, cookies and variables. Secret values are never returned.",
            json!({}), &[], true, false),
        // Intercept and Scope
        tool("get_intercept", "Read Intercept: whether requests/responses are being held, the target Scope (enabled + exact host names) and the messages currently held, oldest first.", json!({}), &[], true, false),
        tool("set_intercept", "Turn interception of requests and/or responses on or off. While on, matching traffic waits in Slurp until it is forwarded or dropped, so turn it off when done.",
            json!({"requests":{"type":"boolean"},"responses":{"type":"boolean"}}), &[], false, false),
        tool("forward_intercepted", "Forward one held message, optionally edited: method/path (requests), status (responses), headers (complete list of [name, value] pairs) and body.",
            json!({"id":{"type":"string"},"method":{"type":"string"},"path":{"type":"string"},"status":{"type":"integer"},
                   "headers":{"type":"array","items":{"type":"array","items":{"type":"string"},"minItems":2,"maxItems":2}},"body":{"type":"string"}}), &["id"], false, true),
        tool("drop_intercepted", "Drop one held message so it never reaches its destination.", json!({"id":{"type":"string"}}), &["id"], false, true),
        tool("forward_all_intercepted", "Forward every held message unchanged.", json!({}), &[], false, true),
        tool("set_scope", "Set the target Scope shared by History filtering, Intercept and the agents: enabled and the exact host names in scope. Replaces the list; read it first with get_intercept.",
            json!({"enabled":{"type":"boolean"},"domains":{"type":"array","items":{"type":"string"}}}), &["enabled","domains"], false, false),
        // WebSockets and send groups
        tool("list_websockets", "List captured WebSocket connections in a workspace, newest first.", json!({"limit":{"type":"integer","minimum":1,"maximum":200}}), &[], true, false),
        tool("get_websocket_frames", "Read the frames of one WebSocket connection (direction, opcode, text) in order, starting after frame number after.",
            json!({"connection_id":{"type":"string"},"after":{"type":"integer","minimum":0},"limit":{"type":"integer","minimum":1,"maximum":500}}), &["connection_id"], true, false),
        // Reports
        tool("list_report_items", "List the items on Slurp's Reports page for a workspace: id, title, severity and CVSS score, CWE, Bugcrowd VRT, status, source (scan, AI Report writer, manual, MCP) and endpoint. Read one with get_report_item.",
            json!({"status":{"type":"string","enum":["draft","ready","submitted","triaged","duplicate","informative","not_applicable","resolved"]}}), &[], true, false),
        tool("get_report_item", "Read one report item with every field (summary, steps, impact, remediation, references, redacted evidence), or render it as a HackerOne or Bugcrowd submission when format is given.",
            json!({"item_id":{"type":"string"},"format":{"type":"string","enum":["hackerone","bugcrowd"]}}), &["item_id"], true, false),
        tool("add_to_report", "Send findings to Slurp's Reports page, where the tester reviews and exports them. Give findings (run_id and finding_id from list_scan_findings), agent_reports (ids of AI Report writer drafts from get_agent_results kind reports), and/or one manual item you wrote yourself (title is required; summary, steps, impact, remediation, references, severity, asset, endpoint, method, parameter, cvss_vector, cwe, weakness, vrt_category, vrt_priority). Scan findings get a suggested CWE, CVSS vector and VRT, and their evidence is copied with secrets redacted. Sending a finding that is already there refreshes it. At most 50 per call. Only report what the evidence supports.",
            json!({"findings":{"type":"array","items":finding.clone(),"maxItems":50},"agent_reports":{"type":"array","items":{"type":"string"},"maxItems":50},
                   "manual":{"type":"object","properties":{"title":{"type":"string"},"summary":{"type":"string"},"steps":{"type":"string","description":"Markdown numbered list"},"impact":{"type":"string"},"remediation":{"type":"string"},"references":{"type":"string"},
                     "severity":{"type":"string","enum":["none","low","medium","high","critical"]},"asset":{"type":"string"},"endpoint":{"type":"string"},"method":{"type":"string"},"parameter":{"type":"string"},
                     "cvss_vector":{"type":"string","description":"CVSS:3.1/AV:_/AC:_/PR:_/UI:_/S:_/C:_/I:_/A:_"},"cwe":{"type":"integer"},"weakness":{"type":"string"},"vrt_category":{"type":"string"},"vrt_priority":{"type":"string","enum":["P1","P2","P3","P4","P5"]},
                     "evidence":{"type":"array","maxItems":10,"items":{"type":"object","properties":{"request":{"type":"string"},"response":{"type":"string"},"curl":{"type":"string"}},"required":["request"]}}},"required":["title"]}}),
            &[], false, false),
        tool("update_report_item", "Edit fields of a report item (same fields as add_to_report's manual item, plus status). Only change what the user asked for or what the evidence supports; the tester reviews every item before submitting.",
            json!({"item_id":{"type":"string"},"fields":{"type":"object","description":"title, summary, steps, impact, remediation, references, severity, asset, endpoint, method, parameter, cvss_vector, cwe, weakness, vrt_category, vrt_priority, status, notes"}}),
            &["item_id","fields"], false, false),
        tool("export_report", "Render report items as one Markdown document in HackerOne or Bugcrowd format: a summary table ordered by severity, then each item. Defaults to every item and the workspace's platform.",
            json!({"format":{"type":"string","enum":["hackerone","bugcrowd"]},"item_ids":{"type":"array","items":{"type":"string"}}}), &[], true, false),
        tool("send_group", "Send several saved Replay tabs at the same moment (last-byte sync) to test race conditions, e.g. redeeming one coupon twice. tab_ids lists 2-30 tabs (a tab may repeat). Returns each response's status, size and time and the spread between them. Sends real requests that may change data; only use it when the user asked for a race test on an authorized target.",
            json!({"tab_ids":{"type":"array","items":{"type":"integer","minimum":1},"minItems":2,"maxItems":30},"timeout_ms":{"type":"integer","minimum":1000,"maximum":30000}}), &["tab_ids"], false, true),
    ]
}

fn pretty(value: &Value) -> Result<String> {
    let mut text = serde_json::to_string_pretty(value)?;
    if text.len() > MAX_OUTPUT {
        let mut cut = MAX_OUTPUT;
        while !text.is_char_boundary(cut) {
            cut -= 1;
        }
        text.truncate(cut);
        text.push_str("\n… (cut: ask for one entry, a filter or a later page)");
    }
    Ok(text)
}

fn text_arg<'a>(args: &'a Value, key: &str) -> Option<&'a str> {
    args.get(key).and_then(Value::as_str).map(str::trim).filter(|v| !v.is_empty())
}

/// Path segment ids must be plain tokens so they cannot change the API path.
fn id_arg<'a>(args: &'a Value, key: &str) -> Result<&'a str> {
    text_arg(args, key)
        .filter(|v| v.len() <= 200 && v.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':')) && !v.contains(".."))
        .ok_or_else(|| anyhow!("invalid {key}"))
}

fn offset(args: &Value) -> Vec<(&'static str, String)> {
    args.get("offset").and_then(Value::as_u64).map(|o| vec![("offset", o.to_string())]).unwrap_or_default()
}

fn clip(value: &Value, max: usize) -> Value {
    match value.as_str() {
        Some(s) if s.chars().count() > max => json!(format!("{}…", s.chars().take(max).collect::<String>())),
        _ => value.clone(),
    }
}

/// The target kinds a step's agent can read, mirroring the server's rule.
fn target_kinds(agent: &str, agents: &[Value]) -> &'static [&'static str] {
    match agent {
        "recon" | "planner" => &["none"],
        "verifier" | "reporter" => &["findings"],
        "payloads" => &["testcases", "findings"],
        _ => match agents.iter().find(|a| a["id"] == agent).and_then(|a| a["input"].as_str()) {
            Some("testcase") => &["testcases"],
            Some("finding") => &["findings"],
            _ => &["none"],
        },
    }
}

fn new_id(prefix: &str, n: usize) -> String {
    format!("{prefix}-{:x}{n}", chrono::Utc::now().timestamp_micros())
}

/// Fill ids, enabled flags and default targets so a model can describe a workflow loosely.
pub(crate) fn normalize_workflow(phases: &Value, agents: &[Value]) -> Value {
    let mut n = 0;
    let mut next = |prefix: &str| {
        n += 1;
        new_id(prefix, n)
    };
    let text = |v: &Value| v.as_str().map(str::trim).unwrap_or("").to_string();
    let phases: Vec<Value> = phases
        .as_array()
        .into_iter()
        .flatten()
        .map(|phase| {
            let steps: Vec<Value> = phase["steps"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|step| {
                    let agent = text(&step["agent"]);
                    let kinds = target_kinds(&agent, agents);
                    let given = step["target"].as_object().cloned().unwrap_or_default();
                    let kind = given.get("kind").and_then(Value::as_str).filter(|k| kinds.contains(k)).unwrap_or(kinds[0]).to_string();
                    let target = if kind == "none" {
                        json!({"kind": "none"})
                    } else {
                        let mut t = Map::new();
                        t.insert("limit".into(), json!(5));
                        t.insert("skipDone".into(), json!(true));
                        t.extend(given);
                        t.insert("kind".into(), json!(kind));
                        Value::Object(t)
                    };
                    let id = text(&step["id"]);
                    json!({"id": if id.is_empty() { next("s") } else { id }, "name": text(&step["name"]), "agent": agent,
                           "enabled": step["enabled"] != false, "target": target})
                })
                .collect();
            let id = text(&phase["id"]);
            json!({"id": if id.is_empty() { next("p") } else { id }, "name": text(&phase["name"]), "steps": steps})
        })
        .collect();
    json!({ "phases": phases })
}

fn job_view(job: &Value) -> Value {
    if job.is_null() {
        return json!("No agent has run in this workspace yet.");
    }
    let all = job["log"].as_array().map(Vec::as_slice).unwrap_or(&[]);
    let log: Vec<Value> = all[all.len().saturating_sub(30)..].iter().map(|l| l["text"].clone()).collect();
    let mut view = json!({"id": job["id"], "stage": job["stage"], "status": job["status"], "phase": job["phase"], "step": job["step"],
                          "startedAt": job["startedAt"], "finishedAt": job["finishedAt"], "result": job["message"], "error": job["error"], "log": log});
    if job["status"] == "waiting" {
        view["pending"] = job["pending"].clone();
        view["approval"] = json!(APPROVAL);
    }
    view
}

fn active(job: &Value) -> bool {
    job["status"] == "running"
}

async fn wait_for_job(backend: &Backend, workspace: &str, job_id: Option<&str>, seconds: u64) -> Result<Value> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(seconds.min(120));
    loop {
        let state = backend.get(&format!("/api/workspaces/{workspace}/agents"), &[]).await?;
        let job = state["job"].clone();
        let mine = job_id.is_none_or(|id| job["id"] == id);
        if !mine || !active(&job) || std::time::Instant::now() >= deadline {
            return Ok(job);
        }
        tokio::time::sleep(std::time::Duration::from_millis(1000)).await;
    }
}

fn job_result(job: &Value) -> Result<String> {
    let next = match job["status"].as_str() {
        Some("waiting") => APPROVAL,
        Some("running") => "Still working: call get_agent_job with wait_seconds.",
        Some("done") => "Read what it produced with get_agent_results or get_agents.",
        _ => "",
    };
    pretty(&json!({"job": job_view(job), "next": next}))
}

fn summarize_results(document: &Value, kind: &str, id: Option<&str>) -> Result<Value> {
    let list = |key: &str| document[key].as_array().cloned().unwrap_or_default();
    let one = |items: Vec<Value>| -> Result<Value> {
        let id = id.unwrap_or_default();
        items.into_iter().find(|v| v["id"] == id).ok_or_else(|| anyhow!("no {kind} entry with id {id}"))
    };
    Ok(match kind {
        "model" => document["model"].clone(),
        "plan" => {
            let testcases = document["plan"]["testcases"].as_array().cloned().unwrap_or_default();
            if id.is_some() {
                return one(testcases);
            }
            json!({"summary": document["plan"]["summary"], "generatedAt": document["plan"]["generatedAt"],
                   "testcases": testcases.iter().map(|t| json!({"id": t["id"], "title": t["title"], "priority": t["priority"], "status": t["status"],
                       "endpoint": t["endpoint"], "checks": t["checks"], "sampleId": t["sampleId"], "addedBy": t["addedBy"]["name"]})).collect::<Vec<_>>()})
        }
        "verifications" if id.is_none() => json!(list("verifications")
            .iter()
            .map(|v| json!({"id": v["id"], "status": v["status"], "verdict": v["verdict"], "title": v["title"], "summary": clip(&v["summary"], 300)}))
            .collect::<Vec<_>>()),
        "payloads" if id.is_none() => json!(list("payloads")
            .iter()
            .map(|p| json!({"id": p["id"], "target": p["target"], "status": p["status"], "sets": p["sets"].as_array().map(|s| s.len())}))
            .collect::<Vec<_>>()),
        "outputs" if id.is_none() => json!(list("outputs")
            .iter()
            .map(|o| json!({"id": o["id"], "agentName": o["agentName"], "title": o["title"], "target": o["target"], "generatedAt": o["generatedAt"]}))
            .collect::<Vec<_>>()),
        "reports" if id.is_none() => json!(list("reports")
            .iter()
            .map(|r| json!({"id": r["id"], "status": r["status"], "title": r["title"], "severity": r["severity"], "generatedAt": r["generatedAt"]}))
            .collect::<Vec<_>>()),
        "verifications" | "payloads" | "outputs" | "reports" => one(list(kind))?,
        _ => return Err(anyhow!("kind is model, plan, verifications, payloads, outputs or reports")),
    })
}

async fn agent_definitions(backend: &Backend) -> Result<Vec<Value>> {
    let settings = backend.get("/api/settings/ai", &[]).await?;
    Ok(settings["agents"].as_array().cloned().unwrap_or_default())
}

/// Run a feature tool; `None` when the name is not one of these tools.
pub(crate) async fn call(backend: &Backend, name: &str, args: &Value) -> Option<Result<String>> {
    if !definitions().iter().any(|t| t["name"] == name) {
        return None;
    }
    Some(run(backend, name, args).await)
}

async fn workspace(backend: &Backend, args: &Value) -> Result<String> {
    let given = workspace_arg(args).ok_or_else(|| anyhow!("workspace is required (see list_workspaces)"))?;
    let id = backend.resolve_workspace(given).await?;
    if id == "temporary" {
        return Err(anyhow!("this feature needs a saved workspace"));
    }
    Ok(id)
}

async fn run(backend: &Backend, name: &str, args: &Value) -> Result<String> {
    match name {
        "list_agents" => {
            let agents: Vec<Value> = agent_definitions(backend)
                .await?
                .iter()
                .map(|a| {
                    json!({"id": a["id"], "name": a["name"], "builtin": a["builtin"], "description": a["description"], "input": a["input"],
                               "output": a["output"], "provider": a["provider"], "model": a["model"], "hasInstructions": a["instructions"].as_str().is_some_and(|s| !s.is_empty())})
                })
                .collect();
            return pretty(&json!({"agents": agents, "builtinStages": BUILT_IN_AGENTS.iter().map(|(a, _)| *a).collect::<Vec<_>>()}));
        }
        "list_scan_templates" => {
            let all = backend.get("/api/scan-templates", &[]).await?;
            let wanted = text_arg(args, "search").unwrap_or("").to_lowercase();
            let rows: Vec<Value> = all["templates"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|t| format!("{} {} {} {}", t["id"], t["name"], t["tags"], t["cve"]).to_lowercase().contains(&wanted))
                .map(|t| json!({"id": t["file"], "name": t["name"], "severity": t["severity"], "tags": t["tags"], "enabled": t["enabled"], "runnable": t["runnable"], "problems": t["problems"]}))
                .collect();
            return pretty(&json!({"directory": all["directory"], "count": rows.len(), "templates": rows}));
        }
        "get_scan_template" => return pretty(&backend.get(&format!("/api/scan-templates/{}", id_arg(args, "template")?), &[]).await?),
        "save_scan_template" => {
            let yaml = args.get("yaml").and_then(Value::as_str).ok_or_else(|| anyhow!("yaml is required"))?;
            if args["dry_run"] == true {
                return pretty(&backend.write(Method::POST, "/api/scan-templates/validate", &json!({"yaml": yaml})).await?);
            }
            let mut saved = backend.write(Method::POST, "/api/scan-templates", &json!({"yaml": yaml, "overwrite": args["overwrite"] == true})).await?;
            if let Some(enabled) = args.get("enabled").and_then(Value::as_bool) {
                saved = backend.write(Method::PUT, &format!("/api/scan-templates/{}", id_arg(&saved, "id")?), &json!({"enabled": enabled})).await?;
            }
            return pretty(&saved);
        }
        "delete_scan_template" => {
            let id = id_arg(args, "template")?;
            return pretty(&backend.write(Method::DELETE, &format!("/api/scan-templates/{id}"), &Value::Null).await?);
        }
        "get_intercept" => return pretty(&backend.get("/api/intercept", &[]).await?),
        "set_intercept" => {
            let mut body = Map::new();
            for key in ["requests", "responses"] {
                if let Some(v) = args.get(key).and_then(Value::as_bool) {
                    body.insert(key.into(), json!(v));
                }
            }
            if body.is_empty() {
                return Err(anyhow!("give requests and/or responses"));
            }
            return pretty(&backend.write(Method::PUT, "/api/intercept/settings", &Value::Object(body)).await?);
        }
        "set_scope" => {
            let domains: Vec<String> = args["domains"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|d| d.as_str().map(|s| s.trim().to_string()))
                .collect();
            let body = json!({"enabled": args["enabled"].as_bool().unwrap_or(false), "domains": domains});
            return pretty(&backend.write(Method::PUT, "/api/intercept/scope", &body).await?);
        }
        "forward_intercepted" => {
            let id = id_arg(args, "id")?;
            let mut edit = Map::new();
            for key in ["method", "path", "status", "headers", "body"] {
                if let Some(v) = args.get(key).filter(|v| !v.is_null()) {
                    edit.insert(key.into(), v.clone());
                }
            }
            backend.write(Method::POST, &format!("/api/intercept/{id}/forward"), &Value::Object(edit)).await?;
            return Ok(format!("Forwarded {id}."));
        }
        "drop_intercepted" => {
            let id = id_arg(args, "id")?;
            backend.write(Method::POST, &format!("/api/intercept/{id}/drop"), &json!({})).await?;
            return Ok(format!("Dropped {id}."));
        }
        "forward_all_intercepted" => {
            backend.write(Method::POST, "/api/intercept/forward-all", &json!({})).await?;
            return Ok("Forwarded every held message.".into());
        }
        _ => {}
    }
    let ws = workspace(backend, args).await?;
    let base = format!("/api/workspaces/{ws}");
    match name {
        "list_scan_findings" => {
            let mut q = offset(args);
            for (arg, key) in [("search", "q"), ("status", "status"), ("severity", "severity")] {
                if let Some(v) = text_arg(args, arg) {
                    q.push((key, v.to_string()));
                }
            }
            let mut page = backend.get(&format!("{base}/scan-findings"), &q).await?;
            if let Some(rows) = page["data"].as_array_mut() {
                for row in rows {
                    let f = row["finding"].clone();
                    *row = json!({"runId": row["runId"], "findingId": f["id"], "checkId": f["checkId"], "title": f["title"], "severity": f["severity"],
                                  "status": f["status"], "confidence": f["confidence"], "method": row["method"], "url": row["url"], "startedAt": row["startedAt"]});
                }
            }
            pretty(&page)
        }
        "list_scan_runs" => pretty(&backend.get(&format!("{base}/scan-runs"), &offset(args)).await?),
        "get_scan_run" => {
            let mut run = backend.get(&format!("{base}/scan-runs/{}", id_arg(args, "run_id")?), &[]).await?;
            if let Some(findings) = run["findings"].as_array_mut() {
                for f in findings {
                    if let Some(excerpts) = f["excerpts"].as_array_mut() {
                        excerpts.truncate(5);
                        for e in excerpts.iter_mut() {
                            *e = clip(e, 1500);
                        }
                    }
                }
            }
            pretty(&run)
        }
        "get_agents" => {
            let state = backend.get(&format!("{base}/agents"), &[]).await?;
            let d = &state["document"];
            let status = &d["stepStatus"];
            let phases: Vec<Value> = d["workflow"]["phases"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|p| {
                    let mut p = p.clone();
                    if let Some(steps) = p["steps"].as_array_mut() {
                        for s in steps {
                            let last = status[s["id"].as_str().unwrap_or("")].clone();
                            s["last"] = last;
                        }
                    }
                    p
                })
                .collect();
            let count = |key: &str| d[key].as_array().map_or(0, Vec::len);
            pretty(&json!({
                "workflow": {"phases": phases}, "job": job_view(&state["job"]),
                "notes": clip(&d["notes"], 2000), "hosts": d["hosts"], "autoApprove": d["autoApprove"],
                "has": {"model": !d["model"].is_null(), "testcases": d["plan"]["testcases"].as_array().map_or(0, Vec::len),
                        "verifications": count("verifications"), "payloadSets": count("payloads"), "documents": count("outputs"), "reports": count("reports")}
            }))
        }
        "get_agent_results" => {
            let state = backend.get(&format!("{base}/agents"), &[]).await?;
            pretty(&summarize_results(&state["document"], text_arg(args, "kind").unwrap_or(""), text_arg(args, "id"))?)
        }
        "run_agent" => {
            let agent = text_arg(args, "agent").ok_or_else(|| anyhow!("agent is required"))?;
            let findings: Vec<Value> = args["findings"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|f| json!({"runId": f["run_id"].as_str().unwrap_or(""), "findingId": f["finding_id"].as_str().unwrap_or("")}))
                .collect();
            let mut body = json!({"findings": findings});
            if let Some(t) = text_arg(args, "testcase") {
                body["testcase"] = json!(t);
            }
            match BUILT_IN_AGENTS.iter().find(|(a, _)| *a == agent) {
                Some((_, stage)) => body["stage"] = json!(stage),
                None if agent.starts_with("custom-") => {
                    body["stage"] = json!("custom");
                    body["agent"] = json!(agent);
                }
                None => return Err(anyhow!("unknown agent {agent}; call list_agents")),
            }
            let started = backend.write(Method::POST, &format!("{base}/agents/run"), &body).await?;
            let job = wait_for_job(backend, &ws, started["job"]["id"].as_str(), args["wait_seconds"].as_u64().unwrap_or(60)).await?;
            job_result(&job)
        }
        "run_workflow" => {
            let mut body = json!({"stage": "workflow"});
            for key in ["phase", "step"] {
                if let Some(v) = text_arg(args, key) {
                    body[key] = json!(v);
                }
            }
            let started = backend.write(Method::POST, &format!("{base}/agents/run"), &body).await?;
            let job = wait_for_job(backend, &ws, started["job"]["id"].as_str(), args["wait_seconds"].as_u64().unwrap_or(60)).await?;
            job_result(&job)
        }
        "save_workflow" => {
            let workflow = normalize_workflow(&args["phases"], &agent_definitions(backend).await?);
            let saved = backend.write(Method::PUT, &format!("{base}/agents"), &json!({"workflow": workflow})).await?;
            pretty(&json!({"saved": saved["document"]["workflow"], "note": "Shown on the AI Agents page; run it with run_workflow."}))
        }
        "get_agent_job" => {
            let job = wait_for_job(backend, &ws, None, args["wait_seconds"].as_u64().unwrap_or(0)).await?;
            job_result(&job)
        }
        "cancel_agent_job" => {
            let stopped = backend.write(Method::POST, &format!("{base}/agents/cancel"), &json!({})).await?;
            pretty(&json!({"job": job_view(&stopped["job"])}))
        }
        "get_intruder" => {
            let mut doc = backend.get(&format!("{base}/intruder"), &[]).await?;
            doc["howTo"] = json!("Mark exactly one payload position with §value§ in the URL or body (not in header names). source is {kind: list, values: [...]} or {kind: numbers, from, to, step, pad} (strings). encoding: none, url, base64, hex or html. concurrency 1-10, rate 1-100 per second, delay 0-60000 ms, limit 1-100000.");
            if doc["document"].is_null() {
                doc["template"] = json!({"request": {"method": "GET", "url": "", "headers": {}, "body": ""}, "source": {"kind": "list", "values": []},
                                         "encoding": "none", "start": 0, "limit": 1000, "concurrency": 1, "rate": 5, "delay": 0, "matchText": ""});
            }
            pretty(&doc)
        }
        "save_intruder" => {
            let current = backend.get(&format!("{base}/intruder"), &[]).await?;
            let mut document = args["document"].clone();
            if let Some(d) = document.as_object_mut() {
                d.remove("howTo");
                d.remove("template");
            }
            let body = json!({"revision": current["revision"], "document": document});
            pretty(&backend.write(Method::PUT, &format!("{base}/intruder"), &body).await?)
        }
        "list_intruder_runs" => pretty(&backend.get(&format!("{base}/intruder-runs"), &offset(args)).await?),
        "get_intruder_results" => {
            let run_id = id_arg(args, "run_id")?;
            let run = backend.get(&format!("{base}/intruder-runs/{run_id}"), &[]).await?;
            let mut q = offset(args);
            if let Some(v) = text_arg(args, "search") {
                q.push(("q", v.to_string()));
            }
            if let Some(v) = text_arg(args, "sort") {
                q.push(("sort", v.to_string()));
            }
            if let Some(v) = args["status"].as_u64() {
                q.push(("status", v.to_string()));
            }
            for key in ["matched", "errors"] {
                if let Some(v) = args[key].as_bool() {
                    q.push((key, v.to_string()));
                }
            }
            let results = backend.get(&format!("{base}/intruder-runs/{run_id}/results"), &q).await?;
            pretty(&json!({"run": run, "results": results}))
        }
        "get_flows" => {
            let mut doc = backend.get(&format!("{base}/flows"), &[]).await?;
            doc["templates"] = json!({
                "flow": {"id": "<unique id>", "name": "Checkout", "variables": {}, "steps": []},
                "step": {"id": "<unique id>", "name": "Login", "enabled": true, "request": {"method": "GET", "url": "", "headers": {}, "body": ""},
                         "pauseBefore": false, "pauseMessage": "", "expectedStatus": "2xx", "onFailure": "stop",
                         "extractors": [], "assertions": [{"path": "$.id", "operator": "exists", "expected": ""}], "afterResponse": ""},
                "note": "Use {{name}} to insert a variable; save the whole document {flows: [...], active: <flow id or null>}."
            });
            pretty(&doc)
        }
        "save_flows" => {
            let mut document = args["document"].clone();
            if let Some(d) = document.as_object_mut() {
                d.remove("templates");
            }
            backend.write(Method::PUT, &format!("{base}/flows"), &document).await?;
            Ok("Flows saved; they show on the Flows page.".into())
        }
        "list_flow_runs" => pretty(&backend.get(&format!("{base}/flow-runs"), &offset(args)).await?),
        "get_flow_run" => pretty(&backend.get(&format!("{base}/flow-runs/{}", id_arg(args, "run_id")?), &[]).await?),
        "list_matrix_runs" => pretty(&backend.get(&format!("{base}/matrix-runs"), &offset(args)).await?),
        "get_matrix_run" => pretty(&backend.get(&format!("{base}/matrix-runs/{}", id_arg(args, "run_id")?), &[]).await?),
        "list_profiles" => {
            let doc = backend.get(&format!("{base}/profiles"), &[]).await?;
            pretty(&json!({"active": doc["document"]["active"], "profiles": profile_names(&doc["document"])}))
        }
        "list_websockets" => {
            let limit = args["limit"].as_u64().unwrap_or(50).clamp(1, 200);
            pretty(&backend.get("/api/websockets", &[("workspace", ws.clone()), ("limit", limit.to_string())]).await?)
        }
        "get_websocket_frames" => {
            let id = id_arg(args, "connection_id")?;
            let mut q = vec![("workspace", ws.clone()), ("limit", args["limit"].as_u64().unwrap_or(100).clamp(1, 500).to_string())];
            if let Some(after) = args["after"].as_u64() {
                q.push(("after", after.to_string()));
            }
            pretty(&backend.get(&format!("/api/websockets/{id}/frames"), &q).await?)
        }
        "list_report_items" => {
            let document = backend.get(&format!("{base}/reports"), &[]).await?;
            let status = text_arg(args, "status");
            let rows: Vec<Value> = document["items"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|i| status.is_none_or(|s| i["status"] == s))
                .map(|i| {
                    json!({"id": i["id"], "title": i["title"], "severity": i["severity"], "cvss": i["cvss"]["score"], "cwe": i["weakness"]["cwe"], "vrt": i["vrt"]["category"],
                           "status": i["status"], "source": i["source"]["label"], "addedVia": i["addedVia"], "method": i["method"], "endpoint": i["endpoint"]})
                })
                .collect();
            pretty(&json!({"program": document["program"], "items": rows}))
        }
        "get_report_item" => {
            let id = id_arg(args, "item_id")?;
            match text_arg(args, "format") {
                Some(format) if ["hackerone", "bugcrowd"].contains(&format) => {
                    let rendered = backend.get(&format!("{base}/reports/items/{id}/render"), &[("format", format.to_string())]).await?;
                    Ok(rendered["markdown"].as_str().unwrap_or("").to_string())
                }
                Some(_) => Err(anyhow!("format is hackerone or bugcrowd")),
                None => {
                    let document = backend.get(&format!("{base}/reports"), &[]).await?;
                    let mut item = document["items"].as_array().into_iter().flatten().find(|i| i["id"] == id).cloned().ok_or_else(|| anyhow!("report item {id} not found"))?;
                    if let Some(map) = item.as_object_mut() {
                        map.remove("notes");
                    }
                    pretty(&item)
                }
            }
        }
        "add_to_report" => {
            let mut body = json!({"via": "mcp"});
            if let Some(list) = args.get("findings").and_then(Value::as_array) {
                let refs: Vec<Value> = list
                    .iter()
                    .map(|f| json!({"runId": f["run_id"].as_str().unwrap_or(""), "findingId": f["finding_id"].as_str().unwrap_or("")}))
                    .collect();
                body["findings"] = json!(refs);
            }
            if let Some(list) = args.get("agent_reports").and_then(Value::as_array) {
                body["agentReports"] = json!(list.iter().filter_map(Value::as_str).collect::<Vec<_>>());
            }
            if let Some(manual) = args.get("manual") {
                body["manual"] = report_fields(manual)?;
            }
            pretty(&backend.write(Method::POST, &format!("{base}/reports/items"), &body).await?)
        }
        "update_report_item" => {
            let id = id_arg(args, "item_id")?;
            let given = args.get("fields").cloned().unwrap_or(Value::Null);
            let mut fields = report_fields(&given)?;
            // A pair given by half keeps the other half's current value.
            let half = |a: &str, b: &str| given.get(a).is_some() != given.get(b).is_some();
            if half("cwe", "weakness") || half("vrt_category", "vrt_priority") {
                let document = backend.get(&format!("{base}/reports"), &[]).await?;
                let current = document["items"].as_array().into_iter().flatten().find(|i| i["id"] == id).cloned().ok_or_else(|| anyhow!("report item {id} not found"))?;
                if half("cwe", "weakness") {
                    if given.get("cwe").is_none() {
                        fields["weakness"]["cwe"] = current["weakness"]["cwe"].clone();
                    } else {
                        fields["weakness"]["name"] = current["weakness"]["name"].clone();
                    }
                }
                if half("vrt_category", "vrt_priority") {
                    if given.get("vrt_category").is_none() {
                        fields["vrt"]["category"] = current["vrt"]["category"].clone();
                    } else {
                        fields["vrt"]["priority"] = current["vrt"]["priority"].clone();
                    }
                }
            }
            let item = backend.write(Method::PUT, &format!("{base}/reports/items/{id}"), &fields).await?;
            pretty(&json!({"id": item["id"], "title": item["title"], "severity": item["severity"], "cvss": item["cvss"], "status": item["status"], "updatedAt": item["updatedAt"]}))
        }
        "export_report" => {
            let mut q = Vec::new();
            if let Some(format) = text_arg(args, "format") {
                q.push(("format", format.to_string()));
            }
            if let Some(ids) = args.get("item_ids").and_then(Value::as_array) {
                let ids: Vec<&str> = ids.iter().filter_map(Value::as_str).collect();
                if ids.iter().any(|id| id_arg(&json!({"id": id}), "id").is_err()) {
                    return Err(anyhow!("invalid item id"));
                }
                q.push(("items", ids.join(",")));
            }
            let exported = backend.get(&format!("{base}/reports/export"), &q).await?;
            let text = exported["markdown"].as_str().unwrap_or("").to_string();
            Ok(if text.len() > MAX_OUTPUT { format!("{}\n… (cut: export fewer item_ids)", &text[..text.floor_char_boundary(MAX_OUTPUT)]) } else { text })
        }
        "run_scan_templates" => {
            let body: Map<String, Value> = ["url", "templates", "profile", "rate"].iter().filter_map(|k| Some((k.to_string(), args.get(*k)?.clone()))).collect();
            backend.write(Method::POST, &format!("{base}/scan-templates/run"), &Value::Object(body)).await?;
            template_run(backend, &base, args["wait_seconds"].as_u64().unwrap_or(25)).await
        }
        "get_template_run" => {
            if args["stop"] == true {
                backend.write(Method::DELETE, &format!("{base}/scan-templates/run"), &Value::Null).await?;
            }
            template_run(backend, &base, args["wait_seconds"].as_u64().unwrap_or(0)).await
        }
        "send_group" => send_group(backend, &base, args).await,
        other => Err(anyhow!("unknown tool: {other}")),
    }
}

/// Waits for the workspace's template run, then reports what matched and what could not be tested.
async fn template_run(backend: &Backend, base: &str, wait: u64) -> Result<String> {
    let until = std::time::Instant::now() + std::time::Duration::from_secs(wait.min(30));
    loop {
        let mut job = backend.get(&format!("{base}/scan-templates/run"), &[]).await?;
        if job.is_null() {
            return Ok("No templates have run in this workspace since Slurp started.".into());
        }
        if job["status"] != "running" || std::time::Instant::now() >= until {
            if let Some(results) = job["results"].as_array_mut() {
                results.retain(|r| r["matched"] == true || r["notes"].as_array().is_some_and(|n| !n.is_empty()));
            }
            return pretty(&job);
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
}

/// Maps the flat MCP report fields to the Reports API shape (cvss, weakness and vrt objects).
fn report_fields(fields: &Value) -> Result<Value> {
    let input = fields.as_object().ok_or_else(|| anyhow!("fields must be an object"))?;
    let mut out = Map::new();
    for (key, value) in input {
        match key.as_str() {
            "title" | "summary" | "steps" | "impact" | "remediation" | "references" | "severity" | "asset" | "endpoint" | "method" | "parameter" | "status" | "notes" | "evidence" => {
                out.insert(key.clone(), value.clone());
            }
            "cvss_vector" => {
                out.insert("cvss".into(), json!({"vector": value}));
            }
            "cwe" | "weakness" | "vrt_category" | "vrt_priority" => {}
            other => return Err(anyhow!("{other} is not a report field")),
        }
    }
    if input.contains_key("cwe") || input.contains_key("weakness") {
        out.insert("weakness".into(), json!({"cwe": input.get("cwe").cloned().unwrap_or(Value::Null), "name": input.get("weakness").and_then(Value::as_str).unwrap_or("")}));
    }
    if input.contains_key("vrt_category") || input.contains_key("vrt_priority") {
        out.insert(
            "vrt".into(),
            json!({"category": input.get("vrt_category").and_then(Value::as_str).unwrap_or(""), "priority": input.get("vrt_priority").and_then(Value::as_str).unwrap_or("")}),
        );
    }
    Ok(Value::Object(out))
}

/// Auth profiles without any secret value: only names of headers, cookies and variables.
pub(crate) fn profile_names(document: &Value) -> Vec<Value> {
    let keys = |v: &Value| -> Vec<Value> { v.as_object().map(|o| o.keys().map(|k| json!(k)).collect()).unwrap_or_default() };
    document["profiles"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|p| {
            json!({"id": p["id"], "name": p["name"], "origins": p["origins"], "headers": keys(&p["headers"]), "variables": keys(&p["variables"]),
                   "cookies": p["cookies"].as_array().into_iter().flatten().map(|c| c["name"].clone()).collect::<Vec<_>>()})
        })
        .collect()
}

async fn send_group(backend: &Backend, base: &str, args: &Value) -> Result<String> {
    let ids: Vec<u64> = args["tab_ids"].as_array().into_iter().flatten().filter_map(Value::as_u64).collect();
    if !(2..=30).contains(&ids.len()) {
        return Err(anyhow!("tab_ids lists 2 to 30 Replay tabs"));
    }
    let timeout = args["timeout_ms"].as_u64().unwrap_or(15_000).clamp(1000, 30_000);
    let tabs = backend.get(&format!("{base}/replay"), &[]).await?;
    let mut requests = vec![];
    for id in &ids {
        let tab = tabs["tabs"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|t| t["id"] == *id)
            .ok_or_else(|| anyhow!("Replay tab {id} not found"))?;
        let r = &tab["request"];
        requests.push(json!({"method": r["method"], "url": r["url"], "headers": r["headers"], "body": r["body"], "timeout": timeout}));
    }
    let sent = backend.write(Method::POST, "/api/replay/send-group", &json!({"requests": requests})).await?;
    if sent["ok"] == false {
        return Err(anyhow!("{}", sent["error"].as_str().unwrap_or("the group send failed")));
    }
    let results: Vec<Value> = sent["results"]
        .as_array()
        .into_iter()
        .flatten()
        .zip(&ids)
        .map(|(r, id)| json!({"tab": id, "status": r["status"], "error": r["error"], "size": r["size"], "durationMs": r["duration"], "body": clip(&r["responseBody"], 300)}))
        .collect();
    pretty(&json!({"mode": sent["mode"], "spreadMicros": sent["spreadMicros"], "results": results}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_feature_tool_has_a_unique_name_and_workspace_where_needed() {
        let tools = definitions();
        let mut names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
        let total = names.len();
        names.sort();
        names.dedup();
        assert_eq!(names.len(), total);
        let run = tools.iter().find(|t| t["name"] == "run_workflow").unwrap();
        assert_eq!(run["inputSchema"]["required"][0], "workspace");
        let intercept = tools.iter().find(|t| t["name"] == "set_intercept").unwrap();
        assert!(intercept["inputSchema"]["properties"]["workspace"].is_null());
    }

    #[test]
    fn workflows_get_ids_and_default_targets() {
        let agents = vec![json!({"id": "custom-1", "input": "testcase"})];
        let flow = normalize_workflow(
            &json!([{"name": "Check", "steps": [
                {"name": "Verify", "agent": "verifier", "target": {"status": ["suspected"]}},
                {"id": "keep", "name": "Hunt", "agent": "custom-1", "enabled": false, "target": {"kind": "findings"}},
                {"name": "Map", "agent": "recon", "target": {"kind": "findings"}}
            ]}]),
            &agents,
        );
        let steps = &flow["phases"][0]["steps"];
        assert!(flow["phases"][0]["id"].as_str().unwrap().starts_with("p-"));
        assert_eq!(steps[0]["target"], json!({"kind": "findings", "status": ["suspected"], "limit": 5, "skipDone": true}));
        assert_eq!(steps[0]["enabled"], true);
        assert_eq!(steps[1]["id"], "keep");
        assert_eq!(steps[1]["target"]["kind"], "testcases");
        assert_eq!(steps[2]["target"], json!({"kind": "none"}));
        assert_ne!(steps[0]["id"], steps[2]["id"]);
    }

    #[test]
    fn profiles_never_expose_secret_values() {
        let doc = json!({"active": "p1", "profiles": [{"id": "p1", "name": "bob", "origins": ["https://a.test"],
            "headers": {"Authorization": "Bearer SECRET"}, "variables": {"token": "SECRET"},
            "cookies": [{"name": "session", "value": "SECRET"}]}]});
        let names = profile_names(&doc);
        let text = serde_json::to_string(&names).unwrap();
        assert!(!text.contains("SECRET"));
        assert_eq!(names[0]["headers"], json!(["Authorization"]));
        assert_eq!(names[0]["cookies"], json!(["session"]));
    }

    #[test]
    fn ids_cannot_change_the_api_path() {
        assert!(id_arg(&json!({"id": "../traffic"}), "id").is_err());
        assert!(id_arg(&json!({"id": "a/b"}), "id").is_err());
        assert!(id_arg(&json!({"id": "a?x=1"}), "id").is_err());
        assert_eq!(id_arg(&json!({"id": "scan-agents-1"}), "id").unwrap(), "scan-agents-1");
    }

    #[test]
    fn waiting_jobs_tell_the_model_only_the_user_can_approve() {
        let view = job_view(&json!({"id": "j", "status": "waiting", "pending": {"requests": 2}, "log": []}));
        assert_eq!(view["pending"]["requests"], 2);
        assert!(view["approval"].as_str().unwrap().contains("Only the user"));
    }
}
