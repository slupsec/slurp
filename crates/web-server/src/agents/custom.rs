//! Tester-defined agents: the tester writes the task; Slurp gives the agent one kind of input
//! (the application model, the test plan, one testcase or one finding, always redacted) and keeps
//! one kind of output (a Markdown note, testcases added to the plan, or payload sets).
//! Custom agents never send requests.
use super::{agent_label, ask, clip, clip_list, endpoint_lines, host_lines, payloads, redact_json, update, upsert, Context, FindingRef};
use crate::ai_settings::{CustomAgent, Resolved, Tool};
use serde_json::{json, Value};

const MAX_OUTPUTS: usize = 50;
const MAX_ADDED_TESTCASES: usize = 20;

fn system(name: &str, output: &str) -> String {
    let produce = match output {
        "testcases" => "Your answer is testcases for Slurp's test plan, each tied to an endpoint ID from the application model.",
        "payloads" => "Your answer is payload sets, each tied to one listed insertion point, with an oracle that tells success from failure.",
        _ => "Your answer is a Markdown document for the tester: clear headings, concrete endpoints, parameters and next steps in Slurp.",
    };
    format!(
        "You are \"{name}\", a custom agent defined by the tester in Slurp, an API security testing tool used by authorized testers and bug bounty hunters. \
         The tester's instructions below define your task. You only read the data Slurp gives you and never send requests. \
         Stay within the tester's scope and hosts. Never suggest destructive, data-changing, denial-of-service or reverse-shell payloads, \
         and keep time delays at 5 seconds or less. {produce}"
    )
}

fn markdown_tool() -> Tool {
    Tool {
        name: "submit_markdown".into(),
        description: "Submit the document".into(),
        parameters: json!({
            "type": "object",
            "properties": { "title": { "type": "string" }, "markdown": { "type": "string" } },
            "required": ["title", "markdown"]
        }),
    }
}

/// The application model as every agent sees it.
fn model_text(document: &Value) -> Result<String, String> {
    let application = &document["model"];
    if application.is_null() {
        return Err("Run the Recon agent first".into());
    }
    Ok(format!(
        "Application model (from Recon):\n<target-data>\n{}\n</target-data>\n\nHosts:\n<target-data>\n{}\n</target-data>\n\nEndpoints:\n<target-data>\n{}</target-data>",
        serde_json::to_string_pretty(&application["analysis"]).unwrap_or_default(),
        host_lines(&application["inventory"]),
        endpoint_lines(&application["inventory"])
    ))
}

fn plan_text(document: &Value) -> Result<String, String> {
    let plan = &document["plan"];
    if plan.is_null() {
        return Err("There is no test plan yet".into());
    }
    let testcases: Vec<Value> = plan["testcases"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|t| {
            let mut short = json!({});
            for key in [
                "id",
                "title",
                "category",
                "endpoint",
                "method",
                "url",
                "hypothesis",
                "technique",
                "risk",
                "priority",
                "status",
                "notes",
            ] {
                short[key] = t[key].clone();
            }
            short
        })
        .collect();
    Ok(format!(
        "Test plan summary: {}\n\nTestcases:\n<target-data>\n{}\n</target-data>",
        clip(&plan["summary"], 1500),
        serde_json::to_string_pretty(&testcases).unwrap_or_default()
    ))
}

fn target_text(target: &payloads::Target) -> String {
    let points: String = super::request_edit::points(&target.request)
        .iter()
        .map(|p| format!("- {}\n", super::request_edit::describe_point(p)))
        .collect();
    format!(
        "Target: {}\n\nContext:\n<target-data>\n{}\n</target-data>\n\nRequest (credentials redacted):\n<target-data>\n{}</target-data>\n\nInsertion points:\n<target-data>\n{points}</target-data>\n\nStored response: status {}, type {}\n<target-data>\n{}\n</target-data>",
        target.label,
        target.goal,
        super::verifier::request_text(&target.request),
        target.status,
        if target.response_type.is_empty() { "unknown" } else { &target.response_type },
        super::truncate(&super::redact_body(&target.response_body), 2000)
    )
}

/// The testcase (with its sample when it has one) as text and a label.
fn testcase_text(context: &Context, document: &Value, id: &str) -> Result<(String, String), String> {
    let testcase = document["plan"]["testcases"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|t| t["id"] == id)
        .cloned()
        .ok_or("Testcase not found")?;
    if testcase["sampleId"].is_string() {
        if let Ok(target) = payloads::from_testcase(context, document, id) {
            return Ok((target_text(&target), target.label));
        }
    }
    let mut facts = testcase.clone();
    redact_json(&mut facts);
    let label = format!("{id} {}", clip(&testcase["title"], 150));
    Ok((
        format!("Testcase:\n<target-data>\n{}\n</target-data>", serde_json::to_string_pretty(&facts).unwrap_or_default()),
        label,
    ))
}

pub(crate) async fn run(context: &Context, model: &Resolved, id: &str, agent: &CustomAgent, testcase: Option<&str>, finding: Option<&FindingRef>) -> Result<String, String> {
    let name = agent.name.as_str();
    let system = system(name, &agent.output);
    if agent.output == "payloads" {
        return payloads::analyse_as(context, model, &system, Some((id, name)), testcase, finding).await;
    }
    // Which item this run read, so a workflow step can skip items the agent already handled.
    let target_id = match (testcase, finding) {
        (Some(t), _) => Value::from(t),
        (_, Some(f)) => Value::from(format!("{}:{}", f.run_id, f.finding_id)),
        _ => Value::Null,
    };
    let document = super::load(&context.storage, &context.workspace).map_err(|e| e.to_string())?;
    context.log(format!("{name}: reading the {} ({} · {})", agent.input, model.provider_name, model.model));
    let (data, label) = match agent.input.as_str() {
        "model" => (model_text(&document)?, "Application model".to_string()),
        "plan" => (
            format!("{}\n\n{}", model_text(&document).unwrap_or_default(), plan_text(&document)?),
            "Test plan".to_string(),
        ),
        "testcase" => testcase_text(context, &document, testcase.ok_or("Choose a testcase")?)?,
        _ => {
            let target = payloads::from_finding(context, &document, finding.ok_or("Choose a finding")?)?;
            (target_text(&target), target.label.clone())
        }
    };
    let profiles = super::profile_names(&context.storage, &context.workspace);
    let mut prompt = format!(
        "Tester's notes and rules of engagement:\n{}\n\nHosts in scope: {}\nAuth profiles (names): {}\n\n{data}",
        clip(&document["notes"], 20_000),
        {
            let hosts = clip_list(&document["hosts"], 50, 253);
            if hosts.is_empty() {
                "Slurp's Scope".to_string()
            } else {
                hosts.join(", ")
            }
        },
        if profiles.is_empty() { "none".to_string() } else { profiles.join(", ") },
    );
    if agent.output == "testcases" {
        let inventory = document["model"]["inventory"].clone();
        if inventory.is_null() {
            return Err("Agents that add testcases need the application model; run Recon first".into());
        }
        if agent.input != "model" && agent.input != "plan" {
            prompt.push_str(&format!("\n\n{}", model_text(&document)?));
        }
        let catalog: String = super::CHECK_CATALOG.iter().map(|(id, what)| format!("- {id}: {what}\n")).collect();
        prompt.push_str(&format!("\n\nSlurp scan checks:\n{catalog}\nWrite at most {MAX_ADDED_TESTCASES} new testcases."));
        let raw = ask(model, &system, prompt, super::planner_tool()).await?;
        let mut added = super::clean_plan(&raw, &inventory);
        added.truncate(MAX_ADDED_TESTCASES);
        if added.is_empty() {
            return Err(format!("{} returned no usable testcases", model.provider_name));
        }
        let count = added.len();
        let source = json!({ "id": id, "name": name, "from": target_id });
        let label_model = agent_label(model);
        update(&context.storage, &context.workspace, |d| {
            if d["plan"].is_null() {
                d["plan"] = json!({ "generatedAt": chrono::Utc::now().to_rfc3339(), "agent": label_model, "summary": clip(&raw["summary"], 1500), "testcases": [] });
            }
            let list = d["plan"]["testcases"].as_array_mut().expect("testcases");
            let mut next = list.iter().filter_map(|t| t["id"].as_str()?.strip_prefix("TC-")?.parse::<usize>().ok()).max().unwrap_or(0);
            for mut testcase in added {
                next += 1;
                testcase["id"] = json!(format!("TC-{next:03}"));
                testcase["addedBy"] = source.clone();
                list.push(testcase);
            }
            list.truncate(200);
        })
        .await?;
        context.log(format!("{name}: {count} testcase(s) added to the plan"));
        return Ok(format!("{name} added {count} testcase(s)"));
    }
    let raw = ask(model, &system, prompt, markdown_tool()).await?;
    let markdown = clip(&raw["markdown"], 100_000);
    if markdown.is_empty() {
        return Err(format!("{} returned an empty document", model.provider_name));
    }
    let output = json!({
        "id": uuid::Uuid::new_v4().to_string(),
        "agentId": id,
        "agentName": name,
        "target": label,
        "targetId": target_id,
        "title": clip(&raw["title"], 200),
        "markdown": markdown,
        "agent": agent_label(model),
        "generatedAt": chrono::Utc::now().to_rfc3339(),
    });
    update(&context.storage, &context.workspace, |d| upsert(d, "outputs", output, MAX_OUTPUTS)).await?;
    context.log(format!("{name}: document saved"));
    Ok(format!("{name} wrote \"{}\"", clip(&raw["title"], 120)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_system_prompt_keeps_safety_rules_and_the_output() {
        let text = system("Logic hunter", "testcases");
        assert!(text.contains("\"Logic hunter\"") && text.contains("never send requests") && text.contains("destructive"));
        assert!(text.contains("endpoint ID"));
        assert!(plan_text(&json!({ "plan": null })).is_err());
        assert!(model_text(&json!({ "model": null })).is_err());
    }
}
