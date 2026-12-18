//! Read-only exact state capture and shared transition query adapter.
use fortress_core::query::{QueryLoadOptions, QueryRequest, load_repository_query};
use fortress_core::state_governance::ComparisonContext;
use fortress_core::transition_load::load_comparison_state;
use serde_json::json;
use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
pub(super) fn run<O: Write, E: Write>(
    args: &[String],
    output: &mut O,
    error: &mut E,
) -> io::Result<u8> {
    match execute(args, output) {
        Ok(code) => Ok(code),
        Err(message) => {
            writeln!(error, "transition failed: {message}")?;
            Ok(crate::EXIT_USAGE)
        }
    }
}
fn capture_selected(
    root: &std::path::Path,
    host: &std::path::Path,
    tests: Option<&super::GoCertificationHost>,
) -> Result<fortress_core::state_governance::ComparisonState, String> {
    use fortress_core::audit::{GoCertificationWorkspace, capture_workspace_comparison};
    if let Some(tests) = tests {
        super::projection_command::static_workspace(
            root,
            host,
            tests,
            |root, ccg, tool, inventories, workspace, launch, version| {
                capture_workspace_comparison(
                    root,
                    workspace,
                    launch,
                    version,
                    Some((ccg, tool, inventories)),
                )
            },
        )
    } else {
        super::go_observation_command::collect_workspace_projection(
            root,
            host,
            |root, selected, build_context, collector, launch, version| {
                capture_workspace_comparison(
                    root,
                    GoCertificationWorkspace {
                        selected,
                        build_context,
                        collector,
                    },
                    launch,
                    version,
                    None,
                )
            },
        )
    }
}

fn execute<O: Write>(args: &[String], output: &mut O) -> Result<u8, String> {
    if args
        .iter()
        .any(|s| matches!(s.as_str(), "--provider-policy" | "--evidence-inputs"))
    {
        return Err("transition requires explicit captured evidence".into());
    }
    let inputs = super::application_inputs::split(args)?;
    let args = &inputs.arguments;
    let mut host = None;
    let mut from = None;
    let mut to = None;
    let mut root = PathBuf::from(".");
    let mut json_output = false;
    let mut capture = false;
    let mut context = ComparisonContext::default();
    let mut page = json!({});
    let mut seen = std::collections::BTreeSet::new();
    let mut i = 0;
    let mut path_seen = false;
    while i < args.len() {
        let arg = &args[i];
        if arg.starts_with('-') && !seen.insert(arg) {
            return Err(format!("duplicate option {arg}"));
        }
        match arg.as_str() {
            "capture" if i == 0 => capture = true,
            "--go-host" | "--from" | "--to" | "--format" | "--limit" | "--cursor" | "--context" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| format!("{arg} requires a value"))?;
                match arg.as_str() {
                    "--go-host" => host = Some(PathBuf::from(value)),
                    "--from" => from = Some(value.clone()),
                    "--to" => to = Some(value.clone()),
                    "--format" => match value.as_str() {
                        "json" => json_output = true,
                        "human" => {}
                        _ => return Err("format must be human or json".into()),
                    },
                    "--limit" => {
                        page["limit"] = json!(
                            value
                                .parse::<usize>()
                                .map_err(|_| "limit requires an unsigned integer")?
                        );
                    }
                    "--cursor" => page["cursor"] = json!(value),
                    "--context" => {
                        context = fortress_core::transition_load::load_comparison_context(
                            std::path::Path::new(value),
                        )
                        .map_err(|e| e.to_string())?;
                    }
                    _ => unreachable!(),
                }
            }
            x if x.starts_with('-') => return Err(format!("unsupported transition option {x}")),
            _ => {
                if path_seen {
                    return Err("only one repository path is accepted".into());
                }
                path_seen = true;
                root = PathBuf::from(arg);
            }
        }
        i += 1;
    }
    let root = root.canonicalize().map_err(|e| e.to_string())?;
    if inputs.tests.is_some() && host.is_none() {
        return Err("Test discovery requires --go-host".into());
    }
    if capture {
        if from.is_some()
            || to.is_some()
            || !page.as_object().unwrap().is_empty()
            || !context.counterfactuals.is_empty()
            || !context.authorization_refs.is_empty()
        {
            return Err("capture does not accept comparison options".into());
        }
        let state = if let Some(host) = &host {
            capture_selected(&root, host, inputs.tests.as_ref())?
        } else {
            load_comparison_state(&root, "current").map_err(|e| e.to_string())?
        };
        output
            .write_all(&state.to_canonical_bytes().map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
        writeln!(output).map_err(|e| e.to_string())?;
        return Ok(crate::EXIT_SUCCESS);
    }
    if host.is_some() {
        return Err("use transition capture with a host, then compare the saved endpoints".into());
    }
    compare(&root, from, to, &context, &page, json_output, output)
}

fn compare<O: Write>(
    root: &std::path::Path,
    from: Option<String>,
    to: Option<String>,
    context: &ComparisonContext,
    page: &serde_json::Value,
    json_output: bool,
    output: &mut O,
) -> Result<u8, String> {
    let from = load_comparison_state(root, &from.ok_or("explicit --from is required")?)
        .map_err(|e| e.to_string())?;
    let to = load_comparison_state(root, &to.ok_or("explicit --to is required")?)
        .map_err(|e| e.to_string())?;
    let from_ref = from.digest().map_err(|e| e.to_string())?;
    let to_ref = to.digest().map_err(|e| e.to_string())?;
    let service = load_repository_query(root, &QueryLoadOptions::default())
        .map_err(|e| e.to_string())?
        .with_comparison_states(vec![from, to])
        .map_err(|e| e.to_string())?;
    let response=service.execute(&QueryRequest{protocol_version:2,request_id:"cli".into(),method:"transition".into(),state_ref:None,context_ref:None,parameters:json!({"from_state_ref":from_ref,"to_state_ref":to_ref,"comparison_context":context,"page":page})},&AtomicBool::new(false));
    if json_output {
        output
            .write_all(&response.to_canonical_bytes().map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
        writeln!(output).map_err(|e| e.to_string())?;
    } else if let Some(fortress_core::query::QueryPayload::Transition(review)) = &response.result {
        write_review(output, review, &response.limitations).map_err(|e| e.to_string())?;
    } else {
        write!(output, "{}", response.to_human()).map_err(|e| e.to_string())?;
    }
    Ok(if response.error.is_some() {
        crate::EXIT_USAGE
    } else {
        crate::EXIT_SUCCESS
    })
}

fn label(value: &serde_json::Value) -> String {
    value
        .as_str()
        .map_or_else(|| value.to_string(), |text| text.escape_debug().to_string())
}

fn write_review(
    output: &mut impl Write,
    review: &fortress_core::query::TransitionPage,
    limitations: &[String],
) -> io::Result<()> {
    let summary = &review.description;
    let page = &review.deltas;
    writeln!(output, "Transition {}", review.analysis_ref)?;
    writeln!(
        output,
        "From {} to {}",
        label(&summary["from_state"]),
        label(&summary["to_state"])
    )?;
    for axis in summary["input_deltas"].as_array().into_iter().flatten() {
        write!(
            output,
            "{} {}",
            label(&axis["axis"]),
            label(&axis["change"])
        )?;
        if axis["complete"] != true {
            write!(output, " (incomplete)")?;
        }
        if let Some(ids) = axis["input_ids"].as_array() {
            for id in ids.iter().take(5) {
                write!(output, " {id}")?;
            }
            if ids.len() > 5 {
                write!(output, " and {} more", ids.len() - 5)?;
            }
        }
        writeln!(output)?;
    }
    for auth in summary["required_authorizations"]
        .as_array()
        .into_iter()
        .flatten()
    {
        writeln!(
            output,
            "Authorization required for {}  {}",
            label(&auth["axis"]),
            label(&auth["validation"])
        )?;
    }
    writeln!(
        output,
        "Reviewing {} of {} records at offset {}",
        page.records.len(),
        page.total,
        page.offset
    )?;
    let mut unchanged = 0;
    for record in &page.records {
        let change = &record.value["change"];
        if change == "UNCHANGED" {
            unchanged += 1;
        } else if change.is_null() {
            writeln!(output, "{} {}", json!(record.id), record.value)?;
        } else {
            writeln!(output, "{} {}", label(change), record.id.escape_debug())?;
        }
    }
    writeln!(
        output,
        "{unchanged} unchanged records on this page. Use --format json for full details."
    )?;
    if let Some(cursor) = &page.next_cursor {
        writeln!(
            output,
            "More records available with --cursor {}",
            cursor.escape_debug()
        )?;
    }
    for limit in summary["limitations"].as_array().into_iter().flatten() {
        writeln!(output, "{}", label(limit))?;
    }
    for limit in limitations {
        writeln!(output, "{}", limit.escape_debug())?;
    }
    Ok(())
}
