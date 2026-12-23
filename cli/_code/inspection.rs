//! Thin command parsing and human/JSON rendering for the shared inspection facade.

use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;

use fortress_core::query::{QueryLoadOptions, QueryRequest, load_repository_query};
use serde_json::{Value, json};

fn serve_reviewed(
    path: &str,
    digest: &str,
    host: Option<crate::agent_mcp::GoInvocation<'_>>,
    output: &mut impl Write,
    error: &mut impl Write,
) -> io::Result<u8> {
    let root = std::path::Path::new(path);
    if !root.is_absolute()
        || !root.is_dir()
        || !external_executable(root)?
        || !digest.strip_prefix("sha256:").is_some_and(|s| {
            s.len() == 64
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
        })
    {
        writeln!(
            error,
            "Expected an installed executable, absolute repository and exact reviewed canonical proposal digest"
        )?;
        return Ok(crate::EXIT_USAGE);
    }
    crate::agent_mcp::serve_reviewed(
        io::BufReader::new(io::stdin()),
        output,
        &root.canonicalize()?,
        digest,
        host,
    )
    .map(|()| crate::EXIT_SUCCESS)
}

/// Executes inspection or a separate, explicitly pinned MCP session.
pub(super) fn run<O: Write, E: Write>(
    name: &str,
    arguments: &[String],
    output: &mut O,
    error: &mut E,
) -> io::Result<u8> {
    if name == "serve"
        && let [transport, path, flag, digest] = arguments
        && transport == "--mcp"
        && flag == "--authorize-canonical"
    {
        return serve_reviewed(path, digest, None, output, error);
    }
    if name == "serve"
        && let [transport, path, flag, digest, rest @ ..] = arguments
        && transport == "--mcp"
        && flag == "--verify-canonical-go"
    {
        let Some(host) = crate::onboarding_command::go_host(std::path::Path::new(path), rest)
        else {
            writeln!(
                error,
                "Expected explicit Go tool, digest and scratch directory"
            )?;
            return Ok(crate::EXIT_USAGE);
        };
        let verify =
            |cancel: &AtomicBool| crate::go_native_suite::verify_reviewed_go(host, digest, cancel);
        return serve_reviewed(
            path,
            digest,
            Some(crate::agent_mcp::GoInvocation::Verify(&verify)),
            output,
            error,
        );
    }
    if name == "serve"
        && let [transport, path, flag, digest, rest @ ..] = arguments
        && transport == "--mcp"
        && flag == "--package-canonical-go"
    {
        let package = |cancel: &AtomicBool| {
            crate::go_native_suite::package_go(std::path::Path::new(path), digest, rest, cancel)
        };
        return serve_reviewed(
            path,
            digest,
            Some(crate::agent_mcp::GoInvocation::Package(&package)),
            output,
            error,
        );
    }
    run_inspection(name, arguments, output, error)
}

fn run_inspection<O: Write, E: Write>(
    name: &str,
    arguments: &[String],
    output: &mut O,
    error: &mut E,
) -> io::Result<u8> {
    let parsed = match parse(name, arguments) {
        Ok(parsed) => parsed,
        Err(message) => {
            writeln!(error, "{message}")?;
            return Ok(crate::EXIT_USAGE);
        }
    };
    if parsed.transport == Some(Transport::Mcp) && !external_executable(&parsed.root)? {
        writeln!(
            error,
            "MCP requires an installed executable outside the inspected repository"
        )?;
        return Ok(crate::EXIT_USAGE);
    }
    if parsed.native_control.is_some()
        && parsed.transport != Some(Transport::Mcp)
        && !external_executable(&parsed.root)?
    {
        writeln!(
            error,
            "Native control preparation requires an installed executable outside the inspected repository"
        )?;
        return Ok(crate::EXIT_USAGE);
    }
    let started = std::time::Instant::now();
    let service = match load_repository_query(&parsed.root, &parsed.options) {
        Ok(service) => service,
        Err(failure) => {
            writeln!(error, "inspection loading failed: {failure}")?;
            return Ok(crate::EXIT_VIOLATION);
        }
    };
    let service = match preload_comparison_states(service, &parsed) {
        Ok(service) => service,
        Err(cause) => {
            writeln!(error, "comparison preload failed: {cause}")?;
            return Ok(crate::EXIT_USAGE);
        }
    };
    let service = match preload_flow_authoring(service, &parsed) {
        Ok(service) => service,
        Err(cause) => {
            writeln!(error, "explicit flow authoring preparation failed: {cause}")?;
            return Ok(crate::EXIT_USAGE);
        }
    };
    let service = match preload_native_control(service, &parsed) {
        Ok(service) => service,
        Err(cause) => {
            writeln!(
                error,
                "explicit native inspection preparation failed: {}",
                fortress_core::wire::readable_text(&cause)
            )?;
            return Ok(crate::EXIT_USAGE);
        }
    };
    let load_duration = started.elapsed();
    let service = match preload_proposals(service, &parsed) {
        Ok(service) => service,
        Err(e) => {
            writeln!(error, "explicit proposal preload failed: {e}")?;
            return Ok(crate::EXIT_USAGE);
        }
    };
    if let Some(transport) = parsed.transport {
        run_transport(transport, service, &parsed, output)?;
        return Ok(crate::EXIT_SUCCESS);
    }
    let request = inspection_request(name, parsed.parameters);
    let started = std::time::Instant::now();
    let response = service.execute(&request, &AtomicBool::new(false));
    let query_duration = started.elapsed();
    if parsed.json {
        output.write_all(&response.to_canonical_bytes().map_err(io::Error::other)?)?;
        writeln!(output)?;
    } else {
        write!(output, "{}", response.to_human())?;
    }
    if parsed.timing {
        writeln!(
            error,
            "diagnostic timing (uncontrolled host, no certification threshold): cold_load_us={}, warm_query_us={}",
            load_duration.as_micros(),
            query_duration.as_micros()
        )?;
    }
    Ok(if response.error.is_some() {
        crate::EXIT_USAGE
    } else {
        crate::EXIT_SUCCESS
    })
}

fn preload_comparison_states(
    service: fortress_core::query::QueryService,
    parsed: &Parsed,
) -> Result<fortress_core::query::QueryService, String> {
    if parsed.comparison_states.is_empty() {
        return Ok(service);
    }
    let states = parsed
        .comparison_states
        .iter()
        .map(|reference| {
            fortress_core::transition_load::load_comparison_state(&parsed.root, reference)
        })
        .collect::<Result<Vec<_>, _>>()
        .map_err(|cause| cause.to_string())?;
    service
        .with_comparison_states(states)
        .map_err(|cause| cause.to_string())
}

fn preload_flow_authoring(
    service: fortress_core::query::QueryService,
    parsed: &Parsed,
) -> Result<fortress_core::query::QueryService, String> {
    if !parsed.flow_authoring {
        return Ok(service);
    }
    let (psm, policy, source_ref) =
        fortress_core::audit::prepare_repository_flow_authoring(&parsed.root)
            .map_err(|cause| cause.to_string())?;
    service
        .with_flow_context(&source_ref, psm, policy)
        .map_err(|cause| cause.to_string())
}

fn preload_native_control(
    service: fortress_core::query::QueryService,
    parsed: &Parsed,
) -> Result<fortress_core::query::QueryService, String> {
    let Some((registration, pin)) = &parsed.native_control else {
        return Ok(service);
    };
    let prepared =
        super::native_program_command::prepare_control_query(&parsed.root, registration, pin)?;
    service
        .with_native_control(prepared)
        .map_err(|cause| cause.to_string())
}

fn external_executable(root: &std::path::Path) -> io::Result<bool> {
    let executable = std::env::current_exe()?.canonicalize()?;
    Ok(crate::verifier_process::outside_inputs(&executable, &[root]).unwrap_or(false))
}

fn run_transport(
    transport: Transport,
    service: fortress_core::query::QueryService,
    parsed: &Parsed,
    output: &mut impl Write,
) -> io::Result<()> {
    let input = io::BufReader::new(io::stdin());
    match transport {
        Transport::Native => crate::rpc::serve(input, output, &std::sync::Arc::new(service)),
        Transport::Mcp => crate::agent_mcp::serve(
            input,
            output,
            &service,
            &parsed.root,
            parsed.candidate_storage.as_deref(),
        ),
    }
}

fn inspection_request(name: &str, parameters: Value) -> QueryRequest {
    let protocol_version = if parameters["kind"] == "findings" {
        5
    } else {
        1
    };
    QueryRequest {
        protocol_version,
        request_id: "cli".into(),
        method: name.into(),
        state_ref: None,
        context_ref: None,
        parameters,
    }
}

fn preload_proposals(
    service: fortress_core::query::QueryService,
    parsed: &Parsed,
) -> Result<fortress_core::query::QueryService, String> {
    Ok(if parsed.proposals.is_empty() {
        service
    } else {
        let mut candidates = Vec::new();
        let mut admissions = Vec::new();
        for path in &parsed.proposals {
            let value = fortress_core::portable_load::load_portable_json(
                &parsed.root,
                std::path::Path::new(path),
            )
            .map_err(|e| e.to_string())?;
            let assessment = value.get("assessment").unwrap_or(&value);
            if assessment["$schema"]
                == fortress_core::finding_governance::ADMISSION_ASSESSMENT_SCHEMA
            {
                let admission =
                    fortress_core::finding_governance::AdmissionAssessment::from_json_str(
                        &assessment.to_string(),
                    )
                    .map_err(|e| e.to_string())?;
                let review = value
                    .get("review")
                    .map(|record| {
                        fortress_core::finding_governance::AdmissionReview::from_json_str(
                            &record.to_string(),
                        )
                    })
                    .transpose()
                    .map_err(|e| e.to_string())?;
                admissions.push((admission, review));
                continue;
            }
            if value["$schema"] == fortress_core::bootstrap::ONBOARDING_PROPOSAL_SCHEMA {
                let candidate =
                    fortress_core::bootstrap::OnboardingProposal::from_json_str(&value.to_string())
                        .map_err(|e| e.to_string())?
                        .assessment()
                        .cloned()
                        .ok_or("NOT_EVALUABLE: onboarding proposal has no evaluated target")?;
                candidates.push(candidate);
            } else {
                candidates.push(
                    fortress_core::candidate::HypotheticalEvaluation::from_json_str(
                        &value.to_string(),
                    )
                    .map_err(|e| e.to_string())?,
                );
            }
        }
        let mut service = service
            .with_candidates(candidates)
            .map_err(|e| e.to_string())?;
        for (admission, review) in &admissions {
            service = service
                .with_governance_admission(admission, review.as_ref())
                .map_err(|e| e.to_string())?;
        }
        service
    })
}

struct Parsed {
    proposals: Vec<String>,
    flow_authoring: bool,
    root: PathBuf,
    options: QueryLoadOptions,
    parameters: Value,
    json: bool,
    timing: bool,
    comparison_states: Vec<String>,
    transport: Option<Transport>,
    candidate_storage: Option<PathBuf>,
    native_control: Option<(PathBuf, String)>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Transport {
    Native,
    Mcp,
}

fn parse(name: &str, arguments: &[String]) -> Result<Parsed, String> {
    let mut proposals = Vec::new();
    let mut options = QueryLoadOptions::default();
    let mut comparison_states = Vec::new();
    let mut parameters = json!({});
    let mut positional = Vec::new();
    let mut json = false;
    let mut timing = false;
    let mut transport = None;
    let mut candidate_storage = None;
    let mut native_control = None;
    let mut flow_authoring = false;
    let mut page = json!({});
    let mut index = 0;
    let mut seen_options = std::collections::BTreeSet::new();
    while index < arguments.len() {
        let arg = &arguments[index];
        validate_unique_option(arg, &mut seen_options)?;
        match arg.as_str() {
            "--proposal" if matches!(name, "serve" | "explain") => {
                index += 1;
                push_proposal(&mut proposals, arguments.get(index))?;
            }
            "--flow-authoring" | "--behavior-authoring" if name == "serve" => flow_authoring = true,
            "--retirement" if matches!(name, "serve" | "explain") => {
                index += 1;
                push_retirement_path(&mut options, arguments.get(index))?;
            }
            "--stdio" | "--mcp" if name == "serve" => select_transport(&mut transport, arg)?,
            "--native-control-registration" if name == "serve" => {
                native_control = Some(parse_native_control(arguments.get(index + 1..index + 3))?);
                index += 2;
            }
            "--candidate-storage" if name == "serve" => {
                index += 1;
                let path = arguments
                    .get(index)
                    .ok_or("--candidate-storage requires an external directory")?;
                candidate_storage = Some(PathBuf::from(path));
            }
            "--decision" if matches!(name, "serve" | "explain") => {
                index += 1;
                push_decision_path(&mut options, arguments.get(index))?;
            }
            "--comparison-state" if name == "serve" => {
                index += 1;
                push_comparison_state(&mut comparison_states, arguments.get(index))?;
            }
            "--timing" if name != "serve" => timing = true,
            "--format" | "--selection" | "--state" | "--target" | "--selector"
            | "--disposition" | "--limit" | "--cursor" => {
                index += 1;
                let value = arguments
                    .get(index)
                    .ok_or_else(|| format!("{arg} requires a value"))?;
                match arg.as_str() {
                    "--format" if matches!(value.as_str(), "json" | "human") && name != "serve" => {
                        json = value == "json";
                    }
                    "--selection" => options.selection_key = Some(value.clone()),
                    "--state" => options.state_path = Some(PathBuf::from(value)),
                    "--target" if matches!(name, "query" | "author") => {
                        parameters["target"] = json!(value);
                    }
                    "--selector" if name == "query" => {
                        parameters["selector"] = json!(value);
                    }
                    "--disposition" if name == "author" => parameters["disposition"] = json!(value),
                    "--limit" | "--cursor" if matches!(name, "query" | "explain") => {
                        parse_page_parameter(&mut page, arg, value)?;
                    }
                    _ => return Err(format!("unsupported {arg} value or command combination")),
                }
            }
            value if value.starts_with('-') => {
                return Err(format!("unsupported inspection option {value}"));
            }
            _ => positional.push(arg.clone()),
        }
        index += 1;
    }
    validate_transport(name, transport, candidate_storage.as_deref())?;
    let parameters = finish_parameters(name, &mut positional, parameters, page)?;
    let root = repository_argument(&mut positional)?;
    let candidate_storage = validate_candidate_storage(candidate_storage.as_deref(), &root)?;
    Ok(Parsed {
        proposals,
        flow_authoring,
        root,
        options,
        parameters,
        json,
        timing,
        comparison_states,
        transport,
        candidate_storage,
        native_control,
    })
}

fn parse_page_parameter(page: &mut Value, flag: &str, value: &str) -> Result<(), String> {
    if flag == "--limit" {
        let limit = value
            .parse::<usize>()
            .map_err(|_| "--limit requires an unsigned integer".to_owned())?;
        page["limit"] = json!(limit);
    } else {
        page["cursor"] = json!(value);
    }
    Ok(())
}

fn parse_native_control(values: Option<&[String]>) -> Result<(PathBuf, String), String> {
    const USAGE: &str =
        "--native-control-registration requires an absolute external file and SHA-256 digest";
    let Some([file, pin]) = values else {
        return Err(USAGE.into());
    };
    let registration = PathBuf::from(file);
    let valid_digest = pin.strip_prefix("sha256:").is_some_and(|hash| {
        hash.len() == 64
            && hash
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    });
    if registration.is_absolute() && valid_digest {
        Ok((registration, pin.clone()))
    } else {
        Err(USAGE.into())
    }
}

fn select_transport(selected: &mut Option<Transport>, flag: &str) -> Result<(), String> {
    let next = if flag == "--mcp" {
        Transport::Mcp
    } else {
        Transport::Native
    };
    if selected.replace(next).is_some() {
        return Err("serve requires exactly one of --stdio or --mcp".into());
    }
    Ok(())
}

fn validate_candidate_storage(
    path: Option<&std::path::Path>,
    root: &std::path::Path,
) -> Result<Option<PathBuf>, String> {
    let Some(path) = path else {
        return Ok(None);
    };
    let path = path.canonicalize().map_err(|error| error.to_string())?;
    if !path.is_dir() || path.starts_with(root) {
        return Err(
            "--candidate-storage must be an existing directory outside the repository".into(),
        );
    }
    Ok(Some(path))
}

fn validate_transport(
    command: &str,
    transport: Option<Transport>,
    storage: Option<&std::path::Path>,
) -> Result<(), String> {
    if command == "serve" && transport.is_none() {
        return Err("serve requires exactly one of --stdio or --mcp".into());
    }
    if storage.is_some_and(|path| !path.is_absolute() || transport != Some(Transport::Mcp)) {
        return Err("--candidate-storage requires --mcp and an absolute external path".into());
    }
    Ok(())
}

fn push_proposal(proposals: &mut Vec<String>, value: Option<&String>) -> Result<(), String> {
    proposals.push(value.ok_or("--proposal requires a record path")?.clone());
    if proposals.len() > 16 {
        return Err("proposal preload exceeds sixteen inputs".into());
    }
    Ok(())
}
fn validate_unique_option<'a>(
    arg: &'a str,
    seen_options: &mut std::collections::BTreeSet<&'a str>,
) -> Result<(), String> {
    if arg.starts_with('-')
        && !matches!(
            arg,
            "--comparison-state" | "--decision" | "--retirement" | "--proposal"
        )
        && !seen_options.insert(arg)
    {
        return Err(format!("duplicate inspection option {arg}"));
    }
    Ok(())
}

fn repository_argument(positional: &mut Vec<String>) -> Result<PathBuf, String> {
    if positional.len() > 1 {
        return Err("only one repository path is accepted".into());
    }
    let root = PathBuf::from(positional.pop().unwrap_or_else(|| ".".into()))
        .canonicalize()
        .map_err(|failure| failure.to_string())?;
    Ok(root)
}

fn push_comparison_state(
    states: &mut Vec<String>,
    reference: Option<&String>,
) -> Result<(), String> {
    states.push(
        reference
            .ok_or("--comparison-state requires a reference")?
            .clone(),
    );
    if states.len() > 16 {
        return Err("comparison preload exceeds sixteen inputs".into());
    }
    Ok(())
}
fn push_retirement_path(
    options: &mut QueryLoadOptions,
    path: Option<&String>,
) -> Result<(), String> {
    options.retirement_paths.push(PathBuf::from(
        path.ok_or("--retirement requires a record path")?,
    ));
    if options.retirement_paths.len() > 16 {
        return Err("retirement preload exceeds sixteen inputs".into());
    }
    Ok(())
}
fn push_decision_path(options: &mut QueryLoadOptions, path: Option<&String>) -> Result<(), String> {
    options.decision_paths.push(PathBuf::from(
        path.ok_or("--decision requires a receipt path")?,
    ));
    if options.decision_paths.len() > 16 {
        return Err("decision preload exceeds sixteen inputs".into());
    }
    Ok(())
}

fn finish_parameters(
    name: &str,
    positional: &mut Vec<String>,
    mut parameters: Value,
    page: Value,
) -> Result<Value, String> {
    if name == "query" {
        if positional.is_empty() {
            return Err(
                "query requires modules|policy|dependents|routes|relationships|references|findings"
                    .into(),
            );
        }
        parameters["kind"] = json!(positional.remove(0));
        if parameters["kind"] != "modules"
            && parameters["kind"] != "findings"
            && parameters.get("selector").is_none()
        {
            if positional.is_empty() {
                return Err("query requires a Module selector".into());
            }
            parameters["selector"] = json!(positional.remove(0));
        }
        parameters["page"] = page;
    } else if matches!(name, "explain" | "author") {
        if positional.is_empty() {
            return Err(format!(
                "{name} requires an exact reference or readable Module selector"
            ));
        }
        parameters[if name == "author" {
            "module"
        } else {
            "selector"
        }] = json!(positional.remove(0));
        if name == "explain" {
            parameters["page"] = page;
        }
    }
    Ok(parameters)
}
