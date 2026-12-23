//! Terminal presentation and argument dispatch for the Fortress CLI.
//!
//! This crate renders the provider-independent command registry and executes
//! the real Snapshot Governance audit pipeline from `fortress-core`. It
//! registers no placeholder operation and reports unsupported commands with a
//! non-success exit code.

#![forbid(unsafe_code)]
#![deny(missing_docs, rustdoc::broken_intra_doc_links, warnings)]

use fortress_core::heavy_admission::DirectoryIdentity;
use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use fortress_core::affected_analysis::{IncrementalCacheState, ProjectionKind};
use fortress_core::audit::{
    CertificationPreparation, RepositoryProjectionCache, audit_repository,
    compile_repository_affected_analysis, compile_repository_bfg, compile_repository_ccg,
    compile_repository_certification_bundle_with_evidence,
    compile_repository_environmental_analysis,
    compile_repository_go_certification_bundle_with_evidence,
    compile_repository_information_flow_analysis, compile_repository_psm,
    compile_repository_realized_bfg, compile_repository_reference_resolution,
    compile_repository_semantic_analysis, compile_repository_semantic_conformance,
    compile_repository_source_artifact_model, compile_repository_state_effect_analysis,
    inspect_repository_modules, prepare_repository_certification,
    prepare_repository_certification_source, prepare_repository_projection_cache,
};
use fortress_core::bootstrap::{
    BootstrapDiscoveryOptions, BootstrapProposal, apply_repository_bootstrap,
    discover_repository_bootstrap,
};
use fortress_core::certification::{CertificationStatus, RustSuiteExecution};
use fortress_core::contract_coherency::CcgCoherencyStatus;
use fortress_core::identity_migration::{
    apply_repository_identity_migration, plan_repository_identity_migration,
};
#[path = "../agent_integration/_code/capabilities.rs"]
pub mod agent_capabilities;
#[path = "../agent_integration/_code/mcp.rs"]
mod agent_mcp;
#[path = "../agent_integration/_code/mcp_wire.rs"]
mod agent_wire;
mod application_inputs;
mod authority_command;
mod behavior_command;
mod candidate_command;
#[path = "diagnostics.rs"]
mod diagnostics;
#[path = "../agent_integration/_code/github.rs"]
pub mod github_rules;

pub mod command;
mod finding_command;
mod flow_command;
mod go_body_command;
mod go_fs_command;
/// Controlled native Go suite execution for selected packages.
pub mod go_native_suite;
mod go_observation_command;
mod go_workspace_command;
mod inspection;
mod layout_command;
#[path = "../agent_integration/_code/mediator.rs"]
pub mod mediator;
mod migration_command;
mod native_environment_command;
mod native_program_command;
mod native_return_command;

mod onboarding_command;
mod portable_command;
mod presentation;
mod projection_command;
mod provider_command;
mod python_fs_command;
mod python_observe_command;
mod python_scalar_command;
pub mod rpc;
pub mod sarif;
mod transition_command;
mod upgrade_command;
#[path = "../agent_integration/_code/verifier_process.rs"]
mod verifier_process;

use command::{CommandDescriptor, CommandRegistry};

/// Successful process exit status.
pub const EXIT_SUCCESS: u8 = 0;
/// Evaluated mandatory snapshot rule violation exit status.
pub const EXIT_VIOLATION: u8 = 1;
/// User invocation or unsupported-command exit status.
pub const EXIT_USAGE: u8 = 2;

fn projection_cache(root: &PathBuf, kind: ProjectionKind) -> Option<RepositoryProjectionCache> {
    prepare_repository_projection_cache(root, kind).ok()
}

fn cached_projection(binding: Option<&RepositoryProjectionCache>) -> Option<(Vec<u8>, u8)> {
    let binding = binding?;
    let loaded = binding.cache().load(binding.key()).ok()?;
    (loaded.state() == IncrementalCacheState::ReusableCurrent)
        .then(|| Some((loaded.content()?.to_vec(), loaded.exit_code()?)))?
}

fn store_projection(binding: Option<&RepositoryProjectionCache>, bytes: &[u8], exit_code: u8) {
    if let Some(binding) = binding {
        let _ = binding.cache().store(binding.key(), bytes, exit_code);
    }
}

fn write_projection<O: Write>(
    destination: Option<PathBuf>,
    output: &mut O,
    bytes: &[u8],
) -> io::Result<()> {
    if let Some(destination) = destination {
        fs::write(destination, bytes)
    } else {
        output.write_all(bytes)
    }
}

/// Runs Fortress CLI dispatch against caller-provided streams.
///
/// The iterator contains arguments after the executable name. Empty input
/// renders top-level help. Unsupported operations are never treated as success.
///
/// # Errors
///
/// Returns an I/O error when writing user-visible output fails.
pub fn run<I, S, O, E>(arguments: I, output: &mut O, error: &mut E) -> io::Result<u8>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
    O: Write,
    E: Write,
{
    let mut diagnostic = diagnostics::DiagnosticWriter::new(error);
    let result = run_unfiltered(arguments, output, &mut diagnostic);
    diagnostic.flush()?;
    result
}

fn run_unfiltered<I, S, O, E>(arguments: I, output: &mut O, error: &mut E) -> io::Result<u8>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
    O: Write,
    E: Write,
{
    let registry = CommandRegistry::builtin();
    let arguments: Vec<String> = arguments.into_iter().map(Into::into).collect();
    let Some(first) = arguments.first() else {
        render_top_level_help(&registry, output)?;
        return Ok(EXIT_SUCCESS);
    };

    let Some(command) = registry.find(first) else {
        writeln!(
            error,
            "unsupported command `{first}`; run `fortress help` to list implemented commands"
        )?;
        return Ok(EXIT_USAGE);
    };

    match command.id() {
        "CMD-GOVERNANCE-DOCS" => migration_command::docs(&arguments[1..], output, error),
        "CMD-GOVERNANCE-MIGRATE" => migration_command::run(&arguments[1..], output, error),
        "CMD-GOVERNANCE-UPGRADE" => upgrade_command::run(&arguments[1..], output, error),
        "CMD-GOVERNANCE-OVERLAY" => candidate_command::run(&arguments[1..], output, error),
        "CMD-BEHAVIOR-AUTHOR" => behavior_command::run(&arguments[1..], output, error),
        "CMD-FLOW-AUTHOR" => flow_command::run(&arguments[1..], output, error),
        "CMD-PORTABLE-BUNDLE" | "CMD-PORTABLE-SARIF" => {
            portable_command::run(command.name(), &arguments[1..], output, error)
        }
        "CMD-STATE-TRANSITION" => transition_command::run(&arguments[1..], output, error),
        "CMD-PROTECTED-AUTHORITY" => authority_command::run(&arguments[1..], output, error),
        "CMD-GOVERNANCE-STATUS"
        | "CMD-GOVERNANCE-DOCTOR"
        | "CMD-GOVERNANCE-QUERY"
        | "CMD-GOVERNANCE-EXPLAIN"
        | "CMD-GOVERNANCE-AUTHOR"
        | "CMD-GOVERNANCE-SERVE" => inspection::run(command.name(), &arguments[1..], output, error),
        "CMD-APPLICATION-DECLARE" | "CMD-APPLICATION-ASSESS" | "CMD-APPLICATION-STATE-VIEW" => {
            run_application(command.name(), &arguments[1..], output, error)
        }
        "CMD-CORE-HELP" => run_help(&registry, &arguments[1..], output, error),
        "CMD-CORE-VERSION" => run_version(&arguments[1..], output, error),
        "CMD-PROVIDER-EVIDENCE" => provider_command::run(&arguments[1..], output, error),
        "CMD-REPOSITORY-LAYOUT" => layout_command::run(&arguments[1..], output, error),
        "CMD-SNAPSHOT-PROJECTIONS" => projection_command::run(&arguments[1..], output, error),
        "CMD-SNAPSHOT-AUDIT" => run_audit(&arguments[1..], output, error),
        "CMD-FINDING-CHECK" => run_finding_view(FindingView::Check, &arguments[1..], output, error),
        "CMD-FINDING-LIST" => {
            run_finding_view(FindingView::Inventory, &arguments[1..], output, error)
        }
        "CMD-FINDING-BASELINE" => run_baseline(&arguments[1..], output, error),
        "CMD-FINDING-EXCEPTION" => run_exceptions(&arguments[1..], output, error),
        "CMD-REPOSITORY-INIT" => run_init(&arguments[1..], output, error),
        "CMD-MODULE-INSPECTION" => run_modules(&arguments[1..], output, error),
        "CMD-AFFECTED-ANALYSIS" => run_affected(&arguments[1..], output, error),
        "CMD-CONTRACT-CCG" => run_ccg(&arguments[1..], output, error),
        "CMD-BEHAVIOR-BFG" => run_bfg(&arguments[1..], output, error),
        "CMD-BEHAVIOR-REALIZED-BFG" => run_realized_bfg(&arguments[1..], output, error),
        "CMD-PROGRAM-PSM" => run_psm(&arguments[1..], output, error),
        "CMD-SEMANTIC-ANALYSIS" => run_semantic(&arguments[1..], output, error),
        "CMD-STATE-EFFECT-ANALYSIS" => run_state_effect(&arguments[1..], output, error),
        "CMD-SEMANTIC-CONFORMANCE" => run_semantic_conformance(&arguments[1..], output, error),
        "CMD-INFORMATION-FLOW" => run_information_flow(&arguments[1..], output, error),
        "CMD-ENVIRONMENTAL-ANALYSIS" => run_environmental(&arguments[1..], output, error),
        "CMD-REFERENCE-RESOLUTION" => run_references(&arguments[1..], output, error),
        "CMD-IDENTITY-MIGRATION" => run_identity_migration(&arguments[1..], output, error),
        "CMD-SOURCE-ARTIFACT-MODEL" => run_source_artifacts(&arguments[1..], output, error),
        "CMD-CERTIFICATION-FULL-SNAPSHOT" => run_certify(&arguments[1..], output, error),
        _ => {
            writeln!(
                error,
                "registered command `{}` has no CLI executor",
                command.id()
            )?;
            Ok(EXIT_USAGE)
        }
    }
}

fn run_application<O: Write, E: Write>(
    name: &str,
    arguments: &[String],
    output: &mut O,
    error: &mut E,
) -> io::Result<u8> {
    let inputs = match application_inputs::split(arguments) {
        Ok(inputs) => inputs,
        Err(failure) => {
            writeln!(error, "invalid provider inputs: {failure}")?;
            return Ok(EXIT_USAGE);
        }
    };
    let Ok(AnalysisArguments {
        root,
        destination,
        go_host,
        ..
    }) = parse_projection_arguments(&inputs.arguments, "invalid application arguments", false)
    else {
        writeln!(
            error,
            "usage: fortress {name} [path] [--go-host registration] [--format json] [--output path] [--evidence-inputs path] [--provider-policy host-path]"
        )?;
        return Ok(EXIT_USAGE);
    };
    let view = match application_inputs::capture(&root, &inputs, go_host.as_deref()) {
        Ok(view) => view,
        Err(failure) => {
            writeln!(error, "application reporting failed: {failure}")?;
            return Ok(EXIT_USAGE);
        }
    };
    let bytes = match (name, view.application.as_ref()) {
        ("declare", Some(application)) => application
            .declaration
            .to_canonical_bytes()
            .map_err(io::Error::other)?,
        ("assess", Some(application)) => application
            .assessment
            .to_canonical_bytes()
            .map_err(io::Error::other)?,
        _ => view.to_canonical_bytes().map_err(io::Error::other)?,
    };
    write_projection(destination, output, &bytes)?;
    Ok(
        if name == "state-view"
            || (name == "declare" && view.application.is_some())
            || view.status == fortress_core::audit::StateViewStatus::Complete
        {
            EXIT_SUCCESS
        } else {
            EXIT_VIOLATION
        },
    )
}

fn run_identity_migration<O: Write, E: Write>(
    arguments: &[String],
    output: &mut O,
    error: &mut E,
) -> io::Result<u8> {
    const USAGE: &str = "usage: fortress migrate-identities [path] [--apply] [--format human|json]";
    let mut root = None;
    let mut apply = false;
    let mut format = "human";
    let mut index = 0;
    while index < arguments.len() {
        let argument = &arguments[index];
        if argument == "--apply" {
            if apply {
                writeln!(error, "{USAGE}")?;
                return Ok(EXIT_USAGE);
            }
            apply = true;
        } else if argument == "--format" {
            index += 1;
            format = match arguments.get(index).map(String::as_str) {
                Some("human") => "human",
                Some("json") => "json",
                _ => {
                    writeln!(error, "{USAGE}")?;
                    return Ok(EXIT_USAGE);
                }
            };
        } else if let Some(value) = argument.strip_prefix("--format=") {
            format = match value {
                "human" => "human",
                "json" => "json",
                _ => {
                    writeln!(error, "{USAGE}")?;
                    return Ok(EXIT_USAGE);
                }
            };
        } else if argument.starts_with('-') || root.is_some() {
            writeln!(error, "{USAGE}")?;
            return Ok(EXIT_USAGE);
        } else {
            root = Some(PathBuf::from(argument));
        }
        index += 1;
    }
    let root = root.unwrap_or_else(|| PathBuf::from("."));
    let plan = match plan_repository_identity_migration(&root) {
        Ok(plan) => plan,
        Err(migration_error) => {
            writeln!(
                error,
                "identity migration planning failed: {migration_error}"
            )?;
            return Ok(EXIT_USAGE);
        }
    };
    if apply {
        let application = match apply_repository_identity_migration(&root, &plan) {
            Ok(application) => application,
            Err(migration_error) => {
                writeln!(error, "identity migration failed: {migration_error}")?;
                return Ok(EXIT_USAGE);
            }
        };
        if format == "json" {
            write!(
                output,
                "{}",
                application.to_canonical_json().map_err(io::Error::other)?
            )?;
        } else {
            write!(output, "{}", application.to_human())?;
        }
    } else if format == "json" {
        write!(
            output,
            "{}",
            plan.to_canonical_json().map_err(io::Error::other)?
        )?;
    } else {
        write!(output, "{}", plan.to_human())?;
    }
    Ok(EXIT_SUCCESS)
}

fn go_affected(
    previous: &std::path::Path,
    root: &std::path::Path,
    registration: &std::path::Path,
    tests: Option<&GoCertificationHost>,
) -> Result<fortress_core::affected_analysis::AffectedAnalysis, String> {
    let capture = |path: &std::path::Path| {
        if let Some(tests) = tests {
            projection_command::static_workspace(
                path,
                registration,
                tests,
                fortress_core::audit::compile_affected_snapshot_with_workspace_tests,
            )
        } else {
            let version = go_observation_command::workspace_host_mode(registration)?;
            go_observation_command::collect_workspace_affected_snapshot(path, registration, version)
        }
    };
    let before = capture(previous)?;
    let after = capture(root)?;
    Ok::<_, String>(fortress_core::affected_analysis::analyze_affected(
        &before, &after,
    ))
}
fn run_affected<O: Write, E: Write>(
    arguments: &[String],
    output: &mut O,
    error: &mut E,
) -> io::Result<u8> {
    const USAGE: &str = "usage: fortress affected [path] --from snapshot-path [--go-host host-registration [--go-test-host registration --go-tool path --go-tool-sha digest --go-scratch directory]] [--format human|json] [--output path]";
    let Ok(inputs) = application_inputs::split_static(arguments) else {
        writeln!(error, "{USAGE}")?;
        return Ok(EXIT_USAGE);
    };
    let arguments = &inputs.arguments;
    let mut root = None;
    let mut previous = None;
    let mut go_host = None;
    let mut destination = None;
    let mut format = "human";
    let mut index = 0;
    while index < arguments.len() {
        match arguments[index].as_str() {
            flag @ ("--from" | "--go-host" | "--output") => {
                let slot = match flag {
                    "--from" => &mut previous,
                    "--go-host" => &mut go_host,
                    _ => &mut destination,
                };
                index += 1;
                let Some(value) = arguments
                    .get(index)
                    .filter(|v| !v.is_empty() && !v.starts_with('-'))
                else {
                    writeln!(error, "{USAGE}")?;
                    return Ok(EXIT_USAGE);
                };
                if slot.replace(PathBuf::from(value)).is_some() {
                    writeln!(error, "{USAGE}")?;
                    return Ok(EXIT_USAGE);
                }
            }
            "--format" => {
                index += 1;
                format = match arguments.get(index).map(String::as_str) {
                    Some("human") => "human",
                    Some("json") => "json",
                    _ => {
                        writeln!(error, "{USAGE}")?;
                        return Ok(EXIT_USAGE);
                    }
                };
            }
            value if value.starts_with("--format=") => {
                format = match value.strip_prefix("--format=") {
                    Some("human") => "human",
                    Some("json") => "json",
                    _ => {
                        writeln!(error, "{USAGE}")?;
                        return Ok(EXIT_USAGE);
                    }
                };
            }
            value if !value.starts_with('-') && root.is_none() => {
                root = Some(PathBuf::from(value));
            }
            _ => {
                writeln!(error, "{USAGE}")?;
                return Ok(EXIT_USAGE);
            }
        }
        index += 1;
    }
    let Some(previous) = previous else {
        writeln!(error, "{USAGE}")?;
        return Ok(EXIT_USAGE);
    };
    let root = root.unwrap_or_else(|| PathBuf::from("."));
    let analysis = if let Some(registration) = go_host {
        go_affected(&previous, &root, &registration, inputs.tests.as_ref())
    } else if inputs.tests.is_some() {
        writeln!(error, "{USAGE}")?;
        return Ok(EXIT_USAGE);
    } else {
        compile_repository_affected_analysis(&root, previous).map_err(|error| error.to_string())
    };
    let analysis = match analysis {
        Ok(value) => value,
        Err(analysis_error) => {
            writeln!(error, "affected analysis failed: {analysis_error}")?;
            return Ok(EXIT_VIOLATION);
        }
    };
    let document = if format == "json" {
        analysis.to_canonical_json().map_err(io::Error::other)?
    } else {
        analysis.to_human()
    };
    write_projection(destination, output, document.as_bytes())?;
    Ok(EXIT_SUCCESS)
}

fn run_modules<O: Write, E: Write>(
    arguments: &[String],
    output: &mut O,
    error: &mut E,
) -> io::Result<u8> {
    const USAGE: &str = "usage: fortress modules [path] [--format human|json]";
    let mut root = None;
    let mut json = false;
    let mut index = 0;
    while index < arguments.len() {
        match arguments[index].as_str() {
            "--format" => {
                index += 1;
                match arguments.get(index).map(String::as_str) {
                    Some("json") => json = true,
                    Some("human") => json = false,
                    _ => {
                        writeln!(error, "{USAGE}")?;
                        return Ok(EXIT_USAGE);
                    }
                }
            }
            value if value.starts_with("--format=") => match value.strip_prefix("--format=") {
                Some("json") => json = true,
                Some("human") => json = false,
                _ => {
                    writeln!(error, "{USAGE}")?;
                    return Ok(EXIT_USAGE);
                }
            },
            value if !value.starts_with('-') && root.is_none() => {
                root = Some(PathBuf::from(value));
            }
            _ => {
                writeln!(error, "{USAGE}")?;
                return Ok(EXIT_USAGE);
            }
        }
        index += 1;
    }
    let inspection = match inspect_repository_modules(root.unwrap_or_else(|| PathBuf::from("."))) {
        Ok(value) => value,
        Err(inspection_error) => {
            writeln!(error, "Module inspection failed: {inspection_error}")?;
            return Ok(EXIT_VIOLATION);
        }
    };
    if json {
        write!(
            output,
            "{}",
            inspection.to_canonical_json().map_err(io::Error::other)?
        )?;
    } else {
        write!(
            output,
            "{}",
            presentation::render_module_inspection(&inspection)
        )?;
    }
    Ok(if inspection.is_valid() {
        EXIT_SUCCESS
    } else {
        EXIT_VIOLATION
    })
}

fn run_init<O: Write, E: Write>(
    arguments: &[String],
    output: &mut O,
    error: &mut E,
) -> io::Result<u8> {
    if arguments.first().map(String::as_str) != Some("--legacy") {
        let normalized: Vec<_> = arguments
            .iter()
            .flat_map(|arg| {
                arg.strip_prefix("--format=").map_or_else(
                    || vec![arg.clone()],
                    |format| vec!["--format".into(), format.into()],
                )
            })
            .collect();
        return onboarding_command::run(&normalized, output, error);
    }
    run_legacy_init(&arguments[1..], output, error)
}

fn run_legacy_init<O: Write, E: Write>(
    arguments: &[String],
    output: &mut O,
    error: &mut E,
) -> io::Result<u8> {
    if arguments.first().map(String::as_str) == Some("apply") {
        return run_init_apply(&arguments[1..], output, error);
    }
    let request = match parse_init_discovery_arguments(arguments) {
        Ok(value) => value,
        Err(message) => {
            writeln!(error, "{message}")?;
            return Ok(EXIT_USAGE);
        }
    };
    if let Some(destination) = &request.destination
        && path_is_within(&request.root, destination)
    {
        writeln!(
            error,
            "initialization proposal output must be outside the subject repository so discovery remains read-only"
        )?;
        return Ok(EXIT_USAGE);
    }
    let proposal = match discover_repository_bootstrap(
        &request.root,
        &BootstrapDiscoveryOptions::new(request.project_id, request.display_name),
    ) {
        Ok(value) => value,
        Err(discovery_error) => {
            writeln!(error, "initialization discovery failed: {discovery_error}")?;
            return Ok(EXIT_VIOLATION);
        }
    };
    let document = proposal.to_canonical_json().map_err(io::Error::other)?;
    if let Some(destination) = request.destination {
        fs::write(destination, document)?;
    } else {
        write!(output, "{document}")?;
    }
    Ok(EXIT_SUCCESS)
}

struct InitDiscoveryArguments {
    root: PathBuf,
    destination: Option<PathBuf>,
    project_id: Option<String>,
    display_name: Option<String>,
}

fn parse_init_discovery_arguments(
    arguments: &[String],
) -> Result<InitDiscoveryArguments, &'static str> {
    const USAGE: &str = "usage: fortress init [path] [--project-id ID --display-name NAME] [--format json] [--output path]";
    let mut root = None;
    let mut destination = None;
    let mut project_id = None;
    let mut display_name = None;
    let mut index = 0;
    while index < arguments.len() {
        match arguments[index].as_str() {
            "--format" => {
                index += 1;
                if arguments.get(index).map(String::as_str) != Some("json") {
                    return Err(USAGE);
                }
            }
            "--output" | "--project-id" | "--display-name" => {
                let flag = arguments[index].as_str();
                index += 1;
                let Some(value) = arguments.get(index) else {
                    return Err(USAGE);
                };
                let duplicate = match flag {
                    "--output" => destination.replace(PathBuf::from(value)).is_some(),
                    "--project-id" => project_id.replace(value.clone()).is_some(),
                    "--display-name" => display_name.replace(value.clone()).is_some(),
                    _ => unreachable!(),
                };
                if duplicate {
                    return Err(USAGE);
                }
            }
            value if value.starts_with("--format=") => {
                if value.strip_prefix("--format=") != Some("json") {
                    return Err(USAGE);
                }
            }
            value if !value.starts_with('-') && root.is_none() => root = Some(PathBuf::from(value)),
            _ => return Err(USAGE),
        }
        index += 1;
    }
    Ok(InitDiscoveryArguments {
        root: root.unwrap_or_else(|| PathBuf::from(".")),
        destination,
        project_id,
        display_name,
    })
}

fn run_init_apply<O: Write, E: Write>(
    arguments: &[String],
    output: &mut O,
    error: &mut E,
) -> io::Result<u8> {
    const USAGE: &str = "usage: fortress init apply [path] --proposal path [--baseline-current]";
    let mut root = None;
    let mut proposal_path = None;
    let mut baseline_current = false;
    let mut index = 0;
    while index < arguments.len() {
        match arguments[index].as_str() {
            "--proposal" => {
                index += 1;
                let Some(value) = arguments.get(index) else {
                    writeln!(error, "{USAGE}")?;
                    return Ok(EXIT_USAGE);
                };
                if proposal_path.replace(PathBuf::from(value)).is_some() {
                    writeln!(error, "{USAGE}")?;
                    return Ok(EXIT_USAGE);
                }
            }
            "--baseline-current" if !baseline_current => baseline_current = true,
            value if !value.starts_with('-') && root.is_none() => root = Some(PathBuf::from(value)),
            _ => {
                writeln!(error, "{USAGE}")?;
                return Ok(EXIT_USAGE);
            }
        }
        index += 1;
    }
    let Some(proposal_path) = proposal_path else {
        writeln!(error, "{USAGE}")?;
        return Ok(EXIT_USAGE);
    };
    let proposal_source = match fs::read_to_string(&proposal_path) {
        Ok(value) => value,
        Err(source) => {
            writeln!(
                error,
                "failed to read proposal {}: {source}",
                proposal_path.display()
            )?;
            return Ok(EXIT_VIOLATION);
        }
    };
    let proposal = match BootstrapProposal::from_json_str(&proposal_source) {
        Ok(value) => value,
        Err(proposal_error) => {
            writeln!(error, "initialization apply failed: {proposal_error}")?;
            return Ok(EXIT_VIOLATION);
        }
    };
    let root = root.unwrap_or_else(|| PathBuf::from("."));
    match apply_repository_bootstrap(&root, &proposal, baseline_current) {
        Ok(result) => {
            write!(
                output,
                "{}",
                result.to_canonical_json().map_err(io::Error::other)?
            )?;
            Ok(EXIT_SUCCESS)
        }
        Err(apply_error) => {
            writeln!(error, "initialization apply failed: {apply_error}")?;
            Ok(EXIT_VIOLATION)
        }
    }
}

fn path_is_within(root: &std::path::Path, candidate: &std::path::Path) -> bool {
    let Ok(root) = fs::canonicalize(root) else {
        return false;
    };
    let absolute = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        std::env::current_dir().map_or_else(
            |_| candidate.to_path_buf(),
            |current| current.join(candidate),
        )
    };
    let parent = absolute.parent().unwrap_or(&absolute);
    fs::canonicalize(parent).is_ok_and(|parent| parent.starts_with(root))
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum NativeSourceProjection {
    Regions,
    ArtifactModel,
}

impl NativeSourceProjection {
    fn from_flag(flag: &str) -> Option<Self> {
        match flag {
            "--source-regions" => Some(Self::Regions),
            "--source-model" => Some(Self::ArtifactModel),
            _ => None,
        }
    }

    fn encode(
        self,
        root: &std::path::Path,
        path: &str,
        receipt: fortress_core::native_regions::NativeRegionInput<'_>,
    ) -> Result<Vec<u8>, String> {
        let value = match self {
            Self::Regions => serde_json::to_value(
                fortress_core::native_regions::project_native_source_regions(
                    root,
                    path,
                    receipt,
                    &[],
                )
                .map_err(|error| error.to_string())?,
            ),
            Self::ArtifactModel => serde_json::to_value(
                fortress_core::audit::compile_repository_source_artifact_model_with_native(
                    root,
                    &[fortress_core::audit::NativeSourceArtifactInput { path, receipt }],
                )
                .map_err(|error| error.to_string())?,
            ),
        }
        .map_err(|error| error.to_string())?;
        fortress_core::portable::canonical(&value).map_err(|error| error.to_string())
    }
}

fn run_source_artifacts<O: Write, E: Write>(
    arguments: &[String],
    output: &mut O,
    error: &mut E,
) -> io::Result<u8> {
    if arguments
        .first()
        .is_some_and(|argument| argument == "--observe-native-go-workspace-v5")
    {
        return go_observation_command::run_workspace_v5(&arguments[1..], output, error);
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "--observe-native-go-workspace")
    {
        return go_observation_command::run_workspace(&arguments[1..], output, error);
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "--observe-go-workspace")
    {
        return go_workspace_command::run(&arguments[1..], output, error);
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "--observe-python-project")
    {
        return python_observe_command::run_project(&arguments[1..], output, error);
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "--observe-python-tests")
    {
        return python_observe_command::run_tests(&arguments[1..], output, error);
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "--observe-python")
    {
        return python_observe_command::run(&arguments[1..], output, error);
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "--observe-python-environment-read")
    {
        return python_fs_command::run_environment(&arguments[1..], output, error);
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "--observe-python-filesystem")
    {
        return python_fs_command::run(&arguments[1..], output, error);
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "--observe-python-scalar")
    {
        return python_scalar_command::run(&arguments[1..], output, error);
    }
    render_source_artifacts(arguments, output, error)
}

fn render_source_artifacts<O: Write, E: Write>(
    arguments: &[String],
    output: &mut O,
    error: &mut E,
) -> io::Result<u8> {
    let SourceArguments {
        root,
        destination,
        format,
        generated,
    } = match parse_source_artifact_arguments(arguments) {
        Ok(value) => value,
        Err(message) => {
            writeln!(error, "{message}")?;
            return Ok(EXIT_USAGE);
        }
    };
    // An independent generator selection is not part of the ordinary cache key.
    let cache = (generated.is_empty() && format == "json")
        .then(|| projection_cache(&root, ProjectionKind::SourceArtifacts))
        .flatten();
    if let Some((bytes, exit_code)) = cached_projection(cache.as_ref()) {
        write_projection(destination, output, &bytes)?;
        return Ok(exit_code);
    }
    let result = if generated.is_empty() {
        cache
            .as_ref()
            .map_or_else(
                || compile_repository_source_artifact_model(&root),
                RepositoryProjectionCache::compile_source_artifacts,
            )
            .map_err(|error| error.to_string())
    } else {
        generated_source_model(&root, &generated)
    };
    let model = match result {
        Ok(value) => value,
        Err(model_error) => {
            writeln!(error, "source artifact compilation failed: {model_error}")?;
            return Ok(EXIT_USAGE);
        }
    };
    let document = if format == "human" {
        model.to_human()
    } else {
        model.to_canonical_json().map_err(io::Error::other)?
    };
    let exit_code = if model.summary().findings() == 0 {
        EXIT_SUCCESS
    } else {
        EXIT_VIOLATION
    };
    store_projection(cache.as_ref(), document.as_bytes(), exit_code);
    write_projection(destination, output, document.as_bytes())?;
    Ok(exit_code)
}

struct SourceArguments<'a> {
    root: PathBuf,
    destination: Option<PathBuf>,
    format: &'static str,
    generated: Vec<(&'a str, &'a str, &'a str)>,
}

fn generated_source_model(
    root: &std::path::Path,
    selections: &[(&str, &str, &str)],
) -> Result<fortress_core::source_architecture::SourceArtifactModel, String> {
    let records = generated_inputs(root, selections)?;
    fortress_core::audit::compile_repository_source_artifact_model_with_inputs(root, &[], &records)
        .map_err(|error| error.to_string())
}

fn generated_inputs<'a>(
    root: &std::path::Path,
    selections: &[(&'a str, &str, &str)],
) -> Result<Vec<fortress_core::audit::GeneratedArtifactInput<'a>>, String> {
    use fortress_core::audit::GeneratedArtifactInput;
    let project = root.canonicalize().map_err(|error| error.to_string())?;
    let mut remaining = 128 * 1024 * 1024;
    let mut read = |value: &str| {
        let path = std::path::Path::new(value);
        verifier_process::require_external_asset(path, &project)?;
        let bytes = provider_command::read_bounded(path, remaining)?;
        remaining -= bytes.len();
        Ok::<_, String>(bytes)
    };
    let mut records = Vec::new();
    for &(path, generator, output) in selections {
        let generator = read(generator)?;
        let output = read(output)?;
        records.push(
            GeneratedArtifactInput::from_output(path, &generator, &output)
                .map_err(|error| error.to_string())?,
        );
    }
    Ok(records)
}

fn parse_source_artifact_arguments(
    arguments: &[String],
) -> Result<SourceArguments<'_>, &'static str> {
    const USAGE: &str = "usage: fortress source-artifacts [path] [--generated-source path generator output]... [--format human|json] [--output path]";
    let mut generated = Vec::new();
    let mut root = None;
    let mut destination = None;
    let mut format = "json";
    let mut index = 0;
    while index < arguments.len() {
        let argument = &arguments[index];
        if argument == "--generated-source" {
            let [path, generator, output, ..] = &arguments[index + 1..] else {
                return Err(USAGE);
            };
            if generated.len() >= 64 {
                return Err(USAGE);
            }
            generated.push((path.as_str(), generator.as_str(), output.as_str()));
            index += 3;
        } else if argument == "--format" {
            index += 1;
            format = match arguments.get(index).map(String::as_str) {
                Some("human") => "human",
                Some("json") => "json",
                _ => return Err(USAGE),
            };
        } else if let Some(value) = argument.strip_prefix("--format=") {
            format = match value {
                "human" => "human",
                "json" => "json",
                _ => return Err("source-artifacts format must be `human` or `json`"),
            };
        } else if argument == "--output" {
            index += 1;
            let Some(value) = arguments.get(index) else {
                return Err(USAGE);
            };
            if destination.replace(PathBuf::from(value)).is_some() {
                return Err(USAGE);
            }
        } else if argument.starts_with('-') || root.is_some() {
            return Err(USAGE);
        } else {
            root = Some(PathBuf::from(argument));
        }
        index += 1;
    }
    Ok(SourceArguments {
        root: root.unwrap_or_else(|| PathBuf::from(".")),
        destination,
        format,
        generated,
    })
}

struct ReferenceArguments {
    root: PathBuf,
    destination: Option<PathBuf>,
    move_module: Option<String>,
    move_parent: Option<String>,
}

fn run_references<O: Write, E: Write>(
    arguments: &[String],
    output: &mut O,
    error: &mut E,
) -> io::Result<u8> {
    let request = match parse_reference_arguments(arguments) {
        Ok(value) => value,
        Err(message) => {
            writeln!(error, "{message}")?;
            return Ok(EXIT_USAGE);
        }
    };
    let evaluation = match compile_repository_reference_resolution(&request.root) {
        Ok(value) => value,
        Err(resolution_error) => {
            writeln!(error, "reference resolution failed: {resolution_error}")?;
            return Ok(EXIT_USAGE);
        }
    };
    let document = if let (Some(module), Some(parent)) = (
        request.move_module.as_deref(),
        request.move_parent.as_deref(),
    ) {
        match evaluation.index().preview_move(module, parent) {
            Ok(preview) => preview.to_canonical_json().map_err(io::Error::other)?,
            Err(move_error) => {
                writeln!(error, "relocation preview failed: {move_error}")?;
                return Ok(EXIT_USAGE);
            }
        }
    } else {
        evaluation
            .index()
            .to_canonical_json()
            .map_err(io::Error::other)?
    };
    if let Some(destination) = request.destination {
        fs::write(destination, document)?;
    } else {
        write!(output, "{document}")?;
    }
    Ok(if evaluation.findings().is_empty() {
        EXIT_SUCCESS
    } else {
        EXIT_VIOLATION
    })
}

fn parse_reference_arguments(arguments: &[String]) -> Result<ReferenceArguments, &'static str> {
    const USAGE: &str = "usage: fortress references [path] [--format json] [--output path] [--move Module-ID --to Parent-Module-ID]";
    let mut root = None;
    let mut destination = None;
    let mut move_module = None;
    let mut move_parent = None;
    let mut index = 0;
    while index < arguments.len() {
        let argument = &arguments[index];
        if argument == "--format" {
            index += 1;
            if arguments.get(index).map(String::as_str) != Some("json") {
                return Err(USAGE);
            }
        } else if let Some(value) = argument.strip_prefix("--format=") {
            if value != "json" {
                return Err(USAGE);
            }
        } else if ["--output", "--move", "--to"].contains(&argument.as_str()) {
            index += 1;
            let Some(value) = arguments.get(index) else {
                return Err(USAGE);
            };
            let replaced = match argument.as_str() {
                "--output" => destination.replace(PathBuf::from(value)).is_some(),
                "--move" => move_module.replace(value.clone()).is_some(),
                _ => move_parent.replace(value.clone()).is_some(),
            };
            if replaced {
                return Err(USAGE);
            }
        } else if argument.starts_with('-') || root.is_some() {
            return Err(USAGE);
        } else {
            root = Some(PathBuf::from(argument));
        }
        index += 1;
    }
    if move_module.is_some() != move_parent.is_some() {
        return Err(USAGE);
    }
    Ok(ReferenceArguments {
        root: root.unwrap_or_else(|| PathBuf::from(".")),
        destination,
        move_module,
        move_parent,
    })
}

#[derive(Clone, Copy)]
enum CertificationOutputFormat {
    Human,
    Json,
}

struct GoCertificationHost {
    registration: PathBuf,
    analysis_registration: Option<PathBuf>,
    tool: PathBuf,
    tool_sha: String,
    scratch: PathBuf,
}

struct CertificationArguments {
    root: PathBuf,
    portable: Option<(PathBuf, String)>,
    format: CertificationOutputFormat,
    evidence_output: Option<PathBuf>,
    certification_output: Option<PathBuf>,
    verified_bfg_output: Option<PathBuf>,
    projection_output_dir: Option<PathBuf>,
    audit_output: Option<PathBuf>,
    go_host: Option<GoCertificationHost>,
    command_host: Option<PathBuf>,
    with_rust_suite: bool,
    selection: Option<PathBuf>,
    host_policy: Option<PathBuf>,
}

#[allow(clippy::too_many_lines)]
fn run_certify<O: Write, E: Write>(
    arguments: &[String],
    output: &mut O,
    error: &mut E,
) -> io::Result<u8> {
    let request = match parse_certification_arguments(arguments) {
        Ok(value) => value,
        Err(message) => {
            writeln!(error, "usage: {message}")?;
            return Ok(EXIT_USAGE);
        }
    };
    let (selection, mut policy) = match application_inputs::load_selection(
        &request.root,
        request.selection.as_deref(),
        request.host_policy.as_deref(),
    ) {
        Ok(inputs) => inputs,
        Err(message) => {
            writeln!(error, "certification evidence selection failed: {message}")?;
            return Ok(EXIT_USAGE);
        }
    };
    let command_host = match request
        .command_host
        .as_deref()
        .map(|path| go_observation_command::SelectedCommandHost::read(&request.root, path))
        .transpose()
    {
        Ok(host) => host,
        Err(message) => {
            writeln!(error, "command host admission failed: {message}")?;
            return Ok(EXIT_USAGE);
        }
    };
    let mut selected = selection.as_ref().map(|inputs| (inputs, &mut policy));
    let (bundle, go_review) = if let Some(host) = request.go_host.as_ref() {
        match compile_go_certification_request(&request, host, selected, error) {
            Ok(value) => value,
            Err(message) => {
                let scope = if request.with_rust_suite {
                    "Rust and Go"
                } else {
                    "Go"
                };
                writeln!(error, "{scope} certification failed: {message}")?;
                return Ok(EXIT_USAGE);
            }
        }
    } else {
        let preparation = if let Some(command) = &command_host {
            command
                .run(&request.root, |host, launch| {
                    fortress_core::audit::go_commands::prepare_rust_suite(
                        &request.root,
                        host,
                        launch,
                    )
                })
                .map(|(before, tests, bytes)| {
                    (CertificationPreparation::Rust(before, tests), Some(bytes))
                })
        } else {
            prepare_repository_certification(
                &request.root,
                selected
                    .as_mut()
                    .map(|(inputs, policy)| (*inputs, &mut **policy)),
            )
            .map(|outcome| (outcome, None))
            .map_err(|e| e.to_string())
        };
        let (outcome, fixture) = match preparation {
            Ok(value) => value,
            Err(message) => {
                writeln!(error, "certification source preparation failed: {message}")?;
                return Ok(EXIT_USAGE);
            }
        };
        match outcome {
            CertificationPreparation::Content(bundle) => (*bundle, Vec::new()),
            CertificationPreparation::Rust(before, tests) => {
                let execution = match controlled_cargo(
                    &request.root,
                    &before,
                    &tests,
                    None,
                    fixture.as_deref(),
                    error,
                ) {
                    Ok(Some(execution)) => execution,
                    Ok(None) => return Ok(EXIT_USAGE),
                    Err(cause) => {
                        writeln!(error, "Rust certification execution failed: {cause}")?;
                        return Ok(EXIT_USAGE);
                    }
                };
                let after = match prepare_repository_certification_source(&request.root) {
                    Ok(value) => value,
                    Err(source_error) => {
                        writeln!(
                            error,
                            "post-execution certification source preparation failed: {source_error}"
                        )?;
                        return Ok(EXIT_USAGE);
                    }
                };
                if before != after {
                    writeln!(
                        error,
                        "certification source or test inventory changed during local execution"
                    )?;
                    return Ok(EXIT_USAGE);
                }
                let compilation = if let Some(command) = command_host {
                    command.run(&request.root, |host, launch| {
                        fortress_core::audit::go_commands::certify(
                            &request.root,
                            host,
                            launch,
                            execution,
                            selected,
                        )
                    })
                } else {
                    compile_repository_certification_bundle_with_evidence(
                        &request.root,
                        execution,
                        selected,
                    )
                    .map_err(|e| e.to_string())
                };
                match compilation {
                    Ok(value) => (value, Vec::new()),
                    Err(certification_error) => {
                        writeln!(
                            error,
                            "certification compilation failed: {certification_error}"
                        )?;
                        return Ok(EXIT_USAGE);
                    }
                }
            }
        }
    };
    for measurement in bundle.phase_measurements() {
        writeln!(
            error,
            "[fortress-evaluation-phase] {}",
            serde_json::to_string(measurement).map_err(io::Error::other)?
        )?;
    }
    if let Some(directory) = &request.projection_output_dir {
        for (logical_path, document) in bundle.projections() {
            let destination = directory.join(logical_path);
            let parent = destination
                .parent()
                .ok_or_else(|| io::Error::other("projection output path has no parent"))?;
            fs::create_dir_all(parent)?;
            fs::write(destination, document)?;
        }
    }
    if let Some(path) = request.audit_output {
        fs::write(path, bundle.audit_json())?;
    }
    let products = bundle.products();
    let evidence = products
        .evidence_graph
        .to_json_pretty()
        .map_err(io::Error::other)?;
    let certification = products
        .certification
        .to_json_pretty()
        .map_err(io::Error::other)?;
    let verified = products
        .verified_bfg
        .to_json_pretty()
        .map_err(io::Error::other)?;
    if let Some((destination, predicate)) = request.portable
        && let Err(problem) = portable_command::export_certification(
            &request.root,
            &destination,
            &predicate,
            bundle.projections(),
            &evidence,
            &certification,
        )
    {
        writeln!(error, "certification bundle export failed: {problem}")?;
        return Ok(EXIT_USAGE);
    }
    if let Some(path) = request.evidence_output {
        fs::write(path, evidence)?;
    }
    if let Some(path) = request.certification_output {
        fs::write(path, &certification)?;
    }
    if let Some(path) = request.verified_bfg_output {
        fs::write(path, verified)?;
    }
    match request.format {
        CertificationOutputFormat::Json => write!(output, "{certification}")?,
        CertificationOutputFormat::Human => {
            write_certification_summary(
                output,
                &products.certification,
                request.go_host.is_some(),
                request.with_rust_suite,
                &go_review,
            )?;
        }
    }
    Ok(
        if products.certification.status() == CertificationStatus::Pass {
            EXIT_SUCCESS
        } else {
            EXIT_VIOLATION
        },
    )
}

fn certification_status_name(status: CertificationStatus) -> &'static str {
    match status {
        CertificationStatus::Pass => "PASS",
        CertificationStatus::Fail => "FAIL",
        CertificationStatus::Missing => "MISSING",
        CertificationStatus::Invalid => "INVALID",
        CertificationStatus::Stale => "STALE",
    }
}

fn write_certification_summary(
    output: &mut impl Write,
    result: &fortress_core::certification::CertificationResult,
    go_selected: bool,
    combined: bool,
    go_review: &[String],
) -> io::Result<()> {
    let summary = result.summary();
    let suite = if go_selected {
        "Go workspace"
    } else {
        "Rust workspace (Cargo)"
    };
    writeln!(output, "Fortress Snapshot Certification")?;
    writeln!(output, "Profile: CERT-FULL-SNAPSHOT-V1")?;
    writeln!(
        output,
        "Status: {}",
        certification_status_name(result.status())
    )?;
    if combined {
        writeln!(
            output,
            "Executed the Rust and Go workspace suites. Cross-language behavior requires separate evidence."
        )?;
    } else {
        writeln!(
            output,
            "Executed the {suite} suite. Other native suites and cross-language behavior require separate evidence."
        )?;
    }
    for line in go_review {
        writeln!(output, "  {line}")?;
    }
    writeln!(
        output,
        "{} of {} profile obligations passed.",
        summary.pass, summary.obligations
    )?;
    let mut open = result
        .obligations()
        .iter()
        .filter(|item| item.status != CertificationStatus::Pass)
        .collect::<Vec<_>>();
    open.sort_by_key(|item| std::cmp::Reverse(item.status));
    for item in open.iter().take(4) {
        writeln!(
            output,
            "  {} {} — {}",
            certification_status_name(item.status),
            item.subject.escape_debug(),
            item.reason.escape_debug()
        )?;
    }
    if open.len() > 4 {
        writeln!(
            output,
            "Use --format json to inspect all {} outstanding obligations.",
            open.len()
        )?;
    }
    writeln!(output, "Digest: {}", result.certification_digest())
}

fn go_execution_review(
    suite: &fortress_core::certification::GoSuiteExecution,
    unaccounted: Option<&fortress_core::go_suite::GoTestIdentity>,
) -> Vec<String> {
    use fortress_core::go_suite::GoTestOutcome;
    let mut review = Vec::new();
    if let Some(test) = unaccounted {
        review.push(format!("Go subtest {}.{} lacks a distinct native event. Check filters and duplicate labels before relying on the parent result.",test.package().escape_debug(),test.name().escape_debug()));
    } else if !suite.canonical_unfiltered {
        review.push("Go TestMain selection is unverified. Check the hook for test filters or directly dispatch m.Run() with compiler evidence.".into());
    }
    for test in &suite.tests {
        let detail = match test.outcome {
            GoTestOutcome::Pass => continue,
            GoTestOutcome::PassWithSkippedSubtests => {
                "passed with skipped subtests, so verification is incomplete"
            }
            GoTestOutcome::Fail => "failed",
            GoTestOutcome::Skip => "was skipped",
            GoTestOutcome::Missing => "has no terminal result",
        };
        if review.len() == 4 {
            review.push("Use --evidence-output to inspect the remaining Go Test outcomes.".into());
            break;
        }
        review.push(format!(
            "Go Test {} ({}.{}) {detail}.",
            test.id.escape_debug(),
            test.package.escape_debug(),
            test.name.escape_debug()
        ));
    }
    review
}

fn compile_go_certification_request<E: Write>(
    request: &CertificationArguments,
    host: &GoCertificationHost,
    selected: Option<fortress_core::audit::ProviderSelection<'_>>,
    error: &mut E,
) -> Result<
    (
        fortress_core::audit::RepositoryCertificationBundle,
        Vec<String>,
    ),
    String,
> {
    let root = request
        .root
        .canonicalize()
        .map_err(|error| error.to_string())?;
    let started = std::time::Instant::now();
    let go = go_native_suite::GoSuiteHost {
        project_root: &root,
        go_executable: &host.tool,
        go_sha256: &host.tool_sha,
        scratch_parent: &host.scratch,
    };
    let run = go_native_suite::execute_authored_governed_workspace_suite(go, &host.registration)?;
    writeln!(
        error,
        "[fortress-execution-phase] {}",
        serde_json::json!({
            "phase":"canonical_unfiltered_go_suite",
            "wall_time_ns":started.elapsed().as_nanos(),
            "scope":"complete authored workspace package closure, native compilation and fresh governed Test execution"
        })
    )
    .map_err(|error| error.to_string())?;
    let prepared = run.certification_test_preparation()?;
    let go_ccg = prepared.graph();
    let mut review = Vec::new();
    let mut prepare = |inventories: &[fortress_core::go_observation::GoSelectedTestInventory]| {
        let execution = run.execution_for_selection(inventories)?;
        if matches!(request.format, CertificationOutputFormat::Human) {
            let missing = (!execution.canonical_unfiltered)
                .then(|| run.mapped().unaccounted_subtest(inventories))
                .flatten();
            review = go_execution_review(&execution, missing.as_ref());
            if let Some(first) = prepared.outside_workspace.first() {
                let more = prepared.outside_workspace.len() - 1;
                let rest = if more == 0 {
                    String::new()
                } else {
                    format!(" (+{more} more)")
                };
                review.push(format!(
                    "Outside Go workspace test scope — {}{rest}. Verify separately.",
                    first.escape_debug()
                ));
            }
        }
        Ok::<_, String>(execution)
    };
    let cargo = if request.with_rust_suite {
        let (inventory, tests) = go_ccg.rust_test_inventory();
        if tests.is_empty() {
            return Err("No enabled Rust Tests in the selected Snapshot".into());
        }
        Some(
            controlled_cargo(&root, &inventory, &tests, Some(go), None, error)
                .map_err(|e| e.to_string())?
                .ok_or("Rust suite evidence incomplete")?,
        )
    } else {
        None
    };
    let bundle = if let Some(registration) = &host.analysis_registration {
        go_observation_command::collect_test_workspace(
            &root,
            registration,
            host,
            run.certification_test_import_inventories()?,
            |root, observed, workspace, launch, version| {
                let execution = prepare(observed)
                    .map_err(|e| fortress_core::audit::AuditError::InputMismatch(e.into()))?;
                fortress_core::audit::compile_repository_workspace_suites_with_evidence(
                    root,
                    go_ccg,
                    execution,
                    cargo.as_ref(),
                    observed,
                    workspace,
                    launch,
                    version,
                    selected,
                )
            },
        )
    } else {
        let execution = prepare(run.certification_test_import_inventories()?)?;
        compile_repository_go_certification_bundle_with_evidence(&root, go_ccg, execution, selected)
            .map_err(|error| error.to_string())
    }?;
    Ok((bundle, review))
}

fn controlled_cargo(
    root: &PathBuf,
    before: &fortress_core::certification::CertificationSourceIdentity,
    tests: &[fortress_core::rust_test_analyzer::RustTestFact],
    go: Option<go_native_suite::GoSuiteHost<'_>>,
    fixture: Option<&[u8]>,
    error: &mut impl Write,
) -> io::Result<Option<RustSuiteExecution>> {
    let suite_started = std::time::Instant::now();
    let Some(suite_passed) =
        execute_canonical_rust_suite(root, &before.digest, tests, go, fixture, error)?
    else {
        return Ok(None);
    };
    writeln!(
        error,
        "[fortress-execution-phase] {}",
        serde_json::json!({
            "phase":"canonical_unfiltered_rust_suite", "wall_time_ns":suite_started.elapsed().as_nanos(),
            "scope":"registered workspace/all-target/all-feature execution including its compilation and harness overhead"
        })
    )?;
    Ok(Some(RustSuiteExecution {
        executor: fortress_core::certification::CARGO_ARTIFACT_EXECUTOR.into(),
        executor_version: env!("CARGO_PKG_VERSION").into(),
        toolchain: RUST_SUITE_RELEASE.into(),
        certification_source_digest: before.digest.clone(),
        test_inventory_digest: before.test_inventory_digest.clone(),
        canonical_unfiltered: true,
        passed: suite_passed,
        eligible_test_ids: before.eligible_test_ids.clone(),
        ignored_test_ids: before.ignored_test_ids.clone(),
    }))
}

struct SuiteScratch {
    retained: bool,
    path: PathBuf,
    identity: DirectoryIdentity,
}

impl SuiteScratch {
    fn create(parent: &std::path::Path, language: &str) -> Result<Self, String> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|error| error.to_string())?
            .as_nanos();
        let path = parent.join(format!(
            "fortress-{language}-suite-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir(&path).map_err(|error| error.to_string())?;
        let identity = DirectoryIdentity::capture(&path).map_err(|error| error.to_string())?;
        Ok(Self {
            path,
            identity,
            retained: false,
        })
    }

    fn retain(mut self) {
        self.retained = true;
    }
}

impl Drop for SuiteScratch {
    fn drop(&mut self) {
        if !self.retained && self.identity.matches(&self.path).unwrap_or(false) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

const RUST_SUITE_RELEASE: &str = "1.97.1";

fn suite_tool(
    name: &str,
    selected: Option<std::ffi::OsString>,
    root: &std::path::Path,
) -> io::Result<PathBuf> {
    let executable = format!("{name}{}", std::env::consts::EXE_SUFFIX);
    let mut path = selected.map_or_else(
        || {
            std::env::var_os("USERPROFILE")
                .map(PathBuf::from)
                .map(|home| home.join(".cargo/bin").join(&executable))
                .filter(|path| path.is_file())
                .unwrap_or_else(|| executable.into())
        },
        PathBuf::from,
    );
    if path.components().count() == 1 && !path.is_absolute() {
        if cfg!(windows) && path.extension().is_none() {
            path.set_extension("exe");
        }
        path = std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
            .map(|dir| dir.join(&path))
            .find(|candidate| candidate.is_file())
            .ok_or_else(|| io::Error::other(format!("missing Rust suite tool {name}")))?;
    }
    verifier_process::require_external_asset(&path, root).map_err(io::Error::other)?;
    Ok(path)
}

fn suite_release_matches(name: &str, version: &str) -> bool {
    let mut lines = version.lines();
    let mut header = lines.next().unwrap_or_default().split_whitespace();
    let mut releases = lines.filter_map(|line| line.strip_prefix("release: "));
    header.next() == Some(name)
        && header.next() == Some(RUST_SUITE_RELEASE)
        && releases.next() == Some(RUST_SUITE_RELEASE)
        && releases.next().is_none()
}

fn suite_tool_identity(
    path: &std::path::Path,
    name: &str,
    root: &std::path::Path,
) -> io::Result<String> {
    let output = Command::new(path)
        .current_dir(root)
        .env("RUSTUP_TOOLCHAIN", RUST_SUITE_RELEASE)
        .arg("-vV")
        .output()?;
    if !output.status.success()
        || !suite_release_matches(name, &String::from_utf8_lossy(&output.stdout))
    {
        return Err(io::Error::other(format!(
            "canonical Rust suite requires {name} {RUST_SUITE_RELEASE}"
        )));
    }
    let (_, binary) = fortress_core::portable::digest_reader(&mut fs::File::open(path)?)?;
    let mut identity = path.as_os_str().as_encoded_bytes().to_vec();
    identity.push(0);
    identity.extend_from_slice(binary.as_bytes());
    identity.extend_from_slice(&output.stdout);
    Ok(fortress_core::portable::digest(&identity))
}

// Cargo may treat relative rustc inputs from another checkout as fresh.
// Scope reuse to the exact selected source even when timestamps are restored.
fn cargo_suite_target(
    root: &std::path::Path,
    source: &str,
    tools: &[String; 2],
    go: Option<go_native_suite::GoSuiteHost<'_>>,
) -> io::Result<(PathBuf, Option<SuiteScratch>)> {
    let Some(parent) = std::env::var_os("CARGO_TARGET_DIR").map(PathBuf::from) else {
        let temp = std::env::temp_dir().canonicalize()?;
        verifier_process::require_external_asset(&temp, root).map_err(io::Error::other)?;
        if temp == root {
            return Err(io::Error::other(
                "temporary directory is the governed repository",
            ));
        }
        let scratch = SuiteScratch::create(&temp, "rust").map_err(io::Error::other)?;
        verifier_process::require_external_asset(&scratch.path, root).map_err(io::Error::other)?;
        return Ok((scratch.path.clone(), Some(scratch)));
    };
    if !parent.is_absolute()
        || parent.starts_with(root)
        || parent
            .components()
            .any(|part| part == std::path::Component::ParentDir)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "certification Cargo target must be absolute and outside the governed repository",
        ));
    }
    let mut key = root.as_os_str().as_encoded_bytes().to_vec();
    key.push(0);
    key.extend_from_slice(source.as_bytes());
    for identity in tools {
        key.extend_from_slice(identity.as_bytes());
    }
    if let Some(host) = go {
        key.extend_from_slice(host.go_sha256.as_bytes());
    }
    let digest = fortress_core::portable::digest(&key);
    // Keep the linker path short. The prefix locates a candidate only.
    let target = parent.join(format!(
        "fc-{}",
        &digest.trim_start_matches("sha256:")[..32]
    ));
    let ancestor = target
        .ancestors()
        .find(|path| path.symlink_metadata().is_ok())
        .ok_or_else(|| io::Error::other("missing Cargo target ancestor"))?;
    verifier_process::require_external_asset(ancestor, root).map_err(io::Error::other)?;
    if ancestor.canonicalize()? == root {
        return Err(io::Error::other("Cargo target inside governed repository"));
    }
    fs::create_dir_all(&parent)?;
    verifier_process::require_external_asset(&parent, root).map_err(io::Error::other)?;
    let marker = target.join("source.sha256");
    match fs::create_dir(&target) {
        Ok(()) => fs::File::create_new(&marker)?.write_all(digest.as_bytes())?,
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    verifier_process::require_external_asset(&marker, root).map_err(io::Error::other)?;
    let mut input = fortress_core::observation::physical::open_regular(&marker)?;
    let mut identity = vec![0_u8; digest.len()];
    io::Read::read_exact(&mut input, &mut identity)?;
    if identity != digest.as_bytes() || input.metadata()?.len() != identity.len() as u64 {
        return Err(io::Error::other("Cargo target source identity mismatch"));
    }
    Ok((target, None))
}

fn configure_observation_fixture(
    target: &std::path::Path,
    fixture: Option<&[u8]>,
    command: &mut Command,
) -> io::Result<Option<SuiteScratch>> {
    const PATH_KEY: &str = "FORTRESS_TEST_COMMAND_OBSERVATIONS";
    const HASH_KEY: &str = "FORTRESS_TEST_COMMAND_OBSERVATIONS_SHA256";
    command.env_remove(PATH_KEY).env_remove(HASH_KEY);
    let Some(bytes) = fixture else {
        return Ok(None);
    };
    let scratch = SuiteScratch::create(target, "observations").map_err(io::Error::other)?;
    let path = scratch.path.join("observations.json");
    fs::File::create_new(&path)?.write_all(bytes)?;
    command
        .env(PATH_KEY, &path)
        .env(HASH_KEY, fortress_core::portable::digest(bytes));
    Ok(Some(scratch))
}

fn execute_canonical_rust_suite<E: Write>(
    root: &PathBuf,
    source: &str,
    tests: &[fortress_core::rust_test_analyzer::RustTestFact],
    go: Option<go_native_suite::GoSuiteHost<'_>>,
    fixture: Option<&[u8]>,
    error: &mut E,
) -> io::Result<Option<bool>> {
    let canonical_root = fs::canonicalize(root)?;
    let cargo = suite_tool("cargo", std::env::var_os("CARGO"), &canonical_root)?;
    let rustc = suite_tool(
        "rustc",
        std::env::var_os("RUSTC").or_else(|| std::env::var_os("CARGO_BUILD_RUSTC")),
        &canonical_root,
    )?;
    let tools = || -> io::Result<_> {
        Ok([
            suite_tool_identity(&cargo, "cargo", root)?,
            suite_tool_identity(&rustc, "rustc", root)?,
        ])
    };
    let before = tools()?;
    let (suite_target, _scratch) = cargo_suite_target(&canonical_root, source, &before, go)?;
    writeln!(
        error,
        "[fortress-certify] executing canonical local Rust suite with external build target"
    )?;
    let mut command = Command::new(&cargo);
    let _fixture_scratch = configure_observation_fixture(&suite_target, fixture, &mut command)?;
    let _go_scratch = go
        .map(|host| go_native_suite::configure_mixed_cargo(host, &mut command))
        .transpose()
        .map_err(io::Error::other)?;
    let mut child = command
        .current_dir(root)
        .env("RUSTUP_TOOLCHAIN", RUST_SUITE_RELEASE)
        .env("RUSTC", &rustc)
        .env("RUSTC_WRAPPER", "")
        .env("RUSTC_WORKSPACE_WRAPPER", "")
        // The caller may be certifying a different workspace with its own lockfile.
        .env_remove("CARGO_RESOLVER_LOCKFILE_PATH")
        .env("CARGO_TARGET_DIR", &suite_target)
        .env("CARGO_BUILD_BUILD_DIR", &suite_target)
        .arg("--config")
        .arg("_data/cargo_config.toml")
        .arg("test")
        .arg("--manifest-path")
        .arg("_data/Cargo.toml")
        .arg("--workspace")
        .arg("--all-targets")
        .arg("--all-features")
        .arg(fortress_core::certification::CARGO_ARTIFACT_FORMAT)
        .stdout(std::process::Stdio::piped())
        .spawn()?;
    let result =
        reconcile_cargo_execution(&mut child, &suite_target, &canonical_root, tests, error)?;
    if let Some(host) = go {
        go_native_suite::check_mixed_tool(host).map_err(io::Error::other)?;
    }
    if before != tools()? {
        return Err(io::Error::other(
            "Rust suite tools changed during execution",
        ));
    }
    Ok(result)
}

fn reconcile_cargo_execution<E: Write>(
    child: &mut std::process::Child,
    suite_target: &std::path::Path,
    canonical_root: &std::path::Path,
    tests: &[fortress_core::rust_test_analyzer::RustTestFact],
    error: &mut E,
) -> io::Result<Option<bool>> {
    use std::io::BufRead;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("missing Cargo stdout"))?;
    let mut needed = std::collections::BTreeMap::<&str, usize>::new();
    for test in tests {
        *needed
            .entry(test.symbol().trim_start_matches("r#"))
            .or_default() += 1;
    }
    let mut compiled = std::collections::BTreeSet::new();
    let mut built = false;
    let mut failure_summary = false;
    let read = io::BufReader::new(stdout).lines().try_for_each(|line| {
        let line = line?;
        if built {
            failure_summary |= line.starts_with("test result: FAILED. ");
            observe_rust_test_success(&line, &mut needed);
            writeln!(error, "{line}")
        } else {
            let message: serde_json::Value =
                serde_json::from_str(&line).map_err(io::Error::other)?;
            if message["reason"] == "build-finished" {
                built = message["success"] == true;
            } else if message["reason"] == "compiler-artifact" && message["profile"]["test"] == true
            {
                collect_rust_test_sources(&message, suite_target, canonical_root, &mut compiled)?;
            }
            Ok(())
        }
    });
    let status = child.wait()?;
    read?;
    if !built {
        writeln!(
            error,
            "Rust execution evidence incomplete: no successful Cargo build"
        )?;
        return Ok(None);
    }
    if status.success() == failure_summary {
        writeln!(
            error,
            "Rust execution evidence incomplete: process status and harness failure summary disagree"
        )?;
        return Ok(None);
    }
    for test in tests {
        if !compiled.contains(std::path::Path::new(test.path())) {
            writeln!(
                error,
                "Rust execution evidence incomplete: {} ({}) absent from Cargo test artifacts",
                test.id(),
                test.path()
            )?;
            return Ok(None);
        }
    }
    if status.success()
        && let Some((name, count)) = needed.iter().find(|(_, count)| **count != 0)
    {
        writeln!(
            error,
            "Rust execution evidence incomplete: missing {count} successful harness result(s) for {name}"
        )?;
        return Ok(None);
    }
    Ok(Some(status.success()))
}

// Read only artifacts announced by this build, never stale neighboring targets.
// rustc emits a separate empty rule per input in Makefile dep-info, including
// out-of-line modules. Resolve relative inputs against the Cargo workspace.
fn collect_rust_test_sources(
    message: &serde_json::Value,
    target: &std::path::Path,
    root: &std::path::Path,
    compiled: &mut std::collections::BTreeSet<PathBuf>,
) -> io::Result<()> {
    let Some(executable) = message["executable"].as_str() else {
        return Ok(());
    };
    let binary = fs::canonicalize(executable)?;
    let info = fs::canonicalize(binary.with_extension("d"))?;
    let target = fs::canonicalize(target)?;
    if !binary.starts_with(&target) || !info.starts_with(&target) {
        return Err(io::Error::other(
            "Cargo test artifact outside external target",
        ));
    }
    let source = message["target"]["src_path"]
        .as_str()
        .ok_or_else(|| io::Error::other("missing Cargo target source"))?;
    let source = fs::canonicalize(source)?;
    let mut inputs = std::collections::BTreeSet::new();
    for line in fs::read_to_string(info)?.lines() {
        if let Some(path) = line.strip_suffix(".rs:") {
            let input = root.join("_data").join(format!("{path}.rs"));
            if let Ok(path) = fs::canonicalize(input) {
                inputs.insert(path);
            }
        }
    }
    if !inputs.contains(&source) {
        return Err(io::Error::other(
            "rustc dependency record differs from Cargo test target",
        ));
    }
    let relative = |path: &std::path::Path| {
        path.strip_prefix(root)
            .ok()?
            .to_str()
            .map(|p| p.replace('\\', "/"))
    };
    let Some(entry) = relative(&source) else {
        return Ok(());
    };
    // A .rs file can be a data dependency. Only count sources reachable
    // through module declarations in this exact compiler artifact.
    let mut sources = std::collections::BTreeMap::new();
    for path in inputs {
        if let Some(name) = relative(&path) {
            let bytes = provider_command::read_bounded(
                &path,
                fortress_core::observation::MAX_SOURCE_UNIT_BYTES,
            )
            .map_err(io::Error::other)?;
            sources.insert(name, bytes);
        }
    }
    let files = sources
        .iter()
        .map(|(name, bytes)| (name.clone(), bytes.as_slice()))
        .collect();
    let modules =
        fortress_core::implementation_observation::compiled_rust_module_sources(&entry, &files)
            .map_err(io::Error::other)?;
    compiled.extend(modules.into_iter().map(PathBuf::from));
    Ok(())
}

fn observe_rust_test_success(line: &str, needed: &mut std::collections::BTreeMap<&str, usize>) {
    let Some(path) = line
        .strip_prefix("test ")
        .and_then(|v| v.strip_suffix(" ... ok"))
    else {
        return;
    };
    let path = path.strip_suffix(" - should panic").unwrap_or(path);
    if let Some(name) = path.rsplit("::").next()
        && let Some(count) = needed.get_mut(name.trim_start_matches("r#"))
    {
        *count = count.saturating_sub(1);
    }
}

/// `T-RUST-HARNESS-TOOLS-001`
/// Fortress classification: infrastructure
#[test]
fn rust_harness_requires_exact_tool_releases() {
    let version = "rustc 1.97.1 (commit date)\r\nhost: target\r\nrelease: 1.97.1\r\n";
    assert!(suite_release_matches("rustc", version));
    assert!(!suite_release_matches("cargo", version));
    assert!(!suite_release_matches(
        "rustc",
        &version.replace("release: 1.97.1", "release: 1.97.10")
    ));
    assert!(!suite_release_matches(
        "rustc",
        &version.replacen("1.97.1", "1.98.1", 1)
    ));
    assert!(!suite_release_matches(
        "rustc",
        &format!("{version}release: 1.98.1")
    ));
}

/// `T-RUST-HARNESS-COVERAGE-001`
/// Fortress classification: infrastructure
#[test]
fn rust_harness_success_requires_individual_completed_tests() {
    let mut needed = std::collections::BTreeMap::from([("receive", 2), ("reject", 1)]);
    for line in [
        "test receive ... ignored",
        "test receive ... FAILED",
        "test unrelated ... ok",
        "test result: ok. 0 passed; 0 failed",
        "test wire::receive ... ok",
        "test wire::reject - should panic ... ok",
    ] {
        observe_rust_test_success(line, &mut needed);
    }
    assert_eq!(needed["receive"], 1);
    assert_eq!(needed["reject"], 0);
}

fn certification_host(
    go_registration: Option<PathBuf>,
    go_analysis_registration: Option<PathBuf>,
    go_tool: Option<PathBuf>,
    go_tool_sha: Option<String>,
    go_scratch: Option<PathBuf>,
) -> Result<Option<GoCertificationHost>, ()> {
    Ok(match (go_registration, go_tool, go_tool_sha, go_scratch) {
        (None, None, None, None) if go_analysis_registration.is_none() => None,
        (Some(registration), Some(tool), Some(tool_sha), Some(scratch)) => {
            Some(GoCertificationHost {
                registration,
                analysis_registration: go_analysis_registration,
                tool,
                tool_sha,
                scratch,
            })
        }
        _ => return Err(()),
    })
}
impl CertificationOutputFormat {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "human" => Some(Self::Human),
            "json" => Some(Self::Json),
            _ => None,
        }
    }
}
const OUTPUT_FLAGS: &[&str] = &[
    "--evidence-output",
    "--certification-output",
    "--verified-bfg-output",
    "--projection-output-dir",
    "--audit-output",
    "--bundle-output",
];
const HOST_FLAGS: &[&str] = &[
    "--go-host",
    "--go-tool",
    "--go-tool-sha",
    "--go-scratch",
    "--go-analysis-host",
    "--go-command-host",
];

fn parse_certification_arguments(
    arguments: &[String],
) -> Result<CertificationArguments, &'static str> {
    const USAGE: &str = command::CERTIFICATION_USAGE;
    let mut root = None;
    let (mut destination, mut predicate) = (None, None);
    let mut with_rust_suite = false;
    let (mut selection, mut host_policy) = (None, None);
    let mut format = CertificationOutputFormat::Human;
    let (mut evidence_output, mut certification_output) = (None, None);
    let (mut verified_bfg_output, mut projection_output_dir, mut audit_output) = (None, None, None);
    let mut hosts = std::collections::BTreeMap::new();
    let mut args = arguments.iter();
    while let Some(argument) = args.next() {
        if argument == "--predicate-type" && predicate.is_none() {
            let value = args.next().ok_or(USAGE)?;
            fortress_core::bundle::validate_predicate(value).map_err(|_| USAGE)?;
            predicate = Some(value.clone());
        } else if matches!(argument.as_str(), "--evidence-inputs" | "--provider-policy") {
            let slot = if argument == "--evidence-inputs" {
                &mut selection
            } else {
                &mut host_policy
            };
            let path = args
                .next()
                .filter(|v| !v.is_empty() && !v.starts_with('-'))
                .ok_or(USAGE)?;
            if slot.replace(PathBuf::from(path)).is_some() {
                return Err(USAGE);
            }
        } else if argument == "--with-rust-suite" && !with_rust_suite {
            with_rust_suite = true;
        } else if argument == "--format" || argument.starts_with("--format=") {
            let value = if let Some(value) = argument.strip_prefix("--format=") {
                value
            } else {
                args.next().ok_or(USAGE)?.as_str()
            };
            format = CertificationOutputFormat::parse(value).ok_or(USAGE)?;
        } else if OUTPUT_FLAGS.contains(&argument.as_str()) {
            let path = PathBuf::from(args.next().ok_or(USAGE)?);
            let slot = match argument.as_str() {
                "--evidence-output" => &mut evidence_output,
                "--certification-output" => &mut certification_output,
                "--verified-bfg-output" => &mut verified_bfg_output,
                "--projection-output-dir" => &mut projection_output_dir,
                "--bundle-output" => &mut destination,
                _ => &mut audit_output,
            };
            if slot.replace(path).is_some() {
                return Err(USAGE);
            }
        } else if HOST_FLAGS.contains(&argument.as_str()) {
            let value = args
                .next()
                .filter(|v| !v.is_empty() && !v.starts_with('-'))
                .ok_or(USAGE)?;
            if hosts.insert(argument.as_str(), value.as_str()).is_some() {
                return Err(USAGE);
            }
        } else if argument.starts_with('-') || root.is_some() {
            return Err(USAGE);
        } else {
            root = Some(PathBuf::from(argument));
        }
    }
    if destination.is_some() != predicate.is_some()
        || (host_policy.is_some() && selection.is_none())
        || (with_rust_suite && !hosts.contains_key("--go-analysis-host"))
    {
        return Err(USAGE);
    }
    let path = |key: &str| hosts.get(key).map(PathBuf::from);
    let go_host = certification_host(
        path("--go-host"),
        path("--go-analysis-host"),
        path("--go-tool"),
        hosts.get("--go-tool-sha").map(|value| (*value).to_owned()),
        path("--go-scratch"),
    )
    .map_err(|()| USAGE)?;
    let command_host = path("--go-command-host");
    if command_host.is_some() && go_host.is_some() {
        return Err(USAGE);
    }
    Ok(CertificationArguments {
        command_host,
        selection,
        host_policy,
        portable: destination.zip(predicate),
        with_rust_suite,
        root: root.unwrap_or_else(|| PathBuf::from(".")),
        format,
        evidence_output,
        certification_output,
        verified_bfg_output,
        projection_output_dir,
        audit_output,
        go_host,
    })
}

fn run_realized_bfg<O: Write, E: Write>(
    arguments: &[String],
    output: &mut O,
    error: &mut E,
) -> io::Result<u8> {
    if let Some((flag, remaining)) = arguments.split_first()
        && let Some(mode) = native_program_command::Mode::event_from_flag(flag)
    {
        return native_program_command::run(mode, remaining, output, error);
    }
    let (root, destination) = match parse_derived_json_arguments(
        arguments,
        "usage: fortress realized-bfg [path] [--format json] [--output path]",
        "Realized BFG format must be json",
    ) {
        Ok(parsed) => parsed,
        Err(message) => {
            writeln!(error, "{message}")?;
            return Ok(EXIT_USAGE);
        }
    };
    let graph = match compile_repository_realized_bfg(&root) {
        Ok(graph) => graph,
        Err(graph_error) => {
            writeln!(error, "Realized BFG compilation failed: {graph_error}")?;
            return Ok(EXIT_USAGE);
        }
    };
    let document = graph.to_canonical_json().map_err(io::Error::other)?;
    if let Some(destination) = destination {
        fs::write(destination, document)?;
    } else {
        write!(output, "{document}")?;
    }
    Ok(
        if graph.summary().realization_violations() == 0 && graph.summary().proven_bypasses() == 0 {
            EXIT_SUCCESS
        } else {
            EXIT_VIOLATION
        },
    )
}

fn parse_derived_json_arguments(
    arguments: &[String],
    usage: &'static str,
    format_error: &'static str,
) -> Result<(PathBuf, Option<PathBuf>), &'static str> {
    let mut root = None;
    let mut destination = None;
    let mut index = 0;
    while index < arguments.len() {
        let argument = &arguments[index];
        if argument == "--format" {
            index += 1;
            if arguments.get(index).map(String::as_str) != Some("json") {
                return Err(usage);
            }
        } else if let Some(value) = argument.strip_prefix("--format=") {
            if value != "json" {
                return Err(format_error);
            }
        } else if argument == "--output" {
            index += 1;
            let Some(value) = arguments.get(index) else {
                return Err(usage);
            };
            if destination.replace(PathBuf::from(value)).is_some() {
                return Err(usage);
            }
        } else if argument.starts_with('-') || root.is_some() {
            return Err(usage);
        } else {
            root = Some(PathBuf::from(argument));
        }
        index += 1;
    }
    Ok((root.unwrap_or_else(|| PathBuf::from(".")), destination))
}

fn run_environmental<O: Write, E: Write>(
    arguments: &[String],
    output: &mut O,
    error: &mut E,
) -> io::Result<u8> {
    let AnalysisArguments {
        root,
        destination,
        go_host,
        ..
    } = match parse_projection_arguments(
        arguments,
        "usage: fortress environmental [path] [--go-host registration] [--format json] [--output path]",
        false,
    ) {
        Ok(parsed) => parsed,
        Err(message) => {
            writeln!(error, "{message}")?;
            return Ok(EXIT_USAGE);
        }
    };
    let analysis = if let Some(host) = go_host {
        go_observation_command::collect_workspace_projection(
            &root,
            &host,
            fortress_core::audit::compile_repository_environmental_with_go_workspace_version,
        )
    } else {
        compile_repository_environmental_analysis(&root).map_err(|error| error.to_string())
    };
    let evaluation = match analysis {
        Ok(evaluation) => evaluation,
        Err(analysis_error) => {
            writeln!(error, "environmental analysis failed: {analysis_error}")?;
            return Ok(EXIT_USAGE);
        }
    };
    let document = evaluation
        .model()
        .to_canonical_json()
        .map_err(io::Error::other)?;
    if let Some(destination) = destination {
        fs::write(destination, document)?;
    } else {
        write!(output, "{document}")?;
    }
    Ok(
        if evaluation.environment_findings().is_empty()
            && evaluation.retry_findings().is_empty()
            && evaluation.recovery_findings().is_empty()
        {
            EXIT_SUCCESS
        } else {
            EXIT_VIOLATION
        },
    )
}

fn run_information_flow<O: Write, E: Write>(
    arguments: &[String],
    output: &mut O,
    error: &mut E,
) -> io::Result<u8> {
    if let Some((flag, remaining)) = arguments.split_first()
        && let Some(mode) = native_program_command::Mode::flow_from_flag(flag)
    {
        return native_program_command::run(mode, remaining, output, error);
    }
    let AnalysisArguments {
        root,
        destination,
        human,
        go_host,
    } = match parse_projection_arguments(
        arguments,
        "usage: fortress information-flow [path] [--go-host registration] [--format human|json] [--output path]",
        true,
    ) {
        Ok(parsed) => parsed,
        Err(message) => {
            writeln!(error, "{message}")?;
            return Ok(EXIT_USAGE);
        }
    };
    let analysis = if let Some(host) = go_host {
        go_observation_command::collect_workspace_projection(
            &root,
            &host,
            fortress_core::audit::compile_repository_information_flow_with_go_workspace_version,
        )
    } else {
        compile_repository_information_flow_analysis(&root).map_err(|error| error.to_string())
    };
    let evaluation = match analysis {
        Ok(evaluation) => evaluation,
        Err(analysis_error) => {
            writeln!(error, "information-flow analysis failed: {analysis_error}")?;
            return Ok(EXIT_USAGE);
        }
    };
    let mut document = evaluation
        .model()
        .to_canonical_json()
        .map_err(io::Error::other)?;
    if human {
        document = fortress_core::query::render_inspection_value(
            &serde_json::from_str::<serde_json::Value>(&document).map_err(io::Error::other)?,
        );
    }
    if let Some(destination) = destination {
        fs::write(destination, document)?;
    } else {
        write!(output, "{document}")?;
    }
    Ok(if evaluation.findings().is_empty() {
        EXIT_SUCCESS
    } else {
        EXIT_VIOLATION
    })
}

struct AnalysisArguments {
    root: PathBuf,
    destination: Option<PathBuf>,
    go_host: Option<PathBuf>,
    human: bool,
}

fn run_state_effect<O: Write, E: Write>(
    arguments: &[String],
    output: &mut O,
    error: &mut E,
) -> io::Result<u8> {
    if let Some((first, rest)) = arguments.split_first()
        && first == "--compose-environment-effects"
    {
        return native_environment_command::run(rest, output, error);
    }
    let (root, destination, go_host) = match parse_analysis_arguments(
        arguments,
        "usage: fortress state-effect [path] [--go-host registration] [--format json] [--output path]",
    ) {
        Ok(parsed) => parsed,
        Err(message) => {
            writeln!(error, "{message}")?;
            return Ok(EXIT_USAGE);
        }
    };
    // Registrations select external compiler evidence outside the Rust cache key.
    let cache = if go_host.is_none() {
        projection_cache(&root, ProjectionKind::StateEffect)
    } else {
        None
    };
    if let Some((bytes, exit_code)) = cached_projection(cache.as_ref()) {
        write_projection(destination, output, &bytes)?;
        return Ok(exit_code);
    }
    let analysis = if let Some(host) = go_host {
        go_observation_command::collect_workspace_projection(
            &root,
            &host,
            fortress_core::audit::compile_repository_state_effect_with_go_workspace_version,
        )
    } else {
        cache
            .as_ref()
            .map_or_else(
                || compile_repository_state_effect_analysis(&root),
                RepositoryProjectionCache::compile_state_effect,
            )
            .map_err(|error| error.to_string())
    };
    let evaluation = match analysis {
        Ok(evaluation) => evaluation,
        Err(analysis_error) => {
            writeln!(error, "state and effect analysis failed: {analysis_error}")?;
            return Ok(EXIT_USAGE);
        }
    };
    let document = evaluation
        .model()
        .to_canonical_json()
        .map_err(io::Error::other)?;
    let exit_code =
        if evaluation.state_findings().is_empty() && evaluation.effect_findings().is_empty() {
            EXIT_SUCCESS
        } else {
            EXIT_VIOLATION
        };
    store_projection(cache.as_ref(), document.as_bytes(), exit_code);
    write_projection(destination, output, document.as_bytes())?;
    Ok(exit_code)
}

fn parse_analysis_arguments(
    arguments: &[String],
    usage: &'static str,
) -> Result<(PathBuf, Option<PathBuf>, Option<PathBuf>), &'static str> {
    let AnalysisArguments {
        root,
        destination,
        go_host,
        ..
    } = parse_projection_arguments(arguments, usage, false)?;
    Ok((root, destination, go_host))
}

fn parse_projection_arguments(
    arguments: &[String],
    usage: &'static str,
    allow_human: bool,
) -> Result<AnalysisArguments, &'static str> {
    let mut human = false;
    let mut go_host = None;
    let mut root = None;
    let mut destination = None;
    let mut index = 0;
    while index < arguments.len() {
        let argument = &arguments[index];

        if argument == "--format" || argument.starts_with("--format=") {
            let value = if let Some(format) = argument.strip_prefix("--format=") {
                format
            } else {
                index += 1;
                arguments.get(index).ok_or(usage)?.as_str()
            };
            human = match value {
                "json" => false,
                "human" if allow_human => true,
                _ => return Err(usage),
            };
        } else if argument == "--go-host" {
            index += 1;
            let value = arguments
                .get(index)
                .filter(|value| !value.is_empty() && !value.starts_with('-'))
                .ok_or(usage)?;
            if go_host.replace(PathBuf::from(value)).is_some() {
                return Err(usage);
            }
        } else if argument == "--output" {
            index += 1;
            let Some(value) = arguments.get(index) else {
                return Err(usage);
            };
            if destination.replace(PathBuf::from(value)).is_some() {
                return Err(usage);
            }
        } else if argument.starts_with('-') || root.is_some() {
            return Err(usage);
        } else {
            root = Some(PathBuf::from(argument));
        }
        index += 1;
    }

    Ok(AnalysisArguments {
        root: root.unwrap_or_else(|| PathBuf::from(".")),
        destination,
        go_host,
        human,
    })
}

#[allow(clippy::too_many_lines)]
fn run_semantic_conformance<O: Write, E: Write>(
    arguments: &[String],
    output: &mut O,
    error: &mut E,
) -> io::Result<u8> {
    const USAGE: &str = "usage: fortress semantic-conformance [path] [--go-host registration] [--module ID] [--format human|json] [--output path]";
    let mut go_host = None;
    let mut root = None;
    let mut module_id = None;
    let mut destination = None;
    let mut json = false;
    let mut index = 0;
    while index < arguments.len() {
        match arguments[index].as_str() {
            "--go-host" => {
                index += 1;
                let Some(value) = arguments.get(index).filter(|value| {
                    !value.starts_with('-') && !value.is_empty() && go_host.is_none()
                }) else {
                    writeln!(error, "{USAGE}")?;
                    return Ok(EXIT_USAGE);
                };
                go_host = Some(PathBuf::from(value));
            }
            "--module" => {
                index += 1;
                let Some(value) = arguments.get(index) else {
                    writeln!(error, "{USAGE}")?;
                    return Ok(EXIT_USAGE);
                };
                module_id = Some(value.clone());
            }
            "--format" => {
                index += 1;
                match arguments.get(index).map(String::as_str) {
                    Some("json") => json = true,
                    Some("human") => json = false,
                    _ => {
                        writeln!(error, "{USAGE}")?;
                        return Ok(EXIT_USAGE);
                    }
                }
            }
            value if value.starts_with("--format=") => match value.strip_prefix("--format=") {
                Some("json") => json = true,
                Some("human") => json = false,
                _ => {
                    writeln!(error, "{USAGE}")?;
                    return Ok(EXIT_USAGE);
                }
            },
            "--output" => {
                index += 1;
                let Some(value) = arguments.get(index) else {
                    writeln!(error, "{USAGE}")?;
                    return Ok(EXIT_USAGE);
                };
                if destination.replace(PathBuf::from(value)).is_some() {
                    writeln!(error, "{USAGE}")?;
                    return Ok(EXIT_USAGE);
                }
            }
            value if !value.starts_with('-') && root.is_none() => {
                root = Some(PathBuf::from(value));
            }
            _ => {
                writeln!(error, "{USAGE}")?;
                return Ok(EXIT_USAGE);
            }
        }
        index += 1;
    }
    let root = root.unwrap_or_else(|| PathBuf::from("."));
    let cache = (json && module_id.is_none() && go_host.is_none())
        .then(|| projection_cache(&root, ProjectionKind::SemanticConformance))
        .flatten();
    if let Some((bytes, exit_code)) = cached_projection(cache.as_ref()) {
        write_projection(destination, output, &bytes)?;
        return Ok(exit_code);
    }
    let analysis = if let Some(host) = go_host.as_deref() {
        go_observation_command::collect_workspace_projection(
            &root,
            host,
            fortress_core::audit::compile_repository_conformance_with_go_workspace_version,
        )
    } else {
        cache
            .as_ref()
            .map_or_else(
                || compile_repository_semantic_conformance(&root),
                RepositoryProjectionCache::compile_semantic_conformance,
            )
            .map_err(|error| error.to_string())
    };
    let evaluation = match analysis {
        Ok(value) => value,
        Err(analysis_error) => {
            writeln!(error, "semantic conformance failed: {analysis_error}")?;
            return Ok(if go_host.is_some() {
                EXIT_USAGE
            } else {
                EXIT_VIOLATION
            });
        }
    };
    let modules = if let Some(id) = module_id.as_deref() {
        let Some(module) = evaluation.model().module(id) else {
            writeln!(error, "unknown declared Module `{id}`")?;
            return Ok(EXIT_USAGE);
        };
        vec![module]
    } else {
        evaluation.model().modules().iter().collect::<Vec<_>>()
    };
    if destination.is_some() && !json {
        writeln!(
            error,
            "semantic-conformance output files require `--format json`"
        )?;
        return Ok(EXIT_USAGE);
    }
    if json {
        let document = if module_id.is_some() {
            modules[0].to_canonical_json().map_err(io::Error::other)?
        } else {
            evaluation
                .model()
                .to_canonical_json()
                .map_err(io::Error::other)?
        };
        let exit_code = if evaluation.is_success() {
            EXIT_SUCCESS
        } else {
            EXIT_VIOLATION
        };
        store_projection(cache.as_ref(), document.as_bytes(), exit_code);
        write_projection(destination, output, document.as_bytes())?;
        return Ok(exit_code);
    }
    write!(
        output,
        "{}",
        presentation::render_semantic_conformance(&evaluation, &modules)
    )?;
    Ok(if evaluation.is_success() {
        EXIT_SUCCESS
    } else {
        EXIT_VIOLATION
    })
}

fn run_semantic<O: Write, E: Write>(
    arguments: &[String],
    output: &mut O,
    error: &mut E,
) -> io::Result<u8> {
    if let Some((first, remaining)) = arguments.split_first()
        && let Some(mode) = native_program_command::Mode::semantic_from_flag(first)
    {
        return native_program_command::run(mode, remaining, output, error);
    }
    let (root, destination, go_host) = match parse_analysis_arguments(
        arguments,
        "usage: fortress semantic [path] [--go-host registration] [--format json] [--output path]",
    ) {
        Ok(parsed) => parsed,
        Err(message) => {
            writeln!(error, "{message}")?;
            return Ok(EXIT_USAGE);
        }
    };
    let analysis = if let Some(host) = go_host {
        go_observation_command::collect_workspace_projection(
            &root,
            &host,
            fortress_core::audit::compile_repository_semantic_with_go_workspace_version,
        )
    } else {
        compile_repository_semantic_analysis(&root).map_err(|error| error.to_string())
    };
    let evaluation = match analysis {
        Ok(evaluation) => evaluation,
        Err(analysis_error) => {
            writeln!(error, "semantic analysis failed: {analysis_error}")?;
            return Ok(EXIT_USAGE);
        }
    };
    let document = evaluation
        .model()
        .to_canonical_json()
        .map_err(io::Error::other)?;
    if let Some(destination) = destination {
        fs::write(destination, document)?;
    } else {
        write!(output, "{document}")?;
    }
    Ok(if evaluation.findings().is_empty() {
        EXIT_SUCCESS
    } else {
        EXIT_VIOLATION
    })
}

fn run_psm<O: Write, E: Write>(
    arguments: &[String],
    output: &mut O,
    error: &mut E,
) -> io::Result<u8> {
    if let Some((first, rest)) = arguments.split_first()
        && let Some(mode) = native_program_command::Mode::from_flag(first)
    {
        return native_program_command::run(mode, rest, output, error);
    }
    if let Some((first, rest)) = arguments.split_first()
        && first == "--observe-go-body"
    {
        return go_body_command::run(rest, output, error);
    }
    if let Some((first, rest)) = arguments.split_first()
        && let Some(effect_mode) = go_fs_command::Mode::from_flag(first)
    {
        return go_fs_command::run(effect_mode, rest, output, error);
    }
    if let Some((first, rest)) = arguments.split_first() {
        match first.as_str() {
            "--observe-go-tests" => return go_observation_command::run_tests(rest, output, error),
            "--observe-go" => return go_observation_command::run(rest, output, error),
            "--observe-go-module" => {
                return go_observation_command::run_module(rest, output, error);
            }
            "--compile-go-workspace-v5" => {
                return go_observation_command::run_workspace_model_v5(rest, output, error);
            }
            "--compile-go-workspace-v6" => {
                return go_observation_command::run_workspace_model_v6(rest, output, error);
            }
            "--compile-go-workspace-v7" => {
                return go_observation_command::run_workspace_model_v7(rest, output, error);
            }
            "--compile-go-workspace-v8" => {
                return go_observation_command::run_workspace_model_v8(rest, output, error);
            }
            "--compile-go-workspace-v9" => {
                return go_observation_command::run_workspace_model_v9(rest, output, error);
            }
            "--observe-go-workspace-v5" => {
                return go_observation_command::run_workspace_v5(rest, output, error);
            }
            "--observe-go-workspace-v6" => {
                return go_observation_command::run_workspace_v6(rest, output, error);
            }
            "--observe-go-workspace-v8" => {
                return go_observation_command::run_workspace_v8(rest, output, error);
            }
            "--observe-go-workspace-v7" => {
                return go_observation_command::run_workspace_v7(rest, output, error);
            }
            "--observe-go-workspace" => {
                return go_observation_command::run_workspace(rest, output, error);
            }
            "--observe-go-build" => return go_observation_command::run_build(rest, output, error),
            _ => {}
        }
    }
    let (root, destination) = match parse_psm_arguments(arguments) {
        Ok(parsed) => parsed,
        Err(message) => {
            writeln!(error, "{message}")?;
            return Ok(EXIT_USAGE);
        }
    };
    let cache = projection_cache(&root, ProjectionKind::Psm);
    if let Some((bytes, exit_code)) = cached_projection(cache.as_ref()) {
        write_projection(destination, output, &bytes)?;
        return Ok(exit_code);
    }
    let model = match cache.as_ref().map_or_else(
        || compile_repository_psm(&root),
        RepositoryProjectionCache::compile_psm,
    ) {
        Ok(model) => model,
        Err(model_error) => {
            writeln!(error, "PSM compilation failed: {model_error}")?;
            return Ok(EXIT_USAGE);
        }
    };
    let document = model.to_canonical_json().map_err(io::Error::other)?;
    let exit_code =
        if model.analyzer_coherency().is_coherent() && model.coverage().invalid_calls() == 0 {
            EXIT_SUCCESS
        } else {
            EXIT_VIOLATION
        };
    store_projection(cache.as_ref(), document.as_bytes(), exit_code);
    write_projection(destination, output, document.as_bytes())?;
    Ok(exit_code)
}

fn parse_psm_arguments(arguments: &[String]) -> Result<(PathBuf, Option<PathBuf>), &'static str> {
    let mut root = None;
    let mut destination = None;
    let mut index = 0;
    while index < arguments.len() {
        let argument = &arguments[index];
        if argument == "--format" {
            index += 1;
            if arguments.get(index).map(String::as_str) != Some("json") {
                return Err("usage: fortress psm [path] [--format json] [--output path]");
            }
        } else if let Some(value) = argument.strip_prefix("--format=") {
            if value != "json" {
                return Err("PSM format must be `json`");
            }
        } else if argument == "--output" {
            index += 1;
            let Some(value) = arguments.get(index) else {
                return Err("usage: fortress psm [path] [--format json] [--output path]");
            };
            if destination.replace(PathBuf::from(value)).is_some() {
                return Err("usage: fortress psm [path] [--format json] [--output path]");
            }
        } else if argument.starts_with('-') || root.is_some() {
            return Err("usage: fortress psm [path] [--format json] [--output path]");
        } else {
            root = Some(PathBuf::from(argument));
        }
        index += 1;
    }
    Ok((root.unwrap_or_else(|| PathBuf::from(".")), destination))
}

fn run_bfg<O: Write, E: Write>(
    arguments: &[String],
    output: &mut O,
    error: &mut E,
) -> io::Result<u8> {
    let (root, destination) = match parse_bfg_arguments(arguments) {
        Ok(parsed) => parsed,
        Err(message) => {
            writeln!(error, "{message}")?;
            return Ok(EXIT_USAGE);
        }
    };
    let graph = match compile_repository_bfg(&root) {
        Ok(graph) => graph,
        Err(graph_error) => {
            writeln!(error, "BFG compilation failed: {graph_error}")?;
            return Ok(EXIT_USAGE);
        }
    };
    let document = graph.to_canonical_json().map_err(io::Error::other)?;
    if let Some(destination) = destination {
        fs::write(destination, document)?;
    } else {
        write!(output, "{document}")?;
    }
    Ok(if graph.violations().is_empty() {
        EXIT_SUCCESS
    } else {
        EXIT_VIOLATION
    })
}

fn parse_bfg_arguments(arguments: &[String]) -> Result<(PathBuf, Option<PathBuf>), &'static str> {
    let mut root = None;
    let mut destination = None;
    let mut index = 0;
    while index < arguments.len() {
        let argument = &arguments[index];
        if argument == "--format" {
            index += 1;
            if arguments.get(index).map(String::as_str) != Some("json") {
                return Err("usage: fortress bfg [path] [--format json] [--output path]");
            }
        } else if let Some(value) = argument.strip_prefix("--format=") {
            if value != "json" {
                return Err("BFG format must be `json`");
            }
        } else if argument == "--output" {
            index += 1;
            let Some(value) = arguments.get(index) else {
                return Err("usage: fortress bfg [path] [--format json] [--output path]");
            };
            if destination.replace(PathBuf::from(value)).is_some() {
                return Err("usage: fortress bfg [path] [--format json] [--output path]");
            }
        } else if argument.starts_with('-') || root.is_some() {
            return Err("usage: fortress bfg [path] [--format json] [--output path]");
        } else {
            root = Some(PathBuf::from(argument));
        }
        index += 1;
    }
    Ok((root.unwrap_or_else(|| PathBuf::from(".")), destination))
}

fn run_ccg<O: Write, E: Write>(
    arguments: &[String],
    output: &mut O,
    error: &mut E,
) -> io::Result<u8> {
    let (root, destination) = match parse_ccg_arguments(arguments) {
        Ok(parsed) => parsed,
        Err(message) => {
            writeln!(error, "{message}")?;
            return Ok(EXIT_USAGE);
        }
    };
    let graph = match compile_repository_ccg(&root) {
        Ok(graph) => graph,
        Err(graph_error) => {
            writeln!(error, "CCG compilation failed: {graph_error}")?;
            return Ok(EXIT_USAGE);
        }
    };
    let document = graph.to_canonical_json().map_err(io::Error::other)?;
    if let Some(destination) = destination {
        fs::write(destination, document)?;
    } else {
        write!(output, "{document}")?;
    }
    Ok(
        if graph.coherency_status() == CcgCoherencyStatus::Coherent {
            EXIT_SUCCESS
        } else {
            EXIT_VIOLATION
        },
    )
}

fn parse_ccg_arguments(arguments: &[String]) -> Result<(PathBuf, Option<PathBuf>), &'static str> {
    let mut root = None;
    let mut destination = None;
    let mut index = 0;
    while index < arguments.len() {
        let argument = &arguments[index];
        if argument == "--format" {
            index += 1;
            if arguments.get(index).map(String::as_str) != Some("json") {
                return Err("usage: fortress ccg [path] [--format json] [--output path]");
            }
        } else if let Some(value) = argument.strip_prefix("--format=") {
            if value != "json" {
                return Err("CCG format must be `json`");
            }
        } else if argument == "--output" {
            index += 1;
            let Some(value) = arguments.get(index) else {
                return Err("usage: fortress ccg [path] [--format json] [--output path]");
            };
            if destination.replace(PathBuf::from(value)).is_some() {
                return Err("usage: fortress ccg [path] [--format json] [--output path]");
            }
        } else if argument.starts_with('-') || root.is_some() {
            return Err("usage: fortress ccg [path] [--format json] [--output path]");
        } else {
            root = Some(PathBuf::from(argument));
        }
        index += 1;
    }
    Ok((root.unwrap_or_else(|| PathBuf::from(".")), destination))
}

#[derive(Clone, Copy)]
enum AuditFormat {
    Human,
    Json,
}

#[derive(Clone, Copy)]
enum FindingView {
    Check,
    Inventory,
}

fn run_finding_view<O: Write, E: Write>(
    view: FindingView,
    arguments: &[String],
    output: &mut O,
    error: &mut E,
) -> io::Result<u8> {
    let (root, format, host) = match parse_finding_arguments(arguments) {
        Ok(value) => value,
        Err(message) => {
            writeln!(error, "{message}")?;
            return Ok(EXIT_USAGE);
        }
    };
    let analysis = if let Some(registration) = host.as_deref() {
        go_observation_command::collect_workspace_projection(
            &root,
            registration,
            fortress_core::audit::audit_repository_with_go_workspace_version,
        )
    } else {
        audit_repository(&root).map_err(|e| e.to_string())
    };
    let result = match analysis {
        Ok(result) => result,
        Err(failure) => {
            let name = match view {
                FindingView::Check => "check",
                FindingView::Inventory => "finding inventory",
            };
            writeln!(error, "{name} failed: {failure}")?;
            return Ok(if host.is_some() {
                EXIT_USAGE
            } else {
                EXIT_VIOLATION
            });
        }
    };
    match format {
        AuditFormat::Human => write!(
            output,
            "{}",
            match view {
                FindingView::Check => result.to_check_human(),
                FindingView::Inventory => result.to_findings_human(),
            }
        )?,
        AuditFormat::Json => writeln!(
            output,
            "{}",
            result.to_json_pretty().map_err(io::Error::other)?
        )?,
    }
    Ok(if result.enforcement_success() {
        EXIT_SUCCESS
    } else {
        EXIT_VIOLATION
    })
}

fn run_baseline<O: Write, E: Write>(
    arguments: &[String],
    output: &mut O,
    error: &mut E,
) -> io::Result<u8> {
    finding_command::baseline(arguments, output, error)
}
fn run_exceptions<O: Write, E: Write>(
    arguments: &[String],
    output: &mut O,
    error: &mut E,
) -> io::Result<u8> {
    finding_command::exceptions(arguments, output, error)
}

fn run_audit<O: Write, E: Write>(
    arguments: &[String],
    output: &mut O,
    error: &mut E,
) -> io::Result<u8> {
    if arguments
        .iter()
        .any(|argument| matches!(argument.as_str(), "--go-host" | "--go-command-host"))
    {
        return go_observation_command::run_workspace_audit_auto(arguments, output, error);
    }
    if arguments
        .iter()
        .any(|argument| argument == "--go-workspace-v8")
    {
        return go_observation_command::run_workspace_audit_v8(arguments, output, error);
    }
    if arguments
        .iter()
        .any(|argument| argument == "--go-workspace-v7")
    {
        return go_observation_command::run_workspace_audit_v7(arguments, output, error);
    }
    if arguments
        .iter()
        .any(|argument| argument == "--go-workspace-v6")
    {
        return go_observation_command::run_workspace_audit_v6(arguments, output, error);
    }
    if arguments
        .iter()
        .any(|argument| argument == "--go-workspace-v5")
    {
        return go_observation_command::run_workspace_audit_v5(arguments, output, error);
    }
    if arguments
        .iter()
        .any(|argument| argument == "--go-workspace")
    {
        return go_observation_command::run_workspace_audit(arguments, output, error);
    }
    let (root, format) = match parse_audit_arguments(arguments) {
        Ok(parsed) => parsed,
        Err(message) => {
            writeln!(error, "{message}")?;
            return Ok(EXIT_USAGE);
        }
    };
    let cache = matches!(format, AuditFormat::Json)
        .then(|| projection_cache(&root, ProjectionKind::Audit))
        .flatten();
    if let Some((bytes, exit_code)) = cached_projection(cache.as_ref()) {
        output.write_all(&bytes)?;
        return Ok(exit_code);
    }
    let result: fortress_core::audit::AuditResult = match cache
        .as_ref()
        .map_or_else(|| audit_repository(&root), RepositoryProjectionCache::audit)
    {
        Ok(result) => result,
        Err(audit_error) => {
            writeln!(error, "audit failed: {audit_error}")?;
            return Ok(EXIT_USAGE);
        }
    };
    let exit_code = if result.is_success() {
        EXIT_SUCCESS
    } else {
        EXIT_VIOLATION
    };
    match format {
        AuditFormat::Human => write!(output, "{}", result.to_human())?,
        AuditFormat::Json => {
            let mut bytes = result
                .to_json_pretty()
                .map_err(io::Error::other)?
                .into_bytes();
            bytes.push(b'\n');
            store_projection(cache.as_ref(), &bytes, exit_code);
            output.write_all(&bytes)?;
        }
    }
    Ok(exit_code)
}

fn parse_audit_arguments(arguments: &[String]) -> Result<(PathBuf, AuditFormat), &'static str> {
    let (root, format, host) = parse_finding_arguments(arguments)?;
    if host.is_some() {
        return Err("registered audits require workspace selection");
    }
    Ok((root, format))
}

fn parse_finding_arguments(
    arguments: &[String],
) -> Result<(PathBuf, AuditFormat, Option<PathBuf>), &'static str> {
    let mut host = None;
    let mut root = None;
    let mut format = AuditFormat::Human;
    let mut index = 0;
    while index < arguments.len() {
        let argument = &arguments[index];
        if argument == "--go-host" {
            index += 1;
            let value = arguments
                .get(index)
                .filter(|v| !v.is_empty() && !v.starts_with('-') && host.is_none())
                .ok_or("expected one --go-host registration")?;
            host = Some(PathBuf::from(value));
        } else if argument == "--format" {
            index += 1;
            let Some(value) = arguments.get(index) else {
                return Err("usage: fortress audit [path] [--format human|json]");
            };
            format = parse_audit_format(value)?;
        } else if let Some(value) = argument.strip_prefix("--format=") {
            format = parse_audit_format(value)?;
        } else if argument.starts_with('-') || root.is_some() {
            return Err("usage: fortress audit [path] [--format human|json]");
        } else {
            root = Some(PathBuf::from(argument));
        }
        index += 1;
    }
    Ok((root.unwrap_or_else(|| PathBuf::from(".")), format, host))
}

fn parse_audit_format(value: &str) -> Result<AuditFormat, &'static str> {
    match value {
        "human" => Ok(AuditFormat::Human),
        "json" => Ok(AuditFormat::Json),
        _ => Err("audit format must be `human` or `json`"),
    }
}

fn run_help<O: Write, E: Write>(
    registry: &CommandRegistry,
    arguments: &[String],
    output: &mut O,
    error: &mut E,
) -> io::Result<u8> {
    match arguments {
        [] => {
            render_top_level_help(registry, output)?;
            Ok(EXIT_SUCCESS)
        }
        [name] => {
            if let Some(command) = registry.find(name) {
                render_command_help(command, output)?;
                Ok(EXIT_SUCCESS)
            } else {
                writeln!(error, "no implemented command named `{name}`")?;
                Ok(EXIT_USAGE)
            }
        }
        _ => {
            writeln!(error, "usage: fortress help [command]")?;
            Ok(EXIT_USAGE)
        }
    }
}

fn run_version<O: Write, E: Write>(
    arguments: &[String],
    output: &mut O,
    error: &mut E,
) -> io::Result<u8> {
    if arguments.is_empty() {
        writeln!(output, "fortress {}", env!("CARGO_PKG_VERSION"))?;
        Ok(EXIT_SUCCESS)
    } else {
        writeln!(error, "usage: fortress --version")?;
        Ok(EXIT_USAGE)
    }
}

fn render_top_level_help<O: Write>(registry: &CommandRegistry, output: &mut O) -> io::Result<()> {
    writeln!(output, "Fortress {}", env!("CARGO_PKG_VERSION"))?;
    writeln!(
        output,
        "Engineering control plane for coherent, auditable software systems."
    )?;
    writeln!(output)?;
    writeln!(output, "USAGE:")?;
    writeln!(output, "    fortress <command>")?;
    writeln!(output, "    fortress --version")?;
    writeln!(output)?;
    writeln!(output, "IMPLEMENTED COMMANDS:")?;
    for command in registry.commands() {
        writeln!(
            output,
            "    {:<10} {}",
            command.name(),
            command.description()
        )?;
    }
    writeln!(output)?;
    writeln!(
        output,
        "Only listed commands are implemented. No certification claim is made."
    )
}

fn render_command_help<O: Write>(command: &CommandDescriptor, output: &mut O) -> io::Result<()> {
    writeln!(output, "{} — {}", command.name(), command.description())?;
    writeln!(output)?;
    writeln!(output, "USAGE:")?;
    writeln!(output, "    {}", command.usage())?;
    if !command.aliases().is_empty() {
        writeln!(output)?;
        writeln!(output, "ALIASES:")?;
        writeln!(output, "    {}", command.aliases().join(", "))?;
    }
    Ok(())
}
