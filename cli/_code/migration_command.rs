//! Thin explicit migration CLI; repository data never supplies a trusted external grant port.
use fortress_core::development_governance::{
    AuthorizationRule, NoGrantValidator, TrustedBasePolicy, UnmediatedHost,
};
use fortress_core::migration_adapter::{
    CanonicalMigrationAuthority, DocumentationAuthority, SelectedMigrationEvaluator,
    default_migration_storage,
};
use fortress_core::migration_governance::{
    MigrationError, MigrationEvaluator, MigrationOperation, MigrationOptions, MigrationPlan,
    MigrationReceipt, MigrationRecoveryMode, MigrationServices, NoMutationFaults, apply_migration,
    export_reviewed_migration_plan, preview_migration, recover_migration,
};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PreviewSelection {
    base_state_ref: String,
    base_authority_ref: String,
    root_policy_ref: String,
    require_assurance: bool,
    rules: Vec<AuthorizationRule>,
}
fn error(code: &str, message: impl Into<String>) -> MigrationError {
    MigrationError {
        code: code.into(),
        message: message.into(),
        transaction_ref: None,
    }
}
fn convert(e: impl std::fmt::Display) -> MigrationError {
    error("INVALID_INPUT", e.to_string())
}
pub(super) fn read(path: &str) -> Result<String, MigrationError> {
    let root = std::env::current_dir().map_err(convert)?;
    let value = fortress_core::portable_load::load_portable_json(&root, Path::new(path))
        .map_err(convert)?;
    serde_json::to_string(&value).map_err(convert)
}

pub(super) fn preview_selection(path: &str) -> Result<TrustedBasePolicy, MigrationError> {
    let selection: PreviewSelection =
        fortress_core::wire::parse_public_json(&read(path)?).map_err(convert)?;
    TrustedBasePolicy::from_host(
        selection.base_state_ref,
        selection.base_authority_ref,
        selection.root_policy_ref,
        selection.require_assurance,
        selection.rules,
    )
    .map_err(convert)
}
pub(super) fn run<O: Write, E: Write>(
    args: &[String],
    output: &mut O,
    errors: &mut E,
) -> io::Result<u8> {
    match execute(args, output) {
        Ok(()) => Ok(crate::EXIT_SUCCESS),
        Err(failure) => {
            if args.windows(2).any(|a| a == ["--format", "json"]) {
                writeln!(
                    errors,
                    "{}",
                    serde_json::to_string(&failure).map_err(io::Error::other)?
                )?;
            } else {
                writeln!(errors, "migration failed: {failure}")?;
            }
            Ok(crate::EXIT_USAGE)
        }
    }
}

type Options<'a> = BTreeMap<&'a str, &'a str>;
struct Request<'a> {
    mode: &'a str,
    options: Options<'a>,
    export: bool,
    human: bool,
}
fn parse(args: &[String]) -> Result<Request<'_>, MigrationError> {
    let mode = args.first().ok_or_else(|| {
        error(
            "INVALID_ARGUMENT",
            "migrate requires preview, inspect, apply or recover",
        )
    })?;
    let mut options = BTreeMap::new();
    let mut export = false;
    let mut i = 1;
    while i < args.len() {
        let key = args[i].as_str();
        i += 1;
        if key == "--export" {
            if export {
                return Err(error("INVALID_ARGUMENT", "duplicate --export"));
            }
            export = true;
            continue;
        }
        if ![
            "--root",
            "--operations",
            "--plan",
            "--receipt",
            "--transaction",
            "--direction",
            "--storage-root",
            "--base-selection",
            "--reviewed-intent",
            "--go-host",
            "--go-test-host",
            "--go-tool",
            "--go-tool-sha",
            "--go-scratch",
            "--format",
        ]
        .contains(&key)
        {
            return Err(error("INVALID_ARGUMENT", format!("unknown option {key}")));
        }
        let value = args
            .get(i)
            .ok_or_else(|| error("INVALID_ARGUMENT", format!("missing value for {key}")))?;
        i += 1;
        if options.insert(key, value.as_str()).is_some() {
            return Err(error("INVALID_ARGUMENT", format!("duplicate {key}")));
        }
    }
    let human = match options.get("--format").copied().unwrap_or("human") {
        "human" => true,
        "json" => false,
        _ => return Err(error("INVALID_ARGUMENT", "format must be human or json")),
    };
    let mut allowed = vec!["--root", "--format"];
    if matches!(mode.as_str(), "preview" | "apply" | "recover") {
        allowed.extend([
            "--go-host",
            "--go-test-host",
            "--go-tool",
            "--go-tool-sha",
            "--go-scratch",
        ]);
    }
    allowed.extend(match mode.as_str() {
        "preview" => vec!["--operations", "--base-selection", "--reviewed-intent"],
        "inspect" => vec!["--plan", "--receipt"],
        "apply" => vec!["--plan", "--storage-root"],
        "recover" => vec!["--plan", "--transaction", "--direction", "--storage-root"],
        _ => {
            return Err(error(
                "INVALID_ARGUMENT",
                "migrate requires preview, inspect, apply or recover",
            ));
        }
    });
    if options.keys().any(|key| !allowed.contains(key)) || export && mode != "preview" {
        return Err(error(
            "INVALID_ARGUMENT",
            "option does not apply to this migration mode",
        ));
    }
    Ok(Request {
        mode,
        options,
        export,
        human,
    })
}
fn write<O: Write>(output: &mut O, bytes: &[u8]) -> Result<(), MigrationError> {
    output.write_all(bytes).map_err(convert)
}
fn execute<O: Write>(args: &[String], output: &mut O) -> Result<(), MigrationError> {
    let request = parse(args)?;
    let Request {
        mode,
        options,
        export,
        human,
    } = request;
    if mode == "inspect" {
        return inspect(&options, human, output);
    }
    let root = PathBuf::from(options.get("--root").copied().unwrap_or("."))
        .canonicalize()
        .map_err(convert)?;
    if mode == "preview" {
        preview(&root, &options, export, human, output)
    } else {
        apply(&root, mode, &options, human, output)
    }
}
fn inspect<O: Write>(
    options: &Options<'_>,
    human: bool,
    output: &mut O,
) -> Result<(), MigrationError> {
    if let Some(path) = options.get("--receipt") {
        if options.contains_key("--plan") {
            return Err(error(
                "INVALID_ARGUMENT",
                "inspect accepts exactly one plan or receipt",
            ));
        }
        let receipt = MigrationReceipt::from_json_str(&read(path)?)?;
        return write(
            output,
            &if human {
                receipt.to_human().into_bytes()
            } else {
                receipt.to_canonical_bytes()?
            },
        );
    }
    let plan = MigrationPlan::from_json_str(&read(
        options
            .get("--plan")
            .ok_or_else(|| error("INVALID_ARGUMENT", "explicit plan or receipt required"))?,
    )?)?;
    write(
        output,
        &if human {
            plan.to_human().into_bytes()
        } else {
            plan.to_canonical_bytes()?
        },
    )
}
fn selected_evaluator(
    root: &Path,
    options: &Options<'_>,
    plan: Option<&MigrationPlan>,
) -> Result<SelectedMigrationEvaluator, MigrationError> {
    let host =
        super::go_observation_command::selected_overlay_host(root, options).map_err(convert)?;
    SelectedMigrationEvaluator::new(host, plan)
}

pub(super) fn docs<O: Write, E: Write>(
    args: &[String],
    output: &mut O,
    errors: &mut E,
) -> io::Result<u8> {
    match execute_docs(args, output) {
        Ok(true) => Ok(crate::EXIT_SUCCESS),
        Ok(false) => Ok(crate::EXIT_VIOLATION),
        Err(e) => {
            writeln!(
                errors,
                "{}",
                serde_json::to_string(&e).map_err(io::Error::other)?
            )?;
            Ok(crate::EXIT_USAGE)
        }
    }
}

fn review_docs(
    mode: &str,
    args: &[String],
    output: &mut impl Write,
) -> Result<bool, MigrationError> {
    use fortress_core::migration_adapter::CanonicalMigrationEvaluator;
    let mut options = BTreeMap::new();
    for pair in args.chunks(2) {
        if pair.len() != 2
            || !matches!(
                pair[0].as_str(),
                "--root" | "--from" | "--confirm" | "--format"
            )
            || options.insert(pair[0].as_str(), pair[1].as_str()).is_some()
        {
            return Err(error(
                "INVALID_ARGUMENT",
                "docs review --from original [--root current] [--confirm review-ref] [--format json|human]",
            ));
        }
    }
    let observe = |path: &str| {
        let root = Path::new(path).canonicalize().map_err(convert)?;
        fortress_core::heavy_admission::assert_no_incomplete_migration(&root).map_err(convert)?;
        CanonicalMigrationEvaluator.observe(&root)
    };
    let before = observe(
        options
            .get("--from")
            .ok_or_else(|| error("INVALID_ARGUMENT", "review requires --from"))?,
    )?;
    let after = observe(options.get("--root").copied().unwrap_or("."))?;
    let confirmation = options.get("--confirm").copied();
    let review = if mode == "migrate" {
        fortress_core::documentation::migrate_documentation(
            before.files(),
            after.files(),
            confirmation,
        )
    } else {
        fortress_core::documentation::review_readmes(before.files(), after.files(), confirmation)
    }
    .map_err(convert)?;
    match options.get("--format").copied().unwrap_or("human") {
        "json" => writeln!(output, "{review}").map_err(convert)?,
        "human" => writeln!(
            output,
            "{}",
            serde_json::to_string_pretty(&review).map_err(convert)?
        )
        .map_err(convert)?,
        _ => return Err(error("INVALID_ARGUMENT", "format must be human or json")),
    }
    Ok(review["status"] != "REVIEW_REQUIRED" && review["status"] != "KNOWLEDGE_REVIEW_REQUIRED")
}

fn execute_docs(args: &[String], output: &mut impl Write) -> Result<bool, MigrationError> {
    if let Some(mode @ ("review" | "migrate")) = args.first().map(String::as_str) {
        return review_docs(mode, &args[1..], output);
    }
    let mut normalized = args.to_vec();
    let mode = args.first().map_or("", String::as_str);
    let command = match mode {
        "check" | "preview" => "preview",
        "sync" => "apply",
        "recover" => "recover",
        _ => {
            return Err(error(
                "INVALID_ARGUMENT",
                "expected docs check, preview, sync or recover",
            ));
        }
    };
    normalized[0] = command.into();
    let Request {
        options,
        human,
        export,
        ..
    } = parse(&normalized)?;
    if options.contains_key("--operations")
        || options.contains_key("--base-selection")
        || options.contains_key("--reviewed-intent")
        || export
        || (mode == "check" && options.keys().any(|k| !matches!(*k, "--root" | "--format")))
    {
        return Err(error(
            "INVALID_ARGUMENT",
            "unsupported documentation option",
        ));
    }
    let root = PathBuf::from(options.get("--root").copied().unwrap_or("."))
        .canonicalize()
        .map_err(convert)?;
    if matches!(mode, "sync" | "recover") {
        return apply_docs(&root, mode, &options, human, output);
    }
    fortress_core::heavy_admission::assert_no_incomplete_migration(&root).map_err(convert)?;
    let evaluator = selected_evaluator(&root, &options, None)?;
    let before = evaluator.observe(&root)?;
    let operations =
        fortress_core::documentation::documentation_operations(before.files()).map_err(convert)?;
    if mode == "check" || operations.is_empty() {
        let current = operations.is_empty();
        if human {
            writeln!(
                output,
                "{} generated documentation changes required",
                operations.len()
            )
            .map_err(convert)?;
        } else {
            writeln!(
                output,
                "{}",
                serde_json::json!({"current":current,"changes":operations.len()})
            )
            .map_err(convert)?;
        }
        return Ok(current);
    }
    if human {
        for op in &operations {
            match op {
                MigrationOperation::CreateFile { path, postimage }
                | MigrationOperation::ReplaceFile {
                    path, postimage, ..
                } => {
                    writeln!(output, "--- {path}\n{}", String::from_utf8_lossy(postimage))
                        .map_err(convert)?;
                }
                MigrationOperation::DeleteOwnedFile { path, .. } => {
                    writeln!(output, "Remove {path}").map_err(convert)?;
                }
                MigrationOperation::MovePath { .. } | MigrationOperation::MoveAndEdit { .. } => {
                    return Err(error("INVALID_INPUT", "unexpected companion relocation"));
                }
            }
        }
        return Ok(true);
    }
    let authority = DocumentationAuthority;
    let preview = preview_migration(
        &evaluator,
        &authority,
        &before,
        operations,
        MigrationOptions::default(),
    )?;
    write(output, &preview.plan.to_canonical_bytes()?)?;
    Ok(true)
}

fn apply_docs(
    root: &Path,
    mode: &str,
    options: &Options<'_>,
    human: bool,
    output: &mut impl Write,
) -> Result<bool, MigrationError> {
    let path = options.get("--plan").ok_or_else(|| {
        error(
            "INVALID_ARGUMENT",
            "requires --plan from docs preview --format json",
        )
    })?;
    let plan = MigrationPlan::from_json_str(&read(path)?)?;
    if mode == "sync" {
        fortress_core::heavy_admission::assert_no_incomplete_migration(root).map_err(convert)?;
        let source = selected_evaluator(root, options, Some(&plan))?.observe(root)?;
        if plan.base_source_ref() != source.digest()
            || !fortress_core::documentation::matches_documentation_plan(source.files(), &plan)
                .map_err(convert)?
        {
            return Err(error(
                "STALE_PLAN",
                "review the current documentation difference",
            ));
        }
    }
    apply_plan(
        root,
        if mode == "sync" { "apply" } else { mode },
        options,
        human,
        output,
        &plan,
        &DocumentationAuthority,
    )?;
    Ok(true)
}

fn preview<O: Write>(
    root: &Path,
    options: &Options<'_>,
    export: bool,
    human: bool,
    output: &mut O,
) -> Result<(), MigrationError> {
    let selected = options
        .get("--base-selection")
        .map(|path| preview_selection(path))
        .transpose()?;
    fortress_core::heavy_admission::assert_no_incomplete_migration(root).map_err(convert)?;
    let evaluator = selected_evaluator(root, options, None)?;
    let operations: Vec<MigrationOperation> = fortress_core::wire::parse_public_json(&read(
        options
            .get("--operations")
            .ok_or_else(|| error("INVALID_ARGUMENT", "explicit --operations required"))?,
    )?)
    .map_err(convert)?;
    let authority = CanonicalMigrationAuthority {
        policy: selected.as_ref(),
        host: &UnmediatedHost,
        validator: &NoGrantValidator,
        evaluation_time: None,
        reviewed_initial_intent_ref: options.get("--reviewed-intent").copied(),
        finding_proposal: None,
        identity_plan: None,
    };
    let before = evaluator.observe(root)?;
    let preview = preview_migration(
        &evaluator,
        &authority,
        &before,
        operations,
        MigrationOptions::default(),
    )?;
    if export {
        export_reviewed_migration_plan(root, &preview.plan)?;
    }
    write(
        output,
        &if human {
            preview.plan.to_human().into_bytes()
        } else {
            preview.plan.to_canonical_bytes()?
        },
    )
}
fn apply<O: Write>(
    root: &Path,
    mode: &str,
    options: &Options<'_>,
    human: bool,
    output: &mut O,
) -> Result<(), MigrationError> {
    let plan = MigrationPlan::from_json_str(&read(
        options
            .get("--plan")
            .ok_or_else(|| error("INVALID_ARGUMENT", "explicit --plan required"))?,
    )?)?;
    let authority = CanonicalMigrationAuthority {
        policy: None,
        host: &UnmediatedHost,
        validator: &NoGrantValidator,
        evaluation_time: None,
        reviewed_initial_intent_ref: plan.authorization().reviewed_initial_intent_ref.as_deref(),
        finding_proposal: None,
        identity_plan: None,
    };
    apply_plan(root, mode, options, human, output, &plan, &authority)
}
fn apply_plan(
    root: &Path,
    mode: &str,
    options: &Options<'_>,
    human: bool,
    output: &mut impl Write,
    plan: &MigrationPlan,
    authority: &impl fortress_core::migration_governance::MigrationAuthority,
) -> Result<(), MigrationError> {
    let evaluator = selected_evaluator(root, options, Some(plan))?;
    let storage = if let Some(path) = options.get("--storage-root") {
        fortress_core::runtime_storage::MigrationStorage::new(
            PathBuf::from(path),
            fortress_core::runtime_storage::StoragePolicy::default(),
        )?
    } else {
        default_migration_storage()?
    };
    let services = MigrationServices {
        evaluator: &evaluator,
        authority,
        resources: &storage,
        observer: &NoMutationFaults,
    };
    if mode == "apply" {
        let result = apply_migration(root, plan, &services)?;
        return write(
            output,
            &if human {
                result.receipt.to_human().into_bytes()
            } else {
                result.receipt.to_canonical_bytes()?
            },
        );
    }
    let direction = match options.get("--direction").copied() {
        Some("resume") => MigrationRecoveryMode::Resume,
        Some("rollback") => MigrationRecoveryMode::Rollback,
        _ => {
            return Err(error(
                "INVALID_ARGUMENT",
                "explicit --direction resume or rollback required",
            ));
        }
    };
    let transaction = options
        .get("--transaction")
        .ok_or_else(|| error("INVALID_ARGUMENT", "explicit --transaction required"))?;
    let recovery = recover_migration(root, plan, transaction, direction, &services)?;
    let value = serde_json::json!({"outcome":recovery.outcome,"actual_source_ref":recovery.actual_source_ref,"receipt":recovery.receipt,"transaction_ref":recovery.transaction_ref});
    if human {
        write(
            output,
            format!(
                "Migration recovery: {}\nActual source: {}\n",
                value["outcome"].as_str().unwrap_or_default(),
                value["actual_source_ref"].as_str().unwrap_or_default()
            )
            .as_bytes(),
        )
    } else {
        write(
            output,
            &fortress_core::wire::canonicalize_public_json(&value.to_string()).map_err(convert)?,
        )
    }
}
