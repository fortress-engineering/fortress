//! Read-only baseline and exception proposals; no file write or approval deserializer.
use fortress_core::finding_governance::{ExceptionReviewPolicy, lifecycle_bytes};
use fortress_core::lifecycle_load::{
    GovernanceProposal, current_context, load_finding_authority, propose_baseline,
    propose_exception, propose_exception_retirement, propose_prune,
};
use fortress_core::state_governance::{ComparisonContext, TransitionError, assess_retirements};
use fortress_core::transition_load::load_comparison_state;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write};
use std::path::PathBuf;
struct Options {
    operation: String,
    positionals: Vec<String>,
    values: BTreeMap<String, String>,
    findings: BTreeSet<String>,
    json: bool,
}
fn fail(code: &str, message: impl Into<String>) -> TransitionError {
    TransitionError {
        code: code.into(),
        message: message.into(),
    }
}
fn parse(args: &[String]) -> Result<Options, TransitionError> {
    let mut result = Options {
        operation: args
            .first()
            .ok_or_else(|| fail("INVALID_INPUT", "baseline/exception operation is required"))?
            .clone(),
        positionals: vec![],
        values: BTreeMap::new(),
        findings: BTreeSet::new(),
        json: false,
    };
    let allowed = [
        "--from",
        "--to",
        "--format",
        "--finding",
        "--authority",
        "--rationale",
        "--review-at",
        "--expires-at",
        "--assessment-time",
        "--operations",
        "--history",
        "--review",
        "--base-selection",
        "--projection",
        "--go-host",
        "--go-test-host",
        "--go-tool",
        "--go-tool-sha",
        "--go-scratch",
    ];
    let mut i = 1;
    while i < args.len() {
        let key = &args[i];
        if key.starts_with('-') {
            if key == "--apply" {
                return Err(fail(
                    "AUTHORIZATION_REQUIRED",
                    "the installed CLI is preview-only; an exact protected AUTHORITY decision through a trusted write-mediating host is required",
                ));
            }
            if !allowed.contains(&key.as_str()) {
                return Err(fail(
                    "INVALID_INPUT",
                    format!("unsupported lifecycle option {key}"),
                ));
            }
            i += 1;
            let value = args
                .get(i)
                .ok_or_else(|| fail("INVALID_INPUT", format!("missing value for {key}")))?;
            if value.len() > 4096 || value.starts_with("--") {
                return Err(fail("INVALID_INPUT", "empty or oversized option value"));
            }
            if key == "--finding" {
                if !result.findings.insert(value.clone()) || result.findings.len() > 50_000 {
                    return Err(fail(
                        "IDENTITY_AMBIGUOUS",
                        "duplicate or oversized finding selectors",
                    ));
                }
            } else if result.values.insert(key.clone(), value.clone()).is_some() {
                return Err(fail(
                    "INVALID_INPUT",
                    format!("duplicate lifecycle option {key}"),
                ));
            }
        } else {
            result.positionals.push(key.clone());
        }
        i += 1;
    }
    if let Some(format) = result.values.get("--format") {
        match format.as_str() {
            "json" => result.json = true,
            "human" => {}
            _ => return Err(fail("INVALID_INPUT", "format must be human or json")),
        }
    }
    Ok(result)
}
fn time(o: &Options, key: &str) -> Result<Option<u64>, TransitionError> {
    o.values
        .get(key)
        .map(|s| {
            s.parse::<u64>()
                .ok()
                .filter(|v| *v <= 9_007_199_254_740_991)
                .ok_or_else(|| {
                    fail(
                        "INVALID_INPUT",
                        format!("{key} requires an exact nonnegative public integer"),
                    )
                })
        })
        .transpose()
}
fn root(o: &Options, skip: usize) -> Result<PathBuf, TransitionError> {
    if o.positionals.len() > skip + 1 {
        return Err(fail(
            "INVALID_INPUT",
            "only one repository path is accepted",
        ));
    }
    PathBuf::from(o.positionals.get(skip).map_or(".", String::as_str))
        .canonicalize()
        .map_err(|e| fail("INVALID_INPUT", e.to_string()))
}
fn required<'a>(o: &'a Options, key: &str) -> Result<&'a str, TransitionError> {
    o.values.get(key).map(String::as_str).ok_or_else(|| {
        fail(
            "INVALID_INPUT",
            format!("required lifecycle option {key} is missing"),
        )
    })
}
fn print_json(
    output: &mut impl Write,
    value: &impl serde::Serialize,
) -> Result<(), TransitionError> {
    output
        .write_all(&lifecycle_bytes(value).map_err(|e| fail("RESOURCE_LIMIT", e.to_string()))?)
        .map_err(|e| fail("UNAVAILABLE", e.to_string()))?;
    writeln!(output).map_err(|e| fail("UNAVAILABLE", e.to_string()))
}
fn print_proposal(
    output: &mut impl Write,
    p: &GovernanceProposal,
    json: bool,
) -> Result<(), TransitionError> {
    if json {
        output
            .write_all(&p.to_canonical_bytes()?)
            .map_err(|e| fail("UNAVAILABLE", e.to_string()))?;
        writeln!(output).map_err(|e| fail("UNAVAILABLE", e.to_string()))
    } else {
        writeln!(output, "{}proposal ref: {}", p.to_human(), p.digest()?)
            .map_err(|e| fail("UNAVAILABLE", e.to_string()))
    }
}
fn baseline_execute(args: &[String], output: &mut impl Write) -> Result<(), TransitionError> {
    let o = parse(args)?;
    let root = root(&o, 0)?;
    match o.operation.as_str() {
        "admission" => admission_preview(&o, &root, output),
        "capture" => {
            reject_unused(&o, &["--go-host"])?;
            let state = if let Some(registration) = o.values.get("--go-host") {
                super::go_observation_command::collect_workspace_finding_adoption(
                    &root,
                    std::path::Path::new(registration),
                )
                .map_err(|e| fail("INVALID_INPUT", e))?
                .state
            } else {
                fortress_core::audit::capture_finding_inputs(&root)
                    .map_err(|e| fail("INVALID_INPUT", e.to_string()))?
                    .0
            };
            output
                .write_all(&state.to_canonical_bytes()?)
                .map_err(|e| fail("UNAVAILABLE", e.to_string()))?;
            writeln!(output).map_err(|e| fail("UNAVAILABLE", e.to_string()))
        }
        "create" => {
            reject_unused(&o, &["--go-host"])?;
            let authority = load_finding_authority(&root)?;
            let captured = if let Some(registration) = o.values.get("--go-host") {
                super::go_observation_command::collect_workspace_finding_adoption(
                    &root,
                    std::path::Path::new(registration),
                )
                .map_err(|e| fail("INVALID_INPUT", e))?
            } else {
                fortress_core::audit::capture_finding_adoption(&root)
                    .map_err(|e| fail("INVALID_INPUT", e.to_string()))?
            };
            let p = propose_baseline(
                &authority,
                &captured.state,
                &captured.findings,
                &captured.standard_id,
                &captured.standard_edition,
            )?;
            print_proposal(output, &p, o.json)
        }
        "review" | "prune" => {
            reject_unused(&o, &["--from", "--to"])?;
            if o.operation == "prune"
                && (!o.values.contains_key("--from") || !o.values.contains_key("--to"))
            {
                return Err(fail(
                    "RETIREMENT_EVIDENCE_REQUIRED",
                    "comparable subject, authority and coverage evidence requires explicit --from and --to states",
                ));
            }
            let authority = load_finding_authority(&root)?;
            let before = load_comparison_state(&root, required(&o, "--from")?)?;
            let after = load_comparison_state(&root, required(&o, "--to")?)?;
            if o.operation == "prune" {
                let p = propose_prune(&authority, &before, &after, &o.findings)?;
                return print_proposal(output, &p, o.json);
            }
            let records =
                assess_retirements(&before, &after, &authority, &ComparisonContext::default())?;
            if o.json {
                return print_json(output, &records);
            }
            for e in records {
                writeln!(
                    output,
                    "{}: {:?}\n  {}",
                    e.finding_id,
                    e.outcome,
                    e.reasons.join("; ")
                )
                .map_err(|e| fail("UNAVAILABLE", e.to_string()))?;
            }
            Ok(())
        }
        _ => Err(fail(
            "INVALID_INPUT",
            "usage: fortress baseline capture|create [path] [--go-host host-registration] [--format human|json]; fortress baseline review|prune [path] --from state --to state [--finding ID] [--format human|json]; fortress baseline admission [path] --operations file [--go-host registration [--go-test-host registration --go-tool path --go-tool-sha digest --go-scratch directory]] [--format human|json]",
        )),
    }
}

fn admission_preview(
    options: &Options,
    root: &std::path::Path,
    output: &mut impl Write,
) -> Result<(), TransitionError> {
    reject_unused(
        options,
        &[
            "--go-host",
            "--go-test-host",
            "--go-tool",
            "--go-tool-sha",
            "--go-scratch",
            "--operations",
            "--history",
            "--review",
            "--base-selection",
            "--assessment-time",
            "--projection",
        ],
    )?;
    if !options.values.contains_key("--review")
        && (options.values.contains_key("--base-selection")
            || options.values.contains_key("--assessment-time"))
    {
        return Err(fail(
            "INVALID_INPUT",
            "base selection and assessment time apply to explicit review",
        ));
    }
    let operations = fortress_core::wire::parse_public_json(&read_admission_input(required(
        options,
        "--operations",
    )?)?)
    .map_err(|e| fail("INVALID_INPUT", e.to_string()))?;
    let history = admission_history(root, options.values.get("--history").map(String::as_str))?;
    let selection = options
        .values
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let host = super::go_observation_command::selected_overlay_host(root, &selection)
        .map_err(|e| fail("INVALID_INPUT", e))?;
    let evaluated = fortress_core::admission_load::preview_repository_admission_selected(
        root,
        operations,
        &history,
        host.as_ref(),
    )
    .map_err(admission_error)?;
    let assessment = evaluated.assessment();
    if let Some(projection) = options.values.get("--projection") {
        if projection != "target-state" || options.values.contains_key("--review") || !options.json
        {
            return Err(fail(
                "INVALID_INPUT",
                "target-state projection requires JSON and no review",
            ));
        }
        output
            .write_all(&evaluated.pre_admission_state().to_canonical_bytes()?)
            .map_err(|e| fail("UNAVAILABLE", e.to_string()))?;
        return writeln!(output).map_err(|e| fail("UNAVAILABLE", e.to_string()));
    }
    let result = if let Some(path) = options.values.get("--review") {
        render_admission_review(options, &evaluated, path)?
    } else {
        serde_json::to_value(assessment).map_err(|e| fail("INVALID_INPUT", e.to_string()))?
    };
    if options.json {
        print_json(output, &result)
    } else {
        lifecycle_bytes(&result).map_err(|e| fail("RESOURCE_LIMIT", e.to_string()))?;
        writeln!(
            output,
            "{}",
            fortress_core::query::render_inspection_value(&result)
        )
        .map_err(|e| fail("UNAVAILABLE", e.to_string()))
    }
}

fn admission_error(error: fortress_core::migration_governance::MigrationError) -> TransitionError {
    fail(&error.code, error.message)
}

fn read_admission_input(path: &str) -> Result<String, TransitionError> {
    super::migration_command::read(path).map_err(admission_error)
}

fn admission_history(
    root: &std::path::Path,
    path: Option<&str>,
) -> Result<Vec<fortress_core::state_governance::ComparisonState>, TransitionError> {
    let Some(path) = path else {
        return Ok(Vec::new());
    };
    let references: Vec<String> =
        fortress_core::wire::parse_public_json(&read_admission_input(path)?)
            .map_err(|e| fail("INVALID_INPUT", e.to_string()))?;
    if references.len() > 16 || references.iter().any(|reference| reference == "current") {
        return Err(fail(
            "INVALID_INPUT",
            "history requires at most sixteen explicit immutable state references",
        ));
    }
    let mut history = Vec::new();
    let mut size = 0usize;
    for reference in references {
        let state = load_comparison_state(root, &reference)?;
        size = size.saturating_add(state.to_canonical_bytes()?.len());
        if size > 64 * 1024 * 1024 {
            return Err(fail(
                "RESOURCE_LIMIT",
                "admission historical inputs exceed 64 MiB",
            ));
        }
        history.push(state);
    }
    Ok(history)
}

fn render_admission_review(
    options: &Options,
    evaluated: &fortress_core::migration_governance::EvaluatedAdmission,
    path: &str,
) -> Result<serde_json::Value, TransitionError> {
    use fortress_core::development_governance::{NoGrantValidator, UnmediatedHost};
    use fortress_core::finding_governance::AdmissionReview;
    use fortress_core::migration_adapter::{
        CanonicalAdmissionMigrationAuthority, CanonicalMigrationAuthority,
        CanonicalMigrationEvaluator,
    };
    let assessment = evaluated.assessment();
    let review = AdmissionReview::from_json_str(&read_admission_input(path)?)
        .map_err(|e| fail("INVALID_REVIEW", e.to_string()))?;
    let now = time(options, "--assessment-time")?;
    if review
        .records(assessment, now)
        .map_err(|e| fail("INVALID_REVIEW", e.to_string()))?
        .is_empty()
    {
        return Ok(
            serde_json::json!({"assessment": assessment, "review": review,
            "authorization": "NOT_GRANTED", "application": "NO_ADMISSIONS_SELECTED"}),
        );
    }
    let reviewed = evaluated.review(&review, now).map_err(admission_error)?;
    let plan = if let Some(path) = options.values.get("--base-selection") {
        let policy = super::migration_command::preview_selection(path).map_err(admission_error)?;
        let authority = CanonicalAdmissionMigrationAuthority {
            authority: CanonicalMigrationAuthority {
                policy: Some(&policy),
                host: &UnmediatedHost,
                validator: &NoGrantValidator,
                evaluation_time: now,
                reviewed_initial_intent_ref: None,
                finding_proposal: None,
                identity_plan: None,
            },
            reviewed: &reviewed,
            history: None,
        };
        Some(
            reviewed
                .preview(&CanonicalMigrationEvaluator, &authority)
                .map_err(admission_error)?
                .plan,
        )
    } else {
        None
    };
    Ok(
        serde_json::json!({"assessment": assessment, "review": review, "authorization": "NOT_GRANTED",
        "application": "PROPOSED", "proposed_governance": reviewed.proposed_governance(), "migration_plan": plan}),
    )
}
fn reject_unused(o: &Options, allowed: &[&str]) -> Result<(), TransitionError> {
    if o.values
        .keys()
        .any(|k| k != "--format" && !allowed.contains(&k.as_str()))
        || (!o.findings.is_empty() && o.operation != "prune")
    {
        return Err(fail(
            "INVALID_INPUT",
            "option is not supported for this lifecycle operation",
        ));
    }
    Ok(())
}
fn review_exceptions(o: &Options, output: &mut impl Write) -> Result<(), TransitionError> {
    reject_unused(o, &["--to", "--assessment-time"])?;
    let root = root(o, 0)?;
    let doc = load_finding_authority(&root)?;
    let state = load_comparison_state(&root, required(o, "--to")?)?;
    let context = current_context(&state, &doc, time(o, "--assessment-time")?)?;
    let reviews = doc
        .review_exceptions(&context)
        .map_err(|e| fail("INVALID_INPUT", e.to_string()))?;
    if o.json {
        return print_json(output, &reviews);
    }
    for r in reviews {
        writeln!(
            output,
            "{} -> {}: review={}, scope={}, authorization={}, applies={}",
            r.exception_id,
            r.finding_id,
            r.review_state,
            r.scope_state,
            r.authorization_state,
            r.applicable
        )
        .map_err(|e| fail("UNAVAILABLE", e.to_string()))?;
    }
    Ok(())
}
fn exception_execute(args: &[String], output: &mut impl Write) -> Result<(), TransitionError> {
    let o = parse(args)?;
    match o.operation.as_str() {
        "list" => {
            reject_unused(&o, &[])?;
            let doc = load_finding_authority(&root(&o, 0)?)?;
            print_json(output, &doc)
        }
        "review" => review_exceptions(&o, output),
        "create" => {
            reject_unused(
                &o,
                &[
                    "--authority",
                    "--rationale",
                    "--review-at",
                    "--expires-at",
                    "--go-host",
                ],
            )?;
            if o.positionals.len() < 2 {
                return Err(fail(
                    "INVALID_INPUT",
                    "exception creation requires exact exception and finding IDs",
                ));
            }
            let root = root(&o, 2)?;
            let authority = load_finding_authority(&root)?;
            let captured = if let Some(registration) = o.values.get("--go-host") {
                super::go_observation_command::collect_workspace_finding_adoption(
                    &root,
                    std::path::Path::new(registration),
                )
                .map_err(|e| fail("INVALID_INPUT", e))?
            } else {
                fortress_core::audit::capture_finding_adoption(&root)
                    .map_err(|e| fail("INVALID_INPUT", e.to_string()))?
            };
            let p = propose_exception(
                &authority,
                &captured.state,
                &captured.findings,
                &o.positionals[0],
                &o.positionals[1],
                required(&o, "--authority")?,
                required(&o, "--rationale")?,
                ExceptionReviewPolicy {
                    review_at: time(&o, "--review-at")?,
                    expires_at: time(&o, "--expires-at")?,
                },
            )?;
            print_proposal(output, &p, o.json)
        }
        "retire" => {
            reject_unused(&o, &["--rationale", "--go-host"])?;
            let id = o.positionals.first().ok_or_else(|| {
                fail(
                    "INVALID_INPUT",
                    "exception retirement requires an exact exception ID",
                )
            })?;
            let root = root(&o, 1)?;
            let authority = load_finding_authority(&root)?;
            let state = if let Some(registration) = o.values.get("--go-host") {
                super::go_observation_command::collect_workspace_finding_adoption(
                    &root,
                    std::path::Path::new(registration),
                )
                .map_err(|e| fail("INVALID_INPUT", e))?
                .state
            } else {
                fortress_core::audit::capture_finding_inputs(&root)
                    .map_err(|e| fail("INVALID_INPUT", e.to_string()))?
                    .0
            };
            let p =
                propose_exception_retirement(&authority, &state, id, required(&o, "--rationale")?)?;
            print_proposal(output, &p, o.json)
        }
        _ => Err(fail(
            "INVALID_INPUT",
            "usage: fortress exceptions create|retire [exact IDs and review policy] [path] [--go-host host-registration] [--format human|json]; fortress exceptions list|review [path] [--format human|json]",
        )),
    }
}
fn run(
    args: &[String],
    output: &mut impl Write,
    error: &mut impl Write,
    baseline: bool,
) -> io::Result<u8> {
    let result = if baseline {
        baseline_execute(args, output)
    } else {
        exception_execute(args, output)
    };
    match result {
        Ok(()) => Ok(crate::EXIT_SUCCESS),
        Err(e) => {
            let exit = if matches!(
                e.code.as_str(),
                "RETIREMENT_EVIDENCE_REQUIRED" | "AUTHORIZATION_REQUIRED"
            ) {
                crate::EXIT_VIOLATION
            } else {
                crate::EXIT_USAGE
            };
            if args
                .windows(2)
                .any(|p| p[0] == "--format" && p[1] == "json")
            {
                writeln!(
                    error,
                    "{}",
                    serde_json::json!({"error":{"code":e.code,"message":e.message},"mutated":false,"authorization":"NOT_GRANTED"})
                )?;
            } else {
                writeln!(error, "lifecycle proposal failed: {e}")?;
            }
            Ok(exit)
        }
    }
}
pub(super) fn baseline<O: Write, E: Write>(
    args: &[String],
    output: &mut O,
    error: &mut E,
) -> io::Result<u8> {
    run(args, output, error, true)
}
pub(super) fn exceptions<O: Write, E: Write>(
    args: &[String],
    output: &mut O,
    error: &mut E,
) -> io::Result<u8> {
    run(args, output, error, false)
}
