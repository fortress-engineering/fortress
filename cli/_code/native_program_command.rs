//! Inspection of an explicitly selected native portion of the Program Semantic Model.

use std::io::{self, Write};
use std::path::{Path, PathBuf};

use fortress_core::audit::{
    ComposedBehavioralEvents, ComposedInformationFlow, NativeProgramCapture,
};
use fortress_core::go_observation::{GoCallableSelection, GoModuleSelection};
use fortress_core::implementation_observation::SourceOwnership;
use fortress_core::information_flow::INFORMATION_FLOW_ANALYSIS_SCHEMA;
use fortress_core::native_return_observation::{
    ComposedNativeCallAnalysis, NativeCallObservation, SelectedNativeReturnAssessment,
};
use fortress_core::portable::{canonical, digest};
use fortress_core::program_semantics::PROGRAM_SEMANTIC_MODEL_SCHEMA;
use fortress_core::program_semantics::native_body::NativeBodyLanguage;
use fortress_core::program_semantics::native_callable::{
    ComposedProgramSemanticModel, LinkedNativeCallable, NativeCallableOutcome,
    SelectedNativeProgram,
};
use fortress_core::semantic_analysis::{
    ComposedProgramDomainAnalysis, NativeBooleanReturn, SEMANTIC_ANALYSIS_SCHEMA,
    compare_native_boolean_return,
};
use fortress_core::wire::{
    JsonAdmissionLimits, admit_json, parse_strict_json_bytes, readable_text,
};
use serde::Deserialize;
use serde_json::{Value, json};

const HOST_SCHEMA: &str = "urn:fortress:host:v1:native-program-selection";
const REPORT_SCHEMA: &str = "urn:fortress:derived:v1:native-program-selection";
const RETURN_SCHEMA: &str = "urn:fortress:derived:v1:native-program-returns";
const RETURN_COVERAGE_SCHEMA: &str = "urn:fortress:derived:v2:native-program-returns";
const COMPOSITION_SCHEMA: &str = "urn:fortress:derived:v1:program-model-composition";
const DOMAIN_SCHEMA: &str = "urn:fortress:derived:v1:program-domain-composition";
const CALL_SCHEMA: &str = "urn:fortress:derived:v1:program-call-composition";
const FLOW_SCHEMA: &str = "urn:fortress:derived:v1:program-flow-composition";
const EVENTS_SCHEMA: &str = "urn:fortress:derived:v1:program-event-composition";
const ABRUPT_EVENTS_SCHEMA: &str = "urn:fortress:derived:v2:program-event-composition";
const HOST_LIMIT: usize = 16 * 1024;
const REPORT_LIMIT: usize = 4 * 1024 * 1024;
const MAX_SELECTIONS: usize = 8;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Registration {
    #[serde(rename = "$schema")]
    schema: String,
    schema_version: u16,
    callables: Vec<NativeSelection>,
}

#[derive(Deserialize)]
#[serde(tag = "language", rename_all = "lowercase", deny_unknown_fields)]
enum NativeSelection {
    Go {
        module_registration: PathBuf,
        body_registration: PathBuf,
        directory: String,
        module_path: String,
        entry_path: String,
        target_os: String,
        target_arch: String,
        function: String,
    },
    Python {
        scalar_registration: PathBuf,
        root_scope: PathBuf,
        root_scope_ref: String,
        module: String,
    },
}

pub(super) enum Collected {
    Scalar(NativeCallableOutcome),
    FiniteCall(NativeCallObservation),
}

impl Collected {
    fn subject(&self) -> &NativeCallableOutcome {
        match self {
            Self::Scalar(subject) => subject,
            Self::FiniteCall(closure) => closure.subject(),
        }
    }

    fn callable(&self) -> Option<&LinkedNativeCallable> {
        match self.subject() {
            NativeCallableOutcome::Linked(link) => Some(link),
            NativeCallableOutcome::Unavailable(_) => None,
        }
    }

    fn closure(&self) -> Option<&NativeCallObservation> {
        match self {
            Self::FiniteCall(closure) => Some(closure),
            Self::Scalar(_) => None,
        }
    }
}

impl NativeSelection {
    fn collect(&self, capture: &NativeProgramCapture<'_>, mode: Mode) -> Result<Collected, String> {
        match self {
            Self::Go {
                module_registration,
                body_registration,
                directory,
                module_path,
                entry_path,
                target_os,
                target_arch,
                function,
            } if matches!(target_os.as_str(), "windows" | "linux") && target_arch == "amd64" => {
                super::go_observation_command::collect_program_callable(
                    capture,
                    module_registration,
                    GoCallableSelection {
                        module: GoModuleSelection {
                            directory: if directory == "." { "" } else { directory },
                            module_path,
                            entry_path,
                            target_os,
                            target_arch,
                            comparison: None,
                        },
                        function,
                    },
                    body_registration,
                    mode,
                )
            }
            Self::Go { .. } => Err("UNSUPPORTED_NATIVE_PROGRAM_GO_TARGET".into()),
            Self::Python {
                scalar_registration,
                root_scope,
                root_scope_ref,
                module,
            } => super::python_scalar_command::collect_program_callable(
                capture,
                scalar_registration,
                module,
                root_scope,
                root_scope_ref,
                mode,
            ),
        }
    }
}

#[derive(Clone, Copy)]
pub(super) enum Mode {
    Observe,
    AuthoredReturns,
    AuthoredReturnCoverage,
    Compose,
    Domains,
    Calls,
    Flows,
    Events,
    AbruptEvents,
}

impl Mode {
    pub(super) fn from_flag(flag: &str) -> Option<Self> {
        match flag {
            "--observe-native-program" => Some(Self::Observe),
            "--compare-native-program-returns" => Some(Self::AuthoredReturns),
            "--inspect-native-return-coverage" => Some(Self::AuthoredReturnCoverage),
            "--compose-program-model" => Some(Self::Compose),
            _ => None,
        }
    }

    pub(super) fn semantic_from_flag(flag: &str) -> Option<Self> {
        match flag {
            "--compose-program-domains" => Some(Self::Domains),
            "--compose-program-calls" => Some(Self::Calls),
            _ => None,
        }
    }

    pub(super) fn flow_from_flag(flag: &str) -> Option<Self> {
        (flag == "--compose-program-flows").then_some(Self::Flows)
    }

    pub(super) fn event_from_flag(flag: &str) -> Option<Self> {
        match flag {
            "--compose-program-events" => Some(Self::Events),
            "--compose-abrupt-program-events" => Some(Self::AbruptEvents),
            _ => None,
        }
    }

    pub(super) const fn uses_python_parameter_model(self) -> bool {
        matches!(self, Self::Flows | Self::Events | Self::AbruptEvents)
    }

    const fn usage(self) -> &'static str {
        match self {
            Self::Observe => {
                "usage: fortress psm --observe-native-program project registration sha256"
            }
            Self::AuthoredReturns => {
                "usage: fortress psm --compare-native-program-returns project registration sha256"
            }
            Self::AuthoredReturnCoverage => {
                "usage: fortress psm --inspect-native-return-coverage project registration sha256"
            }
            Self::Compose => {
                "usage: fortress psm --compose-program-model project registration sha256"
            }
            Self::Domains => {
                "usage: fortress semantic --compose-program-domains project registration sha256"
            }
            Self::Calls => {
                "usage: fortress semantic --compose-program-calls project registration sha256"
            }
            Self::Flows => {
                "usage: fortress information-flow --compose-program-flows project registration sha256"
            }
            Self::Events => {
                "usage: fortress realized-bfg --compose-program-events project registration sha256"
            }
            Self::AbruptEvents => {
                "usage: fortress realized-bfg --compose-abrupt-program-events project registration sha256"
            }
        }
    }
}

pub(super) fn run<O: Write, E: Write>(
    mode: Mode,
    arguments: &[String],
    output: &mut O,
    error: &mut E,
) -> io::Result<u8> {
    match collect(mode, arguments) {
        Ok(bytes) => {
            super::write_projection(None, output, &bytes)?;
            Ok(super::EXIT_SUCCESS)
        }
        Err(cause) => {
            writeln!(
                error,
                "Native program selection failed: {}",
                readable_text(&cause)
            )?;
            Ok(super::EXIT_USAGE)
        }
    }
}

fn collect(mode: Mode, arguments: &[String]) -> Result<Vec<u8>, String> {
    let [root, configuration, expected] = arguments else {
        return Err(mode.usage().into());
    };
    with_registration(
        Path::new(root),
        Path::new(configuration),
        expected,
        |root, registration| {
            let projection = selected_program_projection(mode, root, registration)?;
            let bytes = canonical(&projection).map_err(|cause| cause.to_string())?;
            if bytes.len() > REPORT_LIMIT {
                return Err("NATIVE_PROGRAM_REPORT_LIMIT".into());
            }
            Ok(bytes)
        },
    )
}

pub(super) fn prepare_control_query(
    root: &Path,
    registration: &Path,
    expected: &str,
) -> Result<fortress_core::query::NativeControlQuery, String> {
    with_registration(root, registration, expected, |root, registration| {
        let capture = NativeProgramCapture::capture_for_composition(root)
            .map_err(|error| error.to_string())?;
        let retained = collect_native_callables(Mode::AbruptEvents, &capture, registration)?;
        let selected = retained
            .iter()
            .filter_map(Collected::callable)
            .collect::<Vec<_>>();
        capture
            .prepare_native_control_query(&selected)
            .map_err(|error| error.to_string())
    })
}

fn with_registration<T>(
    root: &Path,
    configuration: &Path,
    expected: &str,
    run: impl FnOnce(&Path, &Registration) -> Result<T, String>,
) -> Result<T, String> {
    let root = root.canonicalize().map_err(|error| error.to_string())?;
    let read = || {
        super::verifier_process::require_external_asset(configuration, &root)?;
        super::provider_command::read_bounded(configuration, HOST_LIMIT)
    };
    let original = read()?;
    if digest(&original) != expected {
        return Err("NATIVE_PROGRAM_REGISTRATION_DIGEST_MISMATCH".into());
    }
    admit_json(
        &original,
        JsonAdmissionLimits {
            bytes: HOST_LIMIT,
            depth: 5,
            nodes: 192,
            token_bytes: 4096,
        },
    )
    .map_err(|cause| cause.to_string())?;
    let registration: Registration =
        parse_strict_json_bytes(&original).map_err(|cause| cause.to_string())?;
    if registration.schema != HOST_SCHEMA || registration.schema_version != 1 {
        return Err("UNSUPPORTED_NATIVE_PROGRAM_REGISTRATION".into());
    }
    if registration.callables.is_empty() || registration.callables.len() > MAX_SELECTIONS {
        return Err("NATIVE_PROGRAM_SELECTION_LIMIT".into());
    }
    let result = run(&root, &registration)?;
    if read()? != original {
        return Err("SOURCE_DRIFT: Native program registration changed.".into());
    }
    Ok(result)
}

fn selected_program_projection(
    mode: Mode,
    root: &Path,
    registration: &Registration,
) -> Result<Value, String> {
    let capture = match mode {
        Mode::Observe => NativeProgramCapture::capture(root),
        Mode::AuthoredReturns | Mode::AuthoredReturnCoverage => {
            NativeProgramCapture::capture_for_authored_returns(root)
        }
        Mode::Compose
        | Mode::Domains
        | Mode::Calls
        | Mode::Flows
        | Mode::Events
        | Mode::AbruptEvents => NativeProgramCapture::capture_for_composition(root),
    }
    .map_err(|cause| cause.to_string())?;
    let retained = collect_native_callables(mode, &capture, registration)?;
    let selected = retained
        .iter()
        .filter_map(Collected::callable)
        .collect::<Vec<_>>();
    Ok(match mode {
        Mode::Observe => observe(
            &capture
                .select(&selected)
                .map_err(|cause| cause.to_string())?,
        ),
        Mode::AuthoredReturns => authored_returns(
            &capture
                .assess_authored_returns(&selected)
                .map_err(|cause| cause.to_string())?,
        ),
        Mode::AuthoredReturnCoverage => authored_returns(
            &capture
                .assess_authored_returns_with_coverage(&selected)
                .map_err(|cause| cause.to_string())?,
        ),
        Mode::Compose => {
            let model = capture
                .compose(&selected)
                .map_err(|cause| cause.to_string())?;
            composition(&model, &observe(model.native_program()))?
        }
        Mode::Domains => domain_composition(
            &capture
                .analyze_composed_domains(&selected)
                .map_err(|cause| cause.to_string())?,
        )?,
        Mode::Flows => flow_composition(
            &capture
                .compose_information_flow(&selected)
                .map_err(|cause| cause.to_string())?,
        )?,
        Mode::Events | Mode::AbruptEvents => {
            let abrupt = matches!(mode, Mode::AbruptEvents);
            let analysis = if abrupt {
                capture.compose_abrupt_behavioral_events(&selected)
            } else {
                capture.compose_behavioral_events(&selected)
            }
            .map_err(|cause| cause.to_string())?;
            event_composition(&analysis, abrupt)?
        }
        Mode::Calls => {
            let closures = retained
                .iter()
                .filter_map(Collected::closure)
                .collect::<Vec<_>>();
            call_composition(
                &capture
                    .compose_native_calls(&closures)
                    .map_err(|cause| cause.to_string())?,
            )?
        }
    })
}

fn collect_native_callables(
    mode: Mode,
    capture: &NativeProgramCapture<'_>,
    registration: &Registration,
) -> Result<Vec<Collected>, String> {
    registration
        .callables
        .iter()
        .map(|selection| {
            let collected = selection.collect(capture, mode)?;
            match collected.subject() {
                NativeCallableOutcome::Linked(_) => Ok(collected),
                NativeCallableOutcome::Unavailable(reason) => {
                    Err(format!("NATIVE_PROGRAM_SUBJECT_UNAVAILABLE: {reason:?}"))
                }
            }
        })
        .collect()
}

fn observe(program: &SelectedNativeProgram<'_>) -> Value {
    observe_with(program, |link| {
        match compare_native_boolean_return(link.body(), true) {
            NativeBooleanReturn::MatchesRequiredValue => Some(true),
            NativeBooleanReturn::ExcludesRequiredValue => Some(false),
            NativeBooleanReturn::Unresolved => None,
        }
    })
}

fn callable_identity(link: &LinkedNativeCallable) -> Value {
    let source_binding = match link.language() {
        NativeBodyLanguage::Go => "CLOSED_GO_PACKAGE",
        NativeBodyLanguage::Python if link.body().parameters().is_empty() => {
            "LEXICAL_PYTHON_MODULE"
        }
        NativeBodyLanguage::Python => "LEXICAL_PYTHON_BOOLEAN_PARAMETER_MODEL",
    };
    json!({
        "language": link.language(), "source_binding": source_binding,
        "namespace": link.namespace(), "function": link.function(),
        "source_path": link.source_path(), "source_ref": link.source_ref(),
        "slot_ref": link.slot_ref(), "link_ref": link.link_ref(),
        "origin_ref": link.origin_ref(), "exchange_ref": link.exchange_ref(),
        "evaluation_key": link.evaluation(), "body_occurrence": link.body().binding(),
        "original_declared_owner": link.declared_source_owner().map(SourceOwnership::owner),
    })
}

fn observe_with(
    program: &SelectedNativeProgram<'_>,
    constant_return: impl Fn(&LinkedNativeCallable) -> Option<bool>,
) -> Value {
    let callables = program
        .callables()
        .map(|link| {
            let mut row = callable_identity(link);
            row["body"] = json!(link.body().body());
            row["constant_boolean_return"] = json!(constant_return(link));
            row
        })
        .collect::<Vec<_>>();
    json!({
        "$schema": REPORT_SCHEMA, "schema_version": 1, "scope": "SELECTED_NATIVE_CALLABLES",
        "original_source_view_ref": program.original_source_view_ref(),
        "source_manifest_digest": program.source_manifest_digest(),
        "authority_binding_digest": program.authority_binding_digest(),
        "coverage": "EXPLICIT_SELECTION_ONLY", "runtime_execution": "NOT_RUN",
        "canonical_conformance": "NOT_EVALUATED", "callables": callables,
    })
}

fn authored_returns(assessment: &SelectedNativeReturnAssessment<'_>) -> Value {
    use super::native_return_command::{comparison, linked_subject};

    let program = assessment.program();
    let comparisons = assessment
        .comparisons()
        .map(|(link, observed)| {
            json!({
                "subject": linked_subject(link),
                "comparison": comparison(observed),
            })
        })
        .collect::<Vec<_>>();
    let mut report = json!({
        "$schema": RETURN_SCHEMA, "schema_version": 1,
        "scope": "SELECTED_ORIGINAL_NATIVE_BOOLEAN_RETURNS",
        "source_binding": {
            "source_view_ref": program.original_source_view_ref(),
            "source_manifest_digest": program.source_manifest_digest(),
            "authority_binding_digest": program.authority_binding_digest(),
        },
        "runtime_execution": "NOT_RUN",
        "canonical_finding_or_certificate": "NOT_ISSUED",
        "comparisons": comparisons,
    });
    if let Some(coverage) = assessment.requirement_coverage() {
        report["$schema"] = json!(RETURN_COVERAGE_SCHEMA);
        report["schema_version"] = json!(2);
        report["original_requirements"] = json!(coverage);
    }
    report
}

fn composition(
    composed: &ComposedProgramSemanticModel<'_>,
    native: &Value,
) -> Result<Value, String> {
    let rust = composed.rust_program();
    let rust_digest = rust.digest().map_err(|cause| cause.to_string())?;
    Ok(json!({
        "$schema": COMPOSITION_SCHEMA, "schema_version": 1,
        "scope": "RUST_PROJECTION_WITH_SELECTED_NATIVE_CALLABLES",
        "rust": {
            "schema": PROGRAM_SEMANTIC_MODEL_SCHEMA,
            "digest": rust_digest,
            "source_identity": rust.source_identity(),
            "symbols": rust.symbols().len(),
        },
        "native": native,
        "cross_language_calls": "NOT_EVALUATED",
        "canonical_conformance": "NOT_EVALUATED",
    }))
}

fn domain_composition(analysis: &ComposedProgramDomainAnalysis<'_>) -> Result<Value, String> {
    let rust = analysis.rust().model();
    let composed = analysis.program();
    let native = observe_with(composed.native_program(), |link| {
        analysis
            .native()
            .iter()
            .find(|domain| domain.body_occurrence() == link.body().binding())
            .and_then(
                fortress_core::semantic_analysis::NativeCallableDomain::constant_boolean_return,
            )
    });
    let program = composition(composed, &native)?;
    let rust_digest = rust.digest().map_err(|cause| cause.to_string())?;
    Ok(json!({
        "$schema": DOMAIN_SCHEMA, "schema_version": 1,
        "scope": "RUST_DOMAIN_ANALYSIS_WITH_SELECTED_NATIVE_SCALAR_BODIES",
        "program": program,
        "rust": {
            "schema": SEMANTIC_ANALYSIS_SCHEMA, "digest": rust_digest,
            "psm_digest": rust.psm_digest(),
            "summaries": rust.summaries().len(), "violations": rust.violations().len(),
        },
        "native": analysis.native(),
        "runtime_execution": "NOT_RUN",
        "canonical_conformance": "NOT_EVALUATED",
    }))
}

fn flow_composition(analysis: &ComposedInformationFlow<'_>) -> Result<Value, String> {
    let program = analysis.program();
    let rust = analysis.rust().model();
    let rust_digest = rust.digest().map_err(|cause| cause.to_string())?;
    Ok(json!({
        "$schema": FLOW_SCHEMA, "schema_version": 1,
        "scope": "RUST_INFORMATION_FLOW_WITH_SELECTED_NATIVE_SCALAR_TRANSFERS",
        "program": composition(program, &observe(program.native_program()))?,
        "rust": {
            "schema": INFORMATION_FLOW_ANALYSIS_SCHEMA, "digest": rust_digest,
            "psm_digest": rust.psm_digest(),
        },
        "flows": analysis.flows(),
        "cross_language_flow": "UNESTABLISHED",
        "runtime_execution": "NOT_RUN",
        "canonical_conformance": "NOT_EVALUATED",
    }))
}

fn event_composition(
    analysis: &ComposedBehavioralEvents<'_>,
    abrupt: bool,
) -> Result<Value, String> {
    let rust = analysis.rust();
    let rust_digest = rust.digest().map_err(|cause| cause.to_string())?;
    let program = analysis.native();
    let native = if abrupt {
        json!({
            "original_source_view_ref": program.original_source_view_ref(),
            "source_manifest_digest": program.source_manifest_digest(),
            "authority_binding_digest": program.authority_binding_digest(),
            "callables": program.callables().map(callable_identity).collect::<Vec<_>>(),
        })
    } else {
        observe_with(program, |_| None)
    };
    let mut result = json!({
        "$schema": EVENTS_SCHEMA, "schema_version": 1,
        "scope": "RUST_REALIZATION_WITH_SELECTED_NATIVE_CONTROL_EVENTS",
        "rust": {"schema": rust.schema(), "digest": rust_digest},
        "native": native,
        "events": analysis.events(),
        "native_checkpoint_fulfillment": "NOT_EVALUATED",
        "native_bypass_analysis": "NOT_EVALUATED",
        "cross_language_control_flow": "UNESTABLISHED",
        "runtime_execution": "NOT_RUN",
        "canonical_conformance": "NOT_EVALUATED",
    });
    if abrupt {
        result["$schema"] = json!(ABRUPT_EVENTS_SCHEMA);
        result["schema_version"] = json!(2);
        result["scope"] = json!("RUST_REALIZATION_WITH_SELECTED_NATIVE_ABRUPT_CONTROL");
        result["native_exception_identity"] = json!("UNESTABLISHED");
        result["native_recovery"] = json!("NOT_EVALUATED");
        result["native_effect_reachability"] = json!("UNESTABLISHED");
    }
    Ok(result)
}

fn call_composition(analysis: &ComposedNativeCallAnalysis<'_>) -> Result<Value, String> {
    let program = analysis.program();
    let native = program.native_program();
    let evaluations = native.callables().map(|link| json!({
        "slot_ref": link.slot_ref(),
        "call_evaluation": analysis.observation(link.slot_ref()).and_then(NativeCallObservation::evaluation),
    })).collect::<Vec<_>>();
    let rendered = observe_with(native, |link| {
        analysis
            .observation(link.slot_ref())
            .and_then(NativeCallObservation::constant_return)
    });
    Ok(json!({
        "$schema": CALL_SCHEMA, "schema_version": 1,
        "scope": "SELECTED_FINITE_NATIVE_CALL_CLOSURES",
        "program": composition(program, &rendered)?,
        "calls": evaluations,
        "runtime_execution": "NOT_RUN",
        "canonical_conformance": "NOT_EVALUATED",
    }))
}
