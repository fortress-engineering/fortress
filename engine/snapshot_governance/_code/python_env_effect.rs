//! A conditional environment lookup with independent original-source and origin evidence.

use std::path::Path;

use serde::Serialize;
use serde_json::{Value, json};

use super::{
    NativeAuthorityScope, NativeSource, PythonEnvironmentObservation, PythonEnvironmentRequest,
    PythonFilesystemProfile, PythonImportScope, PythonObservationError, PythonScalarSubject,
    PythonSourceCallHost, capture, compile_environment, context_ref, digest,
};
use crate::program_semantics::ContextKnowledge;
use crate::program_semantics::python_scalar::python_filesystem::environment::PythonEnvironmentOutcome;
use crate::project::EvaluationKey;
use crate::source_architecture::python_lexical::python_static_imports::UniquePythonModule;
use crate::state_effect_analysis::{
    HypotheticalPythonOperationCall, NativeFilesystemBinding, NativeFilesystemDisposition,
    SummaryContext, project_hypothetical_python_environment, python_environment_catalog_source_ref,
};

pub use crate::source_architecture::python_lexical::PYTHON_ENVIRONMENT_ORIGIN;

/// Original source identities and a separately qualified, conditional lookup.
#[derive(Serialize)]
pub struct HypotheticalPythonEnvironmentObservation {
    #[serde(rename = "$schema")]
    schema: &'static str,
    schema_version: u16,
    scope: &'static str,
    snapshot_fingerprint: String,
    evaluation_key: EvaluationKey,
    source_scope_ref: String,
    source_path: String,
    source_ref: String,
    status: &'static str,
    actual_project_binding: &'static str,
    runtime_execution: &'static str,
    canonical_finding_or_certificate: &'static str,
    observation: Option<PythonEnvironmentObservation>,
    installed_origin_ref: Option<String>,
    effect: Option<Value>,
}

/// Projects an environment lookup only under independently selected closed assumptions.
///
/// The compile-only worker handles bounded immutable source bytes. The separate
/// origin launch receives no project inputs. An unresolved original import scope,
/// local alternative or unsupported call cannot supply a modeled effect.
///
/// # Errors
/// Refuses stale source, invalid contexts, and malformed or mismatched evidence.
pub fn observe_hypothetical_python_environment(
    root: &Path,
    subject: &PythonScalarSubject,
    scope: &PythonImportScope,
    host: PythonSourceCallHost<'_>,
    compile: impl FnOnce(&[u8], &[u8]) -> Result<Vec<u8>, PythonObservationError>,
    origin: impl FnOnce() -> Result<Vec<u8>, PythonObservationError>,
) -> Result<HypotheticalPythonEnvironmentObservation, PythonObservationError> {
    if !subject.exact_bool_parameters.is_empty()
        || !scope.contains_source_path(&subject.source_path)
    {
        return Err(PythonObservationError::SubjectIdentityMismatch);
    }
    let source = capture(root, host, NativeAuthorityScope::Observation)?;
    let admitted_origin = expected_origin(host.profile);
    let origin_ref = digest(admitted_origin);
    let catalog_ref = python_environment_catalog_source_ref();
    let context = context_ref(&json!([
        "fortress-python-closed-environment-context-v1",
        subject,
        scope.scope_ref(),
        host.producer,
        host.profile.runtime_ref(),
        origin_ref,
        host.supervisor_ref,
        catalog_ref,
    ]))?;
    let key = EvaluationKey::new(
        &source.binding.source_manifest_digest,
        context,
        &source.binding.authority_digest,
    );
    let request = PythonEnvironmentRequest::bind(
        &source.view,
        &key,
        &subject.source_path,
        &subject.function,
        host.producer,
        host.profile,
    )?;
    if request.source_ref() != subject.source_ref {
        return Err(PythonObservationError::SubjectIdentityMismatch);
    }
    let mut report = HypotheticalPythonEnvironmentObservation {
        schema: "urn:fortress:derived:v1:python-hypothetical-environment-read",
        schema_version: 1,
        scope: "HYPOTHETICAL_CLOSED_REFERENCE_ONLY",
        snapshot_fingerprint: source.binding.source_fingerprint.clone(),
        evaluation_key: key,
        source_scope_ref: scope.scope_ref().into(),
        source_path: subject.source_path.clone(),
        source_ref: subject.source_ref.clone(),
        status: "LOCAL_IMPORT_OR_SCOPE_UNRESOLVED",
        actual_project_binding: "UNESTABLISHED",
        runtime_execution: "NOT_RUN",
        canonical_finding_or_certificate: "NOT_ISSUED",
        observation: None,
        installed_origin_ref: None,
        effect: None,
    };
    if matches!(
        scope.unique_regular_module(&source.view, "os")?,
        UniquePythonModule::Missing
    ) {
        let observation = compile_environment(&source, &report.evaluation_key, &request, compile)?;
        report.status = match observation.outcome() {
            PythonEnvironmentOutcome::ClosedLiteralShape { site } => {
                if origin()? != admitted_origin {
                    return Err(PythonObservationError::HostUnavailable);
                }
                let (effect, status) = conditional_effect(
                    &source,
                    &report,
                    host,
                    &observation,
                    &origin_ref,
                    [site.start_byte, site.end_byte],
                )?;
                report.installed_origin_ref = Some(origin_ref);
                report.effect = Some(effect);
                status
            }
            PythonEnvironmentOutcome::LocalOrShadowed { .. } => "LOCAL_OR_SHADOWED",
            PythonEnvironmentOutcome::Unresolved { .. } => "UNRESOLVED",
            PythonEnvironmentOutcome::Unavailable { .. } => "UNAVAILABLE",
        };
        report.observation = Some(observation);
    }
    source.revalidate()?;
    Ok(report)
}

const fn expected_origin(profile: PythonFilesystemProfile) -> &'static [u8] {
    match profile {
        PythonFilesystemProfile::WindowsX64 => {
            b"fortress:python:environment-origin:1 windows/amd64 3.13.5 frozen\n"
        }
        PythonFilesystemProfile::LinuxX64 => {
            b"fortress:python:environment-origin:1 linux/amd64 3.12.3 frozen\n"
        }
    }
}

fn conditional_effect(
    source: &NativeSource<'_>,
    report: &HypotheticalPythonEnvironmentObservation,
    host: PythonSourceCallHost<'_>,
    observation: &PythonEnvironmentObservation,
    origin_ref: &str,
    site: [usize; 2],
) -> Result<(Value, &'static str), PythonObservationError> {
    let definition = observation.installed_definition();
    let startup_assumptions = context_ref(&json!([
        "fortress-python-isolated-closed-environment-v1",
        host.profile.runtime_ref(),
        host.supervisor_ref,
        origin_ref,
        "DEFAULT_IMPORT_RESOLUTION_AND_EXACT_INSTALLED_DEFINITION",
        "EXACT_STANDARD_ENVIRONMENT_MAPPING_UNCHANGED",
        "NO_IMPORT_OR_AUDIT_INTERPOSITION",
        "EXACT_FUNCTION_INVOKED_AND_CALL_REACHED",
    ]))?;
    let evaluation = report.evaluation_key.digest();
    let binding = NativeFilesystemBinding {
        snapshot_fingerprint: &source.binding.source_fingerprint,
        source_view_sha256: source.view.digest(),
        authority_sha256: &source.binding.authority_digest,
        evaluation_sha256: &evaluation,
        source_path: &report.source_path,
        source_sha256: &report.source_ref,
    };
    let context = SummaryContext {
        source_digest: ContextKnowledge::Known(definition.context_ref.into()),
        version: ContextKnowledge::Known(definition.version.into()),
        target: ContextKnowledge::Known(definition.target.into()),
        features: ContextKnowledge::Known(vec!["isolated".into(), "no-site".into()]),
        type_bindings: ContextKnowledge::Known(vec![definition.receiver.into()]),
    };
    let proposed = HypotheticalPythonOperationCall {
        binding,
        source_observation_sha256: observation.response_ref(),
        source_scope_sha256: &report.source_scope_ref,
        installed_origin_sha256: origin_ref,
        startup_assumptions_sha256: &startup_assumptions,
        declaration_sha256: definition.context_ref,
        summary_context: &context,
        site,
    };
    let bytes = source
        .view
        .bytes(&report.source_path)
        .ok_or(PythonObservationError::SubjectIdentityMismatch)?;
    let projection = project_hypothetical_python_environment(binding, bytes, &proposed)
        .map_err(PythonObservationError::FilesystemEffect)?;
    let status = match projection.catalog_disposition() {
        NativeFilesystemDisposition::ModeledOperation { .. } => "CONDITIONAL",
        _ => "CONTEXT_UNAVAILABLE",
    };
    serde_json::to_value(projection)
        .map(|value| (value, status))
        .map_err(PythonObservationError::FilesystemJson)
}
