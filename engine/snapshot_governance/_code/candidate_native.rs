//! Native Boolean body inspection of a retained, unapplied candidate.

use serde::Serialize;

use super::{CandidateWorkspace, HypotheticalEvaluation, NativeCandidateSelection, error};
use crate::audit::{
    NativeAuthorityScope, NativeObservationBinding, bind_native_observation_source,
};
use crate::migration_governance::MigrationError;
use crate::observation::SourceView;
use crate::portable::digest;
use crate::program_semantics::native_body::NativeScalarBody;
use crate::project::EvaluationKey;
use crate::semantic_analysis::{
    NativeBooleanCallEvaluation, NativeBooleanSensitivity, NativeScalarOutputBound,
    infer_native_scalar_output,
};

/// Exact postimage and declaration selected by the local native inspection host.
#[derive(Clone, Copy)]
pub struct NativeCandidateSubject<'a> {
    /// Canonical candidate-relative path of an ordinary source file.
    pub source_path: &'a str,
    /// Independently selected SHA-256 of the exact proposed source bytes.
    pub source_ref: &'a str,
    /// The native frontend's exact case-sensitive function name.
    pub function: &'a str,
}

/// A compile-only observation attached to one exact retained proposal.
#[derive(Serialize)]
pub struct HypotheticalNativeBodyInspection {
    #[serde(rename = "$schema")]
    schema: &'static str,
    schema_version: u16,
    status: &'static str,
    actual_state: bool,
    language: &'static str,
    proposal_ref: String,
    proposal_digest: String,
    overlay_context_ref: String,
    original_source_view_ref: String,
    candidate_source_view_ref: String,
    original_authority_ref: String,
    candidate_authority_ref: String,
    source_path: String,
    source_ref: String,
    function: String,
    comparison: &'static str,
    runtime_execution: &'static str,
    actual_certificate: &'static str,
    native: NativeCandidateAnalysis,
}

impl NativeCandidateBody {
    pub(crate) fn analyzed(
        evaluation_key: EvaluationKey,
        response_ref: String,
        body: Option<&crate::program_semantics::native_body::NativeScalarBody>,
    ) -> Self {
        let sensitivity = body.map(crate::semantic_analysis::inspect_native_boolean_sensitivity);
        Self {
            evaluation_key,
            response_ref,
            status: if body.is_some() {
                "ADMITTED"
            } else {
                "BODY_UNAVAILABLE"
            },
            sensitivity,
        }
    }
}

#[derive(Serialize)]
pub(crate) struct NativeCandidateBody {
    evaluation_key: EvaluationKey,
    response_ref: String,
    status: &'static str,
    sensitivity: Option<NativeBooleanSensitivity>,
}

#[derive(Serialize)]
#[serde(untagged)]
enum NativeCandidateAnalysis {
    Scalar(NativeCandidateBody),
    IntegerDomain(NativeCandidateIntegerDomain),
    Calls(NativeCandidateCalls),
    CallBoundaries(NativeCandidateCallBoundaries),
}

impl NativeCandidateAnalysis {
    fn wire_contract(&self) -> (&'static str, u16, &'static str) {
        match self {
            Self::Scalar(_) => (
                "urn:fortress:derived:v1:hypothetical-native-body-inspection",
                1,
                "NOT_COMPARED",
            ),
            Self::Calls(_) => (
                "urn:fortress:derived:v2:hypothetical-native-body-inspection",
                2,
                "NOT_COMPARED",
            ),
            Self::IntegerDomain(_) => (
                "urn:fortress:derived:v4:hypothetical-native-body-inspection",
                4,
                "NOT_COMPARED",
            ),
            Self::CallBoundaries(boundaries) => (
                "urn:fortress:derived:v3:hypothetical-native-body-inspection",
                3,
                match boundaries {
                    NativeCandidateCallBoundaries::Projected { .. } => {
                        "ORIGINAL_DEPENDENCY_INTENT_ONLY"
                    }
                    NativeCandidateCallBoundaries::Unavailable { .. } => "NOT_COMPARED",
                },
            ),
        }
    }
}

#[derive(Serialize)]
pub(crate) struct NativeCandidateIntegerDomain {
    evaluation_key: EvaluationKey,
    response_ref: String,
    body_ref: Option<String>,
    status: &'static str,
    output_bound: Option<NativeScalarOutputBound>,
}

impl NativeCandidateIntegerDomain {
    pub(crate) fn analyzed(
        evaluation_key: EvaluationKey,
        response_ref: String,
        body: Option<&NativeScalarBody>,
    ) -> Self {
        let output_bound = body.and_then(|body| {
            infer_native_scalar_output(body)
                .and_then(|bound| NativeScalarOutputBound::from_inference(body.result(), &bound))
        });
        let status = if output_bound.is_some() {
            "INFERRED"
        } else if body.is_some() {
            "DOMAIN_UNAVAILABLE"
        } else {
            "BODY_UNAVAILABLE"
        };
        Self {
            evaluation_key,
            response_ref,
            body_ref: body.map(|body| body.binding().to_owned()),
            status,
            output_bound,
        }
    }
}

#[derive(Serialize)]
pub(crate) struct NativeCandidateCalls {
    pub(crate) evaluation_key: EvaluationKey,
    pub(crate) response_ref: String,
    pub(crate) result: Option<NativeBooleanCallEvaluation>,
    pub(crate) limitation: Option<String>,
}

#[derive(Serialize)]
#[serde(tag = "status", rename_all = "SCREAMING_SNAKE_CASE")]
enum NativeCandidateCallBoundaries {
    Projected { report: serde_json::Value },
    Unavailable { reason: &'static str },
}

pub(crate) fn inspect_hypothetical_native_body(
    workspace: &CandidateWorkspace,
    selected: NativeCandidateSelection<'_>,
    subject: NativeCandidateSubject<'_>,
    language: &'static str,
    inspect: impl FnOnce(
        &SourceView,
        &NativeObservationBinding,
        &HypotheticalEvaluation,
    ) -> Result<NativeCandidateBody, MigrationError>,
) -> Result<HypotheticalNativeBodyInspection, MigrationError> {
    inspect_hypothetical_native(
        workspace,
        selected,
        subject,
        language,
        NativeAuthorityScope::Observation,
        |view, _, binding, proposal| {
            inspect(view, binding, proposal).map(NativeCandidateAnalysis::Scalar)
        },
    )
}

pub(crate) fn inspect_hypothetical_native_integer_domain(
    workspace: &CandidateWorkspace,
    selected: NativeCandidateSelection<'_>,
    subject: NativeCandidateSubject<'_>,
    language: &'static str,
    inspect: impl FnOnce(
        &SourceView,
        &NativeObservationBinding,
        &HypotheticalEvaluation,
    ) -> Result<NativeCandidateIntegerDomain, MigrationError>,
) -> Result<HypotheticalNativeBodyInspection, MigrationError> {
    inspect_hypothetical_native(
        workspace,
        selected,
        subject,
        language,
        NativeAuthorityScope::Observation,
        |view, _, binding, proposal| {
            inspect(view, binding, proposal).map(NativeCandidateAnalysis::IntegerDomain)
        },
    )
}

pub(crate) fn inspect_hypothetical_native_calls(
    workspace: &CandidateWorkspace,
    selected: NativeCandidateSelection<'_>,
    subject: NativeCandidateSubject<'_>,
    language: &'static str,
    inspect: impl FnOnce(
        &SourceView,
        &NativeObservationBinding,
    ) -> Result<NativeCandidateCalls, MigrationError>,
) -> Result<HypotheticalNativeBodyInspection, MigrationError> {
    inspect_hypothetical_native(
        workspace,
        selected,
        subject,
        language,
        NativeAuthorityScope::Observation,
        |view, _, binding, _| inspect(view, binding).map(NativeCandidateAnalysis::Calls),
    )
}

pub(crate) fn inspect_hypothetical_native_call_boundaries(
    workspace: &CandidateWorkspace,
    selected: NativeCandidateSelection<'_>,
    subject: NativeCandidateSubject<'_>,
    language: &'static str,
    inspect: impl FnOnce(
        &SourceView,
        &NativeObservationBinding,
        &NativeObservationBinding,
    ) -> Result<serde_json::Value, MigrationError>,
) -> Result<HypotheticalNativeBodyInspection, MigrationError> {
    inspect_hypothetical_native(
        workspace,
        selected,
        subject,
        language,
        NativeAuthorityScope::DependenciesWithIntent,
        |view, original, candidate, _| {
            let projection = if original.authority_digest != candidate.authority_digest {
                NativeCandidateCallBoundaries::Unavailable {
                    reason: "ORIGINAL_AUTHORITY_CHANGED",
                }
            } else if original_intent_changed(original, candidate)? {
                NativeCandidateCallBoundaries::Unavailable {
                    reason: "GOVERNING_GRAPH_CHANGED",
                }
            } else {
                NativeCandidateCallBoundaries::Projected {
                    report: inspect(view, original, candidate)?,
                }
            };
            Ok(NativeCandidateAnalysis::CallBoundaries(projection))
        },
    )
}

fn original_intent_changed(
    original: &NativeObservationBinding,
    candidate: &NativeObservationBinding,
) -> Result<bool, MigrationError> {
    match (&original.dependency_intent, &candidate.dependency_intent) {
        (None, None) => Ok(false),
        (Some(left), Some(right)) => {
            Ok(left.digest().map_err(native_error)? != right.digest().map_err(native_error)?)
        }
        _ => Ok(true),
    }
}

fn inspect_hypothetical_native(
    workspace: &CandidateWorkspace,
    selected: NativeCandidateSelection<'_>,
    subject: NativeCandidateSubject<'_>,
    language: &'static str,
    scope: NativeAuthorityScope<'_>,
    inspect: impl FnOnce(
        &SourceView,
        &NativeObservationBinding,
        &NativeObservationBinding,
        &HypotheticalEvaluation,
    ) -> Result<NativeCandidateAnalysis, MigrationError>,
) -> Result<HypotheticalNativeBodyInspection, MigrationError> {
    workspace.inspect_retained_native(
        selected.client,
        selected.candidate,
        selected.cancelled,
        |base, target, proposal| {
            if subject.function.is_empty()
                || subject.function.len() > 240
                || !subject
                    .function
                    .bytes()
                    .enumerate()
                    .all(|(position, byte)| {
                        byte == b'_'
                            || byte.is_ascii_alphabetic()
                            || (position != 0 && byte.is_ascii_digit())
                    })
            {
                return Err(error(
                    "NATIVE_SUBJECT_MISMATCH",
                    "candidate function selector is invalid",
                ));
            }
            if subject.source_path.len() > 4096 {
                return Err(error(
                    "NATIVE_SUBJECT_MISMATCH",
                    "candidate source selector exceeds its path bound",
                ));
            }
            let present = target.bytes(subject.source_path);
            if present.is_none_or(|bytes| digest(bytes) != subject.source_ref) {
                return Err(error(
                    "NATIVE_SUBJECT_MISMATCH",
                    "candidate source does not match the exact selected postimage",
                ));
            }
            let original =
                bind_native_observation_source(base, language, scope).map_err(native_error)?;
            let candidate =
                bind_native_observation_source(target, language, scope).map_err(native_error)?;
            let native = inspect(target, &original, &candidate, proposal)?;
            let (schema, schema_version, comparison) = native.wire_contract();
            Ok(HypotheticalNativeBodyInspection {
                schema,
                schema_version,
                status: "PROPOSED",
                actual_state: false,
                language,
                proposal_ref: proposal.evaluation_ref().into(),
                proposal_digest: proposal.candidate_digest().into(),
                overlay_context_ref: proposal.context_ref().into(),
                original_source_view_ref: base.digest().into(),
                candidate_source_view_ref: target.digest().into(),
                original_authority_ref: original.authority_digest,
                candidate_authority_ref: candidate.authority_digest,
                source_path: subject.source_path.into(),
                source_ref: subject.source_ref.into(),
                function: subject.function.into(),
                comparison,
                runtime_execution: "NOT_RUN",
                actual_certificate: "NOT_ISSUED",
                native,
            })
        },
    )
}

pub(crate) fn native_error(failure: impl std::fmt::Display) -> MigrationError {
    error("NATIVE_OBSERVATION_UNAVAILABLE", failure.to_string())
}
