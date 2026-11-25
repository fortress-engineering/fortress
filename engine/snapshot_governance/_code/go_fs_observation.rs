//! Explicit original-source Go filesystem observations over trusted compiler evidence.

use std::path::Path;

use serde::Serialize;
use serde_json::{Value, json};

use super::{
    GoCollectorPin, GoObservationError, GoPackageSelection, closed_package, observe_bound_exact,
    source_failure,
};
use crate::audit::{NativeAuthorityScope, NativeEffectPolicyBinding};
use crate::implementation_observation::SourceOwnership;
use crate::native_observation::NativeSource;
use crate::portable::{canonical, digest};
use crate::program_semantics::ContextKnowledge;
use crate::program_semantics::go_observation::{
    ExactClosedPackage, GoFilesystemCallResolution, GoFilesystemDisposition,
    GoFilesystemLibraryPin, GoNativeFilesystemObservation, GoStandardOperation,
    admit_go_filesystem, admit_go_standard_call,
};
use crate::project::EvaluationKey;
use crate::semantic_conformance::{
    NativeFilesystemPolicyProjection, project_native_filesystem_policy,
};
use crate::state_effect_analysis::{
    NativeFilesystemBatch, NativeFilesystemBinding, NativeFilesystemCall, NativeFilesystemCallee,
    NativeFilesystemLanguage, NativeFilesystemOperation, NativeFilesystemProjection,
    SummaryContext, go_environment_catalog_source_ref, native_filesystem_catalog_source_ref,
    project_go_environment_reads, project_native_filesystem_effects,
};

/// Independently selected process and packaged standard-library tool context.
///
/// The host verifies the observed executable and its installed export data
/// against the reviewed local standard-library preparation for this platform.
/// In particular the selected recipe builds the standard library without cgo.
/// Untrusted source or a retained receipt cannot create this process premise.
#[derive(Clone, Copy)]
pub struct GoFilesystemHost<'a> {
    /// Exact native executable and bounded independent supervisor selection.
    pub collector: &'a GoCollectorPin<'a>,
    /// Exact independently selected standard package and export-set digests.
    pub library: GoFilesystemLibraryPin<'a>,
}

/// A source-bound filesystem observation and separate scoped lower effect facts.
#[derive(Serialize)]
#[serde(transparent)]
pub struct ActualGoFilesystemEffectObservation(ActualGoStandardEffectObservation);

#[derive(Serialize)]
struct ActualGoStandardEffectObservation {
    #[serde(rename = "$schema")]
    schema: &'static str,
    schema_version: u16,
    runtime_execution: &'static str,
    canonical_finding_or_certificate: &'static str,
    evaluation_key: EvaluationKey,
    native: GoNativeFilesystemObservation,
    effects: Option<Value>,
}

/// Observes explicit standard filesystem operation sites in one closed Go file.
///
/// This uses the original physical capture, the pinned native worker, and the
/// existing Operation Summary catalog. It never runs the observed project.
/// Missing or unsupported native context, unknown upper bounds, and actual
/// execution remain separate. The scoped observation issues no findings,
/// approval, or certificate.
///
/// # Errors
/// Refuses invalid trusted input, malformed producer output and source changes
/// before publication.
pub fn observe_go_filesystem_effects(
    project_root: &Path,
    selection: GoPackageSelection<'_>,
    host: GoFilesystemHost<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
) -> Result<ActualGoFilesystemEffectObservation, GoObservationError> {
    if !qualified_sdk(selection, host) {
        return Err(GoObservationError::UnsupportedContext);
    }
    observe_bound_exact(project_root, selection, |source, manifest| {
        let result = collect_effects(
            source,
            manifest,
            selection,
            host,
            GoEffectScope::Filesystem(None),
            launch,
            |_| (),
        )?;
        Ok(ActualGoFilesystemEffectObservation(result.receipt))
    })
}

/// Explicitly selected Go environment-read evidence over an exact original state.
#[derive(Serialize)]
#[serde(transparent)]
pub struct ActualGoEnvironmentReadObservation(ActualGoStandardEffectObservation);

/// Observes direct calls to the independently resolved standard Go os.LookupEnv.
///
/// The result uses the existing partial Operation Summary. It establishes a
/// conditional positive effect at each verified site, with unknown upper bound.
/// It reads no environment values and supplies no runtime or certification claim.
///
/// # Errors
/// Refuses inexact source, authority, target and SDK inputs and mismatched replies.
pub fn observe_go_environment_reads(
    project_root: &Path,
    selection: GoPackageSelection<'_>,
    host: GoFilesystemHost<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
) -> Result<ActualGoEnvironmentReadObservation, GoObservationError> {
    if !qualified_sdk(selection, host) {
        return Err(GoObservationError::UnsupportedContext);
    }
    observe_bound_exact(project_root, selection, |source, manifest| {
        let result = collect_effects(
            source,
            manifest,
            selection,
            host,
            GoEffectScope::EnvironmentRead(None),
            launch,
            |_| (),
        )?;
        Ok(ActualGoEnvironmentReadObservation(result.receipt))
    })
}

/// An original Module selection attached to observed filesystem effects.
#[derive(Serialize)]
#[serde(transparent)]
pub struct ActualGoFilesystemPolicyObservation(ActualGoStandardPolicyObservation);

/// An original Module selection attached to observed environment-read effects.
#[derive(Serialize)]
#[serde(transparent)]
pub struct ActualGoEnvironmentPolicyObservation(ActualGoStandardPolicyObservation);

impl ActualGoEnvironmentPolicyObservation {
    pub(crate) const fn evaluation_key(&self) -> &EvaluationKey {
        &self.0.native_receipt.evaluation_key
    }
}

#[derive(Serialize)]
struct ActualGoStandardPolicyObservation {
    #[serde(rename = "$schema")]
    schema: &'static str,
    schema_version: u16,
    source_path: String,
    scope: &'static str,
    canonical_conformance: &'static str,
    runtime_reachability: &'static str,
    ownership: Option<SourceOwnership>,
    original_contract_path: Option<String>,
    original_contract_digest: Option<String>,
    authored_policy: Option<NativeFilesystemPolicyProjection>,
    native_receipt: ActualGoStandardEffectObservation,
}

/// Appraises applicable original authored policy at the observed Go source sites.
///
/// It captures one immutable original source and authority for the explicitly
/// selected file. Mechanical or ambiguous ownership does not supply a policy.
/// The result preserves the original effect receipt and reports policy
/// declarations without deriving an execution premise or conformance verdict.
///
/// # Errors
/// Refuses missing or changed original source, mismatched selected path, and
/// invalid trusted compiler context or observations.
pub fn observe_go_filesystem_policy(
    project_root: &Path,
    source_path: &str,
    selection: GoPackageSelection<'_>,
    host: GoFilesystemHost<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
) -> Result<ActualGoFilesystemPolicyObservation, GoObservationError> {
    observe_go_effect_policy(
        project_root,
        source_path,
        selection,
        host,
        GoEffectScope::Filesystem(Some(source_path)),
        launch,
    )
    .map(ActualGoFilesystemPolicyObservation)
}

/// Inspects the original declared Module's policy for exact Go environment-read sites.
///
/// This preserves the observed receipt and uses the existing effective-policy
/// decisions. Reachability and canonical conformance remain unevaluated.
///
/// # Errors
/// Refuses invalid trusted input, a mismatched selected source path, and source
/// or original authority drift before publication.
pub fn observe_go_environment_policy(
    project_root: &Path,
    source_path: &str,
    selection: GoPackageSelection<'_>,
    host: GoFilesystemHost<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
) -> Result<ActualGoEnvironmentPolicyObservation, GoObservationError> {
    observe_go_effect_policy(
        project_root,
        source_path,
        selection,
        host,
        GoEffectScope::EnvironmentRead(Some(source_path)),
        launch,
    )
    .map(ActualGoEnvironmentPolicyObservation)
}

fn observe_go_effect_policy(
    project_root: &Path,
    source_path: &str,
    selection: GoPackageSelection<'_>,
    host: GoFilesystemHost<'_>,
    scope: GoEffectScope<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
) -> Result<ActualGoStandardPolicyObservation, GoObservationError> {
    if !qualified_sdk(selection, host) {
        return Err(GoObservationError::UnsupportedContext);
    }
    let source = NativeSource::capture_with(
        project_root,
        "Go",
        NativeAuthorityScope::AuthoredEffect(source_path),
    )
    .map_err(source_failure)?;
    let owner = source.binding.native_effect_policy.as_ref();
    let report =
        effect_policy_in_capture(&source, owner, source_path, selection, host, scope, launch)?;
    source.revalidate().map_err(source_failure)?;
    Ok(report)
}

pub(crate) fn environment_policy_in_capture(
    source: &NativeSource<'_>,
    owner: Option<&NativeEffectPolicyBinding>,
    source_path: &str,
    selection: GoPackageSelection<'_>,
    host: GoFilesystemHost<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
) -> Result<ActualGoEnvironmentPolicyObservation, GoObservationError> {
    if !qualified_sdk(selection, host) {
        return Err(GoObservationError::UnsupportedContext);
    }
    effect_policy_in_capture(
        source,
        owner,
        source_path,
        selection,
        host,
        GoEffectScope::EnvironmentRead(Some(source_path)),
        launch,
    )
    .map(ActualGoEnvironmentPolicyObservation)
}

fn effect_policy_in_capture(
    source: &NativeSource<'_>,
    owner: Option<&NativeEffectPolicyBinding>,
    source_path: &str,
    selection: GoPackageSelection<'_>,
    host: GoFilesystemHost<'_>,
    scope: GoEffectScope<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
) -> Result<ActualGoStandardPolicyObservation, GoObservationError> {
    let result = collect_effects(
        closed_package(source, selection),
        &source.binding.source_manifest_digest,
        selection,
        host,
        scope,
        launch,
        |effect| {
            owner.map(|binding| project_native_filesystem_policy(effect, binding.policy.as_ref()))
        },
    )?;
    Ok(ActualGoStandardPolicyObservation {
        schema: scope.policy_schema(),
        schema_version: 1,
        source_path: source_path.to_owned(),
        scope: "EXACT_ORIGINAL_DECLARED_MODULE",
        canonical_conformance: "NOT_EVALUATED",
        runtime_reachability: "UNKNOWN",
        ownership: owner.map(|binding| binding.ownership.clone()),
        original_contract_path: owner.map(|binding| binding.contract_path.clone()),
        original_contract_digest: owner.map(|binding| binding.contract_digest.clone()),
        authored_policy: result.projection.flatten(),
        native_receipt: result.receipt,
    })
}

#[derive(Clone, Copy)]
enum GoEffectScope<'a> {
    Filesystem(Option<&'a str>),
    EnvironmentRead(Option<&'a str>),
}

impl<'a> GoEffectScope<'a> {
    const fn selected_source(self) -> Option<&'a str> {
        match self {
            Self::Filesystem(path) | Self::EnvironmentRead(path) => path,
        }
    }

    const fn policy_schema(self) -> &'static str {
        match self {
            Self::Filesystem(_) => "urn:fortress:derived:v1:go-filesystem-policy",
            Self::EnvironmentRead(_) => "urn:fortress:derived:v1:go-environment-read-policy",
        }
    }

    const fn model(self) -> (&'static str, &'static str, NativeFilesystemOperation) {
        match self {
            Self::Filesystem(_) => (
                "urn:fortress:derived:v1:go-filesystem-effects",
                "fortress-go-filesystem-effect-v1",
                NativeFilesystemOperation::GoOsWriteFile,
            ),
            Self::EnvironmentRead(_) => (
                "urn:fortress:derived:v1:go-environment-read-effects",
                "fortress-go-environment-read-effect-v1",
                NativeFilesystemOperation::GoOsLookupEnv,
            ),
        }
    }
}

struct GoEffectCapture<T> {
    receipt: ActualGoStandardEffectObservation,
    projection: Option<T>,
}

fn collect_effects<T>(
    source: ExactClosedPackage<'_>,
    manifest: &str,
    selection: GoPackageSelection<'_>,
    host: GoFilesystemHost<'_>,
    scope: GoEffectScope<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
    inspect: impl FnOnce(&NativeFilesystemProjection<'_>) -> T,
) -> Result<GoEffectCapture<T>, GoObservationError> {
    let plan = match scope {
        GoEffectScope::Filesystem(_) => admit_go_filesystem(source, host.collector, host.library)?,
        GoEffectScope::EnvironmentRead(_) => admit_go_standard_call(
            source,
            host.collector,
            host.library,
            GoStandardOperation::LookupEnv,
        )?,
    };
    if scope
        .selected_source()
        .is_some_and(|path| path != plan.source_path())
    {
        return Err(GoObservationError::UnsupportedContext);
    }
    let native = plan.verify(host.collector, &launch(plan.request_bytes())?)?;
    let (schema, context_edition, operation) = scope.model();
    let catalog_ref = match scope {
        GoEffectScope::Filesystem(_) => native_filesystem_catalog_source_ref(),
        GoEffectScope::EnvironmentRead(_) => go_environment_catalog_source_ref(),
    };
    let effect_context = canonical(&json!(
        [context_edition, native.binding_ref(), catalog_ref,]
    ))
    .map_err(|_| GoObservationError::WireEncoding)?;
    let evaluation_key =
        EvaluationKey::new(manifest, digest(&effect_context), source.authority_digest);
    let (effects, projection) = if native.disposition() == GoFilesystemDisposition::Observed {
        let bytes = source
            .source
            .bytes(native.source_path())
            .ok_or(GoObservationError::InvalidResponse)?;
        let evaluation_ref = evaluation_key.digest();
        let binding = NativeFilesystemBinding {
            snapshot_fingerprint: source.source_fingerprint,
            source_view_sha256: source.source.digest(),
            authority_sha256: source.authority_digest,
            evaluation_sha256: &evaluation_ref,
            source_path: native.source_path(),
            source_sha256: native.source_ref(),
        };
        let (effects, projected) =
            project_sites(&native, bytes, binding, selection, host, operation, inspect)?;
        (Some(effects), Some(projected))
    } else {
        (None, None)
    };
    Ok(GoEffectCapture {
        receipt: ActualGoStandardEffectObservation {
            schema,
            schema_version: 1,
            runtime_execution: "NOT_RUN",
            canonical_finding_or_certificate: "NOT_ISSUED",
            evaluation_key,
            native,
            effects,
        },
        projection,
    })
}

// These are the independently qualified standard package sources and the
// matching embedded gc export sets. A valid digest supplied by the host does
// not extend the supported Operation Summary execution context.
fn qualified_sdk(selection: GoPackageSelection<'_>, host: GoFilesystemHost<'_>) -> bool {
    let (source, exports) = match (
        selection.target_os,
        selection.target_arch,
        host.collector.go_toolchain,
    ) {
        ("linux", "amd64", "go1.22.2") => (
            "sha256:f303ff6f8d3d1c289200cd4ec875383db41fa256582cf573e9e24cd02043523f",
            "sha256:ad593385ff54ba4a158d464bc9d9ef87bf9a13f3ad26d63f5f5f26c2452aa377",
        ),
        ("windows", "amd64", "go1.22.12") => (
            "sha256:8f61ebb242bc4c60ebcaf6a96015ff67d0ac84d3441da63bd6c185eda13fc226",
            "sha256:4ff2871ac521be941d7da0eaef51d1a90a6e30a504774a8b043a03943e1798bc",
        ),
        _ => return false,
    };
    source == host.library.package_source_ref && exports == host.library.export_set_ref
}

fn project_sites<T>(
    native: &GoNativeFilesystemObservation,
    bytes: &[u8],
    binding: NativeFilesystemBinding<'_>,
    selection: GoPackageSelection<'_>,
    host: GoFilesystemHost<'_>,
    operation: NativeFilesystemOperation,
    inspect: impl FnOnce(&NativeFilesystemProjection<'_>) -> T,
) -> Result<(Value, T), GoObservationError> {
    let declaration_sha256 = native
        .declaration_ref()
        .ok_or(GoObservationError::InvalidResponse)?;
    let context = SummaryContext {
        source_digest: ContextKnowledge::Known(host.library.package_source_ref.into()),
        version: ContextKnowledge::Known(host.collector.go_toolchain.into()),
        target: ContextKnowledge::Known(format!(
            "{}/{}",
            selection.target_os, selection.target_arch
        )),
        features: ContextKnowledge::Known(vec!["cgo-disabled".into(), "local-stdlib".into()]),
        type_bindings: ContextKnowledge::Known(Vec::new()),
    };
    let calls: Vec<_> = native
        .calls()
        .iter()
        .map(|site| {
            let callee = match site.resolution() {
                GoFilesystemCallResolution::ResolvedStandardLibrary => {
                    NativeFilesystemCallee::ResolvedStandardLibrary {
                        operation,
                        declaration_sha256,
                        summary_context: &context,
                    }
                }
                GoFilesystemCallResolution::LocalOrShadowed => {
                    NativeFilesystemCallee::LocalOrShadowed
                }
                GoFilesystemCallResolution::Unresolved => NativeFilesystemCallee::Unresolved,
            };
            NativeFilesystemCall {
                start_byte: site.start_byte(),
                end_byte: site.end_byte(),
                callee,
            }
        })
        .collect();
    let batch = NativeFilesystemBatch {
        language: NativeFilesystemLanguage::Go,
        binding,
        observation_sha256: native.response_ref(),
        calls: &calls,
    };
    let projection = if operation == NativeFilesystemOperation::GoOsLookupEnv {
        project_go_environment_reads(binding, bytes, &batch)
    } else {
        project_native_filesystem_effects(binding, bytes, &batch)
    }
    .map_err(|failure| GoObservationError::Execution(failure.to_string()))?;
    let inspected = inspect(&projection);
    let serialized =
        serde_json::to_value(projection).map_err(|_| GoObservationError::WireEncoding)?;
    Ok((serialized, inspected))
}
