//! Explicit actual-state Go observation supervision owned by Snapshot Governance.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::Serialize;

use crate::audit::{NativeAuthorityScope, NativeObservationBinding};
use crate::candidate::{
    CandidateWorkspace, HypotheticalNativeBodyInspection, NativeCandidateBody,
    NativeCandidateCalls, NativeCandidateIntegerDomain, NativeCandidateSelection,
    NativeCandidateSubject, inspect_hypothetical_native_body,
    inspect_hypothetical_native_call_boundaries, inspect_hypothetical_native_calls,
    inspect_hypothetical_native_integer_domain, native_error,
};
use crate::implementation_observation::{
    NativeDependencyBatch, NativeDependencyContext, NativeDependencyEndpoint, NativeDependencyFile,
    NativeDependencyLanguage, NativeDependencyOccurrence, NativeDependencyTarget,
    NativeDependencyUnresolved, ObservedImplementation, SourceOwnership, SourceOwnershipDiagnostic,
    adapt_native_dependencies,
};
use crate::information_flow::NativeScalarFlowObservation;
use crate::migration_governance::MigrationError;
use crate::native_observation::{
    NativeOwnershipProjectionKind, NativeSource, NativeSourceError, project_native_call_ownership,
    project_native_call_sensitivity, project_native_call_topology,
};
use crate::observation::SourceView;
use crate::program_semantics::go_observation::{
    ExactClosedPackage, GoNativeBodyObservation, admit_go, admit_go_build, admit_go_module,
    admit_go_tests, admit_go_workspace, admit_go_workspace_v5, admit_go_workspace_v6,
    admit_go_workspace_v7, admit_go_workspace_v8, admit_go_workspace_v9,
};
use crate::program_semantics::native_body::{
    NativeCallTopology, NativeScalarBody, inspect_native_call_topology,
};
use crate::semantic_analysis::{NativeBooleanSensitivity, analyze_native_boolean_calls};

#[path = "go_body_domains.rs"]
mod body_domains;

#[path = "go_fs_observation.rs"]
mod filesystem;
pub use body_domains::ActualGoNativeBodyObservation;
pub(crate) use filesystem::environment_policy_in_capture as go_environment_policy_in_capture;
pub use filesystem::{
    ActualGoEnvironmentPolicyObservation, ActualGoEnvironmentReadObservation,
    ActualGoFilesystemEffectObservation, ActualGoFilesystemPolicyObservation, GoFilesystemHost,
    observe_go_environment_policy, observe_go_environment_reads, observe_go_filesystem_effects,
    observe_go_filesystem_policy,
};

#[path = "go_callable.rs"]
mod callable;
pub use callable::{
    GoCallableHost, GoCallableSelection, observe_go_authored_call_return,
    observe_go_authored_native_return, observe_go_linked_callable,
};
pub(crate) use callable::{
    abrupt_control_from_capture, calls_from_capture, linked_callable_from_capture,
};

pub use crate::program_semantics::go_observation::GoFilesystemLibraryPin;
pub use crate::program_semantics::go_observation::{
    GoBuildContext, GoBuildTestMode, GoCollectorPin, GoModuleSelection, GoNativeBuildObservation,
    GoNativeModuleObservation, GoNativeObservation, GoNativeTestObservation,
    GoNativeWorkspaceObservation, GoObservationError, GoSelectedTest, GoSelectedTestInventory,
    GoTypeComparison, GoTypeSelector, GoWorkspaceMember, GoWorkspaceSelection,
};

/// Independently selected observation context for a closed Go source directory.
#[derive(Clone, Copy)]
pub struct GoPackageSelection<'a> {
    /// Exact repository-relative directory, with an empty value for the root.
    pub directory: &'a str,
    /// Explicit Go package identity within the selected closed context.
    pub package_path: &'a str,
    /// Go language version, independently selected for this observation.
    pub go_version: &'a str,
    /// Exact selected target operating system.
    pub target_os: &'a str,
    /// Exact selected target architecture.
    pub target_arch: &'a str,
}

/// Observes one exact Go source directory through an explicit trusted host.
///
/// The host must verify and supervise the selected executable outside the
/// repository. Return stdout only after successful bounded process exit under
/// the exact supplied pin. This boundary does no implicit execution and grants
/// no reuse, finding, conformance, or certification authority.
///
/// # Errors
/// Refuses unsafe, unsupported, oversized, or changed inputs and any process
/// response that does not match the admitted source and wire identities.
pub fn observe_go_native(
    project_root: &Path,
    selection: GoPackageSelection<'_>,
    collector: &GoCollectorPin<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
) -> Result<GoNativeObservation, GoObservationError> {
    observe_exact(project_root, selection, |source| {
        let admitted = admit_go(source, collector)?;
        let output = launch(admitted.request_bytes())?;
        admitted.verify(collector, &output)
    })
}

/// Observes the build-selected content of one closed Go source directory.
///
/// The caller must independently select and verify the v2 classifier, its
/// target build context and process environment. The receipt is standalone
/// native observation, without PSM, runtime or certification authority.
///
/// # Errors
/// Refuses nonexact inputs and any v2 classifier response that fails admission.
pub fn observe_go_native_build(
    project_root: &Path,
    selection: GoPackageSelection<'_>,
    build_context: GoBuildContext,
    collector: &GoCollectorPin<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
) -> Result<GoNativeBuildObservation, GoObservationError> {
    observe_exact(project_root, selection, |source| {
        let admitted = admit_go_build(source, collector, build_context)?;
        let output = launch(admitted.request_bytes())?;
        admitted.verify(collector, &output)
    })
}

/// Observes exact selected Go test declarations through a separately pinned worker.
///
/// Test declarations and file-selection evidence are compile-free observations.
/// The original physical source and governing authority are revalidated before
/// publication. No execution, coverage or verification relationship follows.
///
/// # Errors
/// Refuses unsafe, stale, unsupported or oversized inputs and mismatched worker output.
pub fn observe_go_native_tests(
    project_root: &Path,
    selection: GoPackageSelection<'_>,
    build_context: GoBuildContext,
    collector: &GoCollectorPin<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
) -> Result<GoNativeTestObservation, GoObservationError> {
    observe_exact(project_root, selection, |source| {
        let admitted = admit_go_tests(source, collector, build_context)?;
        let output = launch(admitted.request_bytes())?;
        admitted.verify_tests(collector, &output)
    })
}

// Keep the complete repository binding. Only the per-package Go request
// excludes independent Rust inputs, just as the production inventory does.
fn workspace_test_view(
    source: &SourceView,
    directory: &str,
    definition: &str,
) -> Result<SourceView, GoObservationError> {
    // A test-only descendant can have no manifest of its own yet still
    // belong to a nested module. Check before projecting away its ancestors.
    let member = definition
        .strip_suffix("/go.mod")
        .ok_or(GoObservationError::UnsupportedContext)?;
    if crate::program_semantics::go_observation::nested_module_root(source, directory, member)?
        .is_some()
    {
        return Err(GoObservationError::UnsupportedContext);
    }
    let mut files = Vec::new();
    for (path, bytes) in source.files() {
        let Some((parent, name)) = path.rsplit_once('/') else {
            continue;
        };
        if parent != directory
            || path == definition
            // Only the selected module's checksum is a manifest input. Its
            // bytes remain in the enclosing source view for revalidation.
            || (name == "go.sum" && definition.rsplit_once('/') == Some((parent, "go.mod")))
            || crate::program_semantics::go_observation::independent_rust_input(name)
        {
            continue;
        }
        // An embedded Rust file would no longer be independent of the Go build.
        if bytes
            .windows(b"go:embed".len())
            .any(|window| window == b"go:embed")
        {
            return Err(GoObservationError::UnsupportedContext);
        }
        files.push((path.clone(), bytes.clone()));
    }
    SourceView::from_bytes(files).map_err(|_| GoObservationError::UnsupportedContext)
}

/// Observes tests in one verified v8 workspace library package.
///
/// The workspace receipt authenticates the root `go.work`, module `go.mod`,
/// package location, source view and production build context. This function
/// projects only that package's ordinary files into the separate native test
/// selection context, then revalidates the unchanged complete project source.
///
/// # Errors
/// Refuses stale or foreign workspace receipts, changed source, mismatched
/// build context or worker, unsupported package files, and malformed output.
pub fn observe_go_workspace_native_tests(
    project_root: &Path,
    workspace: &GoNativeWorkspaceObservation,
    package_path: &str,
    build_context: GoBuildContext,
    collector: &GoCollectorPin<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
) -> Result<GoNativeTestObservation, GoObservationError> {
    let source = NativeSource::capture(project_root, "Go").map_err(source_failure)?;
    if !workspace.matches_actual_source(source.view.digest(), &source.binding.authority_digest) {
        return Err(GoObservationError::SourceChanged);
    }
    let (directory, module_definition, go_version, target_os, target_arch) = workspace
        .selected_library_test_context(package_path, &build_context, collector.go_toolchain)?;
    let package_view = workspace_test_view(&source.view, &directory, module_definition)?;
    let selection = GoPackageSelection {
        directory: &directory,
        package_path,
        go_version,
        target_os,
        target_arch,
    };
    let admitted = admit_go_tests(
        scoped_package(&package_view, &source.binding, selection, true),
        collector,
        build_context,
    )?;
    let output = launch(admitted.request_bytes())?;
    let observation = admitted.verify_tests(collector, &output)?;
    source.revalidate().map_err(source_failure)?;
    Ok(observation)
}

/// Observes native tests in one authored Go workspace package, including test-only packages.
///
/// The strict root workspace and member definitions derive the package directory
/// from exact captured source. This does not by itself establish the complete
/// native package set; a pinned native listing must be reconciled separately.
///
/// # Errors
/// Refuses changed source, unsupported authored workspace or package context,
/// missing package source, invalid test selection and malformed worker output.
pub fn observe_go_authored_workspace_native_tests(
    project_root: &Path,
    module_path: &str,
    package_path: &str,
    (target_os, target_arch): (&str, &str),
    build_context: GoBuildContext,
    collector: &GoCollectorPin<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
) -> Result<GoNativeTestObservation, GoObservationError> {
    let source =
        NativeSource::capture_with(project_root, "Go", NativeAuthorityScope::TestDiscovery)
            .map_err(source_failure)?;
    let modules =
        crate::program_semantics::go_observation::authored_workspace_modules(&source.view)?;
    let member = modules
        .iter()
        .find(|member| member.module_path() == module_path)
        .ok_or(GoObservationError::UnsupportedContext)?;
    let suffix = if package_path == module_path {
        ""
    } else {
        package_path
            .strip_prefix(module_path)
            .and_then(|remaining| remaining.strip_prefix('/'))
            .filter(|remaining| !remaining.is_empty())
            .ok_or(GoObservationError::UnsupportedContext)?
    };
    let directory = if suffix.is_empty() {
        member.directory().to_owned()
    } else {
        format!("{}/{}", member.directory(), suffix)
    };
    let definition = format!("{}/go.mod", member.directory());
    let package_view = workspace_test_view(&source.view, &directory, &definition)?;
    let selection = GoPackageSelection {
        directory: &directory,
        package_path,
        go_version: "go1.22",
        target_os,
        target_arch,
    };
    let admitted = admit_go_tests(
        scoped_package(&package_view, &source.binding, selection, true),
        collector,
        build_context,
    )?;
    let output = launch(admitted.request_bytes())?;
    let observation = admitted.verify_tests(collector, &output)?;
    source.revalidate().map_err(source_failure)?;
    Ok(observation)
}

/// Observes an exact module and reachable ordinary local libraries through a pinned worker.
///
/// # Errors
/// Refuses unsupported or changed actual source, unclosed module inputs, and
/// malformed, stale, or incompatible worker output.
pub fn observe_go_native_module(
    project_root: &Path,
    selected: GoModuleSelection<'_>,
    build_context: GoBuildContext,
    collector: &GoCollectorPin<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
) -> Result<GoNativeModuleObservation, GoObservationError> {
    observe_exact(project_root, module_entry(selected), |source| {
        let admitted = admit_go_module(source, selected, collector, build_context)?;
        let output = launch(admitted.request_bytes())?;
        admitted.verify(collector, &output)
    })
}

/// Observes one exact Go workspace with cross-module local package resolution.
///
/// # Errors
/// Refuses unsupported source, workspace, host or build context; malformed or
/// stale worker output; and source drift during execution.
pub fn observe_go_native_workspace(
    project_root: &Path,
    selected: GoWorkspaceSelection<'_>,
    build_context: GoBuildContext,
    collector: &GoCollectorPin<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
) -> Result<GoNativeWorkspaceObservation, GoObservationError> {
    observe_go_native_workspace_version(project_root, selected, build_context, collector, launch, 4)
}

/// Observes one exact Go workspace with caller-bound v5 call sites.
///
/// # Errors
/// Refuses unsupported source, workspace, host or build context; malformed or
/// stale worker output; and source drift during execution.
pub fn observe_go_native_workspace_v5(
    project_root: &Path,
    selected: GoWorkspaceSelection<'_>,
    build_context: GoBuildContext,
    collector: &GoCollectorPin<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
) -> Result<GoNativeWorkspaceObservation, GoObservationError> {
    observe_go_native_workspace_version(project_root, selected, build_context, collector, launch, 5)
}

/// Observes one exact Go workspace with compiler-qualified v6 method receivers.
///
/// # Errors
/// Refuses unsupported source, host, context, stale or malformed worker output.
pub fn observe_go_native_workspace_v6(
    project_root: &Path,
    selected: GoWorkspaceSelection<'_>,
    build_context: GoBuildContext,
    collector: &GoCollectorPin<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
) -> Result<GoNativeWorkspaceObservation, GoObservationError> {
    observe_go_native_workspace_version(project_root, selected, build_context, collector, launch, 6)
}

/// Observes every selected pure Go library package in one exact v7 workspace.
///
/// # Errors
/// Refuses unsupported source, host, context, incomplete or malformed worker output.
pub fn observe_go_native_workspace_v7(
    project_root: &Path,
    selected: GoWorkspaceSelection<'_>,
    build_context: GoBuildContext,
    collector: &GoCollectorPin<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
) -> Result<GoNativeWorkspaceObservation, GoObservationError> {
    observe_go_native_workspace_version(project_root, selected, build_context, collector, launch, 7)
}

/// Observes compiler-bound source declarations across one exact v8 workspace.
///
/// # Errors
/// Refuses unsupported source, host, context, incomplete or malformed worker output.
pub fn observe_go_native_workspace_v8(
    project_root: &Path,
    selected: GoWorkspaceSelection<'_>,
    build_context: GoBuildContext,
    collector: &GoCollectorPin<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
) -> Result<GoNativeWorkspaceObservation, GoObservationError> {
    observe_go_native_workspace_version(project_root, selected, build_context, collector, launch, 8)
}

/// Observes selected Go workspace packages with pinned standard-library export types.
///
/// # Errors
/// Refuses unsupported source, host, context, export set, or malformed worker output.
pub fn observe_go_native_workspace_v9(
    project_root: &Path,
    selected: GoWorkspaceSelection<'_>,
    build_context: GoBuildContext,
    collector: &GoCollectorPin<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
) -> Result<GoNativeWorkspaceObservation, GoObservationError> {
    observe_go_native_workspace_version(project_root, selected, build_context, collector, launch, 9)
}

fn observe_go_native_workspace_version(
    project_root: &Path,
    selected: GoWorkspaceSelection<'_>,
    build_context: GoBuildContext,
    collector: &GoCollectorPin<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
    version: u16,
) -> Result<GoNativeWorkspaceObservation, GoObservationError> {
    let entry = GoPackageSelection {
        directory: "",
        package_path: selected.entry_path,
        go_version: "go1.22",
        target_os: selected.target_os,
        target_arch: selected.target_arch,
    };
    observe_exact(project_root, entry, |source| {
        let admitted = match version {
            4 => admit_go_workspace(source, selected, collector, build_context)?,
            5 => admit_go_workspace_v5(source, selected, collector, build_context)?,
            6 => admit_go_workspace_v6(source, selected, collector, build_context)?,
            7 => admit_go_workspace_v7(source, selected, collector, build_context)?,
            8 => admit_go_workspace_v8(source, selected, collector, build_context)?,
            9 => admit_go_workspace_v9(source, selected, collector, build_context)?,
            _ => return Err(GoObservationError::UnsupportedContext),
        };
        let output = launch(admitted.request_bytes())?;
        admitted.verify(collector, &output)
    })
}

/// Projects the exact Go module's verified imports through authored Module ownership.
///
/// The same pinned Go v3 worker observes the same physical inputs. Only its
/// admitted selected package files can support positive source observations.
/// Runtime behavior and assessment remain outside this report.
///
/// # Errors
/// Refuses invalid source or host context, source drift, invalid output, or a
/// result over the bounded report limit.
pub fn observe_go_module_dependencies(
    project_root: &Path,
    selected: GoModuleSelection<'_>,
    build_context: GoBuildContext,
    collector: &GoCollectorPin<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
) -> Result<Vec<u8>, GoObservationError> {
    collect_go_module_dependencies(
        project_root,
        selected,
        build_context,
        collector,
        launch,
        false,
    )
}

/// Compares admitted positive Go Module edges with the exact original CCG.
/// The report does not authorize changes or establish any missing edge.
///
/// # Errors
/// Returns the same source, transport, and output errors as dependency inspection.
pub fn observe_go_module_dependency_intent(
    project_root: &Path,
    selected: GoModuleSelection<'_>,
    build_context: GoBuildContext,
    collector: &GoCollectorPin<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
) -> Result<Vec<u8>, GoObservationError> {
    collect_go_module_dependencies(
        project_root,
        selected,
        build_context,
        collector,
        launch,
        true,
    )
}

fn collect_go_module_dependencies(
    project_root: &Path,
    selected: GoModuleSelection<'_>,
    build_context: GoBuildContext,
    collector: &GoCollectorPin<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
    with_intent: bool,
) -> Result<Vec<u8>, GoObservationError> {
    let scope = if with_intent {
        NativeAuthorityScope::DependenciesWithIntent
    } else {
        NativeAuthorityScope::Dependencies
    };
    let source = NativeSource::capture_with(project_root, "Go", scope).map_err(source_failure)?;
    let admitted = admit_go_module(
        closed_package(&source, module_entry(selected)),
        selected,
        collector,
        build_context,
    )?;
    let output = launch(admitted.request_bytes())?;
    let receipt = admitted.verify(collector, &output)?;
    let (input, diagnostics) = source
        .dependency_input(admitted.dependency_paths())
        .map_err(source_failure)?;
    let context = NativeDependencyContext {
        snapshot_fingerprint: &source.binding.source_fingerprint,
        source_view_sha256: source.view.digest(),
        authority_sha256: &source.binding.authority_digest,
        context_sha256: admitted.dependency_context(),
    };
    let mut intent = None;
    let dependencies = admitted.project_dependencies(&input, context, &receipt, |observed| {
        if with_intent {
            intent = Some(
                source
                    .compare_dependency_intent(Some(observed))
                    .map_err(|_| GoObservationError::WireEncoding)?,
            );
        }
        Ok(())
    })?;
    let report = GoDependencyInspection {
        schema: "urn:fortress:derived:v1:go-source-dependency-inspection",
        schema_version: 1,
        source_manifest_sha256: &source.binding.source_manifest_digest,
        scope: "SCOPED_SOURCE_OBSERVATION",
        native_receipt: &receipt,
        ownership_diagnostics: diagnostics,
        dependencies,
    };

    let report = serde_json::to_value(report).map_err(|_| GoObservationError::WireEncoding)?;
    let report = if with_intent {
        let comparison = match intent {
            Some(result) => result,
            None => source
                .compare_dependency_intent(None)
                .map_err(|_| GoObservationError::WireEncoding)?,
        };
        serde_json::json!({
            "$schema": "urn:fortress:derived:v1:native-source-dependency-intent",
            "schema_version": 1,
            "scope": "OBSERVED_EDGES_ONLY",
            "evidence": report,
            "comparison": comparison,
        })
    } else {
        report
    };
    let bytes =
        crate::portable::canonical(&report).map_err(|_| GoObservationError::WireEncoding)?;
    if bytes.len() > 2 << 20 {
        return Err(GoObservationError::ResourceLimit);
    }
    source.revalidate().map_err(source_failure)?;
    Ok(bytes)
}

/// Projects exact cross-module Go workspace imports into shared Implementation Observation.
///
/// The pinned worker and original authored Module graph are independently bound.
/// An unselected package never establishes an absent dependency.
///
/// # Errors
/// Refuses source or authority drift, unverified worker output, ownership
/// ambiguity, unsupported context, and an excessive report.
pub fn observe_go_workspace_dependencies(
    project_root: &Path,
    selected: GoWorkspaceSelection<'_>,
    build_context: GoBuildContext,
    collector: &GoCollectorPin<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
) -> Result<Vec<u8>, GoObservationError> {
    let evidence = observe_go_workspace_snapshot_evidence(
        project_root,
        selected,
        build_context,
        collector,
        launch,
    )?;
    let report = GoDependencyInspection {
        schema: "urn:fortress:derived:v2:go-source-dependency-inspection",
        schema_version: 2,
        source_manifest_sha256: &evidence.source.binding.source_manifest_digest,
        scope: "SCOPED_SOURCE_OBSERVATION",
        native_receipt: &evidence.receipt,
        ownership_diagnostics: &evidence.ownership_diagnostics,
        dependencies: evidence.dependencies,
    };
    let report = serde_json::to_value(report).map_err(|_| GoObservationError::WireEncoding)?;
    let report =
        crate::portable::canonical(&report).map_err(|_| GoObservationError::WireEncoding)?;
    if report.len() > 2 << 20 {
        return Err(GoObservationError::ResourceLimit);
    }
    evidence.source.revalidate().map_err(source_failure)?;
    Ok(report)
}

pub(crate) struct GoWorkspaceSnapshotEvidence<'a> {
    pub(crate) source: NativeSource<'a>,
    pub(crate) receipt: GoNativeWorkspaceObservation,
    pub(crate) dependencies: Option<serde_json::Value>,
    pub(crate) observed: Option<ObservedImplementation>,
    pub(crate) native_ownerships: Vec<SourceOwnership>,
    pub(crate) ownership_diagnostics: Vec<SourceOwnershipDiagnostic>,
}

impl GoWorkspaceSnapshotEvidence<'_> {
    pub(crate) fn admit_test_imports(
        &mut self,
        inventories: &[GoSelectedTestInventory],
        modules: &[&str],
    ) -> Result<(), GoObservationError> {
        WorkspaceTestImports {
            view: &self.source.view,
            binding: &self.source.binding,
            receipt: &self.receipt,
            observed: &mut self.observed,
        }
        .admit_test_imports(inventories, modules)
    }
}
struct WorkspaceTestImports<'a> {
    view: &'a SourceView,
    binding: &'a NativeObservationBinding,
    receipt: &'a GoNativeWorkspaceObservation,
    observed: &'a mut Option<ObservedImplementation>,
}
impl WorkspaceTestImports<'_> {
    fn checked_test_packages<'a>(
        &self,
        inventories: &'a [GoSelectedTestInventory],
    ) -> Result<BTreeMap<&'a str, Vec<NativeDependencyFile<'a>>>, GoObservationError> {
        let packages = inventories
            .iter()
            .map(|inventory| {
                (
                    inventory.package_path(),
                    inventory
                        .production_files()
                        .iter()
                        .map(|file| NativeDependencyFile {
                            path: file.path(),
                            sha256: file.source_digest(),
                        })
                        .collect::<Vec<_>>(),
                )
            })
            .collect::<BTreeMap<_, _>>();
        if packages.len() != inventories.len() {
            return Err(GoObservationError::InvalidResponse);
        }
        for inventory in inventories {
            if inventory
                .profiles
                .iter()
                .any(|profile| profile.generated != self.receipt.generated_source(&profile.path))
            {
                return Err(GoObservationError::InvalidResponse);
            }
            for file in inventory.production_files() {
                if file.generated != self.receipt.generated_source(file.path()) {
                    return Err(GoObservationError::InvalidResponse);
                }
                if self.view.bytes(file.path()).is_none_or(|bytes| {
                    crate::affected_analysis::sha256(bytes) != file.source_digest()
                }) {
                    return Err(GoObservationError::SourceChanged);
                }
            }
            for import in inventory.imports() {
                if self.view.bytes(import.source_path()).is_none_or(|bytes| {
                    crate::affected_analysis::sha256(bytes) != import.source_digest()
                }) {
                    return Err(GoObservationError::SourceChanged);
                }
            }
        }
        Ok(packages)
    }
    fn test_import_digest(
        &self,
        inventories: &[GoSelectedTestInventory],
        uses_replacement: bool,
    ) -> String {
        let mut identity = inventories
            .iter()
            .map(|inventory| {
                format!(
                    "{}:{}:{}",
                    inventory.package_path(),
                    inventory.source_binding(),
                    inventory.native_list_digest()
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
        if uses_replacement {
            identity.push('\n');
            identity.push_str(&self.receipt.dependency_receipt_identity());
        }
        crate::affected_analysis::sha256(identity.as_bytes())
    }

    /// Adds compiler-selected Test imports through the existing native dependency adapter.
    fn admit_test_imports(
        &mut self,
        inventories: &[GoSelectedTestInventory],
        workspace_modules: &[&str],
    ) -> Result<(), GoObservationError> {
        if !matches!(self.receipt.schema_version(), 8 | 9) || !self.receipt.is_observed() {
            return Err(GoObservationError::UnsupportedContext);
        }
        let packages = self.checked_test_packages(inventories)?;
        let replacements = self.receipt.replacement_sources()?;
        if replacements.keys().any(|path| packages.contains_key(path)) {
            return Err(GoObservationError::InvalidResponse);
        }
        let mut uses_replacement = false;
        let mut paths = BTreeSet::new();
        let mut endpoints = Vec::new();
        for inventory in inventories {
            for import in inventory.imports() {
                paths.insert(import.source_path());
                let replacement = replacements.get(import.path());
                uses_replacement |= replacement.is_some();
                let Some(target) = packages.get(import.path()).or(replacement) else {
                    // Go's native compiler validated external and standard imports;
                    // they do not identify an authored workspace Module target.
                    if workspace_modules.iter().any(|module| {
                        import.path() == *module
                            || import
                                .path()
                                .strip_prefix(*module)
                                .is_some_and(|tail| tail.starts_with('/'))
                    }) {
                        return Err(GoObservationError::UnsupportedContext);
                    }
                    continue;
                };
                for file in target {
                    paths.insert(file.path);
                }
                let target = if target.is_empty() {
                    NativeDependencyTarget::Unresolved(
                        NativeDependencyUnresolved::UnsupportedContext,
                    )
                } else {
                    NativeDependencyTarget::GoClosedPackage(target)
                };
                endpoints.push(NativeDependencyEndpoint {
                    occurrence: NativeDependencyOccurrence {
                        file: NativeDependencyFile {
                            path: import.source_path(),
                            sha256: import.source_digest(),
                        },
                        start_byte: import.start_byte(),
                        end_byte: import.end_byte(),
                        reference: import.path(),
                    },
                    target,
                });
            }
        }
        let references = self.receipt.internal_test_references(inventories)?;
        let mut bodies = BTreeSet::new();
        let mut included_packages = BTreeSet::new();
        for (occurrence, evidence) in references {
            let target = packages
                .get(occurrence.reference)
                .filter(|files| !files.is_empty())
                .ok_or(GoObservationError::InvalidResponse)?;
            paths.insert(occurrence.file.path);
            bodies.insert(evidence);
            if included_packages.insert(occurrence.reference) {
                paths.extend(target.iter().map(|file| file.path));
            }
            endpoints.push(NativeDependencyEndpoint {
                occurrence,
                target: NativeDependencyTarget::GoClosedPackage(target),
            });
        }
        let mut context_digest = self.test_import_digest(inventories, uses_replacement);
        if !bodies.is_empty() {
            let material = format!(
                "go-test-package-references-v1\n{context_digest}\n{}\n{}",
                self.receipt.dependency_receipt_identity(),
                bodies.iter().copied().collect::<Vec<_>>().join("\n")
            );
            context_digest = crate::affected_analysis::sha256(material.as_bytes());
        }
        self.project_test_references(
            paths,
            &endpoints,
            &context_digest,
            if bodies.is_empty() { "0.1.0" } else { "0.2.0" },
        )
    }

    fn project_test_references(
        &mut self,
        paths: BTreeSet<&str>,
        endpoints: &[NativeDependencyEndpoint<'_>],
        context_digest: &str,
        version: &str,
    ) -> Result<(), GoObservationError> {
        let (input, diagnostics) =
            crate::native_observation::dependency_input(self.view, self.binding, paths)
                .map_err(source_failure)?;
        if endpoints.iter().any(|endpoint| {
            diagnostics
                .iter()
                .any(|diagnostic| diagnostic.source_path() == endpoint.occurrence.file.path)
        }) {
            return Err(GoObservationError::UnsupportedContext);
        }
        let context = NativeDependencyContext {
            snapshot_fingerprint: &self.binding.source_fingerprint,
            source_view_sha256: self.view.digest(),
            authority_sha256: &self.binding.authority_digest,
            context_sha256: context_digest,
        };
        let admitted = NativeDependencyBatch {
            language: NativeDependencyLanguage::Go,
            context,
            observation_sha256: context_digest,
            endpoints,
        };
        let projection = adapt_native_dependencies(&input, context, &admitted)
            .map_err(|_| GoObservationError::InvalidResponse)?;
        let existing = self
            .observed
            .as_ref()
            .ok_or(GoObservationError::UnsupportedContext)?;
        let mut facts = existing.observations().to_vec();
        facts.extend_from_slice(projection.observation().observations());
        let mut issues = existing.issues().to_vec();
        issues.extend_from_slice(projection.observation().issues());
        *self.observed = Some(ObservedImplementation::from_facts(
            &self.binding.source_fingerprint,
            "fortress-go-compiler-workspace-and-test-imports",
            version,
            facts,
            issues,
        ));
        Ok(())
    }
}

pub(crate) fn observe_go_workspace_snapshot_evidence<'a>(
    project_root: &'a Path,
    selected: GoWorkspaceSelection<'_>,
    build_context: GoBuildContext,
    collector: &GoCollectorPin<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
) -> Result<GoWorkspaceSnapshotEvidence<'a>, GoObservationError> {
    observe_go_workspace_snapshot_evidence_version(
        project_root,
        selected,
        build_context,
        collector,
        launch,
        4,
    )
}

pub(crate) fn observe_go_workspace_snapshot_evidence_version<'a>(
    project_root: &'a Path,
    selected: GoWorkspaceSelection<'_>,
    build_context: GoBuildContext,
    collector: &GoCollectorPin<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
    version: u16,
) -> Result<GoWorkspaceSnapshotEvidence<'a>, GoObservationError> {
    observe_workspace_with_authority(
        project_root,
        selected,
        build_context,
        collector,
        launch,
        version,
        NativeAuthorityScope::Dependencies,
    )
}

pub(crate) fn observe_workspace_with_authority<'a>(
    project_root: &'a Path,
    selected: GoWorkspaceSelection<'_>,
    build_context: GoBuildContext,
    collector: &GoCollectorPin<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
    version: u16,
    scope: NativeAuthorityScope<'_>,
) -> Result<GoWorkspaceSnapshotEvidence<'a>, GoObservationError> {
    let source = NativeSource::capture_with(project_root, "Go", scope).map_err(source_failure)?;
    let facts = observe_workspace_view(
        &source.view,
        &source.binding,
        true,
        selected,
        build_context,
        collector,
        launch,
        version,
    )?;
    source.revalidate().map_err(source_failure)?;
    Ok(GoWorkspaceSnapshotEvidence {
        source,
        receipt: facts.receipt,
        dependencies: facts.dependencies,
        observed: facts.observed,
        native_ownerships: facts.native_ownerships,
        ownership_diagnostics: facts.ownership_diagnostics,
    })
}

pub(crate) struct WorkspaceFacts {
    pub(crate) receipt: GoNativeWorkspaceObservation,
    dependencies: Option<serde_json::Value>,
    pub(crate) observed: Option<ObservedImplementation>,
    pub(crate) native_ownerships: Vec<SourceOwnership>,
    ownership_diagnostics: Vec<SourceOwnershipDiagnostic>,
}

type OverlayLauncher = dyn Fn(&[u8]) -> Result<Vec<u8>, GoObservationError> + Send + Sync;

type TestSelector =
    dyn Fn(&SourceView) -> Result<(String, Vec<GoSelectedTestInventory>), String> + Send + Sync;
#[derive(Serialize)]
struct OverlayContext<'a>(
    &'a GoBuildContext,
    GoCollectorPin<'a>,
    #[serde(skip_serializing_if = "Option::is_none")] Option<&'a str>,
);

/// Pinned compiler input for read-only Go workspace overlays. The caller
/// supplies a trusted worker independently of the proposed source.
pub struct GoOverlayHost {
    build: GoBuildContext,
    executable: String,
    supervisor: String,
    toolchain: String,
    selector: Option<(String, Box<TestSelector>)>,
    launch: Box<OverlayLauncher>,
}

impl GoOverlayHost {
    /// Pins one host configuration for the complete base and every proposed edit.
    pub fn new(
        build: GoBuildContext,
        pin: &GoCollectorPin<'_>,
        launch: impl Fn(&[u8]) -> Result<Vec<u8>, GoObservationError> + Send + Sync + 'static,
    ) -> Self {
        Self {
            build,
            executable: pin.executable_sha256.into(),
            supervisor: pin.supervisor_context_sha256.into(),
            toolchain: pin.go_toolchain.into(),
            selector: None,
            launch: Box::new(launch),
        }
    }

    /// Bind trusted native declaration and body observation to each immutable view.
    /// The selector must compile the exact view without executing project tests.
    #[must_use]
    pub fn with_test_selection(
        mut self,
        identity: String,
        select: impl Fn(&SourceView) -> Result<(String, Vec<GoSelectedTestInventory>), String>
        + Send
        + Sync
        + 'static,
    ) -> Self {
        self.selector = Some((identity, Box::new(select)));
        self
    }
    pub(crate) fn selects_tests(&self) -> bool {
        self.selector.is_some()
    }
    pub(crate) fn select_tests(
        &self,
        view: &SourceView,
    ) -> Result<Option<(String, Vec<GoSelectedTestInventory>)>, String> {
        self.selector
            .as_ref()
            .map(|(_, select)| select(view))
            .transpose()
    }
    pub(crate) fn binding_context(&self) -> impl Serialize + '_ {
        let (build, pin) = self.context();
        OverlayContext(
            build,
            pin,
            self.selector.as_ref().map(|(id, _)| id.as_str()),
        )
    }
    pub(crate) fn context(&self) -> (&GoBuildContext, GoCollectorPin<'_>) {
        (
            &self.build,
            GoCollectorPin {
                executable_sha256: &self.executable,
                supervisor_context_sha256: &self.supervisor,
                go_toolchain: &self.toolchain,
            },
        )
    }

    pub(crate) fn observe(
        &self,
        view: &SourceView,
        binding: &NativeObservationBinding,
        actual: bool,
        tests: &[GoSelectedTestInventory],
    ) -> Result<WorkspaceFacts, GoObservationError> {
        if std::env::consts::ARCH != "x86_64" {
            return Err(GoObservationError::UnsupportedContext);
        }
        let modules = crate::program_semantics::go_observation::authored_workspace_modules(view)?;
        let members = modules
            .iter()
            .map(|module| GoWorkspaceMember {
                directory: module.directory(),
                module_path: module.module_path(),
            })
            .collect::<Vec<_>>();
        let selected = GoWorkspaceSelection {
            workspace_path: "go.work",
            members: &members,
            entry_path: members
                .iter()
                .map(|member| member.module_path)
                .min()
                .ok_or(GoObservationError::UnsupportedContext)?,
            target_os: std::env::consts::OS,
            target_arch: "amd64",
            comparison: None,
        };
        let (build, pin) = self.context();
        let mut facts = observe_workspace_view(
            view,
            binding,
            actual,
            selected,
            build.clone(),
            &pin,
            &self.launch,
            9,
        )?;
        if self.selects_tests() {
            let modules = members.iter().map(|m| m.module_path).collect::<Vec<_>>();
            WorkspaceTestImports {
                view,
                binding,
                receipt: &facts.receipt,
                observed: &mut facts.observed,
            }
            .admit_test_imports(tests, &modules)?;
        }
        Ok(facts)
    }
}

/// The overlay owner supplies immutable bytes and a pinned launch capability.
/// Only the physical snapshot entry point can return actual source evidence.
#[allow(clippy::too_many_arguments)]
fn observe_workspace_view(
    view: &SourceView,
    binding: &NativeObservationBinding,
    actual: bool,
    selected: GoWorkspaceSelection<'_>,
    build_context: GoBuildContext,
    collector: &GoCollectorPin<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
    version: u16,
) -> Result<WorkspaceFacts, GoObservationError> {
    let entry = GoPackageSelection {
        directory: "",
        package_path: selected.entry_path,
        go_version: "go1.22",
        target_os: selected.target_os,
        target_arch: selected.target_arch,
    };
    let admitted = match version {
        4 => admit_go_workspace(
            scoped_package(view, binding, entry, actual),
            selected,
            collector,
            build_context,
        )?,
        5 => admit_go_workspace_v5(
            scoped_package(view, binding, entry, actual),
            selected,
            collector,
            build_context,
        )?,
        6 => admit_go_workspace_v6(
            scoped_package(view, binding, entry, actual),
            selected,
            collector,
            build_context,
        )?,
        7 => admit_go_workspace_v7(
            scoped_package(view, binding, entry, actual),
            selected,
            collector,
            build_context,
        )?,
        8 => admit_go_workspace_v8(
            scoped_package(view, binding, entry, actual),
            selected,
            collector,
            build_context,
        )?,
        9 => admit_go_workspace_v9(
            scoped_package(view, binding, entry, actual),
            selected,
            collector,
            build_context,
        )?,
        _ => return Err(GoObservationError::UnsupportedContext),
    };
    let output = launch(admitted.request_bytes())?;
    let receipt = admitted.verify(collector, &output)?;
    let (input, diagnostics) =
        crate::native_observation::dependency_input(view, binding, admitted.dependency_paths())
            .map_err(source_failure)?;
    let context = NativeDependencyContext {
        snapshot_fingerprint: &binding.source_fingerprint,
        source_view_sha256: view.digest(),
        authority_sha256: &binding.authority_digest,
        context_sha256: admitted.dependency_context(),
    };
    let mut observed = None;
    let dependencies = admitted.project_dependencies(&input, context, &receipt, |facts| {
        observed = Some(facts.clone());
        Ok(())
    })?;
    let ownership_diagnostics = diagnostics.to_vec();
    let native_ownerships = input.ownerships().to_vec();
    drop(admitted);
    Ok(WorkspaceFacts {
        receipt,
        dependencies,
        observed,
        native_ownerships,
        ownership_diagnostics,
    })
}

#[derive(Serialize)]
struct GoDependencyInspection<'a, R: Serialize> {
    #[serde(rename = "$schema")]
    schema: &'static str,
    schema_version: u16,
    source_manifest_sha256: &'a str,
    scope: &'static str,
    native_receipt: &'a R,
    ownership_diagnostics: &'a [SourceOwnershipDiagnostic],
    dependencies: Option<serde_json::Value>,
}

fn module_entry(selected: GoModuleSelection<'_>) -> GoPackageSelection<'_> {
    GoPackageSelection {
        directory: selected.directory,
        package_path: selected.entry_path,
        go_version: "go1.22",
        target_os: selected.target_os,
        target_arch: selected.target_arch,
    }
}

/// Admits bounded native Go scalar bodies under the exact original closed context.
///
/// The host must independently select and supervise the body collector. This
/// observation provides standalone source-bound body nodes with conservative
/// result value domains for the admitted scalar input scope.
///
/// # Errors
/// Refuses changed original source, unsupported contexts and mismatched responses.
pub fn observe_go_native_body(
    project_root: &Path,
    selection: GoPackageSelection<'_>,
    collector: &GoCollectorPin<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
) -> Result<ActualGoNativeBodyObservation, GoObservationError> {
    observe_go_body_with(project_root, selection, collector, launch, |_| ())
        .map(|(observation, ())| observation)
}

/// Observes signed int64 arithmetic within a bounded, exactly selected native package.
///
/// The independently pinned worker emits its integer-bodies edition.
/// Output domains conservatively include signed int64 wrapping.
///
/// # Errors
/// Refuses source drift, invalid context or replies from another edition.
pub fn observe_go_native_integer_body(
    project_root: &Path,
    selection: GoPackageSelection<'_>,
    collector: &GoCollectorPin<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
) -> Result<ActualGoNativeBodyObservation, GoObservationError> {
    observe_bound_exact(project_root, selection, |source, manifest| {
        let admitted = admit_go(source, collector)?;
        let output = launch(admitted.request_bytes())?;
        let observation = admitted.verify_integer_bodies(collector, manifest, &output)?;
        Ok(ActualGoNativeBodyObservation::derive_integer(observation))
    })
}

/// Produces scoped flow evidence for one exact occurrence in an admitted Go body report.
///
/// The occurrence must match the selected source, context and producer exchange.
/// Physical source is revalidated after interpretation.
///
/// # Errors
/// Refuses a malformed occurrence reference, changed source or incompatible worker output.
pub fn observe_go_native_body_flow(
    project_root: &Path,
    selection: GoPackageSelection<'_>,
    collector: &GoCollectorPin<'_>,
    occurrence: &str,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
) -> Result<
    (
        ActualGoNativeBodyObservation,
        Option<NativeScalarFlowObservation>,
    ),
    GoObservationError,
> {
    validate_body_occurrence(occurrence)?;
    observe_go_body_with(project_root, selection, collector, launch, |result| {
        result.inspect_flow(occurrence)
    })
}

/// Compares finite Boolean return values for one original admitted Go occurrence.
///
/// The comparison retains the exact body receipt and qualified input model.
/// Physical source is revalidated after interpreting the selected body.
///
/// # Errors
/// Refuses malformed occurrence references, source drift, or incompatible replies.
pub fn observe_go_native_body_sensitivity(
    project_root: &Path,
    selection: GoPackageSelection<'_>,
    collector: &GoCollectorPin<'_>,
    occurrence: &str,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
) -> Result<
    (
        ActualGoNativeBodyObservation,
        Option<NativeBooleanSensitivity>,
    ),
    GoObservationError,
> {
    validate_body_occurrence(occurrence)?;
    observe_go_body_with(project_root, selection, collector, launch, |result| {
        result.inspect_sensitivity(occurrence)
    })
}

/// Observes exact typed call targets from a closed Go package.
///
/// The body producer has an independent, incompatible response mode. An admitted
/// call relates exact declarations in the same captured package and grants no
/// evaluation, effect, runtime execution, or certification authority.
///
/// # Errors
/// Refuses unsafe or stale source and incomplete, untrusted, or mismatched replies.
pub fn observe_go_native_bound_calls(
    project_root: &Path,
    selection: GoPackageSelection<'_>,
    collector: &GoCollectorPin<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
) -> Result<serde_json::Value, GoObservationError> {
    observe_bound_exact(project_root, selection, |source, manifest| {
        let admitted = admit_go(source, collector)?;
        let output = launch(admitted.request_bytes())?;
        admitted.verify_call_bodies(collector, manifest, &output)
    })
}

/// Composes a selected exact Go call graph under a finite Boolean model.
///
/// All reached declarations must have supported bodies and complete returns for
/// every admitted input. Cycles and limits yield an explicit unavailable result.
/// The result is derived inspection under static premises.
///
/// # Errors
/// Refuses unsafe or stale source and incomplete, untrusted, or mismatched replies.
pub fn observe_go_native_call_return(
    project_root: &Path,
    selection: GoPackageSelection<'_>,
    occurrence: &str,
    collector: &GoCollectorPin<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
) -> Result<serde_json::Value, GoObservationError> {
    validate_body_occurrence(occurrence)?;
    observe_verified_go_calls(project_root, selection, collector, launch, |observed| {
        let targets = observed.call_targets()?;
        let result = match exact_call_body(&observed, occurrence) {
            Some(body) => serde_json::to_value(analyze_native_boolean_calls(body, &targets))
                .map_err(|_| GoObservationError::WireEncoding)?,
            None => serde_json::json!({
                "status": "UNAVAILABLE",
                "occurrence": occurrence,
                "reason": "MISSING_EXACT_OCCURRENCE",
            }),
        };
        Ok(serde_json::json!({
            "$schema": "urn:fortress:derived:v1:go-native-call-return",
            "schema_version": 1,
            "scope": "BOUNDED_CLOSED_BOOLEAN_CALL_RETURN",
            "observation": observed.call_evidence(),
            "evaluation": result,
        }))
    })
}

/// Compares paired Boolean inputs across an exact, supported Go call closure.
///
/// The comparison covers returned values only. Its result retains all modeled
/// dependency occurrences and makes no claim about execution or external effects.
///
/// # Errors
/// Refuses unsafe or stale source, invalid selectors and incompatible producer replies.
pub fn observe_go_native_call_sensitivity(
    project_root: &Path,
    selection: GoPackageSelection<'_>,
    occurrence: &str,
    collector: &GoCollectorPin<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
) -> Result<serde_json::Value, GoObservationError> {
    validate_body_occurrence(occurrence)?;
    observe_verified_go_calls(project_root, selection, collector, launch, |observed| {
        let sensitivity = if let Some(body) = exact_call_body(&observed, occurrence) {
            let targets = observed.call_targets()?;
            serde_json::to_value(analyze_native_boolean_calls(body, &targets).into_sensitivity())
                .map_err(|_| GoObservationError::WireEncoding)?
        } else {
            serde_json::json!({
                "status": "UNAVAILABLE",
                "occurrence": occurrence,
                "reason": "MISSING_EXACT_OCCURRENCE",
            })
        };
        Ok(project_native_call_sensitivity(
            "go",
            &observed.call_evidence(),
            &sensitivity,
        ))
    })
}

/// Inspects the source-bound static call topology for one admitted Go body occurrence.
///
/// The result projects admitted call relationships and explicitly records targets
/// with unavailable bodies. Structural reachability and recursion are scoped to
/// these edges. The operation performs no target execution.
///
/// # Errors
/// Refuses unsafe or stale source, invalid selectors and incompatible producer replies.
pub fn observe_go_native_call_topology(
    project_root: &Path,
    selection: GoPackageSelection<'_>,
    occurrence: &str,
    collector: &GoCollectorPin<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
) -> Result<serde_json::Value, GoObservationError> {
    validate_body_occurrence(occurrence)?;
    observe_verified_go_calls(project_root, selection, collector, launch, |observed| {
        let graph = go_call_topology(&observed, occurrence)?;
        Ok(project_native_call_topology(
            "go",
            &observed.call_evidence(),
            &graph,
        ))
    })
}

/// Reconciles exact admitted Go calls with the independently selected original
/// logical Module owners and original CCG.
///
/// The result provides positive source-level observations within the selected
/// closure. Runtime execution, missing edges, or certification require separate
/// evidence.
///
/// # Errors
/// Refuses stale source or authority, invalid selectors, and incompatible worker replies.
pub fn observe_go_native_call_module_boundaries(
    project_root: &Path,
    selection: GoPackageSelection<'_>,
    occurrence: &str,
    collector: &GoCollectorPin<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
) -> Result<serde_json::Value, GoObservationError> {
    validate_body_occurrence(occurrence)?;
    let source = NativeSource::capture_with(
        project_root,
        "Go",
        NativeAuthorityScope::DependenciesWithIntent,
    )
    .map_err(source_failure)?;
    let observed = verified_go_calls(&source, selection, collector, launch)?;
    let graph = go_call_topology(&observed, occurrence)?;
    let report = project_native_call_ownership(
        &source.view,
        &source.binding,
        &source.binding,
        NativeOwnershipProjectionKind::Actual,
        "go",
        &observed.call_evidence(),
        &graph,
    )
    .map_err(source_failure)?;
    source.revalidate().map_err(source_failure)?;
    Ok(report)
}

fn go_call_topology<'a>(
    observed: &'a GoNativeBodyObservation,
    occurrence: &str,
) -> Result<NativeCallTopology<'a>, GoObservationError> {
    match exact_call_body(observed, occurrence) {
        Some(body) => Ok(inspect_native_call_topology(
            body,
            &observed.call_targets()?,
        )),
        None => Ok(NativeCallTopology::unavailable(
            Some(occurrence),
            "MISSING_EXACT_OCCURRENCE",
        )),
    }
}

fn exact_call_body<'a>(
    observed: &'a GoNativeBodyObservation,
    occurrence: &str,
) -> Option<&'a NativeScalarBody> {
    let mut matching = observed
        .lowered_bodies()
        .flatten()
        .filter(|body| body.binding() == occurrence);
    matching.next().filter(|_| matching.next().is_none())
}

fn observe_verified_go_calls<T>(
    project_root: &Path,
    selection: GoPackageSelection<'_>,
    collector: &GoCollectorPin<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
    inspect: impl FnOnce(GoNativeBodyObservation) -> Result<T, GoObservationError>,
) -> Result<T, GoObservationError> {
    let source = NativeSource::capture(project_root, "Go").map_err(source_failure)?;
    let result = inspect(verified_go_calls(&source, selection, collector, launch)?)?;
    source.revalidate().map_err(source_failure)?;
    Ok(result)
}

fn verified_go_calls(
    source: &NativeSource<'_>,
    selection: GoPackageSelection<'_>,
    collector: &GoCollectorPin<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
) -> Result<GoNativeBodyObservation, GoObservationError> {
    let admitted = admit_go(closed_package(source, selection), collector)?;
    let output = launch(admitted.request_bytes())?;
    admitted.verify_bound_bodies(collector, &source.binding.source_manifest_digest, &output)
}

/// Inspects a retained candidate's exact closed Go function under the Boolean model.
///
/// Only an explicit host supplies the compiler process. The candidate remains
/// unapplied and the result carries separate original and target identities.
///
/// # Errors
/// Refuses missing, stale or cancelled candidates and incompatible native replies.
pub fn observe_go_candidate_sensitivity(
    workspace: &CandidateWorkspace,
    retained: NativeCandidateSelection<'_>,
    package: GoPackageSelection<'_>,
    subject: NativeCandidateSubject<'_>,
    collector: &GoCollectorPin<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
) -> Result<HypotheticalNativeBodyInspection, MigrationError> {
    inspect_hypothetical_native_body(workspace, retained, subject, "go", |view, binding, _| {
        let source = scoped_package(view, binding, package, false);
        let admitted = admit_go(source, collector).map_err(native_error)?;
        let output = launch(admitted.request_bytes()).map_err(native_error)?;
        let observed = admitted
            .verify_bodies(collector, &binding.source_manifest_digest, &output)
            .map_err(native_error)?;
        let (evaluation_key, response_ref, body) =
            observed.into_selected_body(subject.source_path, subject.function);
        Ok(NativeCandidateBody::analyzed(
            evaluation_key,
            response_ref,
            body.as_deref(),
        ))
    })
}

/// Observes the integer return scope of one exact Go candidate subject.
///
/// Retains native context and both authority identities. The result is an
/// isolated conservative candidate observation.
///
/// # Errors
/// Refuses unsupported or stale selections and incompatible worker replies.
pub fn observe_go_candidate_integer_domain(
    workspace: &CandidateWorkspace,
    retained: NativeCandidateSelection<'_>,
    package: GoPackageSelection<'_>,
    subject: NativeCandidateSubject<'_>,
    collector: &GoCollectorPin<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
) -> Result<HypotheticalNativeBodyInspection, MigrationError> {
    inspect_hypothetical_native_integer_domain(
        workspace,
        retained,
        subject,
        "go",
        |view, binding, _| {
            let source = scoped_package(view, binding, package, false);
            let admitted = admit_go(source, collector).map_err(native_error)?;
            let output = launch(admitted.request_bytes()).map_err(native_error)?;
            let observed = admitted
                .verify_integer_bodies(collector, &binding.source_manifest_digest, &output)
                .map_err(native_error)?;
            let (evaluation, response, body) =
                observed.into_selected_body(subject.source_path, subject.function);
            Ok(NativeCandidateIntegerDomain::analyzed(
                evaluation,
                response,
                body.as_deref(),
            ))
        },
    )
}

/// Compose exact Go calls from a retained unapplied candidate postimage.
///
/// The selected native compiler context and source are independently bound.
/// The result remains an inspection of the candidate's finite return model.
///
/// # Errors
/// Refuses stale or cancelled candidates, unsafe inputs, and mismatched native receipts.
pub fn observe_go_candidate_call_return(
    workspace: &CandidateWorkspace,
    retained: NativeCandidateSelection<'_>,
    package: GoPackageSelection<'_>,
    subject: NativeCandidateSubject<'_>,
    collector: &GoCollectorPin<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
) -> Result<HypotheticalNativeBodyInspection, MigrationError> {
    inspect_hypothetical_native_calls(workspace, retained, subject, "go", |view, binding| {
        let source = scoped_package(view, binding, package, false);
        let admitted = admit_go(source, collector).map_err(native_error)?;
        let output = launch(admitted.request_bytes()).map_err(native_error)?;
        let observed = admitted
            .verify_bound_bodies(collector, &binding.source_manifest_digest, &output)
            .map_err(native_error)?;
        let targets = observed.call_targets().map_err(native_error)?;
        let result = observed
            .selected_call_body(subject.source_path, subject.function)
            .map(|body| analyze_native_boolean_calls(body, &targets));
        let (evaluation, response) = observed.call_identity();
        Ok(NativeCandidateCalls {
            evaluation_key: evaluation.clone(),
            response_ref: response.into(),
            limitation: result
                .is_none()
                .then(|| "SELECTED_DECLARATION_OR_BODY_UNAVAILABLE".into()),
            result,
        })
    })
}

/// Evaluates admitted call dependencies in a retained exact Go candidate.
/// The original CCG supplies dependency intent after unchanged authority and
/// graph bindings have been established.
///
/// # Errors
/// Refuses stale or cancelled candidates, unsafe inputs, and mismatched native replies.
pub fn observe_go_candidate_call_module_boundaries(
    workspace: &CandidateWorkspace,
    retained: NativeCandidateSelection<'_>,
    package: GoPackageSelection<'_>,
    subject: NativeCandidateSubject<'_>,
    collector: &GoCollectorPin<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
) -> Result<HypotheticalNativeBodyInspection, MigrationError> {
    inspect_hypothetical_native_call_boundaries(
        workspace,
        retained,
        subject,
        "go",
        |view, original, candidate| {
            let source = scoped_package(view, candidate, package, false);
            let admitted = admit_go(source, collector).map_err(native_error)?;
            let output = launch(admitted.request_bytes()).map_err(native_error)?;
            let observed = admitted
                .verify_bound_bodies(collector, &candidate.source_manifest_digest, &output)
                .map_err(native_error)?;
            let graph = match observed.selected_call_body(subject.source_path, subject.function) {
                Some(body) => inspect_native_call_topology(
                    body,
                    &observed.call_targets().map_err(native_error)?,
                ),
                None => NativeCallTopology::unavailable(
                    None,
                    "SELECTED_DECLARATION_OR_BODY_UNAVAILABLE",
                ),
            };
            project_native_call_ownership(
                view,
                candidate,
                original,
                NativeOwnershipProjectionKind::Hypothetical,
                "go",
                &observed.call_evidence(),
                &graph,
            )
            .map_err(|failure| native_error(source_failure(failure)))
        },
    )
}

fn validate_body_occurrence(occurrence: &str) -> Result<(), GoObservationError> {
    let suffix = occurrence
        .strip_prefix("native_body_occurrence:v1:sha256:")
        .ok_or(GoObservationError::InvalidTrustedBinding)?;
    if suffix.len() != 64
        || !suffix
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(GoObservationError::InvalidTrustedBinding);
    }
    Ok(())
}

fn observe_go_body_with<T>(
    project_root: &Path,
    selection: GoPackageSelection<'_>,
    collector: &GoCollectorPin<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
    project: impl FnOnce(&ActualGoNativeBodyObservation) -> T,
) -> Result<(ActualGoNativeBodyObservation, T), GoObservationError> {
    observe_bound_exact(project_root, selection, |source, manifest| {
        let admitted = admit_go(source, collector)?;
        let output = launch(admitted.request_bytes())?;
        let observation = admitted.verify_bodies(collector, manifest, &output)?;
        let actual = ActualGoNativeBodyObservation::derive(observation);
        let projected = project(&actual);
        Ok((actual, projected))
    })
}

fn observe_exact<T>(
    project_root: &Path,
    selection: GoPackageSelection<'_>,
    operation: impl FnOnce(ExactClosedPackage<'_>) -> Result<T, GoObservationError>,
) -> Result<T, GoObservationError> {
    observe_bound_exact(project_root, selection, |source, _| operation(source))
}

fn observe_bound_exact<T>(
    project_root: &Path,
    selection: GoPackageSelection<'_>,
    operation: impl FnOnce(ExactClosedPackage<'_>, &str) -> Result<T, GoObservationError>,
) -> Result<T, GoObservationError> {
    let source = NativeSource::capture(project_root, "Go").map_err(source_failure)?;
    let observation = operation(
        closed_package(&source, selection),
        &source.binding.source_manifest_digest,
    )?;
    source.revalidate().map_err(source_failure)?;
    Ok(observation)
}

fn closed_package<'a>(
    source: &'a NativeSource<'_>,
    selection: GoPackageSelection<'a>,
) -> ExactClosedPackage<'a> {
    scoped_package(&source.view, &source.binding, selection, true)
}

fn scoped_package<'a>(
    source: &'a SourceView,
    binding: &'a NativeObservationBinding,
    selection: GoPackageSelection<'a>,
    actual: bool,
) -> ExactClosedPackage<'a> {
    ExactClosedPackage {
        source,
        source_fingerprint: &binding.source_fingerprint,
        authority_digest: &binding.authority_digest,
        logical_contracts: &binding.logical_contracts,
        actual,
        directory: selection.directory,
        package_path: selection.package_path,
        go_version: selection.go_version,
        target_os: selection.target_os,
        target_arch: selection.target_arch,
    }
}

fn source_failure(error: NativeSourceError) -> GoObservationError {
    match error {
        NativeSourceError::Unavailable(detail) => GoObservationError::SourceUnavailable(detail),
        NativeSourceError::Changed => GoObservationError::SourceChanged,
    }
}

/// Parse a complete Go file without starting a native worker or executing repository code.
/// The grammar also accepts fragments, so require the package first, then imports,
/// then declarations. This is syntax evidence only, independent of host observations.
pub(crate) fn go_file_syntax(source: &str) -> Option<(tree_sitter::Tree, &str)> {
    if source.len() > 1024 * 1024 || source.contains('\0') {
        return None;
    }
    let mut parser = tree_sitter::Parser::new();
    parser.set_language(&tree_sitter_go::LANGUAGE.into()).ok()?;
    let tree = parser.parse(source, None)?;
    let root = tree.root_node();
    if root.has_error() {
        return None;
    }
    let package = {
        let mut cursor = root.walk();
        let mut nodes = root
            .named_children(&mut cursor)
            .filter(|node| !node.is_extra());
        let clause = nodes
            .next()
            .filter(|node| node.kind() == "package_clause")?;
        let mut names = clause.walk();
        let identifier = clause
            .named_children(&mut names)
            .find(|n| n.kind() == "package_identifier")?;
        let name = source
            .get(identifier.byte_range())
            .filter(|name| *name != "_")?;
        let mut imports = true;
        for item in nodes {
            match item.kind() {
                "import_declaration" if imports => (),
                "function_declaration"
                | "method_declaration"
                | "const_declaration"
                | "var_declaration"
                | "type_declaration" => imports = false,
                _ => return None,
            }
        }
        name
    };
    Some((tree, package))
}
