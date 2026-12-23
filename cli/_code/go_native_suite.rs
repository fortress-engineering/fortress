//! Controlled native Go test execution for an explicitly selected package set.
//!
//! This host boundary retains real process output for the shared source-bound
//! report reconciler. Workspace package closure and governed Test ID admission
//! remain separate obligations of the selected Snapshot and Certification path.

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use super::SuiteScratch as ScratchSession;
use fortress_core::audit::GoWorkspaceAuthoredSource;
use fortress_core::certification::{
    CertificationSourceIdentity, GoSuiteExecution, GoSuiteOutcome, GoSuitePackageExecution,
    GoSuiteTestExecution, test_inventory_digest,
};
use fortress_core::go_observation::{
    GoNativeTestObservation, GoNativeWorkspaceObservation, GoSelectedTestInventory,
};
use fortress_core::go_suite::GoMappedSuiteObservation;
use fortress_core::go_test_analyzer::{GoTestGovernanceFact, observe_go_test_governance};
use fortress_core::observation::{
    ObservationLimits, ObservationPolicy, observe_repository_bounded, physical,
};
use fortress_core::portable::{canonical, digest, digest_reader};
use serde::Deserialize;

const PROCESS_DEADLINE: Duration = Duration::from_mins(3);
const REPORT_LIMIT: u64 = 32 * 1024 * 1024;
const BINARY_LIMIT: u64 = 64 * 1024 * 1024;

/// Explicit host capabilities for a pinned native Go suite run.
#[derive(Clone, Copy)]
pub struct GoSuiteHost<'a> {
    /// Exact project directory containing the selected root `go.work`.
    pub project_root: &'a Path,
    /// Absolute host `go` executable outside the project.
    pub go_executable: &'a Path,
    /// Trusted SHA-256 identity of that executable.
    pub go_sha256: &'a str,
    /// Absolute trusted scratch parent outside the project.
    pub scratch_parent: &'a Path,
}

/// Authenticated native selected-file payload for one package.
pub struct GoNativeListRun {
    package: String,
    raw_json: Vec<u8>,
    digest: String,
}

impl GoNativeListRun {
    /// Selected package import path.
    #[must_use]
    pub fn package(&self) -> &str {
        &self.package
    }

    /// Exact pinned `go list -json PACKAGE` output.
    #[must_use]
    pub fn raw_json(&self) -> &[u8] {
        &self.raw_json
    }

    /// Raw native list output identity.
    #[must_use]
    pub fn digest(&self) -> &str {
        &self.digest
    }
}

/// One local package discovered by an authenticated native module pattern.
pub struct GoNativeWorkspacePackage {
    package: String,
    module: String,
    module_directory: String,
    directory: String,
    package_name: String,
    production_files: Vec<String>,
    internal_test_files: Vec<String>,
    external_test_files: Vec<String>,
    raw_json: Vec<u8>,
}

impl GoNativeWorkspacePackage {
    /// Native import path.
    #[must_use]
    pub fn package(&self) -> &str {
        &self.package
    }
    /// Native module path supplied to the pattern.
    #[must_use]
    pub fn module(&self) -> &str {
        &self.module
    }
    /// Repository-relative root reported by native Go for this module.
    #[must_use]
    pub fn module_directory(&self) -> &str {
        &self.module_directory
    }
    /// Repository-relative package directory reported by native Go.
    #[must_use]
    pub fn directory(&self) -> &str {
        &self.directory
    }
    /// Native package declaration name.
    #[must_use]
    pub fn package_name(&self) -> &str {
        &self.package_name
    }
    /// True when native Go selected no production Go files.
    #[must_use]
    pub fn test_only(&self) -> bool {
        self.production_files.is_empty()
    }
    /// Native production source basenames.
    #[must_use]
    pub fn production_files(&self) -> &[String] {
        &self.production_files
    }
    /// Native internal test source basenames.
    #[must_use]
    pub fn internal_test_files(&self) -> &[String] {
        &self.internal_test_files
    }
    /// Native external test source basenames.
    #[must_use]
    pub fn external_test_files(&self) -> &[String] {
        &self.external_test_files
    }
    /// Exact object bytes within the pinned native module listing.
    #[must_use]
    pub fn raw_json(&self) -> &[u8] {
        &self.raw_json
    }
}

/// Raw pinned module-pattern output retained for later source reconciliation.
pub struct GoNativeModulePackageList {
    module: String,
    raw_json: Vec<u8>,
    digest: String,
}

impl GoNativeModulePackageList {
    /// Native module path supplied to the pattern.
    #[must_use]
    pub fn module(&self) -> &str {
        &self.module
    }
    /// Exact pinned module-pattern output.
    #[must_use]
    pub fn raw_json(&self) -> &[u8] {
        &self.raw_json
    }
    /// Digest of the raw module-pattern output.
    #[must_use]
    pub fn digest(&self) -> &str {
        &self.digest
    }
}

/// Native package closure from pinned Go, bracketed by complete repository bytes.
///
/// The module paths are explicit host input. This record does not yet prove
/// authored module authority, Snapshot package completeness, or Certification.
pub struct GoNativeWorkspacePackageList {
    source_digest: String,
    toolchain: String,
    tool_digest: String,
    modules: Vec<GoNativeModulePackageList>,
    packages: Vec<GoNativeWorkspacePackage>,
}

impl GoNativeWorkspacePackageList {
    /// Complete observed repository identity before and after listing.
    #[must_use]
    pub fn source_digest(&self) -> &str {
        &self.source_digest
    }
    /// Pinned native Go version and target platform.
    #[must_use]
    pub fn toolchain(&self) -> &str {
        &self.toolchain
    }
    /// Exact native Go executable identity.
    #[must_use]
    pub fn tool_digest(&self) -> &str {
        &self.tool_digest
    }
    /// Module-pattern outputs in supplied module order.
    #[must_use]
    pub fn modules(&self) -> &[GoNativeModulePackageList] {
        &self.modules
    }
    /// Sorted native package inventory.
    #[must_use]
    pub fn packages(&self) -> &[GoNativeWorkspacePackage] {
        &self.packages
    }
}

/// Native package discovery joined to exact authored workspace source.
///
/// The record establishes authored module membership and verifies every native
/// selected Go file against the retained physical Snapshot source view. It does
/// not yet supply the full package facts or test run to ordinary Certification.
pub struct GoAuthoredWorkspacePackageList {
    source_view_digest: String,
    authority_digest: String,
    native: GoNativeWorkspacePackageList,
}

impl GoAuthoredWorkspacePackageList {
    /// Exact Snapshot source-view identity used for the join.
    #[must_use]
    pub fn source_view_digest(&self) -> &str {
        &self.source_view_digest
    }
    /// Exact authored authority identity used for the join.
    #[must_use]
    pub fn authority_digest(&self) -> &str {
        &self.authority_digest
    }
    /// Pinned native package listing with its raw module outputs.
    #[must_use]
    pub fn native(&self) -> &GoNativeWorkspacePackageList {
        &self.native
    }
}

/// Discovers pinned native packages from the exact authored workspace modules.
///
/// # Errors
/// Refuses invalid or changed source authority, native module/directory
/// disagreement, or any selected Go source absent from the captured view.
pub fn observe_authored_go_workspace_packages(
    host: GoSuiteHost<'_>,
) -> Result<GoAuthoredWorkspacePackageList, String> {
    let authored =
        GoWorkspaceAuthoredSource::capture(host.project_root).map_err(|error| error.to_string())?;
    observe_authored_packages(host, &authored)
}

fn observe_authored_packages(
    host: GoSuiteHost<'_>,
    authored: &GoWorkspaceAuthoredSource<'_>,
) -> Result<GoAuthoredWorkspacePackageList, String> {
    let mut modules = Vec::with_capacity(authored.modules().len());
    let mut local = None;
    for member in authored.modules() {
        modules.push(member.module_path().to_owned());
        if member.has_requirements() {
            local = Some(authored);
        }
    }
    let native = list_workspace_packages(host, &modules, local)?;
    for package in native.packages() {
        let member = authored
            .modules()
            .iter()
            .find(|member| member.module_path() == package.module())
            .ok_or("native Go package has no authored workspace member")?;
        if package.module_directory() != member.directory() {
            return Err(format!(
                "native Go module directory differs from authored workspace: {}",
                package.module()
            ));
        }
        let suffix = package
            .package()
            .strip_prefix(member.module_path())
            .ok_or("native Go package path differs from authored module")?;
        let expected_directory = if suffix.is_empty() {
            member.directory().to_owned()
        } else {
            format!("{}{}", member.directory(), suffix)
        };
        if package.directory() != expected_directory {
            return Err(format!(
                "native Go package directory differs from authored source: {}",
                package.package()
            ));
        }
        for file in package
            .production_files()
            .iter()
            .chain(package.internal_test_files())
            .chain(package.external_test_files())
        {
            let path = format!("{expected_directory}/{file}");
            if !authored.source_files().contains_key(&path) {
                return Err(format!(
                    "native Go selected file is absent from captured source: {path}"
                ));
            }
        }
    }
    authored.revalidate().map_err(|error| error.to_string())?;
    Ok(GoAuthoredWorkspacePackageList {
        source_view_digest: authored.source_view_digest().to_owned(),
        authority_digest: authored.authority_digest().to_owned(),
        native,
    })
}

/// Authenticated native package set with source-bound test declarations.
///
/// Native per-package selected files, compiled binaries and results remain
/// separate evidence for the later governed suite reconciliation.
pub struct GoAuthoredWorkspaceTestObservations {
    closure: GoAuthoredWorkspacePackageList,
    observations: Vec<GoNativeTestObservation>,
}

impl GoAuthoredWorkspaceTestObservations {
    /// Authored-source-joined native package closure.
    #[must_use]
    pub fn closure(&self) -> &GoAuthoredWorkspacePackageList {
        &self.closure
    }
    /// Test declarations in native package order.
    #[must_use]
    pub fn observations(&self) -> &[GoNativeTestObservation] {
        &self.observations
    }
}

/// Source-bound Go Test inventory prepared independently of native execution.
///
/// The caller must revalidate source and authority when admitting later suite
/// evidence; this preparation is not execution or a certification conclusion.
pub struct GoCertificationTestPreparation {
    pub(super) outside_workspace: Vec<String>,
    graph: fortress_core::audit::RepositoryGoCcgPreparation,
    facts: Vec<GoTestGovernanceFact>,
}

impl GoCertificationTestPreparation {
    /// Recursion-free ordinary Certification source and governed inventory.
    #[must_use]
    pub const fn identity(&self) -> &CertificationSourceIdentity {
        self.graph.source()
    }
    /// Exact captured Snapshot `SourceView` identity.
    #[must_use]
    pub fn source_view_digest(&self) -> &str {
        self.graph.source_view_digest()
    }
    /// Exact authored authority identity.
    #[must_use]
    pub fn authority_digest(&self) -> &str {
        self.graph.authority_digest()
    }
    pub(super) const fn graph(&self) -> &fortress_core::audit::RepositoryGoCcgPreparation {
        &self.graph
    }
    /// Individually source-bound native Go Test declarations for CCG ownership.
    #[must_use]
    pub fn facts(&self) -> &[GoTestGovernanceFact] {
        &self.facts
    }
}

impl GoAuthoredWorkspaceTestObservations {
    /// Prepares the complete governed Go Test inventory from the selected source.
    ///
    /// # Errors
    /// Refuses stale source, incomplete native package selection or ungoverned
    /// selected Tests before any native execution evidence is admitted.
    pub fn certification_test_preparation(
        &self,
        root: &Path,
    ) -> Result<GoCertificationTestPreparation, String> {
        self.selected_test_preparation(root)
            .map(|(prepared, _)| prepared)
    }

    pub(super) fn selected_test_preparation(
        &self,
        root: &Path,
    ) -> Result<(GoCertificationTestPreparation, Vec<GoSelectedTestInventory>), String> {
        let source = GoWorkspaceAuthoredSource::capture_for_test_discovery(root)
            .map_err(|error| error.to_string())?;
        if source.source_view_digest() != self.closure.source_view_digest()
            || source.authority_digest() != self.closure.authority_digest()
            || self.closure.native().packages().len() != self.observations.len()
        {
            return Err("Go Certification Test selection differs from Snapshot".into());
        }
        let digest =
            fortress_core::certification::certification_source_digest(source.source_files());
        let mut inventories = Vec::with_capacity(self.observations.len());
        for (package, observation) in self
            .closure
            .native()
            .packages()
            .iter()
            .zip(&self.observations)
        {
            if !observation.matches_native_toolchain(self.closure.native().toolchain())
                || !observation.matches_source_files(source.source_files())
            {
                return Err(format!(
                    "Go Test declaration source differs: {}",
                    package.package()
                ));
            }
            let inventory = observation
                .reconcile_native_selected_files(package.raw_json(), 0)
                .map_err(|error| error.to_string())?;
            if inventory.package_path() != package.package() {
                return Err(format!(
                    "Go Test package selection differs: {}",
                    package.package()
                ));
            }
            inventories.push(inventory);
        }
        let facts = observe_go_test_governance(&inventories, source.source_files())
            .map_err(|error| error.to_string())?;
        if facts.is_empty() {
            return Err("Go Certification requires at least one selected Test".into());
        }
        if facts.iter().any(|fact| fact.governed_fact().is_none()) {
            return Err("Go Certification selection contains an ungoverned Test".into());
        }
        let mut eligible_test_ids = facts
            .iter()
            .map(|fact| {
                fact.id()
                    .map(str::to_owned)
                    .ok_or("governed Test lacks an ID")
            })
            .collect::<Result<Vec<_>, _>>()?;
        eligible_test_ids.sort();
        let ignored_test_ids = Vec::new();
        let identity = CertificationSourceIdentity {
            digest,
            test_inventory_digest: test_inventory_digest(&eligible_test_ids, &ignored_test_ids),
            eligible_test_ids,
            ignored_test_ids,
        };
        // Resolve every authored reference before compiling or running tests.
        let graph = fortress_core::audit::compile_repository_go_ccg(
            root,
            &facts,
            &identity,
            source.source_view_digest(),
            source.authority_digest(),
        )
        .map_err(|error| error.to_string())?;
        source.revalidate().map_err(|error| error.to_string())?;
        let outside_workspace = source
            .source_files()
            .keys()
            .filter(|path| {
                path.as_str() == "go.mod"
                    || path.strip_suffix("/go.mod").is_some_and(|dir| {
                        !source
                            .modules()
                            .iter()
                            .any(|member| member.directory() == dir)
                    })
            })
            .cloned()
            .collect();
        Ok((
            GoCertificationTestPreparation {
                outside_workspace,
                graph,
                facts,
            },
            inventories,
        ))
    }
}

/// Observes tests for every pinned native package in an authored Go workspace.
///
/// # Errors
/// Refuses incomplete or changing source, wrong toolchain/context, missing
/// registered collector or any package's invalid test declaration response.
pub fn observe_authored_go_workspace_test_declarations(
    host: GoSuiteHost<'_>,
    test_registration: &Path,
) -> Result<GoAuthoredWorkspaceTestObservations, String> {
    let source = GoWorkspaceAuthoredSource::capture_for_test_discovery(host.project_root)
        .map_err(|error| error.to_string())?;
    let closure = observe_authored_packages(host, &source)?;
    if source.source_view_digest() != closure.source_view_digest()
        || source.authority_digest() != closure.authority_digest()
    {
        return Err("Go test declarations differ from native package source".into());
    }
    let (target_os, target_arch) = match (std::env::consts::OS, std::env::consts::ARCH) {
        ("windows", "x86_64") => ("windows", "amd64"),
        ("linux", "x86_64") => ("linux", "amd64"),
        _ => return Err("native Go test observation is unsupported on this host".into()),
    };
    let mut observations = Vec::with_capacity(closure.native().packages().len());
    for package in closure.native().packages() {
        let observation =
            super::go_observation_command::observe_registered_authored_workspace_tests(
                host.project_root,
                test_registration,
                package.module(),
                package.package(),
                target_os,
                target_arch,
            )?;
        if !observation.matches_native_toolchain(closure.native().toolchain())
            || !observation.matches_source_files(source.source_files())
        {
            return Err(format!(
                "Go test declaration source differs: {}",
                package.package()
            ));
        }
        observations.push(observation);
        source.revalidate().map_err(|error| error.to_string())?;
    }
    Ok(GoAuthoredWorkspaceTestObservations {
        closure,
        observations,
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct ListedGoModule {
    path: String,
    dir: PathBuf,
    main: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct ListedGoPackage {
    import_path: String,
    name: String,
    dir: PathBuf,
    module: Option<ListedGoModule>,
    #[serde(default)]
    go_files: Vec<String>,
    #[serde(default)]
    test_go_files: Vec<String>,
    #[serde(default)]
    x_test_go_files: Vec<String>,
    #[serde(default)]
    cgo_files: Vec<String>,
    #[serde(default)]
    c_files: Vec<String>,
    #[serde(default)]
    s_files: Vec<String>,
    #[serde(default)]
    syso_files: Vec<String>,
    #[serde(default)]
    embed_files: Vec<String>,
    #[serde(default)]
    incomplete: bool,
    error: Option<serde_json::Value>,
    #[serde(default)]
    deps_errors: Vec<serde_json::Value>,
}

fn native_list_filenames_valid(groups: [&[String]; 3]) -> bool {
    let mut seen = std::collections::BTreeSet::new();
    groups.into_iter().all(|group| {
        group.len() <= 4096
            && group.windows(2).all(|pair| pair[0] < pair[1])
            && group.iter().all(|name| {
                name.strip_suffix(".go").is_some()
                    && name.len() <= 240
                    && name
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_'))
                    && seen.insert(name.as_str())
            })
    })
}

fn checked_workspace_package(
    root: &Path,
    module_path: &str,
    item: ListedGoPackage,
    package_json: Vec<u8>,
) -> Result<GoNativeWorkspacePackage, String> {
    let module = item
        .module
        .ok_or("native Go package lacks local module identity")?;
    let module_dir = module
        .dir
        .canonicalize()
        .map_err(|error| error.to_string())?;
    let package_dir = item.dir.canonicalize().map_err(|error| error.to_string())?;
    let relative = package_dir
        .strip_prefix(&module_dir)
        .map_err(|_| "native Go package escapes its module")?;
    let relative = relative
        .iter()
        .map(|part| part.to_str().ok_or("native Go package path is not UTF-8"))
        .collect::<Result<Vec<_>, _>>()?;
    let derived = if relative.is_empty() {
        module_path.to_owned()
    } else {
        format!("{module_path}/{}", relative.join("/"))
    };
    if !module.main
        || module.path != module_path
        || !module_dir.starts_with(root)
        || !package_dir.starts_with(root)
        || item.import_path != derived
        || !package_names_valid(std::slice::from_ref(&item.import_path))
        || item.name.is_empty()
        || item.name.len() > 256
        || item.name.chars().any(char::is_control)
        || item.incomplete
        || item.error.is_some()
        || !item.deps_errors.is_empty()
        || !item.cgo_files.is_empty()
        || !item.c_files.is_empty()
        || !item.s_files.is_empty()
        || !item.syso_files.is_empty()
        || !item.embed_files.is_empty()
        || !native_list_filenames_valid([
            &item.go_files,
            &item.test_go_files,
            &item.x_test_go_files,
        ])
        || item.go_files.is_empty()
            && item.test_go_files.is_empty()
            && item.x_test_go_files.is_empty()
    {
        return Err(format!(
            "native Go package metadata is unsupported: {}",
            item.import_path
        ));
    }
    let module_directory = module_dir
        .strip_prefix(root)
        .map_err(|_| "native Go module escapes the project")?
        .iter()
        .map(|part| {
            part.to_str()
                .ok_or("native Go module directory is not UTF-8")
        })
        .collect::<Result<Vec<_>, _>>()?
        .join("/");
    let directory = package_dir
        .strip_prefix(root)
        .map_err(|_| "native Go package escapes the project")?
        .iter()
        .map(|part| {
            part.to_str()
                .ok_or("native Go package directory is not UTF-8")
        })
        .collect::<Result<Vec<_>, _>>()?
        .join("/");
    Ok(GoNativeWorkspacePackage {
        package: item.import_path,
        module: module_path.to_owned(),
        module_directory,
        directory,
        package_name: item.name,
        production_files: item.go_files,
        internal_test_files: item.test_go_files,
        external_test_files: item.x_test_go_files,
        raw_json: package_json,
    })
}
/// Discovers every native package matched by the selected local module patterns.
///
/// The same pinned Go executable, offline environment, external scratch and
/// complete repository byte bracket used by the suite runner apply here. A
/// later Snapshot join must prove that the supplied modules and all returned
/// package paths match authored workspace source before Certification use.
///
/// # Errors
/// Refuses unsafe paths, wrong Go version, malformed or incomplete native
/// metadata, foreign packages, unsupported files, or source drift.
pub fn observe_native_go_workspace_packages(
    host: GoSuiteHost<'_>,
    module_paths: &[String],
) -> Result<GoNativeWorkspacePackageList, String> {
    list_workspace_packages(host, module_paths, None)
}

fn list_workspace_packages(
    host: GoSuiteHost<'_>,
    module_paths: &[String],
    authored: Option<&GoWorkspaceAuthoredSource<'_>>,
) -> Result<GoNativeWorkspacePackageList, String> {
    if module_paths.len() > 8 || !package_names_valid(module_paths) {
        return Err("native Go module paths must be sorted and canonical".into());
    }
    let (root, scratch, before, version) = prepare_native_go(host)?;
    let mut modules = Vec::new();
    let mut packages = Vec::new();
    for module_path in module_paths {
        // Import-path wildcards can require a remote version lookup even
        // when the selected package lives in a local workspace member.
        let pattern = if let Some(source) = authored {
            let member = source
                .modules()
                .iter()
                .find(|m| m.module_path() == module_path)
                .ok_or("Go module lacks an authored directory")?;
            // Keep the same canonical Windows prefix as GOWORK. A relative
            // pattern resolves against a different spelling of the root.
            root.join(member.directory()).join("...").into_os_string()
        } else {
            format!("{module_path}/...").into()
        };
        let mut command = go_command(host.go_executable, &root, &scratch.path);
        command.args(["list", "-json"]).arg(pattern);
        let (raw_json, status) = run_go(command, host.go_sha256, REPORT_LIMIT, false)?;
        if status != 0 {
            return Err(format!(
                "native Go module package listing failed for {module_path}"
            ));
        }
        let mut count = 0usize;
        let mut stream =
            serde_json::Deserializer::from_slice(&raw_json).into_iter::<ListedGoPackage>();
        let mut previous_offset = 0usize;
        while let Some(item) = stream.next() {
            let item = item.map_err(|error| error.to_string())?;
            let end = stream.byte_offset();
            let package_json = raw_json[previous_offset..end].trim_ascii().to_vec();
            previous_offset = end;
            packages.push(checked_workspace_package(
                &root,
                module_path,
                item,
                package_json,
            )?);
            count += 1;
            if packages.len() > 4096 {
                return Err("native Go workspace package count limit".into());
            }
        }
        if count == 0 || source_digest(&root)? != before {
            return Err(format!(
                "native Go module package listing incomplete: {module_path}"
            ));
        }
        modules.push(GoNativeModulePackageList {
            module: module_path.clone(),
            digest: digest(&raw_json),
            raw_json,
        });
    }
    packages.sort_by(|left, right| left.package.cmp(&right.package));
    if packages
        .windows(2)
        .any(|pair| pair[0].package == pair[1].package)
    {
        return Err("native Go workspace package identity is duplicated".into());
    }
    if source_digest(&root)? != before {
        return Err("Go source changed during native package discovery".into());
    }
    super::verifier_process::require_external_asset(host.go_executable, &root)?;
    super::verifier_process::require_external_asset(host.scratch_parent, &root)?;
    Ok(GoNativeWorkspacePackageList {
        source_digest: before,
        toolchain: version.into(),
        tool_digest: host.go_sha256.into(),
        modules,
        packages,
    })
}

/// One successfully compiled native Go test binary.
pub struct GoCompiledTestRun {
    package: String,
    digest: String,
}

impl GoCompiledTestRun {
    /// Selected package import path.
    #[must_use]
    pub fn package(&self) -> &str {
        &self.package
    }

    /// Exact compiled test binary identity.
    #[must_use]
    pub fn digest(&self) -> &str {
        &self.digest
    }
}

/// Native process outputs bound to unchanged project source.
pub struct GoControlledSuiteRun {
    source_digest: String,
    selected_source_view_digest: Option<String>,
    selected_certification_source_digest: Option<String>,
    selected_authority_digest: Option<String>,
    toolchain: String,
    tool_digest: String,
    native_lists: Vec<GoNativeListRun>,
    compiled_tests: Vec<GoCompiledTestRun>,
    report: Vec<u8>,
    exit_code: i32,
}

impl GoControlledSuiteRun {
    /// Complete observed repository file/path identity before and after execution.
    #[must_use]
    pub fn source_digest(&self) -> &str {
        &self.source_digest
    }

    /// Selected Snapshot source identity after verified workspace binding.
    #[must_use]
    pub fn selected_source_view_digest(&self) -> Option<&str> {
        self.selected_source_view_digest.as_deref()
    }

    /// Recursion-free Certification subject over the selected Snapshot bytes.
    #[must_use]
    pub fn selected_certification_source_digest(&self) -> Option<&str> {
        self.selected_certification_source_digest.as_deref()
    }

    /// Selected authority identity after verified workspace binding.
    #[must_use]
    pub fn selected_authority_digest(&self) -> Option<&str> {
        self.selected_authority_digest.as_deref()
    }

    /// Pinned native Go version and platform.
    #[must_use]
    pub fn toolchain(&self) -> &str {
        &self.toolchain
    }

    /// Exact host `go` executable identity.
    #[must_use]
    pub fn tool_digest(&self) -> &str {
        &self.tool_digest
    }

    /// Native selected-file outputs in caller-selected package order.
    #[must_use]
    pub fn native_lists(&self) -> &[GoNativeListRun] {
        &self.native_lists
    }

    /// Compiled test binaries in caller-selected package order.
    #[must_use]
    pub fn compiled_tests(&self) -> &[GoCompiledTestRun] {
        &self.compiled_tests
    }

    /// Raw fresh `go test -json -count=1` stream for independent reconciliation.
    #[must_use]
    pub fn report(&self) -> &[u8] {
        &self.report
    }

    /// Native test process exit code; nonzero runs remain available for analysis.
    #[must_use]
    pub const fn exit_code(&self) -> i32 {
        self.exit_code
    }
}

/// A complete governed mapping of one controlled, Snapshot-bound Go suite run.
///
/// # Errors
/// Refuses raw unbound runs, stale source, missing or reordered package evidence,
/// stale worker selections, ungoverned selected tests and report mismatches.
pub fn reconcile_observed_go_workspace_suite(
    root: &Path,
    workspace: &GoNativeWorkspaceObservation,
    run: &GoControlledSuiteRun,
    observations: &[GoNativeTestObservation],
) -> Result<GoMappedSuiteObservation, String> {
    let source = fortress_core::audit::GoWorkspaceExecutionSource::capture(root, workspace)
        .map_err(|error| error.to_string())?;
    let certification_subject = fortress_core::audit::prepare_repository_certification_source(root)
        .map_err(|error| error.to_string())?;
    if certification_subject.digest
        != fortress_core::certification::certification_source_digest(source.source_files())
    {
        return Err("ordinary Certification selects different Go source bytes".into());
    }
    if !workspace.matches_native_toolchain(run.toolchain())
        || run.selected_source_view_digest() != Some(source.source_view_digest())
        || run.selected_certification_source_digest() != Some(certification_subject.digest.as_str())
        || run.selected_authority_digest() != Some(source.authority_digest())
        || source_digest(root)? != run.source_digest()
    {
        return Err("native Go run differs from selected Snapshot source".into());
    }
    let packages = workspace
        .selected_library_package_paths()
        .map_err(|error| error.to_string())?;
    let (mapped, _) =
        reconcile_selected_go_package_results(source.source_files(), &packages, run, observations)?;
    source.revalidate().map_err(|error| error.to_string())?;
    if source_digest(root)? != run.source_digest() {
        return Err("Go source changed after native suite reconciliation".into());
    }
    Ok(mapped)
}

fn reconcile_selected_go_package_results(
    source_files: &BTreeMap<String, Vec<u8>>,
    packages: &[String],
    run: &GoControlledSuiteRun,
    observations: &[GoNativeTestObservation],
) -> Result<(GoMappedSuiteObservation, Vec<GoSelectedTestInventory>), String> {
    if packages.len() != observations.len() || packages.len() != run.native_lists.len() {
        return Err("native Go package evidence is incomplete".into());
    }
    let mut compiled = run.compiled_tests.iter();
    let mut inventories = Vec::with_capacity(packages.len());
    for (index, package) in packages.iter().enumerate() {
        let listed = &run.native_lists[index];

        if listed.package() != package
            || digest(listed.raw_json()) != listed.digest()
            || !observations[index].matches_native_toolchain(run.toolchain())
            || !observations[index].matches_source_files(source_files)
        {
            return Err(format!("native Go package source differs: {package}"));
        }
        let inventory = observations[index]
            .reconcile_native_selected_files(listed.raw_json(), 0)
            .map_err(|error| error.to_string())?;
        if inventory.package_path() != package
            || (inventory.has_test_files()
                && compiled
                    .next()
                    .is_none_or(|binary| binary.package() != package))
        {
            return Err(format!("native Go package selection differs: {package}"));
        }
        inventories.push(inventory);
    }
    if compiled.next().is_some() {
        return Err("unexpected native Go test binary".into());
    }
    let facts = observe_go_test_governance(&inventories, source_files)
        .map_err(|error| error.to_string())?;
    if facts.is_empty() || facts.iter().any(|fact| fact.governed_fact().is_none()) {
        return Err("selected native Go Test lacks complete governance".into());
    }
    let bindings = facts
        .iter()
        .map(GoTestGovernanceFact::governed_binding)
        .collect::<Option<Vec<_>>>()
        .ok_or("selected native Go Test lacks a governed ID")?;
    let selected = fortress_core::go_suite::observe_go_test_json_from_selected_sources(
        run.report(),
        &inventories,
        run.exit_code(),
    )
    .map_err(|error| error.to_string())?;
    let mapped = selected
        .reconcile_governed(&bindings)
        .map_err(|error| error.to_string())?;
    if mapped.tests().len() != facts.len() {
        return Err("governed Go Test mapping is incomplete".into());
    }
    Ok((mapped, inventories))
}

/// Reconciles the complete authored Go workspace package run under one source.
///
/// # Errors
/// Refuses stale or mismatched source, toolchain, package closure, selected
/// files, governed Test IDs or native outcomes.
pub fn reconcile_authored_go_workspace_suite(
    root: &Path,
    selected: &GoAuthoredWorkspaceTestObservations,
    run: &GoControlledSuiteRun,
) -> Result<GoMappedSuiteObservation, String> {
    let preparation = selected.certification_test_preparation(root)?;
    reconcile_authored_go_workspace_suite_with_inventories(root, selected, run, &preparation)
        .map(|(mapped, _)| mapped)
}

fn reconcile_authored_go_workspace_suite_with_inventories(
    root: &Path,
    selected: &GoAuthoredWorkspaceTestObservations,
    run: &GoControlledSuiteRun,
    preparation: &GoCertificationTestPreparation,
) -> Result<(GoMappedSuiteObservation, Vec<GoSelectedTestInventory>), String> {
    let source = GoWorkspaceAuthoredSource::capture_for_test_discovery(root)
        .map_err(|error| error.to_string())?;
    let certification_subject = preparation.identity();
    if certification_subject.digest
        != fortress_core::certification::certification_source_digest(source.source_files())
    {
        return Err("ordinary Certification selects different Go source bytes".into());
    }
    let closure = selected.closure();
    if closure.source_view_digest() != source.source_view_digest()
        || closure.authority_digest() != source.authority_digest()
        || closure.native().toolchain() != run.toolchain()
        || closure.native().tool_digest() != run.tool_digest()
        || run.selected_source_view_digest() != Some(source.source_view_digest())
        || run.selected_certification_source_digest() != Some(certification_subject.digest.as_str())
        || run.selected_authority_digest() != Some(source.authority_digest())
        || source_digest(root)? != run.source_digest()
    {
        return Err("native Go run differs from authored Snapshot source".into());
    }
    let packages = closure
        .native()
        .packages()
        .iter()
        .map(|package| package.package().to_owned())
        .collect::<Vec<_>>();
    let (mapped, inventories) = reconcile_selected_go_package_results(
        source.source_files(),
        &packages,
        run,
        selected.observations(),
    )?;
    source.revalidate().map_err(|error| error.to_string())?;
    if source_digest(root)? != run.source_digest() {
        return Err("Go source changed after native suite reconciliation".into());
    }
    Ok((mapped, inventories))
}

/// Controlled native run and complete governed Test outcome mapping.
pub struct GoGovernedSuiteRun {
    controlled: GoControlledSuiteRun,
    mapped: GoMappedSuiteObservation,
    preparation: Option<GoCertificationTestPreparation>,
    certification_inventories: Option<Vec<GoSelectedTestInventory>>,
}

impl GoGovernedSuiteRun {
    /// Pinned native process facts and raw report.
    #[must_use]
    pub const fn controlled(&self) -> &GoControlledSuiteRun {
        &self.controlled
    }

    /// Exact governed Test identities and native outcomes.
    #[must_use]
    pub const fn mapped(&self) -> &GoMappedSuiteObservation {
        &self.mapped
    }

    /// Complete pre-execution authored Test facts for ordinary Certification.
    ///
    /// # Errors
    /// The selected-workspace runner does not establish the complete authored
    /// package closure required by the ordinary repository path.
    pub fn certification_test_preparation(
        &self,
    ) -> Result<&GoCertificationTestPreparation, String> {
        self.preparation
            .as_ref()
            .ok_or("Go suite lacks complete authored Test preparation".into())
    }

    /// Test import sites reconciled with the exact native list used by this suite.
    ///
    /// # Errors
    /// The selected-workspace runner does not establish the authored package closure.
    pub fn certification_test_import_inventories(
        &self,
    ) -> Result<&[GoSelectedTestInventory], String> {
        self.certification_inventories
            .as_deref()
            .ok_or("Go suite lacks authored Test import inventories".into())
    }

    /// Produces typed Go execution input for the shared Certification evaluator.
    ///
    /// # Errors
    /// Refuses missing Snapshot binding, incomplete native process custody or
    /// a contradictory governed Test inventory.
    pub fn certification_suite_execution(&self) -> Result<GoSuiteExecution, String> {
        self.execution_for_selection(self.certification_test_import_inventories()?)
    }

    pub(super) fn execution_for_selection(
        &self,
        inventories: &[GoSelectedTestInventory],
    ) -> Result<GoSuiteExecution, String> {
        let source = self
            .controlled
            .selected_source_view_digest()
            .ok_or("Go suite lacks selected Snapshot source")?;
        let subject = self
            .controlled
            .selected_certification_source_digest()
            .ok_or("Go suite lacks ordinary Certification source")?;
        let authority = self
            .controlled
            .selected_authority_digest()
            .ok_or("Go suite lacks authored authority")?;
        if self.mapped.report_digest() != digest(self.controlled.report()) {
            return Err("Go suite report differs from governed mapping".into());
        }
        let tests = self
            .mapped
            .tests()
            .iter()
            .map(|test| GoSuiteTestExecution {
                id: test.id().to_owned(),
                package: test.native_identity().package().to_owned(),
                name: test.native_identity().name().to_owned(),
                outcome: test.outcome(),
            })
            .collect::<Vec<_>>();
        let eligible_test_ids = tests.iter().map(|test| test.id.clone()).collect::<Vec<_>>();
        let ignored_test_ids = Vec::new();
        let binaries = self
            .controlled
            .compiled_tests()
            .iter()
            .map(|binary| (binary.package(), binary.digest()))
            .collect::<std::collections::BTreeMap<_, _>>();
        let execution = GoSuiteExecution {
            executor: "fortress-controlled-go-executor".into(),
            executor_version: if binaries.len() == self.controlled.native_lists().len() {
                env!("CARGO_PKG_VERSION")
            } else {
                "0.2.0"
            }
            .into(),
            toolchain: self.controlled.toolchain().into(),
            tool_digest: self.controlled.tool_digest().into(),
            repository_digest: self.controlled.source_digest().into(),
            certification_source_digest: subject.into(),
            source_view_digest: source.into(),
            authority_digest: authority.into(),
            mapping_digest: self.mapped.mapping_digest().into(),
            selection_digest: self.mapped.selection_digest().into(),
            report_digest: self.mapped.report_digest().into(),
            package_paths: self
                .controlled
                .native_lists()
                .iter()
                .map(|listed| listed.package().to_owned())
                .collect(),
            packages: self
                .controlled
                .native_lists()
                .iter()
                .map(|listed| GoSuitePackageExecution {
                    package: listed.package().to_owned(),
                    native_list_digest: listed.digest().to_owned(),
                    compiled_binary_digest: binaries
                        .get(listed.package())
                        .map(|digest| (*digest).to_owned()),
                })
                .collect(),
            test_inventory_digest: test_inventory_digest(&eligible_test_ids, &ignored_test_ids),
            eligible_test_ids,
            ignored_test_ids,
            canonical_unfiltered: inventories
                .iter()
                .all(GoSelectedTestInventory::test_main_preserves_selection)
                && self.mapped.unaccounted_subtest(inventories).is_none(),
            outcome: GoSuiteOutcome {
                complete: self.mapped.complete(),
                fresh: self.mapped.fresh(),
                passed: self.mapped.passed() && self.controlled.exit_code() == 0,
            },
            tests,
        };
        execution.validate().map_err(|error| error.to_string())?;
        Ok(execution)
    }
}

/// Runs pinned Go test observation and native execution for a v8 workspace.
///
/// The test registration names a pinned external collector with the separate
/// native test build context. The returned facts remain Certification inputs,
/// not a certificate.
///
/// # Errors
/// Refuses stale source, incomplete workspace packages, untrusted collector,
/// compilation or execution failure, or incomplete governed Test mapping.
pub fn execute_observed_governed_workspace_suite(
    host: GoSuiteHost<'_>,
    workspace: &GoNativeWorkspaceObservation,
    test_registration: &Path,
) -> Result<GoGovernedSuiteRun, String> {
    let root = host.project_root;
    let source = fortress_core::audit::GoWorkspaceExecutionSource::capture(root, workspace)
        .map_err(|error| error.to_string())?;
    let packages = workspace
        .selected_library_package_paths()
        .map_err(|error| error.to_string())?;
    let mut observations = Vec::with_capacity(packages.len());
    for package in &packages {
        observations.push(
            super::go_observation_command::observe_registered_workspace_tests(
                root,
                test_registration,
                workspace,
                package,
            )?,
        );
        source.revalidate().map_err(|error| error.to_string())?;
    }
    let controlled = execute_observed_go_workspace_suite(host, workspace)?;
    let mapped =
        reconcile_observed_go_workspace_suite(root, workspace, &controlled, &observations)?;
    source.revalidate().map_err(|error| error.to_string())?;
    Ok(GoGovernedSuiteRun {
        controlled,
        mapped,
        preparation: None,
        certification_inventories: None,
    })
}

/// Runs and governs the complete native package set of an authored Go workspace.
///
/// This includes test-only packages. The returned evidence is source-bound
/// input for ordinary Certification; it is not an issued certificate.
///
/// # Errors
/// Refuses incomplete package or Test evidence, changing source or authority,
/// wrong toolchain, native execution failure and ungoverned selected Tests.
pub fn execute_authored_governed_workspace_suite(
    host: GoSuiteHost<'_>,
    test_registration: &Path,
) -> Result<GoGovernedSuiteRun, String> {
    let root = host.project_root;
    let selected = observe_authored_go_workspace_test_declarations(host, test_registration)?;
    let source = GoWorkspaceAuthoredSource::capture_for_test_discovery(root)
        .map_err(|error| error.to_string())?;
    if selected.closure().source_view_digest() != source.source_view_digest()
        || selected.closure().authority_digest() != source.authority_digest()
    {
        return Err("Go suite source differs from authored package closure".into());
    }
    let preparation = selected.certification_test_preparation(root)?;
    if preparation.identity().digest
        != fortress_core::certification::certification_source_digest(source.source_files())
        || preparation.source_view_digest() != source.source_view_digest()
        || preparation.authority_digest() != source.authority_digest()
    {
        return Err("pre-execution Go Test preparation differs from ordinary source".into());
    }
    let packages = selected
        .closure()
        .native()
        .packages()
        .iter()
        .map(|package| package.package().to_owned())
        .collect::<Vec<_>>();
    let mut controlled = execute_selected_go_suite(host, &packages)?;
    source.revalidate().map_err(|error| error.to_string())?;
    controlled.selected_source_view_digest = Some(source.source_view_digest().into());
    controlled.selected_certification_source_digest = Some(preparation.identity().digest.clone());
    controlled.selected_authority_digest = Some(source.authority_digest().into());
    let (mapped, certification_inventories) =
        reconcile_authored_go_workspace_suite_with_inventories(
            root,
            &selected,
            &controlled,
            &preparation,
        )?;
    source.revalidate().map_err(|error| error.to_string())?;
    Ok(GoGovernedSuiteRun {
        controlled,
        mapped,
        preparation: Some(preparation),
        certification_inventories: Some(certification_inventories),
    })
}

fn go_scratch(parent: &Path) -> Result<ScratchSession, String> {
    let session = ScratchSession::create(parent, "go")?;
    for child in [
        "cache",
        "temp",
        "modules",
        "gopath",
        "binaries",
        "telemetry",
    ] {
        fs::create_dir(session.path.join(child)).map_err(|error| error.to_string())?;
    }
    Ok(session)
}

fn source_digest(root: &Path) -> Result<String, String> {
    let observation = observe_repository_bounded(
        root,
        &ObservationPolicy::default(),
        &ObservationLimits {
            max_files: 20_000,
            max_entries: 40_000,
            max_source_bytes: 256 * 1024 * 1024,
            max_path_bytes: 8 * 1024 * 1024,
        },
    )
    .map_err(|error| error.to_string())?;
    let bytes = canonical(&serde_json::to_value(&observation).map_err(|error| error.to_string())?)
        .map_err(|error| error.to_string())?;
    Ok(digest(&bytes))
}

fn native_binary_digest(path: &Path) -> Result<String, String> {
    let mut file = physical::open_regular(path).map_err(|error| error.to_string())?;
    let metadata = file.metadata().map_err(|error| error.to_string())?;
    if metadata.len() == 0 || metadata.len() > BINARY_LIMIT {
        return Err("native test binary size is outside the admitted range".into());
    }
    let (size, digest) = digest_reader(&mut Read::by_ref(&mut file).take(BINARY_LIMIT + 1))
        .map_err(|error| error.to_string())?;
    if size != metadata.len() {
        return Err("native test binary changed during hashing".into());
    }
    physical::verify_regular(path, &file, &metadata).map_err(|error| error.to_string())?;
    Ok(digest)
}

fn package_names_valid(packages: &[String]) -> bool {
    !packages.is_empty()
        && packages.len() <= 1024
        && packages.windows(2).all(|pair| pair[0] < pair[1])
        && packages.iter().all(|package| {
            package.len() <= 4096
                && !package.starts_with('-')
                && !package.starts_with('.')
                && !package.contains("..")
                && !package.contains("//")
                && package.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b'/')
                })
        })
}

fn prepare_native_go(
    host: GoSuiteHost<'_>,
) -> Result<(PathBuf, ScratchSession, String, &'static str), String> {
    let root = host
        .project_root
        .canonicalize()
        .map_err(|error| error.to_string())?;
    if !root.join("go.work").is_file() {
        return Err("selected Go workspace lacks root go.work".into());
    }
    super::verifier_process::require_external_asset(host.go_executable, &root)?;
    super::verifier_process::require_external_asset(host.scratch_parent, &root)?;
    let scratch_parent = host
        .scratch_parent
        .canonicalize()
        .map_err(|error| error.to_string())?;
    if !scratch_parent.is_dir() {
        return Err("trusted scratch parent is not a directory".into());
    }
    let scratch = go_scratch(&scratch_parent)?;
    let before = source_digest(&root)?;
    let expected = check_go_version(host, &root, &scratch.path, false)?;
    Ok((root, scratch, before, expected))
}

fn check_go_version(
    host: GoSuiteHost<'_>,
    root: &Path,
    scratch: &Path,
    isolated: bool,
) -> Result<&'static str, String> {
    let mut version = go_command(host.go_executable, root, scratch);
    version.arg("version");
    if isolated {
        version.env("GOWORK", "off");
    }
    let (version_bytes, status) = run_go(version, host.go_sha256, 4096, false)?;
    let version = std::str::from_utf8(&version_bytes)
        .map_err(|error| error.to_string())?
        .trim();
    let expected = match (std::env::consts::OS, std::env::consts::ARCH) {
        ("windows", "x86_64") => "go version go1.22.12 windows/amd64",
        ("linux", "x86_64") => "go version go1.22.2 linux/amd64",
        _ => return Err("native Go suite is unsupported on this host".into()),
    };
    if status != 0 || version != expected {
        return Err("native Go toolchain differs from the qualified pin".into());
    }
    Ok(expected)
}

pub(super) fn observe_test_bodies(
    host: GoSuiteHost<'_>,
    worker: &Path,
    pin: &fortress_core::go_observation::GoCollectorPin<'_>,
    selected: &[GoSelectedTestInventory],
) -> Result<Vec<GoSelectedTestInventory>, String> {
    let (root, scratch, before, version) = prepare_native_go(host)?;
    let packages = selected
        .iter()
        .map(|s| s.package_path().to_owned())
        .collect::<Vec<_>>();
    if !package_names_valid(&packages)
        || version.split_whitespace().nth(2) != Some(pin.go_toolchain)
        || native_binary_digest(worker)? != pin.executable_sha256
    {
        return Err(
            "Go test analysis requires the selected packages, toolchain and pinned worker".into(),
        );
    }
    let dir = scratch.path.join("test-ssa");
    fs::create_dir(&dir).map_err(|e| e.to_string())?;
    let mut command = go_command(host.go_executable, &root, &scratch.path);
    let mut tool = std::ffi::OsString::from("-vettool=");
    tool.push(worker);
    command
        .env("FORTRESS_GO_TEST_SSA_DIR", &dir)
        .env("GODEBUG", "gotypesalias=0")
        .arg("vet")
        .arg(tool)
        .args(&packages);
    let (_, status) = run_go(command, host.go_sha256, 4096, true)?;
    if status != 0 || native_binary_digest(worker)? != pin.executable_sha256 {
        return Err("Go test analysis failed or the pinned analysis worker changed".into());
    }
    let mut reports = Vec::new();
    let mut remaining = REPORT_LIMIT;
    for entry in fs::read_dir(dir).map_err(|e| e.to_string())? {
        let path = entry.map_err(|e| e.to_string())?.path();
        if reports.len() >= 64 || path.extension().is_none_or(|e| e != "json") {
            return Err("unexpected Go test analysis output".into());
        }
        let bytes = super::provider_command::read_bounded(&path, 1 << 20)?;
        remaining = remaining
            .checked_sub(bytes.len() as u64)
            .ok_or("Go test analysis exceeds byte limit")?;
        reports.push(bytes);
    }
    let joined = GoSelectedTestInventory::with_compiler_test_bodies(
        selected,
        &reports,
        pin.executable_sha256,
        host.go_sha256,
        |name| {
            super::provider_command::read_bounded(&root.join(name), 64 << 10)
                .map_err(fortress_core::go_observation::GoObservationError::Execution)
        },
    )
    .map_err(|e| format!("Go test compiler evidence does not match selected sources: {e}"))?;
    if source_digest(&root)? != before {
        return Err("Go source changed during test analysis".into());
    }
    Ok(joined)
}

fn compile_test_package(
    host: GoSuiteHost<'_>,
    root: &Path,
    scratch: &ScratchSession,
    index: usize,
    package: &str,
    before: &str,
) -> Result<GoCompiledTestRun, String> {
    let binary = scratch.path.join("binaries").join(format!("{index}.test"));
    let mut compile = go_command(host.go_executable, root, &scratch.path);
    compile
        .arg("test")
        .arg("-c")
        .arg("-o")
        .arg(&binary)
        .arg(package);
    let (_, status) = run_go(compile, host.go_sha256, 4096, true)?;
    if status != 0 {
        return Err(format!("native test compilation failed for {package}"));
    }
    let digest = native_binary_digest(&binary)?;
    if source_digest(root)? != before {
        return Err("Go source changed during selected-file discovery or compilation".into());
    }
    Ok(GoCompiledTestRun {
        package: package.into(),
        digest,
    })
}

impl GoNativeWorkspacePackageList {
    // Static projections must type-check selected Test bodies, but cannot run
    // initializers or publish these binaries as evidence of Test execution.
    pub(super) fn check_test_bodies(&self, host: GoSuiteHost<'_>) -> Result<(), String> {
        let (root, scratch, before, version) = prepare_native_go(host)?;
        if before != self.source_digest
            || version != self.toolchain
            || host.go_sha256 != self.tool_digest
        {
            return Err("Go Test compilation differs from selected source or toolchain".into());
        }
        for (index, package) in self.packages.iter().enumerate() {
            if !package.internal_test_files().is_empty()
                || !package.external_test_files().is_empty()
            {
                compile_test_package(host, &root, &scratch, index, package.package(), &before)?;
            }
        }
        super::verifier_process::require_external_asset(host.go_executable, &root)?;
        super::verifier_process::require_external_asset(host.scratch_parent, &root)
    }
}

fn go_command(go: &Path, root: &Path, scratch: &Path) -> Command {
    let mut command = Command::new(go);
    command.env_clear().current_dir(root);
    configure_go_environment(&mut command, root, scratch);
    #[cfg(windows)]
    if let Some(root) = std::env::var_os("SystemRoot") {
        command.env("SystemRoot", root);
    }
    command
}

fn configure_go_environment(command: &mut Command, root: &Path, scratch: &Path) {
    command
        .env("GOENV", "off")
        .env("GOWORK", root.join("go.work"))
        .env("GOTOOLCHAIN", "local")
        .env("GOPROXY", "off")
        .env("GOSUMDB", "off")
        .env("GOVCS", "*:off")
        .env("CGO_ENABLED", "0")
        .env("GOCACHE", scratch.join("cache"))
        .env("GOTMPDIR", scratch.join("temp"))
        .env("GOMODCACHE", scratch.join("modules"))
        .env("GOPATH", scratch.join("gopath"))
        .env("GOTELEMETRYDIR", scratch.join("telemetry"))
        .env("GOMAXPROCS", "2")
        .env("GOMEMLIMIT", "512MiB");
}

// A Rust Test can invoke Go itself. Do not let ambient overlays, build tags,
// toolchain selection or module caches give it a different Go workspace.
// This controls inherited defaults, not arbitrary subprocesses created by Tests.
pub(super) fn configure_mixed_cargo(
    host: GoSuiteHost<'_>,
    command: &mut Command,
) -> Result<impl Drop + use<>, String> {
    let (root, scratch, _, _) = prepare_native_go(host)?;
    let bin = host
        .go_executable
        .parent()
        .ok_or("missing Go tool directory")?;
    let path = std::env::var_os("PATH").unwrap_or_default();
    let paths = std::iter::once(bin.to_owned()).chain(std::env::split_paths(&path));
    command.env(
        "PATH",
        std::env::join_paths(paths).map_err(|e| e.to_string())?,
    );
    for name in [
        "GOROOT",
        "GOARCH",
        "GOOS",
        "GOAMD64",
        "GOEXPERIMENT",
        "GO111MODULE",
        "GODEBUG",
        "GOWASM",
        "GO_EXTLINK_ENABLED",
        "GOTOOLDIR",
    ] {
        command.env_remove(name);
    }
    command.env("GOFLAGS", "");
    configure_go_environment(command, &root, &scratch.path);
    Ok(scratch)
}

pub(super) fn check_mixed_tool(host: GoSuiteHost<'_>) -> Result<(), String> {
    super::verifier_process::require_external_asset(host.go_executable, host.project_root)?;
    if native_binary_digest(host.go_executable)? != host.go_sha256 {
        return Err("Go executable changed during Rust suite execution".into());
    }
    Ok(())
}

fn run_go(
    command: Command,
    pin: &str,
    limit: u64,
    allow_empty: bool,
) -> Result<(Vec<u8>, u8), String> {
    super::verifier_process::run_pinned_output(command, PROCESS_DEADLINE, pin, limit, allow_empty)
        .map_err(|error| error.to_string())
}

/// Runs the complete selected pure-Go library package set of a v8 workspace.
///
/// This entry point binds the verified workspace observation to the same
/// exact project source and authority before and after execution. The caller
/// must retain its selected target context. The runner refuses any native
/// package outside the v8 selection, including test-only packages, until their
/// governed observation and execution path is integrated.
///
/// # Errors
/// Refuses non-v8 or incomplete workspace observations and all native runner
/// failures.
pub fn execute_observed_go_workspace_suite(
    host: GoSuiteHost<'_>,
    workspace: &GoNativeWorkspaceObservation,
) -> Result<GoControlledSuiteRun, String> {
    let root = host.project_root;
    let source = fortress_core::audit::GoWorkspaceExecutionSource::capture(root, workspace)
        .map_err(|error| error.to_string())?;
    let certification_subject = fortress_core::audit::prepare_repository_certification_source(root)
        .map_err(|error| error.to_string())?;
    if certification_subject.digest
        != fortress_core::certification::certification_source_digest(source.source_files())
    {
        return Err("ordinary Certification selects different Go source bytes".into());
    }
    let packages = workspace
        .selected_library_package_paths()
        .map_err(|error| error.to_string())?;
    let closure = observe_authored_go_workspace_packages(host)?;
    if closure.source_view_digest() != source.source_view_digest()
        || closure.authority_digest() != source.authority_digest()
    {
        return Err("native Go package closure differs from selected Snapshot source".into());
    }
    let native_packages = closure
        .native()
        .packages()
        .iter()
        .map(GoNativeWorkspacePackage::package)
        .collect::<Vec<_>>();
    if native_packages != packages.iter().map(String::as_str).collect::<Vec<_>>() {
        return Err("v8 workspace selection does not cover native Go package closure".into());
    }
    source.revalidate().map_err(|error| error.to_string())?;
    let mut run = execute_selected_go_suite(host, &packages)?;
    source.revalidate().map_err(|error| error.to_string())?;
    let after = fortress_core::audit::prepare_repository_certification_source(root)
        .map_err(|error| error.to_string())?;
    if after.digest != certification_subject.digest {
        return Err("ordinary Certification source changed during Go suite execution".into());
    }
    source.revalidate().map_err(|error| error.to_string())?;
    run.selected_source_view_digest = Some(source.source_view_digest().into());
    run.selected_certification_source_digest = Some(certification_subject.digest);
    run.selected_authority_digest = Some(source.authority_digest().into());
    Ok(run)
}

/// Runs selected native Go tests with pinned process custody and a source bracket.
///
/// Package closure and source-bound Test ID mapping must be independently
/// established before the returned bytes can support Certification.
///
/// # Errors
/// Refuses unsafe host paths, unpinned tools, unsupported Go versions, changed
/// repository bytes, failed selected-file listing or compilation, and limits.
pub fn execute_selected_go_suite(
    host: GoSuiteHost<'_>,
    packages: &[String],
) -> Result<GoControlledSuiteRun, String> {
    if !package_names_valid(packages) {
        return Err("selected native Go packages must be sorted and canonical".into());
    }
    let (root, scratch, before, version) = prepare_native_go(host)?;
    let mut native_lists = Vec::new();
    let mut compiled_tests = Vec::new();
    for (index, package) in packages.iter().enumerate() {
        let mut list = go_command(host.go_executable, &root, &scratch.path);
        list.args(["list", "-json", package]);
        let (raw_json, status) = run_go(list, host.go_sha256, REPORT_LIMIT, false)?;
        if status != 0 {
            return Err(format!("native selected-file listing failed for {package}"));
        }
        let listing: ListedGoPackage =
            serde_json::from_slice(&raw_json).map_err(|e| e.to_string())?;
        if listing.import_path != *package || listing.incomplete || listing.error.is_some() {
            return Err(format!(
                "invalid native selected-file listing for {package}"
            ));
        }
        native_lists.push(GoNativeListRun {
            package: package.clone(),
            digest: digest(&raw_json),
            raw_json,
        });
        if !listing.test_go_files.is_empty() || !listing.x_test_go_files.is_empty() {
            compiled_tests.push(compile_test_package(
                host, &root, &scratch, index, package, &before,
            )?);
        }
    }
    let mut execute = go_command(host.go_executable, &root, &scratch.path);
    execute.args(["test", "-json", "-count=1"]);
    execute.args(packages);
    let (report, status) = run_go(execute, host.go_sha256, REPORT_LIMIT, false)?;
    if source_digest(&root)? != before {
        return Err("Go source changed during native test execution".into());
    }
    super::verifier_process::require_external_asset(host.go_executable, &root)?;
    super::verifier_process::require_external_asset(host.scratch_parent, &root)?;
    Ok(GoControlledSuiteRun {
        source_digest: before,
        selected_source_view_digest: None,
        selected_certification_source_digest: None,
        selected_authority_digest: None,
        toolchain: version.into(),
        tool_digest: host.go_sha256.into(),
        native_lists,
        compiled_tests,
        report,
        exit_code: i32::from(status),
    })
}

#[cfg(all(test, windows))]
fn test_go_executable() -> Option<PathBuf> {
    let go = std::env::var_os("FORTRESS_TEST_GO_EXECUTABLE").map_or_else(
        || PathBuf::from(r"C:\Program Files\Go\bin\go.exe"),
        PathBuf::from,
    );
    go.is_file().then_some(go)
}
/// Give the native compiler a private copy of exactly the proposed bytes.
fn stage_files(
    view: &fortress_core::observation::SourceView,
    scratch: &Path,
) -> Result<PathBuf, String> {
    use std::io::Write as _;
    let root = scratch.join("project");
    fs::create_dir(&root).map_err(|e| e.to_string())?;
    for (path, bytes) in view.files() {
        if !fortress_core::observation::is_canonical_relative_path(path)
            || !Path::new(path)
                .components()
                .all(|p| matches!(p, std::path::Component::Normal(_)))
        {
            return Err("Invalid Go selection source path".into());
        }
        let target = root.join(path);
        fs::create_dir_all(target.parent().ok_or("Invalid Go selection parent")?)
            .map_err(|e| e.to_string())?;
        fs::File::create_new(&target)
            .and_then(|mut file| file.write_all(bytes))
            .map_err(|e| e.to_string())?;
    }
    Ok(root)
}

pub(super) fn package_go(
    root: &Path,
    pin: &str,
    options: &[String],
    cancel: &AtomicBool,
) -> Result<Value, String> {
    use fortress_core::bootstrap::canonical_go_distribution;
    use fortress_core::migration_governance::MigrationEvaluator as _;
    let root = root.canonicalize().map_err(|e| e.to_string())?;
    let (view, mut report) = canonical_go_distribution(&root, pin).map_err(|e| e.to_string())?;
    if report.to_string().len() > 900_000 {
        return Err("RESOURCE_LIMIT: Go package inventory".into());
    }
    if options.is_empty() {
        return Ok(report);
    }
    let [source_flag, source, parent_flag, parent] = options else {
        return Err("INVALID_ARGUMENT: expected --source-digest and --package-parent".into());
    };
    if source_flag != "--source-digest"
        || parent_flag != "--package-parent"
        || report["source_ref"] != source.as_str()
    {
        return Err("STALE_SOURCE: expected the exact reviewed package source".into());
    }
    let parent = Path::new(parent);
    super::verifier_process::require_external_asset(parent, &root)?;
    if cancel.load(Ordering::Acquire) {
        return Err("CANCELLED".into());
    }
    let scratch = ScratchSession::create(
        &parent.canonicalize().map_err(|e| e.to_string())?,
        "go-package",
    )?;
    let staged = stage_files(&view, &scratch.path)?;
    let observed = fortress_core::migration_adapter::CanonicalMigrationEvaluator
        .observe(&staged)
        .map_err(|e| e.to_string())?;
    if observed != view
        || canonical_go_distribution(&root, pin).map_err(|e| e.to_string())?
            != (view, report.clone())
    {
        return Err("SOURCE_DRIFT: Go package export changed".into());
    }
    if cancel.load(Ordering::Acquire) {
        return Err("CANCELLED".into());
    }
    let folder = scratch
        .path
        .file_name()
        .and_then(|p| p.to_str())
        .ok_or("Invalid Go package directory")?;
    report["package_directory"] = json!(format!("{folder}/project"));
    report["status"] = json!("GO_DISTRIBUTION_EXPORTED");
    scratch.retain();
    Ok(report)
}

pub(super) fn with_staged_view<T>(
    view: &fortress_core::observation::SourceView,
    parent: &Path,
    run: impl FnOnce(&Path) -> Result<T, String>,
) -> Result<T, String> {
    let scratch = go_scratch(&parent.canonicalize().map_err(|e| e.to_string())?)?;
    let root = stage_files(view, &scratch.path)?;
    let check = || {
        let source =
            fortress_core::audit::GoWorkspaceAuthoredSource::capture_for_test_discovery(&root)
                .map_err(|e| e.to_string())?;
        if source.source_files() != view.files() {
            return Err("SOURCE_DRIFT: Staged Go source differs".to_string());
        }
        Ok(())
    };
    check()?;
    let result = run(&root)?;
    check()?;
    Ok(result)
}

use fortress_core::observation::SourceView;
use serde_json::{Value, json};
use std::sync::atomic::{AtomicBool, Ordering};

struct ReviewedRun<'a> {
    host: GoSuiteHost<'a>,
    cancel: &'a AtomicBool,
    root: &'a Path,
    scratch: &'a Path,
    view: &'a SourceView,
}

impl ReviewedRun<'_> {
    fn check(&self) -> Result<(), String> {
        use fortress_core::migration_governance::MigrationEvaluator as _;
        if self.cancel.load(Ordering::Acquire) {
            return Err("CANCELLED".into());
        }
        let current = fortress_core::migration_adapter::CanonicalMigrationEvaluator
            .observe(self.root)
            .map_err(|e| e.to_string())?;
        if &current != self.view {
            return Err("SOURCE_DRIFT: staged Go migration source changed".into());
        }
        Ok(())
    }

    fn invoke(&self, dir: &Path, args: &[&str]) -> Result<Vec<u8>, String> {
        self.check()?;
        let mut command = go_command(self.host.go_executable, dir, self.scratch);
        command.env("GOWORK", "off").args(args);
        for name in ["TMP", "TEMP", "TMPDIR", "HOME", "USERPROFILE"] {
            command.env(name, self.scratch.join("temp"));
        }
        let (raw, status) = run_go(command, self.host.go_sha256, REPORT_LIMIT, false)?;
        self.check()?;
        if status != 0 {
            return Err(format!(
                "Go {} failed with status {status}, output digest {}",
                args[0],
                digest(&raw)
            ));
        }
        Ok(raw)
    }

    fn observe(&self, relative: &str) -> Result<Value, String> {
        use fortress_core::go_suite::{GoTestIdentity, GoTestOutcome, observe_go_test_json};
        let dir = self.root.join(relative);
        let package = String::from_utf8(self.invoke(
            &dir,
            &["list", "-mod=readonly", "-f", "{{.ImportPath}}", "."],
        )?)
        .map_err(|e| e.to_string())?
        .trim()
        .to_owned();
        let list = self.invoke(
            &dir,
            &["test", "-mod=readonly", "-count=1", "-list", "^Test", "."],
        )?;
        let mut tests = std::str::from_utf8(&list)
            .map_err(|e| e.to_string())?
            .lines()
            .filter(|name| name.starts_with("Test"))
            .map(|name| GoTestIdentity::new(&package, name))
            .collect::<Vec<_>>();
        tests.sort();
        if tests.is_empty() || tests.len() > 4096 {
            return Err(format!("Expected 1 to 4096 native tests in {package}"));
        }
        let raw = self.invoke(
            &dir,
            &[
                "test",
                "-mod=readonly",
                "-count=1",
                "-timeout=90s",
                "-json",
                ".",
            ],
        )?;
        let observed = observe_go_test_json(&raw, std::slice::from_ref(&package), &tests, 0)
            .map_err(|e| e.to_string())?;
        if observed
            .tests()
            .iter()
            .any(|t| t.verification_outcome() != GoTestOutcome::Pass)
            || observed
                .packages()
                .iter()
                .any(|(_, o)| *o != GoTestOutcome::Pass)
        {
            return Err(format!("Incomplete native test pass in {package}"));
        }
        Ok(
            json!({"package":package,"tests":tests.iter().map(GoTestIdentity::name).collect::<Vec<_>>(),
            "directory":relative,"list_ref":digest(&list),"report_ref":observed.payload_digest()}),
        )
    }
}

fn reviewed_side(
    host: GoSuiteHost<'_>,
    view: &SourceView,
    dirs: &[String],
    replay: Option<&str>,
    cancel: &AtomicBool,
) -> Result<Value, String> {
    let scratch = go_scratch(
        &host
            .scratch_parent
            .canonicalize()
            .map_err(|e| e.to_string())?,
    )?;
    let root = stage_files(view, &scratch.path)?;
    let run = ReviewedRun {
        host,
        cancel,
        root: &root,
        scratch: &scratch.path,
        view,
    };
    run.check()?;
    if let Some(pin) = replay {
        use fortress_core::bootstrap::{CanonicalDiscovery, discover_canonical_migration};
        let plan = discover_canonical_migration(&root).map_err(|e| e.to_string())?;
        if !matches!(plan,CanonicalDiscovery::Proposed(p) if p.digest()==pin) {
            return Err("Automatic rediscovery differs from the approved proposal".into());
        }
        run.check()?;
    }
    let version = check_go_version(host, &root, &scratch.path, true)?;
    let packages = dirs
        .iter()
        .map(|dir| run.observe(dir))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(json!({"source_ref":view.digest(),"toolchain":version,"packages":packages}))
}

pub(super) fn verify_reviewed_go(
    host: GoSuiteHost<'_>,
    pin: &str,
    cancel: &AtomicBool,
) -> Result<Value, String> {
    let root = host
        .project_root
        .canonicalize()
        .map_err(|e| e.to_string())?;
    for asset in [host.go_executable, host.scratch_parent] {
        super::verifier_process::require_external_asset(asset, &root)?;
    }
    let load =
        || fortress_core::bootstrap::reviewed_go_sources(&root, pin).map_err(|e| e.to_string());
    let (original, actual) = load()?;
    let after_dirs = actual
        .files()
        .keys()
        .filter_map(|p| p.strip_suffix("/go.mod").map(str::to_owned))
        .collect::<Vec<_>>();
    if after_dirs.is_empty() || after_dirs.len() > 32 {
        return Err("Expected 1 to 32 reviewed Go modules".into());
    }
    let before_dirs = after_dirs
        .iter()
        .map(|dir| {
            if dir == "_code" {
                Ok(".".to_string())
            } else {
                dir.strip_suffix("/_code")
                    .map(str::to_owned)
                    .ok_or("Unexpected module location")
            }
        })
        .collect::<Result<Vec<_>, _>>()?;
    let before = reviewed_side(host, &original, &before_dirs, Some(pin), cancel)
        .map_err(|e| format!("ORIGINAL_GO_OBSERVATION: {e}"))?;
    let after = reviewed_side(host, &actual, &after_dirs, None, cancel)
        .map_err(|e| format!("MIGRATED_GO_OBSERVATION: {e}"))?;
    if load()? != (original, actual) || cancel.load(Ordering::Acquire) {
        return Err("Cancelled or stale migration observation".into());
    }
    for index in 0..after_dirs.len() {
        for key in ["package", "tests"] {
            if before["packages"][index][key] != after["packages"][index][key] {
                return Err("Go package or native test inventory changed".into());
            }
        }
    }
    let result = json!({"status":"MATCHING_NATIVE_TEST_PASSES","proposal_digest":pin,"go_tool_ref":host.go_sha256,
        "before":before,"after":after,"actual_certification":false,
        "scope":"Matching top-level Go test identities and passing outcomes only. Distribution and full equivalence remain unverified."});
    if result.to_string().len() > 1024 * 1024 {
        return Err("RESOURCE_LIMIT: Go migration report".into());
    }
    Ok(result)
}

#[cfg(all(test, windows))]
mod tests {
    use std::fs::{self, File};
    use std::io::Write;
    use std::path::{Path, PathBuf};

    use fortress_core::go_suite::{GoTestIdentity, observe_go_test_json};
    use fortress_core::portable::digest_reader;

    use super::{GoSuiteHost, execute_selected_go_suite};

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Self {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let base = std::env::temp_dir().join(format!(
                "fortress-controlled-go-suite-{}-{nanos}",
                std::process::id()
            ));
            fs::create_dir(&base).unwrap();
            fs::create_dir(base.join("project")).unwrap();
            fs::create_dir(base.join("scratch")).unwrap();
            fs::create_dir(base.join("project/alpha")).unwrap();
            fs::create_dir(base.join("project/beta")).unwrap();
            Self(base)
        }

        fn project(&self) -> PathBuf {
            self.0.join("project")
        }

        fn scratch(&self) -> PathBuf {
            self.0.join("scratch")
        }

        fn write(&self, relative: &str, contents: &str) {
            let mut file = File::create(self.project().join(relative)).unwrap();
            file.write_all(contents.as_bytes()).unwrap();
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn tool_digest(path: &Path) -> String {
        let mut tool = File::open(path).unwrap();
        digest_reader(&mut tool).unwrap().1
    }

    fn check_member_listing(fixture: &Fixture, go: &std::path::Path, pin: &str) {
        fixture.write(
            "beta/go.mod",
            "module example.test/beta\n\ngo 1.22\nrequire example.test/alpha v0.0.0\n",
        );
        let listed = super::observe_authored_go_workspace_packages(GoSuiteHost {
            project_root: &fixture.project(),
            go_executable: go,
            go_sha256: pin,
            scratch_parent: &fixture.scratch(),
        })
        .unwrap();
        let packages: Vec<_> = listed
            .native()
            .packages()
            .iter()
            .map(|p| (p.package(), p.module_directory()))
            .collect();
        assert_eq!(
            packages,
            [
                ("example.test/alpha", "alpha"),
                ("example.test/beta", "beta")
            ]
        );
        fixture.write("beta/go.mod", "module example.test/beta\n\ngo 1.22\n");
    }

    /// `T-GO-CONTROLLED-SUITE-001`
    /// Fortress classification: infrastructure
    #[test]
    fn pinned_native_go_suite_brackets_compilation_and_execution() {
        let Some(go) = super::test_go_executable() else {
            return;
        };
        let fixture = Fixture::new();
        fixture.write("go.work", "go 1.22\n\nuse (\n ./alpha\n ./beta\n)\n");
        fixture.write("alpha/go.mod", "module example.test/alpha\n\ngo 1.22\n");
        fixture.write("beta/go.mod", "module example.test/beta\n\ngo 1.22\n");
        fixture.write(
            "alpha/alpha.go",
            "package alpha\nfunc Twice(n int) int { return 2*n }\n",
        );
        fixture.write(
            "beta/beta.go",
            "package beta\nfunc Identity(n int) int { return n }\n",
        );
        fixture.write(
            "alpha/alpha_test.go",
            "package alpha\nimport \"testing\"\nfunc TestTwice(t *testing.T) { if Twice(3)!=6 { t.Fatal(\"wrong\") } }\nfunc TestOther(t *testing.T) { if Twice(2)!=4 { t.Fatal(\"wrong\") } }\n",
        );
        fixture.write(
            "beta/beta_test.go",
            "package beta_test\nimport (\"testing\"; beta \"example.test/beta\")\nfunc TestIdentity(t *testing.T) { if beta.Identity(5)!=5 { t.Fatal(\"wrong\") } }\n",
        );
        let pin = tool_digest(&go);
        check_member_listing(&fixture, &go, &pin);
        let packages = vec!["example.test/alpha".into(), "example.test/beta".into()];
        let run = || {
            execute_selected_go_suite(
                GoSuiteHost {
                    project_root: &fixture.project(),
                    go_executable: &go,
                    go_sha256: &pin,
                    scratch_parent: &fixture.scratch(),
                },
                &packages,
            )
        };
        assert!(
            execute_selected_go_suite(
                GoSuiteHost {
                    project_root: &fixture.project(),
                    go_executable: &go,
                    go_sha256: "sha256:forged",
                    scratch_parent: &fixture.scratch(),
                },
                &packages,
            )
            .is_err()
        );
        assert!(
            execute_selected_go_suite(
                GoSuiteHost {
                    project_root: &fixture.project(),
                    go_executable: &go,
                    go_sha256: &pin,
                    scratch_parent: &fixture.scratch(),
                },
                &[packages[0].clone(), packages[0].clone()],
            )
            .is_err()
        );
        let passed = run().unwrap();
        assert_eq!(passed.exit_code(), 0);
        assert_eq!(passed.native_lists().len(), 2);
        assert_eq!(passed.compiled_tests().len(), 2);
        assert!(passed.toolchain().contains("go1.22.12 windows/amd64"));
        assert_eq!(passed.tool_digest(), pin);
        assert!(passed.source_digest().starts_with("sha256:"));
        assert!(passed.selected_source_view_digest().is_none());
        assert!(passed.selected_certification_source_digest().is_none());
        assert!(passed.selected_authority_digest().is_none());
        let expected = [
            GoTestIdentity::new(&packages[0], "TestOther"),
            GoTestIdentity::new(&packages[0], "TestTwice"),
            GoTestIdentity::new(&packages[1], "TestIdentity"),
        ];
        let report =
            observe_go_test_json(passed.report(), &packages, &expected, passed.exit_code())
                .unwrap();
        assert!(report.complete() && report.fresh() && report.passed());

        fixture.write(
            "alpha/alpha_test.go",
            "package alpha\nimport \"testing\"\nfunc TestTwice(t *testing.T) {}\nfunc TestOther(t int) {}\n",
        );
        assert!(
            run()
                .err()
                .unwrap()
                .contains("native test compilation failed for example.test/alpha")
        );

        fixture.write(
            "alpha/alpha_test.go",
            "package alpha\nimport (\"os\"; \"testing\")\nfunc TestMutate(t *testing.T) { b,e:=os.ReadFile(\"alpha.go\"); if e!=nil {t.Fatal(e)}; if e=os.WriteFile(\"alpha.go\",append(b,'\\n'),0600); e!=nil {t.Fatal(e)} }\n",
        );
        assert!(
            run()
                .err()
                .unwrap()
                .contains("Go source changed during native test execution")
        );
    }
}

#[cfg(all(test, windows))]
#[path = "go_suite_join.rs"]
mod integration;
