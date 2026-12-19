//! Exact-source Go workspace request and verified cross-module package facts.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::path::Path;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};

use super::*;
use crate::observation::SourceView;
use crate::program_semantics::go_observation::GoBuildTestMode;

#[path = "go_workspace_graph.rs"]
mod semantic_graph;

const SCHEMA: &str = "urn:fortress:derived:v4:go-native-workspace-observation";
const PRODUCER: &str = "fortress.go-workspace-observations@0.1.0";
const SCHEMA_V5: &str = "urn:fortress:derived:v5:go-native-workspace-observation";
const PRODUCER_V5: &str = "fortress.go-workspace-observations@0.2.0";
const SCHEMA_V6: &str = "urn:fortress:derived:v6:go-native-workspace-observation";
const PRODUCER_V6: &str = "fortress.go-workspace-observations@0.3.0";
const SCHEMA_V7: &str = "urn:fortress:derived:v7:go-native-workspace-observation";
const PRODUCER_V7: &str = "fortress.go-workspace-observations@0.4.0";
const SCHEMA_V8: &str = "urn:fortress:derived:v8:go-native-workspace-observation";
const PRODUCER_V8: &str = "fortress.go-workspace-observations@0.5.0";
const SCHEMA_V9: &str = "urn:fortress:derived:v9:go-native-workspace-observation";
const PRODUCER_V9: &str = "fortress.go-workspace-observations@0.6.0";
const LIMITATIONS: [&str; 6] = [
    "HOST_MUST_ESTABLISH_COMPLETE_ORDINARY_WORKSPACE_AND_CONTEXT",
    "ONLY_REACHABLE_PURE_GO_LIBRARY_PACKAGES_ARE_OBSERVED",
    "NO_EXTERNAL_STANDARD_LIBRARY_CGO_GENERATED_OR_TEST_CONTEXT",
    "BODYLESS_DECLARATIONS_DO_NOT_ESTABLISH_IMPLEMENTATION",
    "NO_RUNTIME_EFFECT_REACHABILITY_OR_EXECUTION_PROOF",
    "INTERFACE_FUNCTION_VALUE_AND_OTHER_UNSUPPORTED_DISPATCH_REMAINS_UNRESOLVED",
];
const LIMITATIONS_V5: [&str; 7] = [
    "HOST_MUST_ESTABLISH_COMPLETE_ORDINARY_WORKSPACE_AND_CONTEXT",
    "ONLY_REACHABLE_PURE_GO_LIBRARY_PACKAGES_ARE_OBSERVED",
    "NO_EXTERNAL_STANDARD_LIBRARY_CGO_GENERATED_OR_TEST_CONTEXT",
    "BODYLESS_DECLARATIONS_DO_NOT_ESTABLISH_IMPLEMENTATION",
    "NO_RUNTIME_EFFECT_REACHABILITY_OR_EXECUTION_PROOF",
    "INTERFACE_FUNCTION_VALUE_AND_OTHER_UNSUPPORTED_DISPATCH_REMAINS_UNRESOLVED",
    "CALLER_BOUND_STATIC_SITES_DO_NOT_PROVE_EXECUTION_OR_DYNAMIC_DISPATCH",
];
const LIMITATIONS_V8: [&str; 8] = [
    "HOST_MUST_ESTABLISH_COMPLETE_ORDINARY_WORKSPACE_AND_CONTEXT",
    "ALL_SELECTED_PURE_GO_LIBRARY_PACKAGES_ARE_OBSERVED",
    "NO_EXTERNAL_STANDARD_LIBRARY_CGO_GENERATED_OR_TEST_CONTEXT",
    "BODYLESS_DECLARATIONS_DO_NOT_ESTABLISH_IMPLEMENTATION",
    "NO_RUNTIME_EFFECT_REACHABILITY_OR_EXECUTION_PROOF",
    "INTERFACE_FUNCTION_VALUE_AND_OTHER_UNSUPPORTED_DISPATCH_REMAINS_UNRESOLVED",
    "CALLER_BOUND_STATIC_SITES_DO_NOT_PROVE_EXECUTION_OR_DYNAMIC_DISPATCH",
    "TOP_LEVEL_TYPE_CONSTANT_AND_VARIABLE_DECLARATIONS_ARE_COMPILER_TYPED",
];
const LIMITATIONS_V9: [&str; 9] = [
    "HOST_MUST_ESTABLISH_COMPLETE_ORDINARY_WORKSPACE_AND_CONTEXT",
    "ALL_SELECTED_PURE_GO_LIBRARY_PACKAGES_ARE_OBSERVED",
    "NO_EXTERNAL_NONSTANDARD_CGO_GENERATED_OR_TEST_CONTEXT",
    "BODYLESS_DECLARATIONS_DO_NOT_ESTABLISH_IMPLEMENTATION",
    "NO_RUNTIME_EFFECT_REACHABILITY_OR_EXECUTION_PROOF",
    "INTERFACE_FUNCTION_VALUE_AND_OTHER_UNSUPPORTED_DISPATCH_REMAINS_UNRESOLVED",
    "CALLER_BOUND_STATIC_SITES_DO_NOT_PROVE_EXECUTION_OR_DYNAMIC_DISPATCH",
    "TOP_LEVEL_TYPE_CONSTANT_AND_VARIABLE_DECLARATIONS_ARE_COMPILER_TYPED",
    "STANDARD_LIBRARY_IMPORTS_TYPED_FROM_PINNED_EXPORTS",
];
const LIMITATIONS_V7: [&str; 7] = [
    "HOST_MUST_ESTABLISH_COMPLETE_ORDINARY_WORKSPACE_AND_CONTEXT",
    "ALL_SELECTED_PURE_GO_LIBRARY_PACKAGES_ARE_OBSERVED",
    "NO_EXTERNAL_STANDARD_LIBRARY_CGO_GENERATED_OR_TEST_CONTEXT",
    "BODYLESS_DECLARATIONS_DO_NOT_ESTABLISH_IMPLEMENTATION",
    "NO_RUNTIME_EFFECT_REACHABILITY_OR_EXECUTION_PROOF",
    "INTERFACE_FUNCTION_VALUE_AND_OTHER_UNSUPPORTED_DISPATCH_REMAINS_UNRESOLVED",
    "CALLER_BOUND_STATIC_SITES_DO_NOT_PROVE_EXECUTION_OR_DYNAMIC_DISPATCH",
];

/// One explicitly selected member of the exact Go workspace.
#[derive(Clone, Copy)]
pub struct GoWorkspaceMember<'a> {
    /// Repository-relative module root.
    pub directory: &'a str,
    /// Native module identity checked against its exact `go.mod` bytes.
    pub module_path: &'a str,
}

/// One exact workspace and entry package selected by an authorized host.
#[derive(Clone, Copy)]
pub struct GoWorkspaceSelection<'a> {
    /// Repository-relative workspace path, currently the project root `go.work`.
    pub workspace_path: &'a str,
    /// Complete members established from an independently pinned workspace reader.
    pub members: &'a [GoWorkspaceMember<'a>],
    /// Exact entry package within the selected workspace.
    pub entry_path: &'a str,
    /// Target operating system.
    pub target_os: &'a str,
    /// Target architecture.
    pub target_arch: &'a str,
    /// Optional exact native type comparison.
    pub comparison: Option<&'a GoTypeComparison>,
}

#[derive(Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct WorkspaceIdentity {
    definition: SourceIdentity,
    modules: Vec<ModuleIdentity>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    local_replacements: Vec<LocalReplacement<ModuleIdentity>>,
}

#[derive(Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct LocalReplacement<T> {
    version: String,
    module: T,
}

impl WorkspaceIdentity {
    fn verify_closure(&self, packages: &[Facts]) -> Result<(), GoObservationError> {
        if self.local_replacements.is_empty()
            && packages.len() != self.modules.iter().map(|m| m.packages.len()).sum::<usize>()
        {
            return Err(GoObservationError::InvalidResponse);
        }
        if !self.local_replacements.is_empty() {
            let observed = packages
                .iter()
                .map(|p| (p.import_path.as_str(), p))
                .collect::<BTreeMap<_, _>>();
            let mut reached = BTreeSet::new();
            for root in self.modules.iter().flat_map(|m| &m.packages) {
                if !walk_package_graph(
                    &root.import_path,
                    &observed,
                    &mut BTreeSet::new(),
                    &mut reached,
                ) {
                    return Err(GoObservationError::InvalidResponse);
                }
            }
            if reached.len() != packages.len() {
                return Err(GoObservationError::InvalidResponse);
            }
        }
        Ok(())
    }

    fn compiler_modules(&self) -> impl Iterator<Item = &ModuleIdentity> {
        self.modules
            .iter()
            .chain(self.local_replacements.iter().map(|r| &r.module))
    }
}

#[derive(Serialize)]
struct WireWorkspace<'a> {
    definition: RequestFile<'a>,
    modules: Vec<WireModule<'a>>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    local_replacements: Vec<LocalReplacement<WireModule<'a>>>,
}

#[derive(Serialize)]
struct WireRequest<'a, 'source> {
    #[serde(flatten)]
    request: Request<'source>,
    build_context: &'a GoBuildContext,
    workspace: WireWorkspace<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    type_comparison: Option<&'a GoTypeComparison>,
}

#[derive(Serialize)]
struct WireContext<'a> {
    source_context: &'a Context,
    build_context: &'a GoBuildContext,
    workspace: &'a WorkspaceIdentity,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Response {
    schema_version: u16,
    producer: String,
    go_toolchain: String,
    request_sha256: String,
    context_sha256: Option<String>,
    context: Option<Context>,
    build_context: Option<GoBuildContext>,
    workspace: Option<WorkspaceIdentity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    standard_export_set_ref: Option<String>,
    status: Status,
    diagnostic: Option<Diagnostic>,
    selection: Vec<Selection>,
    observed_packages: Vec<Facts>,
    type_comparison: Option<Comparison>,
    limitations: Vec<String>,
}

impl Response {
    fn valid_standard_exports(&self, context: &Context) -> bool {
        use crate::program_semantics::go_observation::GoFilesystemLibraryPin;
        let Some(actual) = self.standard_export_set_ref.as_deref() else {
            return self.status != Status::Observed;
        };
        let os = &context.target_os;
        let arch = &context.target_arch;
        let Some(set) = GoFilesystemLibraryPin::workspace(os, arch, &self.go_toolchain, actual)
        else {
            return false;
        };
        let extended = self
            .observed_packages
            .iter()
            .flat_map(|p| &p.imports)
            .any(|i| i.standard_library && matches!(i.target_package.as_str(), "net" | "context"));
        !extended
            || GoFilesystemLibraryPin::qualified(os, arch, &self.go_toolchain)
                .is_some_and(|base| base.export_set_ref != set.export_set_ref)
    }
}

/// Pinned worker response admitted against one exact workspace snapshot.
#[derive(Serialize)]
pub struct GoNativeWorkspaceObservation {
    #[serde(rename = "$schema")]
    schema: &'static str,
    schema_version: u16,
    binding_sha256: String,
    response_sha256: String,
    provenance: serde_json::Value,
    observation: Response,
    // Host selection is bound by the full source digest. It is not a fact
    // reported by the worker; expose its scope in the composed graph.
    #[serde(skip)]
    nested_modules: BTreeSet<String>,
}

impl GoNativeWorkspaceObservation {
    pub(crate) const fn schema_version(&self) -> u16 {
        self.schema_version
    }
    /// True when a v8 or v9 receipt selected the same native toolchain and target.
    #[must_use]
    pub fn matches_native_toolchain(&self, version: &str) -> bool {
        self.schema_version >= 8
            && self.observation.context.as_ref().is_some_and(|context| {
                version
                    == format!(
                        "go version {} {}/{}",
                        self.observation.go_toolchain, context.target_os, context.target_arch
                    )
            })
    }

    /// True when the selected package closure was observed successfully.
    #[must_use]
    pub fn is_observed(&self) -> bool {
        self.observation.status == Status::Observed
    }

    /// Sorted package paths from a verified complete v8 or v9 Go library selection.
    ///
    /// Test-only packages and unsupported build contexts remain outside this
    /// workspace receipt and must not be inferred from this list.
    ///
    /// # Errors
    /// Refuses older, failed, empty, or contradictory workspace observations.
    pub fn selected_library_package_paths(&self) -> Result<Vec<String>, GoObservationError> {
        if self.schema_version < 8 || !self.is_observed() {
            return Err(GoObservationError::UnsupportedContext);
        }
        let workspace = self
            .observation
            .workspace
            .as_ref()
            .ok_or(GoObservationError::InvalidResponse)?;
        let mut packages = workspace
            .modules
            .iter()
            .flat_map(|module| {
                module
                    .packages
                    .iter()
                    .map(|package| package.import_path.clone())
            })
            .collect::<Vec<_>>();
        packages.sort();
        if packages.is_empty()
            || packages.iter().any(String::is_empty)
            || packages.windows(2).any(|pair| pair[0] == pair[1])
        {
            return Err(GoObservationError::InvalidResponse);
        }
        Ok(packages)
    }

    pub(crate) fn selected_library_test_context<'a>(
        &'a self,
        package_path: &str,
        test_context: &GoBuildContext,
        worker_toolchain: &str,
    ) -> Result<(String, &'a str, &'a str, &'a str, &'a str), GoObservationError> {
        if self.schema_version != 8
            || !self.is_observed()
            || self.observation.go_toolchain != worker_toolchain
        {
            return Err(GoObservationError::UnsupportedContext);
        }
        let mut production_context = test_context.clone();
        production_context.test_mode = GoBuildTestMode::ProductionOnly;
        if self.observation.build_context.as_ref() != Some(&production_context) {
            return Err(GoObservationError::UnsupportedContext);
        }
        let context = self
            .observation
            .context
            .as_ref()
            .ok_or(GoObservationError::InvalidResponse)?;
        let workspace = self
            .observation
            .workspace
            .as_ref()
            .ok_or(GoObservationError::InvalidResponse)?;
        let mut selected = None;
        for module in &workspace.modules {
            for package in &module.packages {
                if package.import_path == package_path {
                    let directory = if package.directory == "." {
                        module.root_directory.clone()
                    } else {
                        format!("{}/{}", module.root_directory, package.directory)
                    };
                    if selected
                        .replace((directory, module.definition.path.as_str()))
                        .is_some()
                    {
                        return Err(GoObservationError::InvalidResponse);
                    }
                }
            }
        }
        let (directory, definition) = selected.ok_or(GoObservationError::UnsupportedContext)?;
        Ok((
            directory,
            definition,
            &context.go_version,
            &context.target_os,
            &context.target_arch,
        ))
    }

    // External imports may execute initialization outside the admitted graph.
    pub(crate) fn binds_closed_graph(
        &self,
        graph: &crate::program_semantics::native_graph::NativeLanguageGraph,
    ) -> bool {
        self.schema_version == 9
            && self.is_observed()
            && graph.language == "go"
            && graph.receipt_binding_sha256 == self.binding_sha256
            && graph.response_sha256 == self.response_sha256
            && self.observation.observed_packages.iter().all(|package| {
                package
                    .imports
                    .iter()
                    .all(|import| !import.standard_library)
            })
    }

    pub(crate) fn generated_source(&self, path: &str) -> bool {
        self.is_observed()
            && self
                .observation
                .selection
                .iter()
                .any(|entry| entry.path == path && entry.generated == Some(true))
    }

    pub(crate) fn inactive_generated_sources(&self) -> impl Iterator<Item = (&str, &str)> {
        self.observation
            .selection
            .iter()
            .filter(|entry| {
                self.is_observed()
                    && entry.generated == Some(true)
                    && entry.disposition != Disposition::SelectedGoSource
            })
            .map(|entry| (entry.path.as_str(), entry.sha256.as_str()))
    }

    pub(crate) fn selected_source_paths(&self) -> impl Iterator<Item = &str> {
        self.observation
            .selection
            .iter()
            .filter(|entry| entry.disposition == Disposition::SelectedGoSource)
            .map(|entry| entry.path.as_str())
    }

    fn package_sources<'a>(
        &'a self,
        module: &ModuleIdentity,
        package: &Package,
    ) -> Vec<NativeDependencyFile<'a>> {
        let directory = if package.directory == "." {
            module.root_directory.clone()
        } else {
            format!("{}/{}", module.root_directory, package.directory)
        };
        self.observation
            .selection
            .iter()
            .filter(|file| {
                file.disposition == Disposition::SelectedGoSource
                    && file
                        .path
                        .rsplit_once('/')
                        .is_some_and(|(parent, _)| parent == directory)
            })
            .map(|file| NativeDependencyFile {
                path: &file.path,
                sha256: &file.sha256,
            })
            .collect()
    }

    // A replacement may supply a Test import without being a Test root.
    // Keep unvisited candidates explicit so they cannot look like external imports.
    pub(crate) fn replacement_sources(
        &self,
    ) -> Result<BTreeMap<&str, Vec<NativeDependencyFile<'_>>>, GoObservationError> {
        let workspace = self
            .observation
            .workspace
            .as_ref()
            .ok_or(GoObservationError::InvalidResponse)?;
        let mut sources = BTreeMap::new();
        for replacement in &workspace.local_replacements {
            let module = &replacement.module;
            for package in &module.packages {
                let files = self.package_sources(module, package);
                let observed = self
                    .observation
                    .observed_packages
                    .iter()
                    .any(|p| p.import_path == package.import_path);
                if observed == files.is_empty()
                    || sources
                        .insert(package.import_path.as_str(), files)
                        .is_some()
                {
                    return Err(GoObservationError::InvalidResponse);
                }
            }
        }
        Ok(sources)
    }

    pub(crate) fn dependency_receipt_identity(&self) -> String {
        format!("{}:{}", self.binding_sha256, self.response_sha256)
    }

    pub(crate) const fn status(&self) -> &Status {
        &self.observation.status
    }

    pub(crate) fn matches_actual_source(&self, view_digest: &str, authority_digest: &str) -> bool {
        self.matches_source(view_digest, authority_digest, true)
    }

    pub(crate) fn matches_source(
        &self,
        view_digest: &str,
        authority_digest: &str,
        actual: bool,
    ) -> bool {
        self.provenance["actual"] == actual
            && self.provenance["source_view_sha256"] == view_digest
            && self.provenance["authority_sha256"] == authority_digest
    }

    pub(crate) fn region_source(&self, path: &str) -> Option<(&str, bool)> {
        let entry = self
            .observation
            .selection
            .iter()
            .find(|entry| entry.path == path)?;
        Some((
            entry.sha256.as_str(),
            entry.disposition == Disposition::SelectedGoSource,
        ))
    }

    pub(crate) fn declaration_regions<'a>(
        &'a self,
        path: &'a str,
    ) -> impl Iterator<Item = (usize, usize, usize, bool)> + 'a {
        self.observation
            .observed_packages
            .iter()
            .enumerate()
            .flat_map(move |(package, facts)| {
                facts
                    .declarations
                    .iter()
                    .enumerate()
                    .filter(move |(_, declaration)| declaration.span.path == path)
                    .map(move |(index, declaration)| {
                        (
                            package,
                            index,
                            declaration.span.start_line,
                            declaration.implementation == Implementation::SourceBody,
                        )
                    })
            })
    }

    pub(crate) fn profile_declarations<'a>(
        &'a self,
        path: &'a str,
    ) -> impl Iterator<Item = (usize, usize, &'a str, &'static str, usize, bool)> + 'a {
        self.observation
            .observed_packages
            .iter()
            .enumerate()
            .flat_map(move |(package, facts)| {
                facts
                    .declarations
                    .iter()
                    .enumerate()
                    .filter(move |(_, declaration)| declaration.span.path == path)
                    .map(move |(index, declaration)| {
                        let kind = match declaration.kind {
                            DeclarationKind::Function => "FUNCTION_DECLARATION",
                            DeclarationKind::Method => "METHOD_DECLARATION",
                        };
                        (
                            package,
                            index,
                            declaration.name.as_str(),
                            kind,
                            declaration.span.start_line,
                            declaration.implementation == Implementation::SourceBody,
                        )
                    })
            })
    }

    pub(crate) fn profile_source_declarations<'a>(
        &'a self,
        path: &'a str,
    ) -> impl Iterator<Item = (usize, usize, &'a str, &'a str, &'a str, usize, bool)> + 'a {
        self.observation
            .observed_packages
            .iter()
            .enumerate()
            .flat_map(move |(package, facts)| {
                facts
                    .source_declarations
                    .as_deref()
                    .unwrap_or(&[])
                    .iter()
                    .enumerate()
                    .filter(move |(_, declaration)| declaration.span.path == path)
                    .map(move |(index, declaration)| {
                        (
                            package,
                            index,
                            declaration.name.as_str(),
                            declaration.kind.as_str(),
                            declaration.type_form.as_str(),
                            declaration.span.start_line,
                            declaration.exported,
                        )
                    })
            })
    }

    pub(crate) fn profile_imports<'a>(
        &'a self,
        path: &'a str,
    ) -> impl Iterator<Item = (usize, usize, &'a str, usize)> + 'a {
        self.observation
            .observed_packages
            .iter()
            .enumerate()
            .flat_map(move |(package, facts)| {
                facts
                    .imports
                    .iter()
                    .enumerate()
                    .filter(move |(_, import)| import.span.path == path)
                    .map(move |(index, import)| {
                        (
                            package,
                            index,
                            import.target_package.as_str(),
                            import.span.start_line,
                        )
                    })
            })
    }

    pub(crate) fn import_regions<'a>(
        &'a self,
        path: &'a str,
    ) -> impl Iterator<Item = (usize, usize, usize)> + 'a {
        self.observation
            .observed_packages
            .iter()
            .enumerate()
            .flat_map(move |(package, facts)| {
                facts
                    .imports
                    .iter()
                    .enumerate()
                    .filter(move |(_, import)| import.span.path == path)
                    .map(move |(index, import)| (package, index, import.span.start_line))
            })
    }
}

/// Admitted workspace request with an exact-source and pinned-host binding.
pub(crate) struct GoWorkspaceRequest<'a> {
    core: GoModuleRequest<'a>,
    nested_modules: BTreeSet<String>,
    workspace: WorkspaceIdentity,
    version: u16,
}

fn workspace_directories<'a>(lines: &[&'a str]) -> Result<Vec<&'a str>, GoObservationError> {
    // Select portable candidates only. The v9 worker checks the exact bytes
    // with modfile.ParseWork and compares the complete set before analysis.
    let (entries, block) = match lines {
        ["go 1.22", "use (", entries @ .., ")"] => (entries, true),
        ["go 1.22", entries @ ..] => (entries, false),
        _ => return Err(GoObservationError::UnsupportedContext),
    };
    if !(1..=MAX_PACKAGES).contains(&entries.len()) {
        return Err(GoObservationError::UnsupportedContext);
    }
    entries
        .iter()
        .map(|&line| {
            let literal = if block {
                line
            } else {
                line.strip_prefix("use")
                    .filter(|rest| rest.starts_with([' ', '\t']))
                    .ok_or(GoObservationError::UnsupportedContext)?
                    .trim_start()
            };
            // No unescaping or path normalization in the authority precheck.
            let path = literal
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .unwrap_or(literal);
            path.strip_prefix("./")
                .filter(|path| portable_ascii_path(path))
                .ok_or(GoObservationError::UnsupportedContext)
        })
        .collect()
}

// Bound possible source roots before invoking native tools. Version semantics
// stay with Go's modfile parser and driver, never a host-side resolver.
fn member_requirements<'a>(
    lines: &[&'a str],
    required: &mut BTreeMap<&'a str, BTreeSet<&'a str>>,
) -> Result<(), GoObservationError> {
    let (rows, block) = match lines {
        ["require (", rows @ .., ")"] => (rows, true),
        _ => (lines, false),
    };
    for row in rows {
        let mut words = row.split_ascii_whitespace();
        if !block && words.next() != Some("require") {
            return Err(GoObservationError::UnsupportedContext);
        }
        match (words.next(), words.next(), words.next()) {
            (Some(name), Some(version), None) if version.starts_with('v') => {
                required.entry(name).or_default().insert(version);
            }
            _ => return Err(GoObservationError::UnsupportedContext),
        }
    }
    Ok(())
}

struct WorkspaceLayout {
    members: Vec<GoWorkspaceAuthoredModule>,
    replacements: Vec<LocalReplacement<GoWorkspaceAuthoredModule>>,
}

// The host checks portable, disjoint roots before any tool can read them.
// Only one exact requested version is admissible without version resolution.
fn local_dependencies(
    source: &SourceView,
    lines: &[&str],
    members: &[GoWorkspaceAuthoredModule],
    mut required: BTreeMap<&str, BTreeSet<&str>>,
) -> Result<Vec<LocalReplacement<GoWorkspaceAuthoredModule>>, GoObservationError> {
    let mut roots = members
        .iter()
        .map(|m| m.directory.to_ascii_lowercase())
        .collect::<Vec<_>>();
    let mut dependencies = Vec::new();
    for member in members {
        required.remove(member.module_path());
    }
    for line in lines {
        let fields = line.split_ascii_whitespace().collect::<Vec<_>>();
        let (name, version, target) = match fields.as_slice() {
            ["replace", name, "=>", target] => (*name, None, *target),
            ["replace", name, version, "=>", target] if version.starts_with('v') => {
                (*name, Some(*version), *target)
            }
            _ => return Err(GoObservationError::UnsupportedContext),
        };
        let directory = target
            .strip_prefix("./")
            .ok_or(GoObservationError::UnsupportedContext)?;
        if members
            .iter()
            .any(|m| m.module_path() == name && m.directory() == directory)
            && version.is_some()
        {
            continue;
        }
        let versions = required
            .remove(name)
            .ok_or(GoObservationError::UnsupportedContext)?;
        let requested = versions
            .first()
            .copied()
            .ok_or(GoObservationError::UnsupportedContext)?;
        let folded = directory.to_ascii_lowercase();
        if versions.len() != 1
            || version.is_some_and(|v| v != requested)
            || !portable_ascii_path(directory)
            || directory.split('/').any(reserved)
            || roots.len() >= MAX_PACKAGES
            || roots.iter().any(|root| {
                root == &folded
                    || root.starts_with(&format!("{folded}/"))
                    || folded.starts_with(&format!("{root}/"))
            })
        {
            return Err(GoObservationError::UnsupportedContext);
        }
        let manifest = source
            .bytes(&format!("{directory}/go.mod"))
            .ok_or(GoObservationError::UnsupportedContext)?;
        module_definition(manifest, name)?;
        roots.push(folded);
        dependencies.push(LocalReplacement {
            version: requested.to_owned(),
            module: GoWorkspaceAuthoredModule {
                has_requirements: false,
                directory: directory.to_owned(),
                module_path: name.to_owned(),
            },
        });
    }
    if !required.is_empty() {
        return Err(GoObservationError::UnsupportedContext);
    }
    dependencies.sort_by(|a, b| a.module.directory.cmp(&b.module.directory));
    Ok(dependencies)
}

/// Exact authored member identity derived from verified workspace source.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GoWorkspaceAuthoredModule {
    has_requirements: bool,
    directory: String,
    module_path: String,
}

impl GoWorkspaceAuthoredModule {
    /// Whether native discovery must account for member version constraints.
    #[must_use]
    pub fn has_requirements(&self) -> bool {
        self.has_requirements
    }

    /// Repository-relative root selected by the authored workspace.
    #[must_use]
    pub fn directory(&self) -> &str {
        &self.directory
    }

    /// Module identity selected by the exact module definition.
    #[must_use]
    pub fn module_path(&self) -> &str {
        &self.module_path
    }
}

// The closed workspace protocol has no external package evidence. Accept
// only an empty index or the Go workspace header with LF or CRLF. Never silently
// omit an index which may change import resolution or reject the workspace.
fn verify_closed_vendor_index(source: &SourceView) -> Result<(), GoObservationError> {
    for (path, bytes) in source.files() {
        if path.eq_ignore_ascii_case("vendor/modules.txt")
            && (path != "vendor/modules.txt"
                || !matches!(
                    bytes.as_slice(),
                    b"" | b"## workspace\n" | b"## workspace\r\n"
                ))
        {
            return Err(GoObservationError::UnsupportedContext);
        }
    }
    Ok(())
}

/// Derives the complete supported workspace member set from exact source bytes.
///
/// The same strict workspace and module definition parsers used by the native
/// workspace observer apply. This does not execute Go or infer package source.
///
/// # Errors
/// Refuses unsupported syntax, missing definitions, duplicate member
/// roots, invalid module identities and resource excess.
pub(crate) fn authored_workspace_modules(
    source: &SourceView,
) -> Result<Vec<GoWorkspaceAuthoredModule>, GoObservationError> {
    Ok(workspace_layout(source)?.members)
}

fn workspace_layout(source: &SourceView) -> Result<WorkspaceLayout, GoObservationError> {
    verify_closed_vendor_index(source)?;
    let definition = source
        .bytes("go.work")
        .ok_or(GoObservationError::UnsupportedContext)?;
    let lines = manifest_lines(definition)?;
    let (uses, replacements) = lines.split_at(
        lines
            .iter()
            .position(|line| line.split_ascii_whitespace().next() == Some("replace"))
            .unwrap_or(lines.len()),
    );
    let directories = workspace_directories(uses)?;
    let mut required = BTreeMap::new();
    let mut modules = Vec::new();
    let mut seen_directories = BTreeSet::new();
    let mut seen_paths = BTreeSet::new();
    for directory in directories {
        if directory.split('/').any(reserved)
            || !seen_directories.insert(directory.to_ascii_lowercase())
        {
            return Err(GoObservationError::UnsupportedContext);
        }
        let module_file = format!("{directory}/go.mod");
        let bytes = source
            .bytes(&module_file)
            .ok_or(GoObservationError::UnsupportedContext)?;
        let manifest = manifest_lines(bytes)?;
        let (header, constraints) = manifest
            .split_at_checked(2)
            .ok_or(GoObservationError::UnsupportedContext)?;
        let module_path = module_header(header)?;
        member_requirements(constraints, &mut required)?;
        if !seen_paths.insert(module_path.to_owned()) {
            return Err(GoObservationError::UnsupportedContext);
        }
        modules.push(GoWorkspaceAuthoredModule {
            has_requirements: !constraints.is_empty(),
            directory: directory.into(),
            module_path: module_path.into(),
        });
    }
    let replacements = local_dependencies(source, replacements, &modules, required)?;
    modules.sort_by(|left, right| left.module_path.cmp(&right.module_path));
    Ok(WorkspaceLayout {
        members: modules,
        replacements,
    })
}

/// Creates a closed request for the selected workspace and entry package.
///
/// # Errors
/// Refuses unclosed source, nonportable/ambiguous members, unsupported native
/// context, excessive inventory, or a changed original source binding.
pub(crate) fn admit_go_workspace<'a>(
    closed: ExactClosedPackage<'a>,
    selected: GoWorkspaceSelection<'a>,
    pin: &'a GoCollectorPin<'a>,
    build_context: GoBuildContext,
) -> Result<GoWorkspaceRequest<'a>, GoObservationError> {
    admit_go_workspace_version(closed, selected, pin, build_context, 4)
}

pub(crate) fn admit_go_workspace_v5<'a>(
    closed: ExactClosedPackage<'a>,
    selected: GoWorkspaceSelection<'a>,
    pin: &'a GoCollectorPin<'a>,
    build_context: GoBuildContext,
) -> Result<GoWorkspaceRequest<'a>, GoObservationError> {
    admit_go_workspace_version(closed, selected, pin, build_context, 5)
}

pub(crate) fn admit_go_workspace_v6<'a>(
    closed: ExactClosedPackage<'a>,
    selected: GoWorkspaceSelection<'a>,
    pin: &'a GoCollectorPin<'a>,
    build_context: GoBuildContext,
) -> Result<GoWorkspaceRequest<'a>, GoObservationError> {
    admit_go_workspace_version(closed, selected, pin, build_context, 6)
}

pub(crate) fn admit_go_workspace_v7<'a>(
    closed: ExactClosedPackage<'a>,
    selected: GoWorkspaceSelection<'a>,
    pin: &'a GoCollectorPin<'a>,
    build_context: GoBuildContext,
) -> Result<GoWorkspaceRequest<'a>, GoObservationError> {
    admit_go_workspace_version(closed, selected, pin, build_context, 7)
}

pub(crate) fn admit_go_workspace_v8<'a>(
    closed: ExactClosedPackage<'a>,
    selected: GoWorkspaceSelection<'a>,
    pin: &'a GoCollectorPin<'a>,
    build_context: GoBuildContext,
) -> Result<GoWorkspaceRequest<'a>, GoObservationError> {
    admit_go_workspace_version(closed, selected, pin, build_context, 8)
}

pub(crate) fn admit_go_workspace_v9<'a>(
    closed: ExactClosedPackage<'a>,
    selected: GoWorkspaceSelection<'a>,
    pin: &'a GoCollectorPin<'a>,
    build_context: GoBuildContext,
) -> Result<GoWorkspaceRequest<'a>, GoObservationError> {
    admit_go_workspace_version(closed, selected, pin, build_context, 9)
}

fn workspace_modules(
    closed: ExactClosedPackage<'_>,
    version: u16,
    members: &[GoWorkspaceMember<'_>],
) -> Result<(Vec<ModuleIdentity>, Vec<String>), GoObservationError> {
    let layout = workspace_layout(closed.source)?;
    let authored = layout.members;
    if version != 9
        && authored.iter().any(|left| {
            authored.iter().any(|right| {
                left.directory != right.directory
                    && right.directory.starts_with(&format!("{}/", left.directory))
            })
        })
    {
        return Err(GoObservationError::UnsupportedContext);
    }

    if version != 9 && !layout.replacements.is_empty() {
        return Err(GoObservationError::UnsupportedContext);
    }
    let selected = members
        .iter()
        .map(|m| (m.directory, m.module_path))
        .collect::<BTreeSet<_>>();
    if authored.len() != members.len()
        || authored
            .iter()
            .any(|m| !selected.contains(&(m.directory(), m.module_path())))
    {
        return Err(GoObservationError::UnsupportedContext);
    }
    let mut modules = Vec::new();
    for member in members {
        let path = format!("{}/go.mod", member.directory);
        let bytes = closed
            .source
            .bytes(&path)
            .ok_or(GoObservationError::UnsupportedContext)?;
        if version != 9 {
            module_definition(bytes, member.module_path)?;
        }
        modules.push(ModuleIdentity {
            root_directory: member.directory.to_owned(),
            path: member.module_path.to_owned(),
            definition: SourceIdentity {
                path,
                sha256: sha256(bytes),
            },
            packages: Vec::new(),
        });
    }
    let mut versions = Vec::new();
    for dependency in layout.replacements {
        let root = dependency.module.directory;
        let path = format!("{root}/go.mod");
        let bytes = closed
            .source
            .bytes(&path)
            .ok_or(GoObservationError::UnsupportedContext)?;
        versions.push(dependency.version);
        modules.push(ModuleIdentity {
            root_directory: root,
            path: dependency.module.module_path,
            definition: SourceIdentity {
                path,
                sha256: sha256(bytes),
            },
            packages: Vec::new(),
        });
    }
    Ok((modules, versions))
}

fn admit_go_workspace_version<'a>(
    closed: ExactClosedPackage<'a>,
    selected: GoWorkspaceSelection<'a>,
    pin: &'a GoCollectorPin<'a>,
    mut build_context: GoBuildContext,
    version: u16,
) -> Result<GoWorkspaceRequest<'a>, GoObservationError> {
    let first = selected
        .members
        .first()
        .ok_or(GoObservationError::UnsupportedContext)?;
    if (!closed.actual && version != 9)
        || selected.workspace_path != "go.work"
        || selected.members.len() > MAX_PACKAGES
    {
        return Err(GoObservationError::UnsupportedContext);
    }
    validate_setup(
        closed,
        GoModuleSelection {
            directory: first.directory,
            module_path: first.module_path,
            entry_path: selected.entry_path,
            target_os: selected.target_os,
            target_arch: selected.target_arch,
            comparison: selected.comparison,
        },
        pin,
        &mut build_context,
    )?;
    let definition = closed
        .source
        .bytes(selected.workspace_path)
        .ok_or(GoObservationError::UnsupportedContext)?;
    if version != 9 {
        workspace_directories(&manifest_lines(definition)?)?;
    }
    let mut members = selected.members.to_vec();
    members.sort_by(|left, right| left.directory.cmp(right.directory));
    let (mut modules, versions) = workspace_modules(closed, version, &members)?;
    let mut inventory = Inventory::default();
    let mut nested_modules = BTreeSet::new();
    let module_packages = collect_workspace_files(
        closed,
        members.len(),
        &modules,
        version,
        &mut inventory,
        &mut nested_modules,
    )?;
    if inventory
        .files
        .values()
        .any(|source| source.text.contains("go:embed"))
    {
        return Err(GoObservationError::UnsupportedContext);
    }
    for (index, packages) in module_packages.into_iter().enumerate() {
        if packages.is_empty() {
            return Err(GoObservationError::UnsupportedContext);
        }
        modules[index].packages = packages
            .into_iter()
            .map(|(import_path, directory)| Package {
                import_path,
                directory,
            })
            .collect();
    }
    let local_replacements = versions
        .into_iter()
        .zip(modules.split_off(members.len()))
        .map(|(version, module)| LocalReplacement { version, module })
        .collect();
    let flattened = modules
        .iter()
        .flat_map(|module| module.packages.iter())
        .map(|package| package.import_path.as_str())
        .collect::<BTreeSet<_>>();
    if !flattened.contains(selected.entry_path) {
        return Err(GoObservationError::UnsupportedContext);
    }
    let workspace = WorkspaceIdentity {
        definition: SourceIdentity {
            path: selected.workspace_path.into(),
            sha256: sha256(definition),
        },
        modules,
        local_replacements,
    };
    let core = seal_workspace(
        closed,
        selected,
        pin,
        build_context,
        version,
        &workspace,
        inventory,
    )?;
    Ok(GoWorkspaceRequest {
        core,
        nested_modules,
        workspace,
        version,
    })
}

fn production_directories(source: &SourceView) -> BTreeSet<&str> {
    // The production semantic worker cannot type-check a directory with only
    // test files. Keep those bytes in the physical source binding; a separate
    // native test selection must establish their package and execution facts.
    source
        .files()
        .keys()
        .filter(|path| path.strip_suffix(".go").is_some() && !path.ends_with("_test.go"))
        .filter_map(|path| path.rsplit_once('/').map(|(directory, _)| directory))
        .collect()
}

// Explicit members own their subtrees, independently of go.work order.
// Unselected nested manifests are still excluded during file collection.
fn selected_member<'a>(modules: &[ModuleIdentity], path: &'a str) -> Option<(usize, &'a str)> {
    modules
        .iter()
        .enumerate()
        .filter_map(|(index, member)| {
            let relative = path
                .strip_prefix(member.root_directory.as_str())?
                .strip_prefix('/')?;
            Some((index, relative))
        })
        .min_by_key(|(_, relative)| relative.len())
}

fn collect_workspace_files<'a>(
    closed: ExactClosedPackage<'a>,
    member_count: usize,
    modules: &[ModuleIdentity],
    version: u16,
    inventory: &mut Inventory<'a>,
    nested_modules: &mut BTreeSet<String>,
) -> Result<Vec<BTreeMap<String, String>>, GoObservationError> {
    let mut module_packages = vec![BTreeMap::<String, String>::new(); modules.len()];
    let mut total = 0usize;
    let mut folded = BTreeSet::new();
    let production_directories = production_directories(closed.source);
    for (path, bytes) in closed.source.files() {
        let Some((index, relative)) = selected_member(modules, path) else {
            continue;
        };
        if path == &modules[index].definition.path || relative == "go.sum" {
            continue;
        }
        if path.starts_with("__fortress/") || closed.logical_contracts.contains(path) {
            continue;
        }
        let (relative_dir, filename) = relative.rsplit_once('/').unwrap_or(("", relative));
        if matches!(
            filename,
            "README.md" | "LICENSE" | "LICENSE.txt" | "LICENSE.md" | "contract.json"
        ) {
            continue;
        }
        let (dir, _) = path.rsplit_once('/').unwrap_or(("", path));
        if has_case_alias(path, &modules[index].root_directory)
            || !relative_directory(relative_dir)
            || !valid_source_path(path, dir, filename)
            || !folded.insert(path.to_ascii_lowercase())
        {
            return Err(GoObservationError::UnsupportedContext);
        }
        if version == 9
            && let Some(root) = crate::program_semantics::go_observation::nested_module_root(
                closed.source,
                dir,
                &modules[index].root_directory,
            )?
        {
            if !nested_modules.contains(root) {
                if nested_modules.len() >= MAX_FILES {
                    return Err(GoObservationError::ResourceLimit);
                }
                nested_modules.insert(root.to_owned());
            }
            continue;
        }
        // Rust files and Cargo manifests are independent inputs to the shared
        // repository PSM.
        // Keep every other non-Go file closed: C and assembly can change a
        // Go package's build. Go embedding is refused below because it can
        // read even these independent Rust files as runtime data.
        if crate::program_semantics::go_observation::independent_rust_input(filename) {
            continue;
        }
        if Path::new(filename).extension() != Some(OsStr::new("go")) {
            return Err(GoObservationError::UnsupportedContext);
        }
        if version >= 8
            && filename.ends_with("_test.go")
            && (index >= member_count || !production_directories.contains(dir))
        {
            continue;
        }
        total = total.saturating_add(bytes.len());
        if bytes.len() > MAX_FILE || total > MAX_SOURCE || inventory.files.len() >= MAX_FILES {
            return Err(GoObservationError::ResourceLimit);
        }
        let package = if relative_dir.is_empty() {
            modules[index].path.clone()
        } else {
            format!("{}/{relative_dir}", modules[index].path)
        };
        module_packages[index]
            .entry(package.clone())
            .or_insert_with(|| {
                if relative_dir.is_empty() {
                    ".".into()
                } else {
                    relative_dir.into()
                }
            });
        if module_packages.iter().map(BTreeMap::len).sum::<usize>() > MAX_PACKAGES {
            return Err(GoObservationError::ResourceLimit);
        }
        let digest = sha256(bytes);
        inventory
            .files
            .insert(path.as_str(), SourceText::new(bytes)?);
        inventory.owners.insert(path.as_str(), package);
        inventory.identities.push(SourceIdentity {
            path: path.clone(),
            sha256: digest.clone(),
        });
        inventory.wire.push(RequestFile {
            path,
            sha256: digest,
            source_base64: STANDARD.encode(bytes),
        });
    }
    Ok(module_packages)
}

fn workspace_root(workspace: &WorkspaceIdentity) -> ModuleIdentity {
    ModuleIdentity {
        root_directory: ".".into(),
        path: String::new(),
        definition: SourceIdentity {
            path: workspace.definition.path.clone(),
            sha256: workspace.definition.sha256.clone(),
        },
        packages: workspace
            .compiler_modules()
            .flat_map(|module| module.packages.iter())
            .map(|package| Package {
                import_path: package.import_path.clone(),
                directory: package.directory.clone(),
            })
            .collect(),
    }
}

fn seal_workspace<'a>(
    closed: ExactClosedPackage<'a>,
    selected: GoWorkspaceSelection<'a>,
    pin: &'a GoCollectorPin<'a>,
    build_context: GoBuildContext,
    version: u16,
    workspace: &WorkspaceIdentity,
    inventory: Inventory<'a>,
) -> Result<GoModuleRequest<'a>, GoObservationError> {
    let definition = closed
        .source
        .bytes(selected.workspace_path)
        .ok_or(GoObservationError::UnsupportedContext)?;
    let context = Context {
        package_path: selected.entry_path.into(),
        go_version: "go1.22".into(),
        target_os: selected.target_os.into(),
        target_arch: selected.target_arch.into(),
        source_inventory: inventory.identities,
    };
    let mut wire_modules = workspace
        .compiler_modules()
        .map(|module| {
            let bytes = closed
                .source
                .bytes(&module.definition.path)
                .ok_or(GoObservationError::UnsupportedContext)?;
            Ok(WireModule {
                root_directory: &module.root_directory,
                path: &module.path,
                definition: RequestFile {
                    path: &module.definition.path,
                    sha256: module.definition.sha256.clone(),
                    source_base64: STANDARD.encode(bytes),
                },
                packages: &module.packages,
            })
        })
        .collect::<Result<Vec<_>, GoObservationError>>()?;
    let local_replacements = workspace
        .local_replacements
        .iter()
        .zip(wire_modules.split_off(workspace.modules.len()))
        .map(|(r, module)| LocalReplacement {
            version: r.version.clone(),
            module,
        })
        .collect();
    let wire = serde_json::to_vec(&WireRequest {
        request: Request {
            schema_version: version,
            package_path: selected.entry_path,
            go_version: "go1.22",
            target_os: selected.target_os,
            target_arch: selected.target_arch,
            files: inventory.wire,
        },
        build_context: &build_context,
        workspace: WireWorkspace {
            definition: RequestFile {
                path: selected.workspace_path,
                sha256: workspace.definition.sha256.clone(),
                source_base64: STANDARD.encode(definition),
            },
            modules: wire_modules,
            local_replacements,
        },
        type_comparison: selected.comparison,
    })
    .map_err(|_| GoObservationError::WireEncoding)?;
    if wire.len() > MAX_WIRE {
        return Err(GoObservationError::ResourceLimit);
    }
    let context_bytes = serde_json::to_vec(&WireContext {
        source_context: &context,
        build_context: &build_context,
        workspace,
    })
    .map_err(|_| GoObservationError::WireEncoding)?;
    let base = seal_go_request(
        closed,
        pin,
        inventory.files,
        context,
        (wire, context_bytes),
        match version {
            4 => "fortress-go-workspace-observation-input-v4",
            5 => "fortress-go-workspace-observation-input-v5",
            6 => "fortress-go-workspace-observation-input-v6",
            7 => "fortress-go-workspace-observation-input-v7",
            8 => "fortress-go-workspace-observation-input-v8",
            9 => "fortress-go-workspace-observation-input-v9",
            _ => return Err(GoObservationError::UnsupportedContext),
        },
    )?;
    Ok(GoModuleRequest {
        base,
        build_context,
        module: workspace_root(workspace),
        comparison: selected.comparison,
        owners: inventory.owners,
    })
}

impl GoWorkspaceRequest<'_> {
    fn verify_receivers(&self, answer: &Response) -> Result<(), GoObservationError> {
        for package in &answer.observed_packages {
            for declaration in &package.declarations {
                match (self.version, &declaration.kind, &declaration.receiver_type) {
                    (6..=9, DeclarationKind::Method, Some(receiver))
                        if receiver.len() <= 2048
                            && receiver
                                .trim_start_matches('*')
                                .starts_with(&format!("{}.", package.import_path))
                            && !receiver.chars().any(char::is_control) => {}
                    (6..=9, DeclarationKind::Function, None) | (4 | 5, _, None) => {}
                    _ => return Err(GoObservationError::InvalidResponse),
                }
            }
        }
        Ok(())
    }

    fn verify_boolean_fields(
        &self,
        fact: &SourceDeclaration,
        package: &str,
        next: usize,
    ) -> Result<usize, GoObservationError> {
        let Some(inventory) = &fact.boolean_fields_v1 else {
            return Ok(0);
        };
        let body = &inventory.body;
        let text = self.core.base.span(body)?;
        let nominal = format!("{package}.{}", fact.name);
        if self.version != 9
            || fact.kind != "TYPE"
            || fact.type_form != "STRUCT"
            || !(fact.type_string == nominal
                || fact
                    .type_string
                    .strip_prefix(&nominal)
                    .is_some_and(|rest| rest.starts_with('[') && rest.ends_with(']')))
            || body.path != fact.span.path
            || body.start_byte <= fact.span.end_byte
            || body.end_byte > next
            || !text.starts_with('{')
            || !text.ends_with('}')
        {
            return Err(GoObservationError::InvalidResponse);
        }
        for (name, field) in &inventory.fields {
            if name == "_"
                || !display_name(name)
                || field.path != body.path
                || field.start_byte <= body.start_byte
                || field.end_byte >= body.end_byte
                || self.core.base.span(field)? != name
            {
                return Err(GoObservationError::InvalidResponse);
            }
        }
        Ok(inventory.fields.len())
    }

    fn verify_source_declarations(&self, answer: &Response) -> Result<(), GoObservationError> {
        let mut inventory_mode = None;
        let mut total = 0usize;
        for package in &answer.observed_packages {
            if self.version < 8 {
                if package.source_declarations.is_some() {
                    return Err(GoObservationError::InvalidResponse);
                }
                continue;
            }
            let declarations = package
                .source_declarations
                .as_ref()
                .ok_or(GoObservationError::InvalidResponse)?;
            total = total.saturating_add(declarations.len());
            if total > MAX_RECORDS {
                return Err(GoObservationError::InvalidResponse);
            }
            let mut seen = BTreeSet::new();
            let starts = declarations
                .iter()
                .map(|f| &f.span)
                .chain(package.declarations.iter().map(|d| &d.span))
                .map(|s| (s.path.as_str(), s.start_byte))
                .collect::<BTreeSet<_>>();
            for fact in declarations {
                if fact.type_form == "STRUCT" {
                    let present = fact.boolean_fields_v1.is_some();
                    if inventory_mode
                        .replace(present)
                        .is_some_and(|old| old != present)
                    {
                        return Err(GoObservationError::InvalidResponse);
                    }
                }
                let path = fact.span.path.as_str();
                let next = starts
                    .range((path, fact.span.end_byte)..=(path, usize::MAX))
                    .next()
                    .map_or(usize::MAX, |(_, offset)| *offset);
                total = total.saturating_add(self.verify_boolean_fields(
                    fact,
                    &package.import_path,
                    next,
                )?);
                if total > MAX_RECORDS {
                    return Err(GoObservationError::ResourceLimit);
                }
                if self
                    .core
                    .owners
                    .get(fact.span.path.as_str())
                    .map(String::as_str)
                    != Some(package.import_path.as_str())
                    || fact.name.is_empty()
                    || fact.name == "_"
                    || self.core.base.span(&fact.span)? != fact.name
                    || !seen.insert((fact.span.path.as_str(), fact.span.start_byte))
                    || fact.name.chars().next().is_some_and(|first| {
                        first.is_ascii() && fact.exported != first.is_ascii_uppercase()
                    })
                    || fact.type_string.is_empty()
                    || fact.type_string.len() > 2048
                    || fact.type_string.chars().any(char::is_control)
                {
                    return Err(GoObservationError::InvalidResponse);
                }
                match fact.kind.as_str() {
                    "TYPE"
                        if matches!(
                            fact.type_form.as_str(),
                            "STRUCT" | "INTERFACE" | "ALIAS" | "DEFINED_OTHER"
                        ) => {}
                    "CONSTANT" | "VARIABLE" if fact.type_form.is_empty() => {}
                    _ => return Err(GoObservationError::InvalidResponse),
                }
            }
        }
        Ok(())
    }

    fn verify_callers(&self, answer: &Response) -> Result<(), GoObservationError> {
        for package in &answer.observed_packages {
            for call in &package.calls {
                if self.version == 4 {
                    if call.caller_kind.is_some()
                        || call.caller_declaration.is_some()
                        || call.caller_body.is_some()
                    {
                        return Err(GoObservationError::InvalidResponse);
                    }
                    continue;
                }
                match call.caller_kind {
                    Some(CallerKind::PackageInitializer)
                        if call.caller_declaration.is_none() && call.caller_body.is_none() => {}
                    Some(CallerKind::Function | CallerKind::FunctionLiteral) => {
                        let (Some(declaration), Some(body)) =
                            (&call.caller_declaration, &call.caller_body)
                        else {
                            return Err(GoObservationError::InvalidResponse);
                        };
                        if declaration.path != call.span.path
                            || body.path != call.span.path
                            || declaration.end_byte > body.start_byte
                            || body.start_byte > call.span.start_byte
                            || call.span.end_byte > body.end_byte
                        {
                            return Err(GoObservationError::InvalidResponse);
                        }
                        let body_text = self.core.base.span(body)?;
                        if !body_text.starts_with('{') || !body_text.ends_with('}') {
                            return Err(GoObservationError::InvalidResponse);
                        }
                        match call.caller_kind {
                            Some(CallerKind::Function)
                                if package.declarations.iter().any(|fact| {
                                    fact.span == *declaration
                                        && fact.implementation == Implementation::SourceBody
                                }) => {}
                            Some(CallerKind::FunctionLiteral)
                                if self.core.base.span(declaration)? == "func" => {}
                            _ => return Err(GoObservationError::InvalidResponse),
                        }
                    }
                    _ => return Err(GoObservationError::InvalidResponse),
                }
            }
        }
        Ok(())
    }

    pub(crate) fn dependency_paths(&self) -> impl Iterator<Item = &str> {
        self.core.dependency_paths()
    }

    pub(crate) fn dependency_context(&self) -> &str {
        self.core.dependency_context()
    }

    pub(crate) fn project_dependencies(
        &self,
        input: &ImplementationObservationInput,
        expected: NativeDependencyContext<'_>,
        receipt: &GoNativeWorkspaceObservation,
        inspect: impl FnOnce(
            &crate::implementation_observation::ObservedImplementation,
        ) -> Result<(), GoObservationError>,
    ) -> Result<Option<serde_json::Value>, GoObservationError> {
        self.core.project_dependencies_from(
            input,
            expected,
            DependencyFacts {
                status: &receipt.observation.status,
                selection: &receipt.observation.selection,
                observed_packages: &receipt.observation.observed_packages,
                provenance: &receipt.provenance,
                binding_sha256: &receipt.binding_sha256,
                response_sha256: &receipt.response_sha256,
            },
            inspect,
        )
    }

    pub(crate) fn request_bytes(&self) -> &[u8] {
        self.core.base.request_bytes()
    }

    pub(crate) fn verify(
        &self,
        launched: &GoCollectorPin<'_>,
        stdout: &[u8],
    ) -> Result<GoNativeWorkspaceObservation, GoObservationError> {
        let line = self.core.base.verify_transport(launched, stdout)?;
        let answer: Response =
            parse_strict_json_bytes(line).map_err(|_| GoObservationError::InvalidResponse)?;
        let (schema, producer, limitations) = match self.version {
            4 => (SCHEMA, PRODUCER, LIMITATIONS.as_slice()),
            5 => (SCHEMA_V5, PRODUCER_V5, LIMITATIONS_V5.as_slice()),
            6 => (SCHEMA_V6, PRODUCER_V6, LIMITATIONS_V5.as_slice()),
            7 => (SCHEMA_V7, PRODUCER_V7, LIMITATIONS_V7.as_slice()),
            8 => (SCHEMA_V8, PRODUCER_V8, LIMITATIONS_V8.as_slice()),
            9 => (SCHEMA_V9, PRODUCER_V9, LIMITATIONS_V9.as_slice()),
            _ => return Err(GoObservationError::UnsupportedContext),
        };
        if answer.schema_version != self.version
            || answer.producer != producer
            || answer.go_toolchain != self.core.base.pin.go_toolchain
            || answer.request_sha256 != self.core.base.request_sha256
            || answer.limitations != limitations
            || answer.context.as_ref() != Some(&self.core.base.context)
            || answer.context_sha256.as_deref() != Some(self.core.base.context_sha256.as_str())
            || answer.build_context.as_ref() != Some(&self.core.build_context)
            || answer.workspace.as_ref() != Some(&self.workspace)
            || answer.status == Status::InvalidRequest
            || (self.version < 9 && answer.standard_export_set_ref.is_some())
            || (self.version == 9 && !answer.valid_standard_exports(&self.core.base.context))
        {
            return Err(GoObservationError::InvalidResponse);
        }
        self.verify_callers(&answer)?;
        self.verify_receivers(&answer)?;
        self.verify_source_declarations(&answer)?;
        let observation =
            serde_json::to_value(&answer).map_err(|_| GoObservationError::WireEncoding)?;
        let module_answer = super::Response {
            schema_version: 3,
            producer: String::new(),
            go_toolchain: answer.go_toolchain,
            request_sha256: answer.request_sha256,
            context_sha256: answer.context_sha256,
            context: answer.context,
            build_context: answer.build_context,
            module: None,
            status: answer.status,
            diagnostic: answer.diagnostic,
            selection: answer.selection,
            observed_packages: answer.observed_packages,
            type_comparison: answer.type_comparison,
            limitations: Vec::new(),
        };
        let selected = self
            .core
            .verify_selection(&module_answer.selection, self.version == 9)?;
        if module_answer.status == Status::Observed {
            self.core.verify_facts(
                &module_answer,
                &selected,
                self.version < 7,
                self.version >= 9,
            )?;
            if self.version >= 7 {
                self.workspace
                    .verify_closure(&module_answer.observed_packages)?;
            }
        } else {
            self.core.verify_refusal(&module_answer, &selected)?;
        }
        Ok(GoNativeWorkspaceObservation {
            schema,
            schema_version: self.version,
            binding_sha256: self.core.base.binding_sha256.clone(),
            response_sha256: sha256(stdout),
            provenance: self.core.base.provenance.clone(),
            observation: serde_json::from_value(observation)
                .map_err(|_| GoObservationError::InvalidResponse)?,
            nested_modules: self.nested_modules.clone(),
        })
    }
}
