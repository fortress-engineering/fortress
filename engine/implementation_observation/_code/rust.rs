//! Deterministic structural Rust dependency observation.

use std::collections::{BTreeMap, VecDeque};

use proc_macro2::Span;
use serde::{Deserialize, Serialize};
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{Attribute, ItemUse, Path, UseTree};

use super::{
    Conditionality, ImplementationObservation, ImplementationObservationError,
    ImplementationObservationInput, ObservationIssue, ObservationIssueKind, ObservationProvenance,
    ObservedImplementation, RUST_LANGUAGE_ID, ResolutionStatus, SourceLocation, SourceOwnership,
    SourceOwnershipAuthority, TargetClassification, cargo_analysis_territory_identity, parent_path,
};

#[derive(Deserialize)]
struct CargoDocument {
    package: Option<CargoPackageDocument>,
    lib: Option<CargoTargetDocument>,
    #[serde(default)]
    bin: Vec<CargoTargetDocument>,
    #[serde(default)]
    test: Vec<CargoTargetDocument>,
    #[serde(default)]
    bench: Vec<CargoTargetDocument>,
    #[serde(default)]
    example: Vec<CargoTargetDocument>,
    #[serde(default)]
    dependencies: BTreeMap<String, CargoDependencyDocument>,
    #[serde(rename = "dev-dependencies", default)]
    dev_dependencies: BTreeMap<String, CargoDependencyDocument>,
    #[serde(rename = "build-dependencies", default)]
    build_dependencies: BTreeMap<String, CargoDependencyDocument>,
}

#[derive(Deserialize)]
struct CargoPackageDocument {
    name: String,
    build: Option<CargoBuildDocument>,
    autotests: Option<bool>,
}

#[derive(Default, Deserialize)]
struct CargoTargetDocument {
    name: Option<String>,
    path: Option<String>,
    #[serde(rename = "proc-macro", default)]
    proc_macro: bool,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum CargoBuildDocument {
    Enabled(bool),
    Path(String),
}

#[derive(Clone, Deserialize)]
#[serde(untagged)]
enum CargoDependencyDocument {
    Version(String),
    Detailed(CargoDependencyDetail),
}

#[derive(Clone, Default, Deserialize)]
struct CargoDependencyDetail {
    path: Option<String>,
    package: Option<String>,
}

#[derive(Clone)]
struct CargoPackage {
    name: String,
    manifest_path: String,
    lib_name: String,
    lib_root: Option<String>,
    proc_macro: bool,
    build_root: Option<String>,
    targets: Vec<CargoTarget>,
    dependencies: BTreeMap<String, DependencyResolution>,
}

/// One mechanically observed Cargo package used only as an analysis territory.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct CargoAnalysisTerritoryObservation {
    identity: String,
    package_name: String,
    manifest_path: String,
    target_roots: Vec<String>,
    targets: Vec<CargoTargetObservation>,
}

impl CargoAnalysisTerritoryObservation {
    /// Returns the deterministic analysis-only territory identity.
    #[must_use]
    pub fn identity(&self) -> &str {
        &self.identity
    }

    /// Returns the mechanically declared Cargo package name.
    #[must_use]
    pub fn package_name(&self) -> &str {
        &self.package_name
    }

    /// Returns the canonical repository-relative Cargo manifest path.
    #[must_use]
    pub fn manifest_path(&self) -> &str {
        &self.manifest_path
    }

    /// Returns supported Cargo target roots in canonical order.
    #[must_use]
    pub fn target_roots(&self) -> &[String] {
        &self.target_roots
    }

    /// Returns mechanically declared and conventionally discovered Cargo target roles.
    #[must_use]
    pub fn targets(&self) -> &[CargoTargetObservation] {
        &self.targets
    }
}

/// Cargo-native source role used only to classify Rust file architecture.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CargoSourceRole {
    /// Library crate root.
    LibraryCrateRoot,
    /// Procedural-macro crate root.
    ProcMacroCrateRoot,
    /// Binary crate target root.
    BinaryTargetRoot,
    /// Package build script.
    BuildScript,
    /// Integration-test target root or support source.
    IntegrationTest,
    /// Benchmark target root or support source.
    Benchmark,
    /// Example target root or support source.
    Example,
}

/// One repository-relative Cargo target classification.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct CargoTargetObservation {
    path: String,
    role: CargoSourceRole,
}

impl CargoTargetObservation {
    /// Returns the canonical repository-relative target path.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Returns the mechanically established Cargo source role.
    #[must_use]
    pub const fn role(&self) -> CargoSourceRole {
        self.role
    }
}

#[derive(Clone)]
struct CargoTarget {
    root: String,
    kind: TargetKind,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum TargetKind {
    Library,
    Binary,
    Test,
    Benchmark,
    Example,
}

#[derive(Clone)]
enum DependencyResolution {
    WorkspacePackage(String),
    External(String),
}

#[derive(Clone)]
struct NamespaceNode {
    source_path: String,
    owner: String,
}

#[derive(Default)]
struct PackageNamespaces {
    by_target: BTreeMap<String, BTreeMap<Vec<String>, NamespaceNode>>,
    library: BTreeMap<Vec<String>, NamespaceNode>,
}

#[derive(Clone)]
struct SourceContext {
    guarded: bool,
    package_manifest: String,
    target_root: String,
    namespace: Vec<String>,
}

#[derive(Clone)]
struct CollectedReference {
    path: Vec<String>,
    display: String,
    span: Span,
    conditionality: Conditionality,
}

/// Analyzes Rust source and Cargo structure without consulting declared CCG edges.
///
/// # Errors
///
/// Returns an error when supplied bytes do not match their snapshot identity or
/// when supported Cargo/Rust syntax cannot be parsed.
pub fn observe_rust_implementation(
    input: &ImplementationObservationInput,
) -> Result<ObservedImplementation, ImplementationObservationError> {
    observe_rust_context(input, None)
}

#[derive(Clone, Copy)]
pub(crate) struct CargoModuleSelection<'a> {
    pub(crate) manifest: &'a str,
    pub(crate) root: &'a str,
    pub(crate) features: &'a [String],
    pub(crate) digest: &'a str,
}

fn selected_features<'a>(
    selection: Option<CargoModuleSelection<'a>>,
    manifest: &str,
    root: &str,
) -> Option<&'a [String]> {
    selection
        .filter(|s| s.manifest == manifest && s.root == root)
        .map(|s| s.features)
}

pub(crate) fn observe_rust_context(
    input: &ImplementationObservationInput,
    selection: Option<CargoModuleSelection<'_>>,
) -> Result<ObservedImplementation, ImplementationObservationError> {
    let files = verified_files(input)?;
    let mut issues = Vec::new();
    let packages = parse_packages(&files)?;
    if let Some(bound) = selection
        && packages
            .iter()
            .filter(|p| p.manifest_path == bound.manifest)
            .flat_map(|p| &p.targets)
            .filter(|t| t.root == bound.root)
            .count()
            != 1
    {
        return Err(ImplementationObservationError::NonUniqueCargoRoot(
            bound.root.into(),
        ));
    }
    let source_owners = source_owners(input.ownerships());
    let analysis_owners = input
        .ownerships()
        .iter()
        .filter(|ownership| {
            ownership.authority() == SourceOwnershipAuthority::CargoAnalysisTerritory
        })
        .map(|ownership| ownership.owner().to_owned())
        .collect::<std::collections::BTreeSet<_>>();
    let (namespaces, source_contexts) =
        build_namespaces(&packages, &files, &source_owners, &mut issues, selection)?;
    let package_by_manifest: BTreeMap<&str, &CargoPackage> = packages
        .iter()
        .map(|package| (package.manifest_path.as_str(), package))
        .collect();
    let mut observations = Vec::new();
    for (path, contexts) in source_contexts {
        let Some(owner) = source_owners.get(&path) else {
            continue;
        };
        let syntax = parse_source(&path, files[&path])?;
        let collect = |features| {
            let mut collector = ReferenceCollector {
                features,
                ..Default::default()
            };
            collector.visit_file(&syntax);
            collector
        };
        let mut structural = None;
        let mut selected = None;
        for context in contexts {
            let features =
                selected_features(selection, &context.package_manifest, &context.target_root);
            let cache = if features.is_some() {
                &mut selected
            } else {
                &mut structural
            };
            let collector = cache.get_or_insert_with(|| {
                let mut collector = collect(features);
                issues.extend(collector.issues.drain(..).map(|detail| {
                    ObservationIssue::new(ObservationIssueKind::Unsupported, path.clone(), detail)
                }));
                collector
            });
            let package = package_by_manifest[context.package_manifest.as_str()];
            let package_namespaces = &namespaces[context.package_manifest.as_str()];
            for reference in &collector.references {
                let resolved = resolve_reference(
                    reference,
                    &context,
                    package,
                    package_namespaces,
                    &package_by_manifest,
                    &source_owners,
                );
                observations.push(observation_from_resolution(
                    &path,
                    owner,
                    reference,
                    context.guarded,
                    resolved,
                    &analysis_owners,
                ));
            }
        }
    }
    let mut result =
        ObservedImplementation::compile(input.snapshot_fingerprint(), observations, issues);
    result.cargo_context_digest = selection.map(|s| s.digest.to_owned());
    Ok(result)
}

/// Observes Cargo package/target structure without assigning architectural intent.
///
/// # Errors
///
/// Returns an observation error when snapshot-bound bytes or supported Cargo
/// syntax are invalid.
pub fn observe_cargo_analysis_territories(
    input: &ImplementationObservationInput,
) -> Result<Vec<CargoAnalysisTerritoryObservation>, ImplementationObservationError> {
    let files = verified_files(input)?;
    let packages = parse_packages(&files)?;
    Ok(packages
        .into_iter()
        .map(|package| {
            let mut target_roots = package
                .targets
                .iter()
                .map(|target| target.root.clone())
                .collect::<Vec<_>>();
            if let Some(build_root) = &package.build_root {
                target_roots.push(build_root.clone());
            }
            target_roots.sort();
            target_roots.dedup();
            let targets = cargo_target_observations(&package, files.keys().map(String::as_str));
            CargoAnalysisTerritoryObservation {
                identity: cargo_analysis_territory_identity(&package.manifest_path),
                package_name: package.name,
                manifest_path: package.manifest_path,
                target_roots,
                targets,
            }
        })
        .collect())
}

fn cargo_target_observations<'a>(
    package: &CargoPackage,
    paths: impl IntoIterator<Item = &'a str>,
) -> Vec<CargoTargetObservation> {
    let mut observations = package
        .targets
        .iter()
        .map(|target| CargoTargetObservation {
            path: target.root.clone(),
            role: match target.kind {
                TargetKind::Library if package.proc_macro => CargoSourceRole::ProcMacroCrateRoot,
                TargetKind::Library => CargoSourceRole::LibraryCrateRoot,
                TargetKind::Binary => CargoSourceRole::BinaryTargetRoot,
                TargetKind::Test => CargoSourceRole::IntegrationTest,
                TargetKind::Benchmark => CargoSourceRole::Benchmark,
                TargetKind::Example => CargoSourceRole::Example,
            },
        })
        .collect::<Vec<_>>();
    if let Some(path) = &package.build_root {
        observations.push(CargoTargetObservation {
            path: path.clone(),
            role: CargoSourceRole::BuildScript,
        });
    }
    let package_root = parent_path(&package.manifest_path);
    for path in paths.into_iter().filter(|path| {
        std::path::Path::new(path)
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case("rs"))
    }) {
        for (directory, role) in [
            ("tests", CargoSourceRole::IntegrationTest),
            ("benches", CargoSourceRole::Benchmark),
            ("examples", CargoSourceRole::Example),
        ] {
            let prefix = join_path(&package_root, directory);
            if path.starts_with(&format!("{prefix}/")) {
                observations.push(CargoTargetObservation {
                    path: path.to_owned(),
                    role,
                });
            }
        }
        let binary_prefix = join_path(&package_root, "src/bin");
        if path.starts_with(&format!("{binary_prefix}/")) {
            observations.push(CargoTargetObservation {
                path: path.to_owned(),
                role: CargoSourceRole::BinaryTargetRoot,
            });
        }
    }
    observations.sort();
    observations.dedup();
    observations
}

fn verified_files(
    input: &ImplementationObservationInput,
) -> Result<BTreeMap<String, &[u8]>, ImplementationObservationError> {
    input
        .files()
        .iter()
        .map(|file| Ok((file.path().to_owned(), file.verified_bytes()?)))
        .collect()
}

// Only the canonical suite's source-bound Cargo inputs are operational.
// These facts neither confer execution authority nor qualify a terminal Module.
pub(crate) fn canonical_cargo_inputs(files: &BTreeMap<String, Vec<u8>>) -> Vec<String> {
    const MANIFEST: &str = "_data/Cargo.toml";
    const CONFIG: &str = "_data/cargo_config.toml";
    const LOCK: &str = "_info/Cargo.lock";
    let table = |path: &str| {
        let bytes = files.get(path)?;
        if bytes.len() > crate::observation::MAX_SOURCE_UNIT_BYTES {
            return None;
        }
        toml::from_str::<toml::Table>(std::str::from_utf8(bytes).ok()?).ok()
    };
    let Some(root) = table(MANIFEST) else {
        return Vec::new();
    };
    let borrowed = files
        .iter()
        .map(|(path, bytes)| (path.clone(), bytes.as_slice()))
        .collect();
    let Ok(packages) = parse_packages(&borrowed) else {
        return Vec::new();
    };
    let mut inputs = packages
        .into_iter()
        .filter(|package| {
            (package.manifest_path == MANIFEST
                || package.manifest_path.ends_with("/_data/Cargo.toml"))
                && package.targets.iter().any(|target| {
                    std::path::Path::new(&target.root)
                        .extension()
                        .is_some_and(|ext| ext == "rs")
                        && target.root.split('/').any(|part| part == "_code")
                        && files.contains_key(&target.root)
                })
        })
        .map(|package| package.manifest_path)
        .collect::<Vec<_>>();
    if inputs.is_empty() {
        return inputs;
    }
    if !inputs.iter().any(|path| path == MANIFEST) {
        if !root.get("workspace").is_some_and(toml::Value::is_table) {
            return Vec::new();
        }
        inputs.push(MANIFEST.into());
    }
    if let Some(config) = table(CONFIG) {
        inputs.push(CONFIG.into());
        if config
            .get("resolver")
            .and_then(|r| r.get("lockfile-path"))
            .and_then(toml::Value::as_str)
            == Some(LOCK)
            && table(LOCK).is_some_and(|lock| {
                lock.get("package")
                    .and_then(toml::Value::as_array)
                    .is_some_and(|p| !p.is_empty())
            })
        {
            inputs.push(LOCK.into());
        }
    }
    inputs
}

#[allow(clippy::too_many_lines)]
fn parse_packages(
    files: &BTreeMap<String, &[u8]>,
) -> Result<Vec<CargoPackage>, ImplementationObservationError> {
    let mut packages = Vec::new();
    for (path, bytes) in files
        .iter()
        .filter(|(path, _)| path.ends_with("Cargo.toml"))
    {
        if bytes.len() > crate::observation::MAX_SOURCE_UNIT_BYTES {
            return Err(ImplementationObservationError::InvalidCargoManifest {
                path: path.clone().into(),
                source: <toml::de::Error as serde::de::Error>::custom(
                    "RESOURCE_LIMIT: Cargo manifest exceeds source-unit admission",
                ),
            });
        }
        let source = std::str::from_utf8(bytes)
            .map_err(|_| ImplementationObservationError::NonUtf8Manifest(path.clone().into()))?;
        let document: CargoDocument = toml::from_str(source).map_err(|source| {
            ImplementationObservationError::InvalidCargoManifest {
                path: path.clone().into(),
                source,
            }
        })?;
        let Some(package) = document.package else {
            continue;
        };
        let manifest_dir = parent_path(path);
        let lib_name = document
            .lib
            .as_ref()
            .and_then(|target| target.name.clone())
            .unwrap_or_else(|| rust_crate_name(&package.name));
        let proc_macro = document
            .lib
            .as_ref()
            .is_some_and(|target| target.proc_macro);
        let lib_root = document.lib.as_ref().map_or_else(
            || {
                let default = join_path(&manifest_dir, "src/lib.rs");
                files.contains_key(&default).then_some(default)
            },
            |target| {
                let path = target.path.as_deref().unwrap_or("src/lib.rs");
                Some(resolve_cargo_target_path(&manifest_dir, path, files))
            },
        );
        let mut targets = Vec::new();
        if let Some(root) = &lib_root {
            targets.push(CargoTarget {
                root: root.clone(),
                kind: TargetKind::Library,
            });
        }
        targets.extend(cargo_targets(
            &document.bin,
            &manifest_dir,
            "src/bin",
            TargetKind::Binary,
            files,
        ));
        targets.extend(cargo_targets(
            &document.test,
            &manifest_dir,
            "tests",
            TargetKind::Test,
            files,
        ));
        if package.autotests.unwrap_or(true) {
            targets.extend(implicit_test_targets(&manifest_dir, files));
        }
        targets.extend(cargo_targets(
            &document.bench,
            &manifest_dir,
            "benches",
            TargetKind::Benchmark,
            files,
        ));
        targets.extend(cargo_targets(
            &document.example,
            &manifest_dir,
            "examples",
            TargetKind::Example,
            files,
        ));
        let default_main = join_path(&manifest_dir, "src/main.rs");
        if document.bin.is_empty() && files.contains_key(&default_main) {
            targets.push(CargoTarget {
                root: default_main,
                kind: TargetKind::Binary,
            });
        }
        let build_root = match package.build.as_ref() {
            Some(CargoBuildDocument::Enabled(false)) => None,
            Some(CargoBuildDocument::Enabled(true)) | None => {
                let default = join_path(&manifest_dir, "build.rs");
                files.contains_key(&default).then_some(default)
            }
            Some(CargoBuildDocument::Path(path)) => {
                Some(resolve_cargo_target_path(&manifest_dir, path, files))
            }
        };
        targets.sort_by(|left, right| left.root.cmp(&right.root));
        targets.dedup_by(|left, right| left.root == right.root);
        let mut dependency_documents = document.dependencies;
        dependency_documents.extend(document.dev_dependencies);
        dependency_documents.extend(document.build_dependencies);
        let dependencies = dependency_documents
            .into_iter()
            .map(|(alias, dependency)| {
                let rust_alias = rust_crate_name(&alias);
                let resolution = match dependency {
                    CargoDependencyDocument::Version(version) => {
                        let _ = version;
                        DependencyResolution::External(alias)
                    }
                    CargoDependencyDocument::Detailed(detail) => {
                        if let Some(path) = detail.path {
                            DependencyResolution::WorkspacePackage(join_path(
                                &manifest_dir,
                                &format!("{path}/Cargo.toml"),
                            ))
                        } else {
                            DependencyResolution::External(detail.package.unwrap_or(alias))
                        }
                    }
                };
                (rust_alias, resolution)
            })
            .collect();
        packages.push(CargoPackage {
            name: package.name,
            manifest_path: path.clone(),
            lib_name,
            lib_root,
            proc_macro,
            build_root,
            targets,
            dependencies,
        });
    }
    packages.sort_by(|left, right| left.manifest_path.cmp(&right.manifest_path));
    Ok(packages)
}

fn implicit_test_targets(manifest_dir: &str, files: &BTreeMap<String, &[u8]>) -> Vec<CargoTarget> {
    let prefix = format!("{}/", join_path(manifest_dir, "tests"));
    files
        .keys()
        .filter_map(|path| {
            let relative = path.strip_prefix(&prefix)?;
            (!relative.contains('/')
                && std::path::Path::new(relative)
                    .extension()
                    .is_some_and(|extension| extension.eq_ignore_ascii_case("rs")))
            .then(|| CargoTarget {
                root: path.clone(),
                kind: TargetKind::Test,
            })
        })
        .collect()
}

fn cargo_targets(
    documents: &[CargoTargetDocument],
    manifest_dir: &str,
    default_directory: &str,
    kind: TargetKind,
    files: &BTreeMap<String, &[u8]>,
) -> Vec<CargoTarget> {
    documents
        .iter()
        .filter_map(|target| {
            let declared = target.path.clone().or_else(|| {
                target
                    .name
                    .as_ref()
                    .map(|name| format!("{default_directory}/{name}.rs"))
            })?;
            Some(CargoTarget {
                root: resolve_cargo_target_path(manifest_dir, &declared, files),
                kind,
            })
        })
        .collect()
}

fn resolve_cargo_target_path(
    manifest_dir: &str,
    declared_path: &str,
    files: &BTreeMap<String, &[u8]>,
) -> String {
    let direct = join_path(manifest_dir, declared_path);
    [
        direct.clone(),
        format!("{direct}.rs"),
        format!("{direct}/mod.rs"),
    ]
    .into_iter()
    .find_map(|candidate| resolve_observed_path(&candidate, files))
    .unwrap_or(direct)
}

fn source_owners(ownerships: &[SourceOwnership]) -> BTreeMap<String, String> {
    ownerships
        .iter()
        .map(|ownership| {
            (
                ownership.source_path().to_owned(),
                ownership.owner().to_owned(),
            )
        })
        .collect()
}

type NamespaceBuild = (
    BTreeMap<String, PackageNamespaces>,
    BTreeMap<String, Vec<SourceContext>>,
);

fn build_namespaces(
    packages: &[CargoPackage],
    files: &BTreeMap<String, &[u8]>,
    owners: &BTreeMap<String, String>,
    issues: &mut Vec<ObservationIssue>,
    selection: Option<CargoModuleSelection<'_>>,
) -> Result<NamespaceBuild, ImplementationObservationError> {
    let mut all_namespaces = BTreeMap::new();
    let mut contexts = BTreeMap::<String, Vec<SourceContext>>::new();
    for package in packages {
        let mut package_namespaces = PackageNamespaces::default();
        for target in &package.targets {
            if !files.contains_key(&target.root) {
                issues.push(ObservationIssue::new(
                    ObservationIssueKind::Invalid,
                    &target.root,
                    format!(
                        "Cargo target declared by `{}` does not exist in the snapshot",
                        package.manifest_path
                    ),
                ));
                continue;
            }
            let mut namespace = BTreeMap::new();
            discover_module_tree(
                &target.root,
                &[],
                false,
                selected_features(selection, &package.manifest_path, &target.root),
                files,
                owners,
                &mut namespace,
                &mut contexts,
                package,
                target,
                issues,
            )?;
            if target.kind == TargetKind::Library {
                package_namespaces.library.clone_from(&namespace);
            }
            package_namespaces
                .by_target
                .insert(target.root.clone(), namespace);
        }
        all_namespaces.insert(package.manifest_path.clone(), package_namespaces);
    }
    for values in contexts.values_mut() {
        values.sort_by(|left, right| {
            left.package_manifest
                .cmp(&right.package_manifest)
                .then_with(|| left.target_root.cmp(&right.target_root))
                .then_with(|| left.namespace.cmp(&right.namespace))
                .then_with(|| left.guarded.cmp(&right.guarded))
        });
        values.dedup_by(|left, right| {
            left.package_manifest == right.package_manifest
                && left.target_root == right.target_root
                && left.namespace == right.namespace
                && left.guarded == right.guarded
        });
    }
    Ok((all_namespaces, contexts))
}

/// Intersects one rustc unit's verified input inventory with its structural
/// module tree. A dep-info entry alone may be data read by an include macro.
/// Missing and unsupported paths confer no module evidence. The caller must
/// separately verify harness outcomes and the build that supplied the files.
///
/// # Errors
/// Returns a source admission or parse error for a reachable Rust module.
pub fn compiled_rust_module_sources(
    root: &str,
    files: &BTreeMap<String, &[u8]>,
) -> Result<std::collections::BTreeSet<String>, ImplementationObservationError> {
    let mut reached = std::collections::BTreeSet::new();
    let mut pending = vec![root.to_owned()];
    let mut queue = VecDeque::new();
    while let Some(path) = pending.pop() {
        let Some(bytes) = files.get(&path) else {
            continue;
        };
        if !reached.insert(path.clone()) {
            continue;
        }
        let syntax = parse_source(&path, bytes)?;
        collect_modules(
            &syntax.items,
            &path,
            path == root,
            &[],
            false,
            None,
            &mut queue,
        );
        while let Some(module) = queue.pop_front() {
            match module {
                DiscoveredModule::Inline {
                    items, source_path, ..
                } => {
                    collect_modules(&items, &source_path, false, &[], false, None, &mut queue);
                }
                DiscoveredModule::External {
                    source_path,
                    declared_path,
                    explicit_path,
                    ..
                } => {
                    if let Ok(child) =
                        resolve_module_file(&source_path, &declared_path, explicit_path, files)
                    {
                        pending.push(child);
                    }
                }
                DiscoveredModule::Unsupported(_) => {}
            }
        }
    }
    Ok(reached)
}

fn parse_source(path: &str, bytes: &[u8]) -> Result<syn::File, ImplementationObservationError> {
    let source = std::str::from_utf8(bytes)
        .map_err(|_| ImplementationObservationError::NonUtf8Rust(path.into()))?;
    crate::observation::admit_rust(source)
        .map_err(str::to_owned)
        .and_then(|()| {
            crate::observation::input_retention::preflight_input(source.len())
                .map_err(|error| error.to_string())
        })
        .map_err(|error| ImplementationObservationError::InvalidRustSource {
            path: path.into(),
            source: syn::Error::new(Span::call_site(), error),
        })?;
    syn::parse_file(source).map_err(|source| ImplementationObservationError::InvalidRustSource {
        path: path.into(),
        source,
    })
}

#[allow(clippy::too_many_arguments)]
fn discover_module_tree(
    path: &str,
    namespace: &[String],
    guarded: bool,
    features: Option<&[String]>,
    files: &BTreeMap<String, &[u8]>,
    owners: &BTreeMap<String, String>,
    index: &mut BTreeMap<Vec<String>, NamespaceNode>,
    contexts: &mut BTreeMap<String, Vec<SourceContext>>,
    package: &CargoPackage,
    target: &CargoTarget,
    issues: &mut Vec<ObservationIssue>,
) -> Result<(), ImplementationObservationError> {
    let Some(owner) = owners.get(path) else {
        return Ok(());
    };
    let node = NamespaceNode {
        source_path: path.into(),
        owner: owner.clone(),
    };
    index.insert(namespace.to_vec(), node.clone());
    contexts
        .entry(path.into())
        .or_default()
        .push(SourceContext {
            guarded,
            package_manifest: package.manifest_path.clone(),
            target_root: target.root.clone(),
            namespace: namespace.to_vec(),
        });
    let syntax = parse_source(path, files[path])?;
    let mut queue = VecDeque::new();
    collect_modules(
        &syntax.items,
        path,
        path == target.root,
        namespace,
        guarded,
        features,
        &mut queue,
    );
    while let Some(module) = queue.pop_front() {
        match module {
            DiscoveredModule::Unsupported(detail) => issues.push(ObservationIssue::new(
                ObservationIssueKind::Unsupported,
                path,
                detail,
            )),
            DiscoveredModule::Inline {
                namespace,
                items,
                guarded,
                source_path,
            } => {
                index.insert(namespace.clone(), node.clone());
                collect_modules(
                    &items,
                    &source_path,
                    false,
                    &namespace,
                    guarded,
                    features,
                    &mut queue,
                );
            }
            DiscoveredModule::External {
                namespace,
                declared_path,
                explicit_path,
                guarded,
                source_path,
                location,
            } => match resolve_module_file(&source_path, &declared_path, explicit_path, files) {
                Ok(target_path) => discover_module_tree(
                    &target_path,
                    &namespace,
                    guarded,
                    features,
                    files,
                    owners,
                    index,
                    contexts,
                    package,
                    target,
                    issues,
                )?,
                Err(reason) => issues.push(ObservationIssue::new(
                    ObservationIssueKind::Invalid,
                    path,
                    format!(
                        "module declaration `{declared_path}` at {}:{} {reason}",
                        location.line(),
                        location.column()
                    ),
                )),
            },
        }
    }
    Ok(())
}

enum DiscoveredModule {
    Unsupported(String),
    Inline {
        guarded: bool,
        namespace: Vec<String>,
        items: Vec<syn::Item>,
        source_path: String,
    },
    External {
        guarded: bool,
        namespace: Vec<String>,
        declared_path: String,
        explicit_path: bool,
        source_path: String,
        location: SourceLocation,
    },
}

fn collect_modules(
    items: &[syn::Item],
    source_path: &str,
    crate_root: bool,
    namespace: &[String],
    inherited_guard: bool,
    features: Option<&[String]>,
    queue: &mut VecDeque<DiscoveredModule>,
) {
    for item in items {
        let syn::Item::Mod(module) = item else {
            continue;
        };
        let guarded = inherited_guard || has_cfg(&module.attrs);
        let (declared_path, explicit_path) =
            match rust_module_path(module, source_path, crate_root, features) {
                Ok(Some(path)) => path,
                Ok(None) => continue,
                Err(()) => {
                    queue.push_back(DiscoveredModule::Unsupported(format!(
                        "module {} requires compiler path selection",
                        module.ident
                    )));
                    continue;
                }
            };
        let mut child = namespace.to_vec();
        child.push(module.ident.to_string());
        if let Some((_, items)) = &module.content {
            queue.push_back(DiscoveredModule::Inline {
                namespace: child,
                items: items.clone(),
                guarded,
                source_path: join_path(
                    &parent_path(source_path),
                    &format!("{declared_path}/mod.rs"),
                ),
            });
        } else {
            queue.push_back(DiscoveredModule::External {
                namespace: child,
                declared_path,
                explicit_path,
                guarded,
                source_path: source_path.into(),
                location: source_location(module.ident.span()),
            });
        }
    }
}

fn string_value(meta: &syn::Meta) -> Result<String, ()> {
    let syn::Meta::NameValue(value) = meta else {
        return Err(());
    };
    let syn::Expr::Lit(literal) = &value.value else {
        return Err(());
    };
    let syn::Lit::Str(value) = &literal.lit else {
        return Err(());
    };
    Ok(value.value())
}

// Only a direct feature lookup in the host's compiler-confirmed selection.
// Compound predicates and conditional attribute expansion need compiler evidence.
fn feature_enabled(meta: &syn::Meta, features: Option<&[String]>) -> Result<bool, ()> {
    if !meta.path().is_ident("feature") {
        return Err(());
    }
    Ok(features.ok_or(())?.contains(&string_value(meta)?))
}

fn excluded_external_module(
    module: &syn::ItemMod,
    features: Option<&[String]>,
) -> Result<bool, ()> {
    if module.content.is_some() || features.is_none() {
        return Ok(false);
    }
    for attr in &module.attrs {
        if attr.path().is_ident("cfg") {
            let predicate = attr.parse_args::<syn::Meta>().map_err(|_| ())?;
            if predicate.path().is_ident("feature") && !feature_enabled(&predicate, features)? {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

pub(crate) fn rust_module_path(
    module: &syn::ItemMod,
    source: &str,
    root: bool,
    features: Option<&[String]>,
) -> Result<Option<(String, bool)>, ()> {
    if excluded_external_module(module, features)? {
        return Ok(None);
    }
    let mut explicit = None;
    let features = features.filter(|_| module.content.is_none());
    for attr in &module.attrs {
        let args;
        let path = if attr.path().is_ident("cfg_attr") {
            args = attr
                .parse_args_with(
                    syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated,
                )
                .map_err(|_| ())?;
            let mut attrs = args.iter();
            let predicate = attrs.next().ok_or(())?;
            let mut paths = attrs
                .filter(|meta| meta.path().is_ident("path") || meta.path().is_ident("cfg_attr"));
            let Some(path) = paths.next() else { continue };
            if !path.path().is_ident("path") || paths.next().is_some() {
                return Err(());
            }
            if !feature_enabled(predicate, features)? {
                continue;
            }
            path
        } else if attr.path().is_ident("path") {
            &attr.meta
        } else {
            continue;
        };
        if explicit.replace(string_value(path)?).is_some() {
            return Err(());
        }
    }
    Ok(Some(match explicit {
        Some(path) => (path, true),
        None => (
            default_module_path(source, &module.ident.to_string(), root),
            false,
        ),
    }))
}

fn default_module_path(source_path: &str, module: &str, crate_root: bool) -> String {
    let filename = source_path.rsplit('/').next().unwrap_or(source_path);
    if crate_root || matches!(filename, "lib.rs" | "main.rs" | "mod.rs") {
        module.into()
    } else {
        let stem = filename.strip_suffix(".rs").unwrap_or(filename);
        format!("{stem}/{module}")
    }
}

pub(crate) enum ModuleSourceError {
    Missing,
    Ambiguous,
}

impl std::fmt::Display for ModuleSourceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Missing => "has no snapshot source",
            Self::Ambiguous => "has ambiguous snapshot sources",
        })
    }
}

pub(crate) fn resolve_module_file(
    source_path: &str,
    declared_path: &str,
    explicit_path: bool,
    files: &BTreeMap<String, &[u8]>,
) -> Result<String, ModuleSourceError> {
    let direct = join_path(&parent_path(source_path), declared_path);
    if explicit_path {
        return resolve_observed_path(&direct, files).ok_or(ModuleSourceError::Missing);
    }
    // Rust rejects competing implicit paths (E0761). A path attribute
    // instead names one exact file, even if its name has no extension.
    match (
        resolve_observed_path(&format!("{direct}.rs"), files),
        resolve_observed_path(&format!("{direct}/mod.rs"), files),
    ) {
        (Some(path), None) | (None, Some(path)) => Ok(path),
        (Some(_), Some(_)) => Err(ModuleSourceError::Ambiguous),
        (None, None) => Err(ModuleSourceError::Missing),
    }
}

pub(crate) fn resolve_observed_path(
    candidate: &str,
    files: &BTreeMap<String, &[u8]>,
) -> Option<String> {
    if files.contains_key(candidate) {
        return Some(candidate.into());
    }
    let segments = candidate.split('/').collect::<Vec<_>>();
    for boundary in (1..segments.len()).rev() {
        let prefix = segments[..boundary].join("/");
        let Some(bytes) = files.get(&prefix) else {
            continue;
        };
        let Ok(target) = std::str::from_utf8(bytes) else {
            continue;
        };
        let target = target.trim();
        let drive_path = target.as_bytes().get(1) == Some(&b':');
        if target.is_empty()
            || target.contains(char::is_whitespace)
            || target.starts_with('/')
            || target.contains('\\')
            || drive_path
        {
            continue;
        }
        let alias_root = join_path(&parent_path(&prefix), target);
        let resolved = join_path(&alias_root, &segments[boundary..].join("/"));
        if files.contains_key(&resolved) {
            return Some(resolved);
        }
    }
    None
}

#[derive(Default)]
struct ReferenceCollector<'a> {
    features: Option<&'a [String]>,
    guarded: bool,
    references: Vec<CollectedReference>,
    aliases: BTreeMap<String, Vec<String>>,
    issues: Vec<String>,
}

impl<'ast> Visit<'ast> for ReferenceCollector<'_> {
    fn visit_item(&mut self, item: &'ast syn::Item) {
        // Omit only compiler-excluded external module declarations. The
        // contents of selected files still carry their structural guards.
        if let syn::Item::Mod(module) = item
            && excluded_external_module(module, self.features) == Ok(true)
        {
            return;
        }
        let outer = self.guarded;
        self.guarded |= match item {
            syn::Item::Fn(node) => has_cfg(&node.attrs),
            syn::Item::Mod(node) => has_cfg(&node.attrs),
            syn::Item::Impl(node) => has_cfg(&node.attrs),
            syn::Item::Trait(node) => has_cfg(&node.attrs),
            _ => false,
        };
        visit::visit_item(self, item);
        self.guarded = outer;
    }

    fn visit_impl_item_fn(&mut self, method: &'ast syn::ImplItemFn) {
        let outer = self.guarded;
        self.guarded |= has_cfg(&method.attrs);
        visit::visit_impl_item_fn(self, method);
        self.guarded = outer;
    }

    fn visit_item_use(&mut self, item: &'ast ItemUse) {
        let conditionality = if self.guarded || has_cfg(&item.attrs) {
            Conditionality::Conditional
        } else {
            Conditionality::Unconditional
        };
        let mut expanded = Vec::new();
        expand_use_tree(Vec::new(), &item.tree, &mut expanded, &mut self.issues);
        for (path, alias, span) in expanded {
            if let Some(alias) = alias {
                self.aliases.insert(alias, path.clone());
            }
            self.references.push(CollectedReference {
                display: path.join("::"),
                path,
                span,
                conditionality,
            });
        }
    }

    fn visit_item_mod(&mut self, item: &'ast syn::ItemMod) {
        self.references.push(CollectedReference {
            path: vec!["self".into(), item.ident.to_string()],
            display: format!("mod {}", item.ident),
            span: item.ident.span(),
            conditionality: if self.guarded || has_cfg(&item.attrs) {
                Conditionality::Conditional
            } else {
                Conditionality::Unconditional
            },
        });
        visit::visit_item_mod(self, item);
    }

    fn visit_path(&mut self, path: &'ast Path) {
        let segments: Vec<String> = path
            .segments
            .iter()
            .map(|segment| segment.ident.to_string())
            .collect();
        let first = segments.first().map(String::as_str).unwrap_or_default();
        let imported = self.aliases.contains_key(first);
        let namespace_shaped = first
            .chars()
            .all(|character| character.is_ascii_lowercase() || character == '_');
        if segments.len() >= 2 && first != "Self" && (imported || namespace_shaped) {
            let mut expanded = segments.clone();
            if let Some(alias) = self.aliases.get(&segments[0]) {
                expanded = alias
                    .iter()
                    .cloned()
                    .chain(segments.iter().skip(1).cloned())
                    .collect();
            }
            self.references.push(CollectedReference {
                display: expanded.join("::"),
                path: expanded,
                span: path.span(),
                conditionality: if self.guarded {
                    Conditionality::Conditional
                } else {
                    Conditionality::Unconditional
                },
            });
        }
        visit::visit_path(self, path);
    }
}

fn expand_use_tree(
    prefix: Vec<String>,
    tree: &UseTree,
    output: &mut Vec<(Vec<String>, Option<String>, Span)>,
    issues: &mut Vec<String>,
) {
    match tree {
        UseTree::Path(path) => {
            let mut next = prefix;
            next.push(path.ident.to_string());
            expand_use_tree(next, &path.tree, output, issues);
        }
        UseTree::Name(name) => {
            let mut path = prefix;
            if name.ident != "self" {
                path.push(name.ident.to_string());
            }
            let alias = if name.ident == "self" {
                path.last().cloned()
            } else {
                Some(name.ident.to_string())
            };
            output.push((path, alias, name.ident.span()));
        }
        UseTree::Rename(rename) => {
            let mut path = prefix;
            path.push(rename.ident.to_string());
            output.push((path, Some(rename.rename.to_string()), rename.ident.span()));
        }
        UseTree::Group(group) => {
            for item in &group.items {
                expand_use_tree(prefix.clone(), item, output, issues);
            }
        }
        UseTree::Glob(glob) => {
            issues.push(format!(
                "glob import at {}:{} has unsupported symbol-level expansion",
                source_location(glob.star_token.span).line(),
                source_location(glob.star_token.span).column()
            ));
            output.push((prefix, None, glob.star_token.span));
        }
    }
}

enum ResolvedReference {
    Governed(String),
    External(String),
    Unresolved,
}

fn resolve_reference(
    reference: &CollectedReference,
    context: &SourceContext,
    package: &CargoPackage,
    namespaces: &PackageNamespaces,
    packages_by_manifest: &BTreeMap<&str, &CargoPackage>,
    owners: &BTreeMap<String, String>,
) -> ResolvedReference {
    let Some(first) = reference.path.first() else {
        return ResolvedReference::Unresolved;
    };
    if matches!(
        first.as_str(),
        "std"
            | "core"
            | "alloc"
            | "str"
            | "char"
            | "slice"
            | "mem"
            | "cmp"
            | "convert"
            | "iter"
            | "option"
            | "result"
    ) {
        return ResolvedReference::External(
            if matches!(first.as_str(), "std" | "core" | "alloc") {
                first.clone()
            } else {
                "core".into()
            },
        );
    }
    if first == "crate" || first == "self" || first == "super" {
        let namespace = relative_namespace(&reference.path, &context.namespace);
        return resolve_namespace(namespaces.by_target.get(&context.target_root), &namespace);
    }
    if first == &package.lib_name {
        return resolve_namespace(Some(&namespaces.library), &[]);
    }
    if let Some(dependency) = package.dependencies.get(first) {
        return match dependency {
            DependencyResolution::External(name) => ResolvedReference::External(name.clone()),
            DependencyResolution::WorkspacePackage(manifest) => {
                // Distinct versions can share a Cargo name, even in one dependency list.
                let Some(target_package) = packages_by_manifest.get(manifest.as_str()) else {
                    return ResolvedReference::External(manifest.clone());
                };
                let Some(root) = target_package.lib_root.as_ref() else {
                    return ResolvedReference::Unresolved;
                };
                owners
                    .get(root)
                    .cloned()
                    .map_or(ResolvedReference::Unresolved, ResolvedReference::Governed)
            }
        };
    }
    let target_namespaces = namespaces.by_target.get(&context.target_root);
    if target_namespaces.is_some_and(|index| index.contains_key(&reference.path[..1])) {
        return resolve_namespace(target_namespaces, &reference.path);
    }
    let relative: Vec<String> = context
        .namespace
        .iter()
        .cloned()
        .chain(reference.path.iter().cloned())
        .collect();
    if target_namespaces.is_some_and(|index| {
        (1..=relative.len()).any(|length| index.contains_key(&relative[..length]))
    }) {
        return resolve_namespace(target_namespaces, &relative);
    }
    ResolvedReference::Unresolved
}

fn relative_namespace(path: &[String], current: &[String]) -> Vec<String> {
    match path.first().map(String::as_str) {
        Some("crate") => path[1..].to_vec(),
        Some("self") => current
            .iter()
            .cloned()
            .chain(path[1..].iter().cloned())
            .collect(),
        Some("super") => {
            let mut namespace = current.to_vec();
            let mut offset = 0;
            while path.get(offset).is_some_and(|segment| segment == "super") {
                namespace.pop();
                offset += 1;
            }
            namespace.extend(path[offset..].iter().cloned());
            namespace
        }
        _ => path.to_vec(),
    }
}

fn resolve_namespace(
    index: Option<&BTreeMap<Vec<String>, NamespaceNode>>,
    path: &[String],
) -> ResolvedReference {
    let Some(index) = index else {
        return ResolvedReference::Unresolved;
    };
    let shortest_candidate = usize::from(!path.is_empty());
    for length in (shortest_candidate..=path.len()).rev() {
        if let Some(node) = index.get(&path[..length]) {
            let _ = &node.source_path;
            return ResolvedReference::Governed(node.owner.clone());
        }
    }
    ResolvedReference::Unresolved
}

fn observation_from_resolution(
    source_path: &str,
    source_owner: &str,
    reference: &CollectedReference,
    guarded: bool,
    resolved: ResolvedReference,
    analysis_owners: &std::collections::BTreeSet<String>,
) -> ImplementationObservation {
    let (classification, target_module, external_target, status, resolved_target) = match resolved {
        ResolvedReference::Governed(target) => (
            if analysis_owners.contains(&target) {
                TargetClassification::AnalysisTerritory
            } else {
                TargetClassification::GovernedModule
            },
            Some(target.clone()),
            None,
            ResolutionStatus::Resolved,
            Some(target),
        ),
        ResolvedReference::External(target) => (
            TargetClassification::ExternalDependency,
            None,
            Some(target.clone()),
            ResolutionStatus::Resolved,
            Some(target),
        ),
        ResolvedReference::Unresolved => (
            TargetClassification::Unresolved,
            None,
            None,
            ResolutionStatus::Unresolved,
            None,
        ),
    };
    ImplementationObservation::new(
        source_owner,
        source_path,
        classification,
        target_module,
        external_target,
        if guarded {
            Conditionality::Conditional
        } else {
            reference.conditionality
        },
        ObservationProvenance::new(
            source_path,
            source_owner,
            &reference.display,
            source_location(reference.span),
            resolved_target,
        ),
        status,
    )
}

fn has_cfg(attributes: &[Attribute]) -> bool {
    attributes
        .iter()
        .any(|attribute| attribute.path().is_ident("cfg") || attribute.path().is_ident("cfg_attr"))
}

fn source_location(span: Span) -> SourceLocation {
    let start = span.start();
    SourceLocation::new(
        u32::try_from(start.line).unwrap_or(u32::MAX),
        u32::try_from(start.column + 1).unwrap_or(u32::MAX),
    )
}

fn rust_crate_name(name: &str) -> String {
    name.replace('-', "_")
}

pub(crate) fn join_path(base: &str, relative: &str) -> String {
    let mut parts: Vec<&str> = base.split('/').filter(|part| !part.is_empty()).collect();
    let normalized = relative.replace('\\', "/");
    for part in normalized.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            value => parts.push(value),
        }
    }
    parts.join("/")
}

const _: &str = RUST_LANGUAGE_ID;
