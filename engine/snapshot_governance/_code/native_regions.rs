//! Exact current-source projection of previously admitted Go and Python receipts.

use std::path::Path;

use crate::affected_analysis::sha256;
use crate::filing::{LayoutExtension, ObservedLayoutPath, inspect_layout_extensions};
use crate::go_observation::{
    GoNativeModuleObservation, GoNativeObservation, GoNativeWorkspaceObservation,
};
use crate::native_observation::{NativeSource, NativeSourceError};
use crate::observation::{SourceView, is_canonical_relative_path};
use crate::program_semantics::go_observation::Status as GoStatus;
use crate::project::EvaluationKey;
use crate::python_observation::{
    ActualPythonLexicalObservation, ActualPythonStaticImportObservation, PythonLexicalObservation,
    PythonLexicalOutcome, PythonStaticImportOutcome,
};
use crate::source_architecture::native_regions::{NativeRegionBinding, NativeRegionLayout};
use crate::source_architecture::python_lexical::python_static_imports::PythonStaticImportTarget;
use crate::source_architecture::{
    GO_SOURCE_PROFILE_ID, RegionCoverage, SemanticRegion, SourceArchetypeObservation,
    SourceObservation, SourceProfileFact,
};

pub use crate::source_architecture::native_regions::{
    NativeRegionAvailability, NativeSourceRegions,
};

const GO_ANALYZER: &str = "fortress-core/go-declaration-regions-v1";
const PYTHON_ANALYZER: &str = "fortress-core/python-lexical-regions-v1";
const PYTHON_IMPORT_ANALYZER: &str = "fortress-core/python-static-import-regions-v1";

/// Independently admitted actual-state receipt selected for a source region projection.
#[derive(Clone, Copy)]
pub enum NativeRegionInput<'a> {
    /// The closed Go declaration and call observation.
    Go(&'a GoNativeObservation),
    /// Exact selected declarations and import sites of the admitted native Go module.
    GoModule(&'a GoNativeModuleObservation),
    /// Exact selected declarations and imports across a verified Go workspace.
    GoWorkspace(&'a GoNativeWorkspaceObservation),
    /// The admitted Python compile-only observation.
    Python(&'a ActualPythonLexicalObservation),
    /// The admitted lexical observation and independently scoped static import lookups.
    PythonImports(&'a ActualPythonStaticImportObservation),
}

impl NativeRegionInput<'_> {
    const fn language(self) -> &'static str {
        match self {
            Self::Go(_) | Self::GoModule(_) | Self::GoWorkspace(_) => "go",
            Self::Python(_) | Self::PythonImports(_) => "python",
        }
    }
}

/// Failure to project one exact current source file.
#[derive(Debug)]
pub enum NativeRegionError {
    /// The selected file path could not identify one safe physical source entry.
    InvalidPath,
    /// The selected path did not have ordinary source bytes in the current view.
    MissingSource,
    /// The selected file is outside the admitted receipt's subject or language.
    SubjectMismatch,
    /// The source has no independently established Source Artifact membership.
    ArtifactMembershipUnavailable,
    /// More than one receipt selected the same exact source artifact.
    DuplicateSubject,
    /// The retained receipt refers to a different original source or authority.
    StaleReceipt,
    /// Physical source or original authority could not be captured.
    SourceUnavailable(String),
    /// The selected analysis-only layout could not be resolved.
    LayoutUnavailable(String),
    /// The verified receipt or output identity could not be encoded.
    Encoding(serde_json::Error),
}

impl From<NativeSourceError> for NativeRegionError {
    fn from(error: NativeSourceError) -> Self {
        match error {
            NativeSourceError::Unavailable(detail) => Self::SourceUnavailable(detail),
            NativeSourceError::Changed => Self::StaleReceipt,
        }
    }
}

impl std::fmt::Display for NativeRegionError {
    fn fmt(&self, output: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidPath => {
                output.write_str("expected canonical repository-relative source path")
            }
            Self::MissingSource => output.write_str("selected source bytes are missing"),
            Self::SubjectMismatch => {
                output.write_str("selected source is outside the admitted native receipt")
            }
            Self::ArtifactMembershipUnavailable => {
                output.write_str("selected source has no established Source Artifact membership")
            }
            Self::DuplicateSubject => {
                output.write_str("each source artifact requires one selected native receipt")
            }
            Self::StaleReceipt => {
                output.write_str("native receipt or captured source is no longer current")
            }
            Self::SourceUnavailable(detail) | Self::LayoutUnavailable(detail) => {
                output.write_str(detail)
            }
            Self::Encoding(error) => error.fmt(output),
        }
    }
}

impl std::error::Error for NativeRegionError {}

/// Reports source region coverage for a previously admitted actual native receipt.
///
/// This projection reobserves the exact original physical source and authority.
/// Optional layout roles come from the explicitly supplied pinned profiles and
/// remain analysis-only. This workflow performs no compiler invocation, policy
/// selection, ownership inference, certification or source mutation.
///
/// # Errors
/// Refuses unavailable or stale inputs, mismatched subjects, invalid layout
/// selection and serialization failures.
pub fn project_native_source_regions(
    project_root: &Path,
    source_path: &str,
    input: NativeRegionInput<'_>,
    layouts: &[LayoutExtension],
) -> Result<NativeSourceRegions, NativeRegionError> {
    if !is_canonical_relative_path(source_path) {
        return Err(NativeRegionError::InvalidPath);
    }
    let source = NativeSource::capture(project_root, input.language())?;
    let context = NativeRegionContext {
        actual: true,
        view: &source.view,
        manifest_ref: &source.binding.source_manifest_digest,
        authority_ref: &source.binding.authority_digest,
    };
    let source_ref = context.source_ref(source_path)?;
    let (availability, receipt, observations) = context.observe(source_path, &source_ref, input)?;
    let layout = resolve_layout(&source, source_path, layouts)?;
    let projection = NativeSourceRegions::project(
        NativeRegionBinding {
            language: input.language(),
            path: source_path,
            source_ref,
            source_view_ref: source.view.digest(),
            source_manifest_ref: &source.binding.source_manifest_digest,
            original_authority_ref: &source.binding.authority_digest,
            native_receipt_ref: receipt,
        },
        availability,
        &observations,
        layout,
    );
    source.revalidate()?;
    if matches!(input, NativeRegionInput::PythonImports(_)) {
        return Ok(projection.with_python_static_imports());
    }
    Ok(projection)
}

type Regions = (NativeRegionAvailability, String, Vec<SourceObservation>);

/// Independently selected current physical source and original authority.
pub(crate) struct NativeProfileObservation {
    pub(crate) observations: Vec<SourceObservation>,
    pub(crate) archetype: Option<SourceArchetypeObservation>,
    pub(crate) facts: Vec<SourceProfileFact>,
}

pub(crate) struct NativeRegionContext<'a> {
    pub(crate) actual: bool,
    pub(crate) view: &'a SourceView,
    pub(crate) manifest_ref: &'a str,
    pub(crate) authority_ref: &'a str,
}

impl NativeRegionContext<'_> {
    fn source_ref(&self, path: &str) -> Result<String, NativeRegionError> {
        if !is_canonical_relative_path(path) {
            return Err(NativeRegionError::InvalidPath);
        }
        self.view
            .bytes(path)
            .map(sha256)
            .ok_or(NativeRegionError::MissingSource)
    }

    pub(crate) fn profile_observations(
        &self,
        path: &str,
        input: NativeRegionInput<'_>,
    ) -> Result<NativeProfileObservation, NativeRegionError> {
        let source_ref = self.source_ref(path)?;
        let (availability, receipt, observations) = self.observe(path, &source_ref, input)?;
        let (selected, declarations, imports) = match input {
            NativeRegionInput::GoModule(module) => (
                module
                    .region_source(path)
                    .is_some_and(|(_, selected)| selected),
                module
                    .profile_declarations(path)
                    .map(|(p, i, name, kind, line, body)| (p, i, name.to_owned(), kind, line, body))
                    .collect::<Vec<_>>(),
                module
                    .profile_imports(path)
                    .map(|(p, i, target, line)| (p, i, target.to_owned(), line))
                    .collect::<Vec<_>>(),
            ),
            NativeRegionInput::GoWorkspace(workspace) => (
                workspace
                    .region_source(path)
                    .is_some_and(|(_, selected)| selected),
                workspace
                    .profile_declarations(path)
                    .map(|(p, i, name, kind, line, body)| (p, i, name.to_owned(), kind, line, body))
                    .collect::<Vec<_>>(),
                workspace
                    .profile_imports(path)
                    .map(|(p, i, target, line)| (p, i, target.to_owned(), line))
                    .collect::<Vec<_>>(),
            ),
            _ => {
                return Ok(NativeProfileObservation {
                    observations,
                    archetype: None,
                    facts: Vec::new(),
                });
            }
        };
        if availability != NativeRegionAvailability::Observed || !selected {
            return Ok(NativeProfileObservation {
                observations,
                archetype: None,
                facts: Vec::new(),
            });
        }
        let mut facts = Vec::new();
        for (package, index, name, kind, line, has_body) in declarations {
            let reference =
                format!("{receipt}#/observation/observed_packages/{package}/declarations/{index}");
            add_go_declaration(&mut facts, name, kind, line, has_body, None, reference);
        }
        for (package, index, target, line) in imports {
            facts.push(SourceProfileFact::new(
                GO_SOURCE_PROFILE_ID,
                "IMPORT_DECLARATION",
                Some(target),
                None,
                RegionCoverage::Observed,
                format!("{receipt}#/observation/observed_packages/{package}/imports/{index}"),
                u32::try_from(line).ok(),
            ));
        }
        if let NativeRegionInput::GoWorkspace(workspace) = input {
            for (package, index, name, kind, form, line, exported) in
                workspace.profile_source_declarations(path)
            {
                let profile_kind = match (kind, form) {
                    ("TYPE", "ALIAS") => "TYPE_ALIAS",
                    ("TYPE", "STRUCT") => "TYPE_STRUCT",
                    ("TYPE", "INTERFACE") => "TYPE_INTERFACE",
                    ("TYPE", _) => "TYPE_DEFINED_OTHER",
                    ("CONSTANT", _) => "CONSTANT_DECLARATION",
                    ("VARIABLE", _) => "VARIABLE_DECLARATION",
                    _ => unreachable!("verified source declaration kind"),
                };
                facts.push(SourceProfileFact::new(
                    GO_SOURCE_PROFILE_ID,
                    profile_kind,
                    Some(name.to_owned()),
                    Some(if exported { "EXPORTED" } else { "PACKAGE_PRIVATE" }.to_owned()),
                    RegionCoverage::Observed,
                    format!("{receipt}#/observation/observed_packages/{package}/source_declarations/{index}"),
                    u32::try_from(line).ok(),
                ));
            }
        }
        Ok(go_profile(
            path,
            format!("{receipt}#/observation/module/packages"),
            observations,
            facts,
        ))
    }

    pub(crate) fn test_profile(
        &self,
        profile: &crate::program_semantics::go_observation::GoTestSourceProfile,
    ) -> Result<NativeProfileObservation, NativeRegionError> {
        let path = &profile.path;
        if self.source_ref(path)? != profile.digest {
            return Err(NativeRegionError::StaleReceipt);
        }
        let mut facts = Vec::new();
        let mut observations = go_declarations(
            path,
            profile
                .declarations
                .iter()
                .enumerate()
                .map(|(index, declaration)| {
                    let reference = format!("{}/source_declarations/{index}", profile.reference);
                    let visibility = (!matches!(
                        declaration.kind.as_str(),
                        "FUNCTION_DECLARATION" | "METHOD_DECLARATION"
                    ))
                    .then(|| {
                        if declaration.exported {
                            "EXPORTED"
                        } else {
                            "PACKAGE_PRIVATE"
                        }
                        .to_owned()
                    });
                    add_go_declaration(
                        &mut facts,
                        declaration.name.clone(),
                        &declaration.kind,
                        declaration.line(),
                        declaration.has_body(),
                        visibility,
                        reference.clone(),
                    );
                    (reference, declaration.line(), declaration.has_body())
                }),
        );
        for (reference, target, line) in &profile.imports {
            let line = u32::try_from(*line).ok();
            observations.push(SourceObservation::new(
                path,
                SemanticRegion::Dependencies,
                RegionCoverage::Observed,
                GO_ANALYZER,
                reference,
                line,
            ));
            facts.push(SourceProfileFact::new(
                GO_SOURCE_PROFILE_ID,
                "IMPORT_DECLARATION",
                Some(target.clone()),
                None,
                RegionCoverage::Observed,
                reference,
                line,
            ));
        }
        Ok(go_profile(
            path,
            format!("{}/package_span", profile.reference),
            observations,
            facts,
        ))
    }

    fn observe(
        &self,
        path: &str,
        source_ref: &str,
        input: NativeRegionInput<'_>,
    ) -> Result<Regions, NativeRegionError> {
        match input {
            NativeRegionInput::Go(admitted) => go_regions(self, path, source_ref, admitted),
            NativeRegionInput::GoModule(admitted) => {
                go_module_regions(self, path, source_ref, admitted)
            }
            NativeRegionInput::GoWorkspace(admitted) => {
                go_workspace_regions(self, path, source_ref, admitted)
            }
            NativeRegionInput::Python(admitted) => python_regions(self, path, source_ref, admitted),
            NativeRegionInput::PythonImports(admitted) => {
                python_import_regions(self, path, source_ref, admitted)
            }
        }
    }
}

fn go_regions(
    source: &NativeRegionContext<'_>,
    path: &str,
    source_ref: &str,
    admitted: &GoNativeObservation,
) -> Result<Regions, NativeRegionError> {
    let selected = admitted
        .source_digest(path)
        .ok_or(NativeRegionError::SubjectMismatch)?;
    if selected != source_ref
        || !admitted.matches_actual_source(source.view.digest(), source.authority_ref)
    {
        return Err(NativeRegionError::StaleReceipt);
    }
    let availability = go_availability(admitted.status())?;
    let receipt = hash_receipt(admitted)?;
    let observations = go_declarations(
        path,
        admitted
            .declaration_regions(path)
            .map(|(index, line, has_body)| {
                (
                    format!("{receipt}#/observation/declarations/{index}"),
                    line,
                    has_body,
                )
            }),
    );
    Ok((availability, receipt, observations))
}

fn go_module_regions(
    source: &NativeRegionContext<'_>,
    path: &str,
    source_ref: &str,
    admitted: &GoNativeModuleObservation,
) -> Result<Regions, NativeRegionError> {
    let (received, selected) = admitted
        .region_source(path)
        .ok_or(NativeRegionError::SubjectMismatch)?;
    if received != source_ref
        || !admitted.matches_actual_source(source.view.digest(), source.authority_ref)
    {
        return Err(NativeRegionError::StaleReceipt);
    }
    let receipt = hash_receipt(admitted)?;
    let availability = go_availability(admitted.status())?;
    if !selected || availability != NativeRegionAvailability::Observed {
        let unavailable = if availability == NativeRegionAvailability::Observed {
            NativeRegionAvailability::Unsupported
        } else {
            availability
        };
        return Ok((unavailable, receipt, Vec::new()));
    }
    let mut observations = go_declarations(
        path,
        admitted
            .declaration_regions(path)
            .map(|(package, index, line, has_body)| {
                (
                    format!(
                        "{receipt}#/observation/observed_packages/{package}/declarations/{index}"
                    ),
                    line,
                    has_body,
                )
            }),
    );
    observations.extend(admitted.import_regions(path).map(|(package, index, line)| {
        SourceObservation::new(
            path,
            SemanticRegion::Dependencies,
            RegionCoverage::Observed,
            GO_ANALYZER,
            format!("{receipt}#/observation/observed_packages/{package}/imports/{index}"),
            u32::try_from(line).ok(),
        )
    }));
    Ok((availability, receipt, observations))
}

fn go_workspace_regions(
    source: &NativeRegionContext<'_>,
    path: &str,
    source_ref: &str,
    admitted: &GoNativeWorkspaceObservation,
) -> Result<Regions, NativeRegionError> {
    let (received, selected) = admitted
        .region_source(path)
        .ok_or(NativeRegionError::SubjectMismatch)?;
    if received != source_ref
        || !admitted.matches_source(source.view.digest(), source.authority_ref, source.actual)
    {
        return Err(NativeRegionError::StaleReceipt);
    }
    let receipt = hash_receipt(admitted)?;
    let availability = go_availability(admitted.status())?;
    if !selected || availability != NativeRegionAvailability::Observed {
        let unavailable = if availability == NativeRegionAvailability::Observed {
            NativeRegionAvailability::Unsupported
        } else {
            availability
        };
        return Ok((unavailable, receipt, Vec::new()));
    }
    let mut observations = go_declarations(
        path,
        admitted
            .declaration_regions(path)
            .map(|(package, index, line, has_body)| {
                (
                    format!(
                        "{receipt}#/observation/observed_packages/{package}/declarations/{index}"
                    ),
                    line,
                    has_body,
                )
            }),
    );
    observations.extend(admitted.import_regions(path).map(|(package, index, line)| {
        SourceObservation::new(
            path,
            SemanticRegion::Dependencies,
            RegionCoverage::Observed,
            GO_ANALYZER,
            format!("{receipt}#/observation/observed_packages/{package}/imports/{index}"),
            u32::try_from(line).ok(),
        )
    }));
    Ok((availability, receipt, observations))
}

fn add_go_declaration(
    facts: &mut Vec<SourceProfileFact>,
    name: String,
    kind: &str,
    line: usize,
    has_body: bool,
    visibility: Option<String>,
    reference: String,
) {
    facts.push(SourceProfileFact::new(
        GO_SOURCE_PROFILE_ID,
        kind,
        Some(name.clone()),
        visibility,
        RegionCoverage::Observed,
        &reference,
        u32::try_from(line).ok(),
    ));
    if has_body {
        facts.push(SourceProfileFact::new(
            GO_SOURCE_PROFILE_ID,
            "SOURCE_BODY",
            Some(name),
            None,
            RegionCoverage::Observed,
            reference,
            u32::try_from(line).ok(),
        ));
    }
}

fn go_profile(
    path: &str,
    package_reference: String,
    mut observations: Vec<SourceObservation>,
    mut facts: Vec<SourceProfileFact>,
) -> NativeProfileObservation {
    observations.push(SourceObservation::new(
        path,
        SemanticRegion::Declarations,
        RegionCoverage::Observed,
        GO_ANALYZER,
        &package_reference,
        None,
    ));
    facts.push(SourceProfileFact::new(
        GO_SOURCE_PROFILE_ID,
        "PACKAGE_CLAUSE",
        None,
        None,
        RegionCoverage::Observed,
        &package_reference,
        None,
    ));
    facts.sort();
    facts.dedup();
    NativeProfileObservation {
        observations,
        archetype: Some(SourceArchetypeObservation::new(
            path,
            GO_SOURCE_PROFILE_ID,
            ["GO_PACKAGE_SOURCE"],
            GO_ANALYZER,
            package_reference,
        )),
        facts,
    }
}
fn go_availability(status: &GoStatus) -> Result<NativeRegionAvailability, NativeRegionError> {
    Ok(match status {
        GoStatus::Observed => NativeRegionAvailability::Observed,
        GoStatus::InvalidSource => NativeRegionAvailability::InvalidSource,
        GoStatus::Unsupported => NativeRegionAvailability::Unsupported,
        GoStatus::ResourceLimit => NativeRegionAvailability::ResourceLimit,
        GoStatus::InvalidRequest => return Err(NativeRegionError::SubjectMismatch),
    })
}

fn hash_receipt<T: serde::Serialize>(value: &T) -> Result<String, NativeRegionError> {
    let bytes = serde_json_canonicalizer::to_vec(value).map_err(NativeRegionError::Encoding)?;
    Ok(sha256(&bytes))
}

fn go_declarations(
    path: &str,
    declarations: impl Iterator<Item = (String, usize, bool)>,
) -> Vec<SourceObservation> {
    let mut observations = Vec::new();
    for (reference, line, has_body) in declarations {
        observations.push(SourceObservation::new(
            path,
            SemanticRegion::Declarations,
            RegionCoverage::Observed,
            GO_ANALYZER,
            &reference,
            u32::try_from(line).ok(),
        ));
        if has_body {
            observations.push(SourceObservation::new(
                path,
                SemanticRegion::Implementation,
                RegionCoverage::Observed,
                GO_ANALYZER,
                reference,
                u32::try_from(line).ok(),
            ));
        }
    }
    observations
}

fn python_regions(
    source: &NativeRegionContext<'_>,
    path: &str,
    source_ref: &str,
    admitted: &ActualPythonLexicalObservation,
) -> Result<Regions, NativeRegionError> {
    let observation = admitted.observation();
    let availability = python_availability(
        source,
        path,
        source_ref,
        observation,
        admitted.evaluation_key(),
    )?;
    let receipt = observation
        .to_canonical_json()
        .map_err(NativeRegionError::Encoding)?;
    let receipt = sha256(&receipt);
    let observations = python_lexical_regions(path, observation, &receipt, "", true);
    Ok((availability, receipt, observations))
}

fn python_availability(
    source: &NativeRegionContext<'_>,
    path: &str,
    source_ref: &str,
    observation: &PythonLexicalObservation,
    evaluation: &EvaluationKey,
) -> Result<NativeRegionAvailability, NativeRegionError> {
    if observation.selected_source_path() != path {
        return Err(NativeRegionError::SubjectMismatch);
    }
    if !observation.matches_source(source.view.digest(), source_ref)
        || evaluation.source_manifest_digest() != source.manifest_ref
        || evaluation.authority_binding_digest() != source.authority_ref
    {
        return Err(NativeRegionError::StaleReceipt);
    }
    Ok(match observation.outcome() {
        PythonLexicalOutcome::Lexical => NativeRegionAvailability::Observed,
        PythonLexicalOutcome::Partial => NativeRegionAvailability::Partial,
        PythonLexicalOutcome::SyntaxOnly => NativeRegionAvailability::SyntaxOnly,
        PythonLexicalOutcome::InvalidSource => NativeRegionAvailability::InvalidSource,
        PythonLexicalOutcome::Unsupported => NativeRegionAvailability::Unsupported,
        PythonLexicalOutcome::Unavailable => NativeRegionAvailability::Unavailable,
    })
}

fn python_lexical_regions(
    path: &str,
    observation: &PythonLexicalObservation,
    receipt: &str,
    prefix: &str,
    include_unresolved_imports: bool,
) -> Vec<SourceObservation> {
    let mut observations = Vec::new();
    for (index, line) in observation.function_regions() {
        observations.push(SourceObservation::new(
            path,
            SemanticRegion::Declarations,
            RegionCoverage::Observed,
            PYTHON_ANALYZER,
            format!("{receipt}#{prefix}/report/observations/scopes/{index}"),
            u32::try_from(line).ok(),
        ));
    }
    for (index, line) in observation
        .unresolved_import_regions()
        .filter(|_| include_unresolved_imports)
    {
        observations.push(SourceObservation::new(
            path,
            SemanticRegion::Dependencies,
            RegionCoverage::Unsupported,
            PYTHON_ANALYZER,
            format!("{receipt}#{prefix}/report/observations/imports/{index}"),
            u32::try_from(line).ok(),
        ));
    }
    observations
}

#[derive(serde::Serialize)]
struct PythonImportRegionEvidence<'a> {
    lexical: &'a PythonLexicalObservation,
    imports: &'a PythonStaticImportOutcome,
}

fn python_import_regions(
    source: &NativeRegionContext<'_>,
    path: &str,
    source_ref: &str,
    admitted: &ActualPythonStaticImportObservation,
) -> Result<Regions, NativeRegionError> {
    let lexical = admitted.lexical();
    let evaluation = admitted.evaluation_key();
    let mut availability = python_availability(source, path, source_ref, lexical, evaluation)?;
    let receipt = hash_receipt(&PythonImportRegionEvidence {
        lexical,
        imports: admitted.outcome(),
    })?;
    let PythonStaticImportOutcome::Observed { observation } = admitted.outcome() else {
        if availability == NativeRegionAvailability::Observed {
            availability = NativeRegionAvailability::Partial;
        }
        let observations = python_lexical_regions(path, lexical, &receipt, "/lexical", true);
        return Ok((availability, receipt, observations));
    };
    if observation.source_path() != path
        || observation.source_ref() != source_ref
        || observation.source_view_ref() != source.view.digest()
        || observation.evaluation_ref() != evaluation.digest()
    {
        return Err(NativeRegionError::StaleReceipt);
    }
    let mut observations = python_lexical_regions(path, lexical, &receipt, "/lexical", false);
    for (index, import) in observation.imports().iter().enumerate() {
        for (target, lookup) in import.static_targets().iter().enumerate() {
            let coverage = match lookup {
                PythonStaticImportTarget::FileStatic { .. }
                | PythonStaticImportTarget::NamespaceStatic { .. } => RegionCoverage::Observed,
                _ => RegionCoverage::Unsupported,
            };
            observations.push(SourceObservation::new(
                path,
                SemanticRegion::Dependencies,
                coverage,
                PYTHON_IMPORT_ANALYZER,
                format!("{receipt}#/imports/observation/imports/{index}/static_targets/{target}"),
                u32::try_from(import.source_span()[0]).ok(),
            ));
        }
    }
    Ok((availability, receipt, observations))
}

fn resolve_layout(
    source: &NativeSource<'_>,
    path: &str,
    layouts: &[LayoutExtension],
) -> Result<Option<NativeRegionLayout>, NativeRegionError> {
    if layouts.is_empty() {
        return Ok(None);
    }
    let paths = source
        .view
        .files()
        .keys()
        .map(|path| ObservedLayoutPath {
            path,
            limitation: None,
        })
        .collect::<Vec<_>>();
    let report = inspect_layout_extensions(&paths, &source.binding.source_manifest_digest, layouts)
        .map_err(NativeRegionError::LayoutUnavailable)?;
    if report["authority"] != "ANALYSIS_ONLY" {
        return Err(NativeRegionError::LayoutUnavailable(
            "unexpected layout authority".into(),
        ));
    }
    let entry = report["entries"]
        .as_array()
        .and_then(|rows| rows.iter().find(|row| row["path"] == path))
        .ok_or_else(|| {
            NativeRegionError::LayoutUnavailable(
                "selected source omitted by layout observer".into(),
            )
        })?;
    let selected_profile = entry["profile"].as_str().and_then(|profile| {
        report["profiles"]
            .as_array()?
            .iter()
            .find(|row| row["id"] == profile)
            .cloned()
    });
    let layout_report =
        serde_json_canonicalizer::to_vec(&report).map_err(NativeRegionError::Encoding)?;
    Ok(Some(NativeRegionLayout {
        layout_report_ref: sha256(&layout_report),
        authority: "ANALYSIS_ONLY",
        entry: entry.clone(),
        selected_profile,
    }))
}
