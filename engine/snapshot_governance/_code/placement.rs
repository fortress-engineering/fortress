//! Standard evaluation of the canonical Project Filing System model.

pub(crate) const CONTENT_MODULE_RULE_SOURCE: &str = include_str!("../_data/module_rule_v2.json");
pub(crate) const MODULE_RULE_SOURCE: &str = include_str!("../_data/module_rule.json");

#[path = "content_records.rs"]
mod content_records;

use std::collections::{BTreeMap, BTreeSet};

use crate::contract_coherency::{ContentRepresentation, ContractCoherencyGraph};
use crate::filing::{FilingGrammar, FilingInventoryEntry, analyze_filing_inventory};
use crate::filing::{FilingSystemProfiles, ProjectFilingModel, analyze_project_filing_system};
use crate::finding::{
    CanonicalFinding, EvaluatorProvenance, FindingCategory, FindingError, FindingLocation,
    FindingOccurrence, RuleFindingDefinition,
};
use serde::Serialize;
use sha2::{Digest, Sha256};

/// Stable identity of the recursive Fortress Module and Element grammar.
pub const REPO_MODULE_RULE_ID: &str = "REPO-MODULE-001";

const REMEDIATION: &str = "Converge the path to the canonical Project Filing System grammar: retain README.md and contract.json at every Module root; place lowercase snake_case child Modules directly beneath their parent; use only _code, _data, _docs, and _info for Fortress structure; keep project source files flat under _code; use the closed documentation set; and use the shallowest valid Data/Info role, collection, version, and partition structure.";

fn filing_profiles(edition: &str) -> FilingSystemProfiles {
    use crate::filing::{
        EcosystemFilingProfile, RegisteredRootEntry, RootEntryClassification, RootEntryKind,
    };
    let registry = FilingSystemProfiles::standard();
    if edition != crate::standard::CI_EDITION {
        return registry;
    }
    let mut profiles = registry.profiles().to_vec();
    let entries = ["wercker.yml", ".travis.yml"]
        .into_iter()
        .map(|name| {
            RegisteredRootEntry::new(
                name,
                RootEntryKind::File,
                RootEntryClassification::EcosystemRequired,
            )
        })
        .collect();
    profiles.push(EcosystemFilingProfile::new(
        "ECOSYSTEM-CI-0001",
        entries,
        vec![],
        vec![],
    ));
    FilingSystemProfiles::from_profiles(profiles).expect("installed CI profile must validate")
}

/// Evaluates observed repository paths using the Standard-owned ecosystem profiles.
///
/// # Errors
///
/// Returns [`FindingError`] if a normalized Standard finding cannot be constructed.
pub fn evaluate_module_grammar(
    observed_paths: &[String],
    standard_edition: &str,
) -> Result<Vec<CanonicalFinding>, FindingError> {
    let profiles = filing_profiles(standard_edition);
    evaluate_module_grammar_with_profiles(observed_paths, standard_edition, &profiles)
}

/// Evaluates observed paths with an explicit validated ecosystem profile registry.
///
/// This entry point supports language-profile conformance without adding
/// repository-specific exceptions to the universal filing engine.
///
/// # Errors
///
/// Returns [`FindingError`] if a normalized Standard finding cannot be constructed.
pub fn evaluate_module_grammar_with_profiles(
    observed_paths: &[String],
    standard_edition: &str,
    profiles: &FilingSystemProfiles,
) -> Result<Vec<CanonicalFinding>, FindingError> {
    let model = if crate::standard::supports_content(standard_edition) {
        crate::filing::analyze_filing_structure(
            observed_paths,
            profiles,
            if crate::standard::has_generated_docs(standard_edition) {
                FilingGrammar::Generated
            } else {
                FilingGrammar::Universal
            },
        )
    } else {
        analyze_project_filing_system(observed_paths, profiles)
    };
    findings_from_model(&model, standard_edition)
}

/// Converts one canonical Project Filing System model into Standard findings.
///
/// # Errors
///
/// Returns [`FindingError`] if normalized finding evidence cannot be constructed.
pub fn findings_from_model(
    model: &ProjectFilingModel,
    standard_edition: &str,
) -> Result<Vec<CanonicalFinding>, FindingError> {
    project_findings(model, standard_edition, &BTreeSet::new())
}

fn project_findings(
    model: &ProjectFilingModel,
    standard_edition: &str,
    uncertain: &BTreeSet<&str>,
) -> Result<Vec<CanonicalFinding>, FindingError> {
    let definition = RuleFindingDefinition::new(
        REPO_MODULE_RULE_ID,
        1,
        FindingCategory::Repository,
        REMEDIATION,
    )?;
    let evaluator = EvaluatorProvenance::new(
        "fortress-core/project-filing-system",
        env!("CARGO_PKG_VERSION"),
    )?;
    let mut findings = Vec::new();
    for violation in model.violations() {
        if violation.kind() == crate::filing::FilingViolationKind::UnestablishedContent
            && uncertain.contains(violation.module())
        {
            continue;
        }
        let discriminator_material = format!(
            "{}:{}:{}",
            violation.kind().as_str(),
            violation.element(),
            violation.expected()
        );
        findings.push(CanonicalFinding::failure(
            definition.clone(),
            FindingOccurrence::new(
                Vec::new(),
                FindingLocation::at_path(violation.path())?,
                violation.message(),
            )?
            .with_discriminator(format!(
                "{}:{:x}",
                violation.kind().as_str(),
                Sha256::digest(discriminator_material.as_bytes())
            ))?,
            evaluator.clone(),
            standard_edition,
        )?);
    }
    findings.sort();
    findings.dedup();
    Ok(findings)
}

pub use crate::filing::is_lexical_name;

/// Applicability determined from the complete observed inventory and bound intent.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ExecutionScope {
    /// Source or an executable obligation exists. Ordinary checks remain mandatory.
    Executable,
    /// Every governed payload is accounted for by supported content checks.
    ContentOnly,
    /// Classification cannot support an execution waiver.
    Unresolved,
}

/// Structural evidence for one declared set of governed files. No execution,
/// certification or independent factual determination follows from this result.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ContentAssessment {
    /// Independent of physical filing success and certification status.
    pub execution_scope: ExecutionScope,
    /// Canonical physical structure, including terminal Module eligibility.
    pub filing: ProjectFilingModel,
    /// Exact per-file conclusions and missing declarations or inputs.
    pub observations: BTreeMap<String, ContentObservation>,
    /// Original files required by each declared provenance record, even when stale.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub source_dependencies: BTreeMap<String, BTreeSet<String>>,
}

/// Scoped evidence for filing. Unsupported content remains distinct from invalid bytes.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "status", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ContentObservation {
    /// The observed deliverable has substantive content and satisfies its structural checks.
    Substantive {
        /// Directly observed repository-relative dependencies.
        references: Vec<String>,
    },
    /// Supporting native build input. Its verification belongs to the native suite.
    NativeBuildInput {
        /// Identity of the exact observed bytes.
        digest: String,
    },
    /// An observed schema governs a collection. The schema alone cannot realize the collection.
    Schema {
        /// Content identity includes the exact authored schema bytes.
        digest: String,
        /// Declared schema identity where present.
        id: Option<String>,
    },
    /// The observed record passed the local schema and has a unique identity.
    Record {
        /// Stable record identity, scoped to one declared collection.
        identity: String,
        /// Stable identity references resolved to repository paths, grouped by field.
        #[serde(skip_serializing_if = "BTreeMap::is_empty")]
        references: BTreeMap<String, Vec<String>>,
        /// Exact repository-relative dependency on the governing schema.
        schema: String,
    },
    /// Original bytes matched the source identity of a schema-checked record.
    External {
        /// Exact digest of the preserved bytes.
        digest: String,
        /// Repository-relative record carrying the source binding.
        manifest: String,
    },
    /// A record index reproduced from the selected authoritative inputs.
    DerivedIndex {
        /// Ordered repository-relative record dependencies with exact digests.
        inputs: BTreeMap<String, String>,
        /// Digest of the reproduced output.
        digest: String,
    },
    /// Required content is missing or structurally invalid.
    Invalid {
        /// Material reason that admission failed.
        reason: String,
    },
    /// No affirmative determination is available for this material.
    Unresolved {
        /// Missing interpretation or verification input.
        reason: String,
    },
}

/// Assesses physical collection membership and payloads on one immutable inventory.
/// The caller supplies a graph compiled under the selected Standard. Every contract
/// is checked against the current bytes before its declarations can support a Module.
///
/// # Errors
///
/// Rejects the wrong edition, substituted contracts and missing physical owners.
pub fn assess_governed_content(
    files: &BTreeMap<String, Vec<u8>>,
    graph: &ContractCoherencyGraph,
) -> Result<ContentAssessment, String> {
    if !crate::standard::supports_content(graph.standard_edition()) {
        return Err("governed content requires Standard 1.0.0-draft.4".into());
    }
    if !graph.modules().values().any(|m| {
        m.path().is_empty()
            && m.contract()
                .ecosystem()
                .is_some_and(|e| e.standard().id() == "STD-FORTRESS-ENGINEERING")
    }) {
        return Err("missing canonical Fortress root contract".into());
    }
    for module in graph.modules().values() {
        let path = module.contract_path();
        if files
            .get(path)
            .is_none_or(|bytes| format!("sha256:{:x}", Sha256::digest(bytes)) != module.digest())
        {
            return Err(format!("missing or substituted Module contract at {path}"));
        }
    }
    let paths = files.keys().cloned().collect::<Vec<_>>();
    let mut observations = BTreeMap::new();
    let mut source_dependencies = BTreeMap::new();
    let filing = analyze_filing_inventory(
        &paths,
        &filing_profiles(graph.standard_edition()),
        if crate::standard::has_generated_docs(graph.standard_edition()) {
            FilingGrammar::Generated
        } else {
            FilingGrammar::Universal
        },
        |entries| {
            Some(inspect_collections(
                entries,
                files,
                graph,
                &mut observations,
                &mut source_dependencies,
            ))
        },
    );
    let owners = graph
        .modules()
        .values()
        .map(crate::contract_coherency::ResolvedModule::path)
        .collect::<BTreeSet<_>>();
    for module in filing.modules() {
        let path = module.path();
        if !owners.contains(if path == "." { "" } else { path }) {
            return Err(format!("missing physical Module contract at {path}"));
        }
    }
    Ok(ContentAssessment {
        execution_scope: execution_scope(&filing, &observations, graph, files),
        filing,
        observations,
        source_dependencies,
    })
}

fn execution_scope(
    filing: &ProjectFilingModel,
    observations: &BTreeMap<String, ContentObservation>,
    graph: &ContractCoherencyGraph,
    files: &BTreeMap<String, Vec<u8>>,
) -> ExecutionScope {
    let inventory = filing.inventory().entries();
    if inventory.iter().any(|entry| entry.element() == "code") {
        return ExecutionScope::Executable;
    }
    let pending = graph.modules().values().any(|module| {
        let contract = module.contract();
        !contract.features().is_empty()
            || !contract.behavior().is_empty()
            || contract.semantic_policy().is_some()
            || !contract.provides().is_empty()
            || !contract.requires().is_empty()
    });
    if pending
        || !filing.is_valid()
        || observations.is_empty()
        || observations.values().any(|fact| {
            matches!(
                fact,
                ContentObservation::Unresolved { .. } | ContentObservation::Invalid { .. }
            )
        })
    {
        return ExecutionScope::Unresolved;
    }
    for entry in inventory {
        let path = entry.path();
        let accounted = match entry.element() {
            "data" | "info" => match observations.get(path) {
                Some(
                    ContentObservation::Record { .. }
                    | ContentObservation::Schema { .. }
                    | ContentObservation::DerivedIndex { .. },
                ) => true,
                Some(ContentObservation::External { .. }) => {
                    content_extension(path) == Some("txt")
                        && crate::documentation::passive_markdown(&files[path])
                }
                Some(ContentObservation::Substantive { .. }) => {
                    // Publication passivity was checked against the bound collection.
                    content_extension(path) == Some("md")
                        || (content_extension(path) == Some("txt")
                            && crate::documentation::passive_markdown(&files[path]))
                }
                _ => false,
            },
            "docs" | "module" => {
                path.rsplit('/').next() == Some("contract.json")
                    || crate::documentation::passive_markdown(&files[path])
            }
            "control" => match path {
                crate::control_layout::PROJECT_CONFIGURATION_PATH => true,
                crate::finding_governance::FINDING_GOVERNANCE_PATH => {
                    std::str::from_utf8(&files[path]).is_ok_and(|source| {
                        crate::finding_governance::FindingGovernanceDocument::from_json_str(source)
                            .is_ok()
                    })
                }
                _ => false,
            },
            _ => false,
        };
        if !accounted {
            return ExecutionScope::Unresolved;
        }
    }
    ExecutionScope::ContentOnly
}

fn terminal_scope(declaration: &crate::contract_coherency::ContentCollection) -> bool {
    !matches!(
        declaration.representation,
        ContentRepresentation::EngineeringInputs
    ) && !matches!(
        crate::filing::governed_content_role(&declaration.scope, declaration.role.as_deref())
            .as_deref(),
        Some("log" | "manifest" | "index")
    )
}

fn inspect_collections(
    entries: &[FilingInventoryEntry],
    files: &BTreeMap<String, Vec<u8>>,
    graph: &ContractCoherencyGraph,
    observations: &mut BTreeMap<String, ContentObservation>,
    source_dependencies: &mut BTreeMap<String, BTreeSet<String>>,
) -> BTreeSet<String> {
    let mut groups = BTreeMap::<(&str, String), Vec<&str>>::new();
    let mut dependent = Vec::new();
    let mut collections = Vec::new();
    let mut anchors = crate::documentation::PublicationAnchors::new();
    let mut owners = BTreeSet::new();
    for entry in entries {
        let owner = if entry.module() == "." {
            ""
        } else {
            entry.module()
        };
        if entry.element() == "code"
            && std::str::from_utf8(&files[entry.path()])
                .is_ok_and(crate::documentation::substantive_payload)
        {
            owners.insert(owner.to_owned());
        }
        if let Some(scope) = entry.content_scope() {
            groups.entry((owner, scope)).or_default().push(entry.path());
        }
    }
    for module in graph.modules().values() {
        for declaration in module.contract().content() {
            let owner = module.path();
            let scope = &declaration.scope;
            let Some(paths) = groups.remove(&(owner, scope.clone())) else {
                let path = if owner.is_empty() {
                    scope.clone()
                } else {
                    format!("{owner}/{scope}")
                };
                observations.insert(
                    path,
                    ContentObservation::Invalid {
                        reason: "declared collection is empty or absent".into(),
                    },
                );
                continue;
            };
            if matches!(
                &declaration.representation,
                ContentRepresentation::External { .. } | ContentRepresentation::Derived { .. }
            ) {
                dependent.push((owner, declaration, paths));
                continue;
            }
            if let ContentRepresentation::Records {
                schema,
                identity,
                members,
                references,
            } = &declaration.representation
            {
                let records = content_records::Records {
                    files,
                    owner,
                    scope,
                    schema,
                    identity,
                    members: members.as_deref(),
                };
                if records.assess(&paths, observations) && terminal_scope(declaration) {
                    owners.insert(owner.to_owned());
                }
                collections.push(content_records::Collection {
                    module: module.contract().id(),
                    scope,
                    references,
                    paths,
                });
                continue;
            }
            for path in paths {
                let observation =
                    inspect_payload(path, files, &declaration.representation, &mut anchors);
                if matches!(observation, ContentObservation::Substantive { .. })
                    && terminal_scope(declaration)
                {
                    owners.insert(owner.to_owned());
                }
                observations.insert(path.to_owned(), observation);
            }
        }
    }
    content_records::resolve_references(files, &collections, observations);
    // Resolve record dependencies after all schemas and collections, regardless of scope order.
    for (owner, declaration, paths) in dependent {
        if let ContentRepresentation::External { manifest } = &declaration.representation {
            source_dependencies
                .entry(content_records::owned(owner, manifest))
                .or_default()
                .extend(paths.iter().map(|p| (*p).to_owned()));
        }
        if content_records::verify_dependents(owner, declaration, &paths, files, observations)
            && terminal_scope(declaration)
        {
            owners.insert(owner.to_owned());
        }
    }
    inspect_supporting_files(entries, files, observations, groups.into_values().flatten());
    owners
}

fn inspect_supporting_files<'a>(
    entries: &[FilingInventoryEntry],
    files: &BTreeMap<String, Vec<u8>>,
    observations: &mut BTreeMap<String, ContentObservation>,
    remaining: impl Iterator<Item = &'a str>,
) {
    if entries.iter().any(|entry| entry.element() == "code") {
        for path in crate::implementation_observation::canonical_cargo_inputs(files) {
            observations.entry(path.clone()).or_insert_with(|| {
                ContentObservation::NativeBuildInput {
                    digest: format!("sha256:{:x}", Sha256::digest(&files[&path])),
                }
            });
        }
    }
    for path in remaining {
        observations
            .entry(path.to_owned())
            .or_insert_with(|| ContentObservation::Unresolved {
                reason: "no declared content responsibility".into(),
            });
    }
}

fn content_extension(path: &str) -> Option<&str> {
    std::path::Path::new(path)
        .extension()
        .and_then(std::ffi::OsStr::to_str)
}

fn engineering_input(text: &str, extension: Option<&str>) -> bool {
    let valid_json = |line: &str| {
        crate::wire::reject_duplicate_json_keys_bytes(line.as_bytes()).is_ok()
            && serde_json::from_str::<serde_json::Value>(line).is_ok_and(|value| match value {
                serde_json::Value::Array(items) => !items.is_empty(),
                serde_json::Value::Object(map) => !map.is_empty(),
                _ => false,
            })
    };
    match extension {
        Some("json") => valid_json(text),
        Some("jsonl") => !text.is_empty() && text.lines().all(valid_json),
        Some("toml") => toml::from_str::<toml::Table>(text).is_ok_and(|table| !table.is_empty()),
        Some("txt") => crate::documentation::substantive_payload(text),
        _ => false,
    }
}

fn inspect_payload(
    path: &str,
    files: &BTreeMap<String, Vec<u8>>,
    representation: &ContentRepresentation,
    anchors: &mut crate::documentation::PublicationAnchors,
) -> ContentObservation {
    use crate::documentation::{PublicationError, inspect_publication, substantive_payload};
    let bytes = &files[path];
    if !matches!(
        representation,
        ContentRepresentation::EngineeringInputs
            | ContentRepresentation::Markdown { .. }
            | ContentRepresentation::LiteralText { .. }
    ) {
        return ContentObservation::Unresolved {
            reason: "representation needs independent verification".into(),
        };
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return ContentObservation::Invalid {
            reason: "authored text is not UTF-8".into(),
        };
    };
    if text
        .trim_start_matches('\u{feff}')
        .trim_start()
        .starts_with("#!")
        || text.contains('\0')
    {
        return ContentObservation::Unresolved {
            reason: "possible executable or binary material".into(),
        };
    }
    let extension = content_extension(path);
    let result = match representation {
        ContentRepresentation::EngineeringInputs if engineering_input(text, extension) => {
            Ok(Vec::new())
        }
        ContentRepresentation::Markdown { sections, block } if extension == Some("md") => {
            use crate::contract_coherency::BlockResponsibility;
            inspect_publication(text, path, files, sections, anchors).and_then(|references| {
                if *block == Some(BlockResponsibility::Executed) {
                    return Err(PublicationError::Unresolved(
                        "document execution requires independently bound execution evidence",
                    ));
                }
                if !crate::documentation::passive_publication(
                    bytes,
                    *block == Some(BlockResponsibility::Illustrative),
                ) {
                    return Err(PublicationError::Unresolved(
                        "publication contains unclassified active material",
                    ));
                }
                Ok(references)
            })
        }
        ContentRepresentation::LiteralText { .. }
            if extension == Some("txt") && substantive_payload(text) =>
        {
            Ok(Vec::new())
        }
        _ => Err(PublicationError::Invalid(
            "expected substantive text in its canonical representation",
        )),
    };
    match result {
        Ok(references) => ContentObservation::Substantive { references },
        Err(PublicationError::Unresolved(reason)) => ContentObservation::Unresolved {
            reason: reason.into(),
        },
        Err(PublicationError::Invalid(reason)) => ContentObservation::Invalid {
            reason: reason.into(),
        },
    }
}

impl ContentAssessment {
    pub(crate) fn findings(&self) -> Result<Vec<CanonicalFinding>, FindingError> {
        let uncertain = self
            .filing
            .inventory()
            .entries()
            .iter()
            .filter(|entry| {
                matches!(
                    self.observations.get(entry.path()),
                    Some(ContentObservation::Unresolved { .. })
                )
            })
            .map(FilingInventoryEntry::module)
            .collect();
        let edition = crate::standard::CONTENT_EDITION;
        let mut findings = project_findings(&self.filing, edition, &uncertain)?;
        let definition = RuleFindingDefinition::new(
            REPO_MODULE_RULE_ID,
            1,
            FindingCategory::Repository,
            "Restore the governed content or review the declared collection obligations and authoritative inputs.",
        )?;
        let evaluator =
            EvaluatorProvenance::new("fortress-core/governed-content", env!("CARGO_PKG_VERSION"))?;
        for (path, fact) in &self.observations {
            if let ContentObservation::Invalid { reason } = fact {
                findings.push(CanonicalFinding::failure(
                    definition.clone(),
                    FindingOccurrence::new(Vec::new(), FindingLocation::at_path(path)?, reason)?
                        .with_discriminator(format!(
                            "CONTENT:{:x}",
                            Sha256::digest(reason.as_bytes())
                        ))?,
                    evaluator.clone(),
                    edition,
                )?);
            }
        }
        findings.sort();
        Ok(findings)
    }
}

/// Reuse the governed collection validator before proposing any record moves.
/// No schema, record identity, closed-world membership or relationship is synthesized.
pub(crate) fn validate_record_inputs(
    files: &BTreeMap<String, Vec<u8>>,
    schema: &str,
    paths: &[&str],
    identity: &str,
) -> bool {
    content_records::Records {
        files,
        owner: "",
        scope: "records",
        schema,
        identity,
        members: None,
    }
    .assess(paths, &mut BTreeMap::new())
}
