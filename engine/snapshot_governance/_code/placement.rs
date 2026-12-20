//! Standard evaluation of the canonical Project Filing System model.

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

/// Evaluates observed repository paths using the Standard-owned ecosystem profiles.
///
/// # Errors
///
/// Returns [`FindingError`] if a normalized Standard finding cannot be constructed.
pub fn evaluate_module_grammar(
    observed_paths: &[String],
    standard_edition: &str,
) -> Result<Vec<CanonicalFinding>, FindingError> {
    let profiles = FilingSystemProfiles::standard();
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
    let model = analyze_project_filing_system(observed_paths, profiles);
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

/// Structural evidence for one declared set of governed files. No execution,
/// certification or independent factual determination follows from this result.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ContentAssessment {
    /// Canonical physical structure, including terminal Module eligibility.
    pub filing: ProjectFilingModel,
    /// Exact per-file conclusions and missing declarations or inputs.
    pub observations: BTreeMap<String, ContentObservation>,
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
        /// Exact repository-relative dependency on the governing schema.
        schema: String,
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
    if graph.standard_edition() != "1.0.0-draft.4" {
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
    let filing = analyze_filing_inventory(
        &paths,
        &FilingSystemProfiles::standard(),
        FilingGrammar::Universal,
        |entries| {
            Some(inspect_collections(
                entries,
                files,
                graph,
                &mut observations,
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
        filing,
        observations,
    })
}

fn inspect_collections(
    entries: &[FilingInventoryEntry],
    files: &BTreeMap<String, Vec<u8>>,
    graph: &ContractCoherencyGraph,
    observations: &mut BTreeMap<String, ContentObservation>,
) -> BTreeSet<String> {
    let mut groups = BTreeMap::<(&str, String), Vec<&str>>::new();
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
            if let ContentRepresentation::Records {
                schema,
                identity,
                members,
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
                if records.assess(&paths, observations) {
                    owners.insert(owner.to_owned());
                }
                continue;
            }
            for path in paths {
                let observation = inspect_payload(path, files, &declaration.representation);
                if matches!(observation, ContentObservation::Substantive { .. }) {
                    owners.insert(owner.to_owned());
                }
                observations.insert(path.to_owned(), observation);
            }
        }
    }
    for path in groups.into_values().flatten() {
        observations
            .entry(path.to_owned())
            .or_insert_with(|| ContentObservation::Unresolved {
                reason: "no declared content responsibility".into(),
            });
    }
    owners
}

fn inspect_payload(
    path: &str,
    files: &BTreeMap<String, Vec<u8>>,
    representation: &ContentRepresentation,
) -> ContentObservation {
    use crate::documentation::{PublicationError, inspect_publication, substantive_payload};
    let bytes = &files[path];
    if !matches!(
        representation,
        ContentRepresentation::Markdown { .. } | ContentRepresentation::LiteralText { .. }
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
    let extension = std::path::Path::new(path)
        .extension()
        .and_then(std::ffi::OsStr::to_str);
    let result = match representation {
        ContentRepresentation::Markdown { sections } if extension == Some("md") => {
            inspect_publication(text, path, files, sections)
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
