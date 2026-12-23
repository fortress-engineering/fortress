//! Canonical Module documentation and contract synchronization evaluation.
//!
//! Markdown is parsed through `pulldown-cmark` events into a structural model.
//! The evaluator never treats line-oriented regular expressions as Markdown
//! authority. Filesystem membership, Module contracts, and human projections
//! remain distinct inputs whose required bijections are checked explicitly.

pub(crate) const DOCUMENTATION_RULE_SOURCE: &str = include_str!("../_data/documentation_rule.json");

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::error::Error;
use std::fmt::{self, Display, Formatter, Write as _};
use std::fs;
use std::path::{Component, Path, PathBuf};

use pulldown_cmark::{Event, HeadingLevel, Options, Parser, Tag, TagEnd};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::contract_coherency::{ContractCoherencyGraph, ModuleContract, ResolvedRelationshipType};
use crate::filing::FilingSystemProfiles;
use crate::finding::{
    CanonicalFinding, EvaluatorProvenance, FindingCategory, FindingError, FindingLocation,
    FindingOccurrence, RuleFindingDefinition,
};
use crate::implementation_observation::{SourceOwnership, SourceOwnershipBasis};
use crate::module_index::CanonicalModuleIndex;
use crate::snapshot::RepositorySnapshot;
use crate::source_architecture::CodeFileResponsibility;

/// Stable identity of canonical Module documentation synchronization.
pub const REPO_DOCS_RULE_ID: &str = "REPO-DOCS-001";

const UNAVAILABLE_EXPLANATION: &str = "No comment.";

/// An explicit lack of authored explanation remains a documentation failure.
/// Only structural onboarding and companion maintenance may proceed with it.
pub(crate) fn pending_explanation(finding: &CanonicalFinding) -> bool {
    finding.rule_id() == REPO_DOCS_RULE_ID
        && finding
            .violation_discriminator()
            .is_some_and(|id| id.starts_with("README_EXPLANATION_UNAVAILABLE:"))
}

/// Authored headings and prose remain outstanding during physical migration.
/// Never extend this to missing files, invalid encoding, links or generated catalogs.
pub(crate) fn authored_readme_debt(finding: &CanonicalFinding) -> bool {
    if finding.rule_id() != REPO_DOCS_RULE_ID
        || !crate::standard::has_generated_docs(finding.standard_edition())
        || !finding
            .location()
            .path()
            .is_some_and(|path| path == "README.md" || path.ends_with("/README.md"))
    {
        return false;
    }
    finding.violation_discriminator().is_some_and(|value| {
        let kind = value.split_once(':').map_or(value, |(kind, _)| kind);
        matches!(
            kind,
            "CANONICAL_H1"
                | "CANONICAL_H1_POSITION"
                | "CANONICAL_H2_SEQUENCE"
                | "README_SCOPE_STRUCTURE"
                | "README_H3_PARENT"
                | "PROHIBITED_HEADING_DEPTH"
                | "EMPTY_REQUIRED_SECTION"
                | "EMPTY_SCOPE"
                | "PLACEHOLDER_CONTENT"
                | "EMPTY_LIST_ITEMS"
        )
    })
}

const REMEDIATION: &str = "Converge the Module contract and canonical Markdown to the documented grammar, restore exact filesystem catalogs and child catalogs, resolve every relative link, and make README relationship projections exactly match typed outbound contract relationships.";
const CANONICAL_DOCS: [&str; 4] = [
    "code_docs.md",
    "data_docs.md",
    "info_docs.md",
    "modules_docs.md",
];
const PLACEHOLDERS: [&str; 7] = [
    "todo",
    "tbd",
    "fixme",
    "coming soon",
    "to be determined",
    "to be decided",
    "placeholder",
];

/// Bind review to authored meaning. Ownership-preserving renames leave this key intact.
pub(crate) fn readme_intent(
    contract: &ModuleContract,
    module: &str,
    files: &BTreeMap<String, Vec<u8>>,
) -> Result<BTreeMap<String, String>, String> {
    let mut intent = serde_json::to_value(contract).map_err(|e| e.to_string())?;
    if let Some(value) = intent.get_mut("file_responsibilities") {
        let mut descriptions = contract
            .file_responsibilities()
            .map(|(_, v)| v)
            .collect::<Vec<_>>();
        descriptions.sort();
        *value = serde_json::json!(descriptions);
    }
    let mut facts = BTreeMap::new();
    for (name, value) in intent.as_object().ok_or("Unrecognized Module contract")? {
        facts.insert(
            name.clone(),
            crate::portable::digest(&serde_json::to_vec(value).map_err(|e| e.to_string())?),
        );
    }
    let prefix = child_path(module, "_data/");
    for (path, bytes) in files
        .range(prefix.clone()..)
        .take_while(|(p, _)| p.starts_with(&prefix))
    {
        let relative = &path[prefix.len()..];
        if relative.ends_with("_contracts.json") || relative.ends_with("_policy.json") || contract.content().iter().any(|c|matches!(&c.representation,crate::contract_coherency::ContentRepresentation::Records{schema,..} if child_path(module,schema)==*path)){
            facts.insert(format!("_data/{relative}"),crate::portable::digest(bytes));
        }
    }
    Ok(facts)
}

/// Review prompts are scoped to exact changed declarations and the current authored bytes.
/// A confirmation acknowledges human review. It is never a semantic proof or a write grant.
///
/// # Errors
/// Rejects invalid snapshots, stale confirmations and structurally invalid targets.
pub fn review_readmes(
    before: &BTreeMap<String, Vec<u8>>,
    after: &BTreeMap<String, Vec<u8>>,
    confirmation: Option<&str>,
) -> Result<serde_json::Value, String> {
    let contracts = |files: &BTreeMap<String, Vec<u8>>| {
        let profiles = FilingSystemProfiles::standard();
        let index = CanonicalModuleIndex::from_paths(files.keys().map(String::as_str), |m, n| {
            profiles.registered_directory(m, n)
        });
        proposed_documentation_contracts(files, &index)
    };
    let previous = contracts(before)?;
    let current = contracts(after)?;
    let edition = current
        .get("")
        .and_then(ModuleContract::ecosystem)
        .map(|e| e.standard().edition())
        .filter(|e| crate::standard::has_generated_docs(e))
        .ok_or("Review requires a generated documentation target")?;
    let report = evaluate_documentation_files(after, edition).map_err(|e| e.to_string())?;
    if !report.is_success() {
        return Err(report.to_json_pretty().map_err(|e| e.to_string())?);
    }
    let prior = previous
        .iter()
        .map(|(path, c)| (c.id(), (path, c)))
        .collect::<BTreeMap<_, _>>();
    let mut prompts = BTreeMap::new();
    let mut binding = Vec::new();
    for (module, contract) in &current {
        let readme = child_path(module, "README.md");
        let old = prior
            .get(contract.id())
            .map(|(path, c)| readme_intent(c, path, before))
            .transpose()?
            .unwrap_or_default();
        let new = readme_intent(contract, module, after)?;
        let changed = old
            .keys()
            .chain(new.keys())
            .filter(|k| old.get(*k) != new.get(*k))
            .cloned()
            .collect::<BTreeSet<_>>();
        if !changed.is_empty() {
            binding.push((
                readme.clone(),
                old,
                new,
                crate::portable::digest(&after[&readme]),
            ));
            prompts.insert(readme, changed);
        }
    }
    let digest = crate::portable::digest(&serde_json::to_vec(&binding).map_err(|e| e.to_string())?);
    if confirmation.is_some_and(|id| id != digest || prompts.is_empty()) {
        return Err("STALE_REVIEW: review the exact current explanations and declarations".into());
    }
    let status = if prompts.is_empty() {
        "UNAFFECTED"
    } else if confirmation.is_some() {
        "REVIEWER_CONFIRMED"
    } else {
        "REVIEW_REQUIRED"
    };
    Ok(
        serde_json::json!({"status":status,"structural_conformance":true,"independent_accuracy":"UNVERIFIED","review_ref":digest,"affected":prompts}),
    )
}

/// Plans an edition transition from an existing repository and a separate developer review.
/// Only README and contract choices come from the reviewed tree. Legacy Markdown is retained
/// verbatim in the review and the transaction preimages. No files are written.
///
/// # Errors
/// Refuses ambiguous ownership, changed Module boundaries, missing knowledge review,
/// noncanonical authored inputs and confirmation of a different transition.
pub fn migrate_documentation(
    before: &BTreeMap<String, Vec<u8>>,
    reviewed: &BTreeMap<String, Vec<u8>>,
    confirmation: Option<&str>,
) -> Result<serde_json::Value, String> {
    use crate::migration_governance::MigrationOperation;
    let profiles = FilingSystemProfiles::standard();
    let index = CanonicalModuleIndex::from_paths(before.keys().map(String::as_str), |m, n| {
        profiles.registered_directory(m, n)
    });
    let contracts = proposed_documentation_contracts(before, &index)?;
    if contracts
        .get("")
        .and_then(ModuleContract::ecosystem)
        .is_some_and(|e| crate::standard::has_generated_docs(e.standard().edition()))
        && !before
            .keys()
            .any(|path| path.contains("_docs/") && path.ends_with("_docs.md"))
    {
        return Err("Generated documentation already selected. Use docs preview.".into());
    }
    let mut target = before.clone();
    let mut knowledge = BTreeMap::new();
    let mut operations = Vec::new();
    for (module, contract) in &contracts {
        for name in ["README.md", "contract.json"] {
            let path = child_path(module, name);
            let old = before
                .get(&path)
                .ok_or_else(|| format!("Missing original {path}"))?;
            let new = reviewed
                .get(&path)
                .ok_or_else(|| format!("Supply developer-reviewed {path}"))?;
            if name == "contract.json" {
                let next = ModuleContract::from_json_str(
                    std::str::from_utf8(new).map_err(|e| e.to_string())?,
                )
                .map_err(|e| e.to_string())?;
                if contract.id() != next.id() {
                    return Err(format!("Module identity changed at {path}"));
                }
            }
            if old != new {
                knowledge.insert(path.clone(),serde_json::json!({"original":std::str::from_utf8(old).map_err(|e|e.to_string())?,"reviewed":std::str::from_utf8(new).map_err(|e|e.to_string())?}));
                target.insert(path.clone(), new.clone());
                operations.push(MigrationOperation::ReplaceFile {
                    path,
                    preimage: old.clone(),
                    postimage: new.clone(),
                });
            }
        }
        let prefix = child_path(module, "_docs/");
        for (path, original) in before
            .range(prefix.clone()..)
            .take_while(|(p, _)| p.starts_with(&prefix))
        {
            let name = &path[prefix.len()..];
            if !CANONICAL_DOCS.contains(&name) && name != "mods_docs.md" {
                return Err(format!(
                    "Resolve unrecognized legacy path {path} explicitly"
                ));
            }
            knowledge.insert(path.clone(),serde_json::json!({"original":std::str::from_utf8(original).map_err(|e|e.to_string())?}));
            {
                target.remove(path);
                operations.push(MigrationOperation::DeleteOwnedFile {
                    path: path.clone(),
                    owner_ref: contract.id().into(),
                    preimage: original.clone(),
                });
            }
        }
    }
    operations.extend(documentation_operations(&target)?);
    let binding = crate::portable::digest(
        &serde_json::to_vec(&(&knowledge, &operations)).map_err(|e| e.to_string())?,
    );
    if let Some(id) = confirmation {
        if id != binding {
            return Err("STALE_REVIEW: original knowledge or reviewed target changed".into());
        }
        return serde_json::to_value(operations).map_err(|e| e.to_string());
    }
    Ok(
        serde_json::json!({"status":"KNOWLEDGE_REVIEW_REQUIRED","review_ref":binding,"documents":knowledge,"operation_count":operations.len(),"permission":"NONE"}),
    )
}

/// Plans only changed generated companions, preserving preimages for journal recovery.
///
/// # Errors
/// Refuses historical or ambiguous authority, unknown sidecars and invalid target documentation.
pub fn documentation_operations(
    files: &BTreeMap<String, Vec<u8>>,
) -> Result<Vec<crate::migration_governance::MigrationOperation>, String> {
    use crate::migration_governance::MigrationOperation;
    let profiles = FilingSystemProfiles::standard();
    let index = CanonicalModuleIndex::from_paths(files.keys().map(String::as_str), |m, n| {
        profiles.registered_directory(m, n)
    });
    let contracts = proposed_documentation_contracts(files, &index)?;
    let standard = contracts
        .get("")
        .and_then(ModuleContract::ecosystem)
        .map(crate::contract_coherency::ContractEcosystem::standard);
    if !standard.is_some_and(|s| {
        s.id() == "STD-FORTRESS-ENGINEERING" && crate::standard::has_generated_docs(s.edition())
    }) {
        return Err(
            "Documentation sync requires a reviewed generated documentation edition".into(),
        );
    }
    let expected = generate_documentation(files)?;
    let mut target = files.clone();
    let mut operations = Vec::new();
    for (module, contract) in &contracts {
        let prefix = format!("{}/", child_path(module, "_docs"));
        for (path, preimage) in files
            .iter()
            .filter(|(p, _)| p.starts_with(&prefix) && !expected.contains_key(*p))
        {
            if !crate::filing::GENERATED_DOCS.contains(&&path[prefix.len()..]) {
                return Err(format!(
                    "Review unrecognized or historical documentation before sync: {path}"
                ));
            }
            operations.push(MigrationOperation::DeleteOwnedFile {
                path: path.clone(),
                preimage: preimage.clone(),
                owner_ref: contract.id().into(),
            });
            target.remove(path);
        }
    }
    for (path, text) in expected {
        let postimage = text.into_bytes();
        let old = target.insert(path.clone(), postimage.clone());
        match old {
            Some(preimage) if preimage == postimage => (),
            Some(preimage) => operations.push(MigrationOperation::ReplaceFile {
                path,
                preimage,
                postimage,
            }),
            None => operations.push(MigrationOperation::CreateFile { path, postimage }),
        }
    }
    let result = evaluate_documentation_files(
        &target,
        standard.ok_or("Missing documentation Standard")?.edition(),
    )
    .map_err(|e| e.to_string())?;
    if result.findings().iter().any(|f| !pending_explanation(f)) {
        return Err(result.to_json_pretty().map_err(|e| e.to_string())?);
    }
    Ok(operations)
}

/// Compares complete preimages and postimages independently of migration graph ordering.
///
/// # Errors
/// Rejects any input on which the canonical documentation cannot be reconstructed.
pub fn matches_documentation_plan(
    files: &BTreeMap<String, Vec<u8>>,
    plan: &crate::migration_governance::MigrationPlan,
) -> Result<bool, String> {
    let expected = documentation_operations(files)?;
    Ok(!expected.is_empty()
        && expected.len() == plan.operations().len()
        && expected.iter().all(|op| plan.operations().contains(op)))
}

/// Projects generated companion bytes without reading any existing companion.
///
/// # Errors
/// Rejects invalid contracts, missing authored intent and unresolved children.
pub fn generate_documentation(
    files: &BTreeMap<String, Vec<u8>>,
) -> Result<BTreeMap<String, String>, String> {
    let profiles = FilingSystemProfiles::standard();
    let index = CanonicalModuleIndex::from_paths(files.keys().map(String::as_str), |m, n| {
        profiles.registered_directory(m, n)
    });
    let contracts = proposed_documentation_contracts(files, &index)?;
    let paths = files.keys().cloned().collect();
    let mut output = BTreeMap::new();
    for (module, contract) in &contracts {
        let docs = child_path(module, "_docs");
        let children = index.get(module).map_or(&[][..], |e| e.children());
        for attr in ["code", "data", "info"] {
            let element = physical_element(attr);
            let directory = child_path(module, element);
            let entries = if attr == "code" {
                let prefix = format!("{directory}/");
                files
                    .keys()
                    .filter_map(|p| p.strip_prefix(&prefix).map(str::to_owned))
                    .collect()
            } else {
                element_catalog_entries(&paths, &directory, attr)
            };
            if attr == "code"
                && !contract
                    .file_responsibilities()
                    .map(|(key, _)| key)
                    .eq(entries.iter())
            {
                return Err(format!(
                    "{} must declare exactly the owned Code paths in file_responsibilities",
                    child_path(module, "contract.json")
                ));
            }
            if entries.is_empty() {
                continue;
            }
            let mut text = companion_header(
                contract,
                match attr {
                    "code" => "Code",
                    "data" => "Data",
                    _ => "Info",
                },
            );
            if attr == "code" {
                text.push_str("## Observed sources and declared responsibilities\n\n");
                for (name, intent) in contract.file_responsibilities() {
                    let _ = writeln!(text, "- {} — {}", source_link(element, name), plain(intent));
                    let source = &files[&child_path(&directory, name)];
                    describe_interfaces(&mut text, name, source)?;
                }
                text.push_str("\nSyntax observations include conditional code. Names alone cannot establish call targets, runtime effects or failure guarantees. Verification requires independent execution evidence.\n");
            } else {
                text.push_str("## Observed files and collections\n\n");
                for name in entries {
                    describe_inventory_entry(&mut text, element, &directory, &name, files);
                }
                for collection in contract
                    .content()
                    .iter()
                    .filter(|c| c.scope.split('/').next() == Some(element))
                {
                    let _ = writeln!(
                        text,
                        "\nDeclared scope {} — {}. Representation: {}",
                        plain(&collection.role.as_ref().map_or_else(
                            || collection.scope.clone(),
                            |role| format!("{} ({role})", collection.scope)
                        )),
                        plain(&collection.responsibility),
                        collection_summary(&collection.representation)
                    );
                }
                text.push_str(if attr=="info" {"\nProducer, source dependencies, generation policy and freshness are unknown where undeclared.\n"} else {"\nProvenance, consumers and lifecycle are unknown where undeclared. Presence alone does not establish validity.\n"});
            }
            output.insert(child_path(&docs, &format!("{attr}.md")), text);
        }
        if !children.is_empty()
            || !contract.requires().is_empty()
            || !contract.relationships().is_empty()
        {
            let text = module_catalog(contract, children, &contracts, files)?;
            output.insert(child_path(&docs, "mods.md"), text);
        }
    }
    Ok(output)
}

fn describe_inventory_entry(
    text: &mut String,
    element: &str,
    directory: &str,
    name: &str,
    files: &BTreeMap<String, Vec<u8>>,
) {
    let identity = files
        .get(&child_path(directory, name))
        .map_or_else(String::new, |bytes| data_identity(name, bytes));
    let _ = writeln!(text, "- {}{identity}", source_link(element, name));
    if element == "_info"
        && name == "Cargo.lock"
        && files[&child_path(directory, name)]
            .starts_with(b"# This file is automatically @generated by Cargo.")
    {
        text.push_str("  - The header names Cargo as producer. Regenerate through Cargo when package constraints or selected versions change. Check the resolution with a locked build. Freshness remains unverified here.\n");
    }
    if element == "_data" && name.ends_with('/') {
        let prefix = child_path(directory, name);
        let count = files
            .range(prefix.clone()..)
            .take_while(|(p, _)| p.starts_with(&prefix))
            .count();
        let _ = writeln!(text, "  - Observed collection of {count} files");
    }
}

fn module_catalog(
    contract: &ModuleContract,
    children: &[String],
    contracts: &BTreeMap<String, ModuleContract>,
    files: &BTreeMap<String, Vec<u8>>,
) -> Result<String, String> {
    let mut text = companion_header(contract, "Modules");
    if !children.is_empty() {
        text.push_str("## Immediate Modules\n\n");
        for child in children {
            let readme = child_path(child, "README.md");
            let source = files
                .get(&readme)
                .and_then(|b| std::str::from_utf8(b).ok())
                .ok_or_else(|| format!("Missing or invalid {readme}"))?;
            let doc = MarkdownDocument::parse(source).map_err(str::to_owned)?;
            let mut explanations = doc
                .paragraphs
                .iter()
                .filter(|p| p.h2.as_deref() == Some("Responsibility") && is_substantive(&p.text));
            let Some(first) = explanations.next() else {
                // Retain the child link while the independent README rule reports
                // missing prose. Only developers can declare an explanation unavailable.
                let _ = writeln!(
                    text,
                    "- [{}](../{}/README.md)",
                    plain(contracts[child].display_name()),
                    file_name(child)
                );
                continue;
            };
            let summary = if first.text.trim() == UNAVAILABLE_EXPLANATION {
                explanations
                    .find(|p| p.text.trim() != UNAVAILABLE_EXPLANATION)
                    .unwrap_or(first)
            } else {
                first
            };
            let _ = writeln!(
                text,
                "- [{}](../{}/README.md) — {}",
                plain(contracts[child].display_name()),
                file_name(child),
                plain(&summary.text)
            );
        }
        text.push('\n');
    }
    text.push_str("## Contract declarations\n\n");
    let _ = writeln!(text, "- Module {}", contract.id());
    for cap in contract.provides() {
        let _ = writeln!(text, "- Provides {} {}", cap.id(), cap.version());
    }
    for req in contract.requires() {
        let _ = writeln!(
            text,
            "- Depends on {} for {} {}",
            req.provider(),
            req.capability(),
            plain(req.version())
        );
    }
    for rel in contract.relationships() {
        let _ = writeln!(text, "- Verifies {} (declared relationship)", rel.target());
        if !rel.subjects().is_empty() {
            let _ = writeln!(text, "  - Subjects: {}", plain(&rel.subjects().join(", ")));
        }
    }
    for g in contract.guarantees() {
        let _ = writeln!(
            text,
            "- Declared guarantee {} for {} requires {}",
            g.id(),
            g.subject().id(),
            g.requirements().join(", ")
        );
    }
    Ok(text)
}

fn collection_summary(value: &crate::contract_coherency::ContentRepresentation) -> String {
    use crate::contract_coherency::ContentRepresentation as Kind;
    match value {
        Kind::Records {
            schema,
            identity,
            members,
            references,
        } => {
            let mut text = format!(
                "records validated by {}, keyed by {}",
                plain(schema),
                plain(identity)
            );
            if let Some(ids) = members {
                let _ = write!(text, ", {} required identities", ids.len());
            }
            for r in references {
                let _ = write!(
                    text,
                    ", {} references {} in {}",
                    plain(&r.field),
                    plain(&r.scope),
                    plain(&r.module)
                );
            }
            text
        }
        Kind::Markdown { sections, block } => format!(
            "Markdown with {} required headings and {} block policy",
            sections.len(),
            match block {
                None => "unspecified",
                Some(crate::contract_coherency::BlockResponsibility::Illustrative) =>
                    "illustrative",
                Some(crate::contract_coherency::BlockResponsibility::Executed) =>
                    "execution-required",
            }
        ),
        Kind::EngineeringInputs => "supporting engineering inputs. Check JSON, JSON Lines, TOML or literal UTF-8 syntax and apply the owning consumer's validation rules separately".into(),
        Kind::LiteralText { reason } => format!("literal text ({})", plain(reason)),
        Kind::External { manifest } => {
            format!("external source with provenance in {}", plain(manifest))
        }
        Kind::Derived { inputs } => format!(
            "derived from {}. Freshness requires independent evidence",
            plain(&inputs.join(", "))
        ),
    }
}

fn companion_header(contract: &ModuleContract, title: &str) -> String {
    format!(
        "# {} — {title}\n\nGenerated by Fortress from [Module intent](../README.md), [declarations](../contract.json) and repository observations.\n\n",
        plain(contract.display_name())
    )
}

fn plain(value: &str) -> String {
    let mut out = String::new();
    for c in value
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
    {
        if "\\[]<>*_&#~".contains(c) || c == char::from(96) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

fn source_link(element: &str, name: &str) -> String {
    if name.ends_with('/')
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-/".contains(&b))
    {
        plain(name)
    } else {
        format!("[{}](../{element}/{name})", plain(name))
    }
}

fn data_identity(path: &str, bytes: &[u8]) -> String {
    if Path::new(path)
        .extension()
        .is_none_or(|e| !e.eq_ignore_ascii_case("json"))
        || bytes.len() > 4 * 1024 * 1024
        || crate::wire::reject_duplicate_json_keys_bytes(bytes).is_err()
    {
        return String::new();
    }
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(bytes) else {
        return String::new();
    };
    let mut facts = Vec::new();
    for (field, label) in [
        ("$id", "schema"),
        ("id", "identity"),
        ("$schema", "declared schema"),
    ] {
        if let Some(v) = value.get(field).and_then(serde_json::Value::as_str)
            && v.len() <= 150
            && !v.contains('\\')
            && !v.starts_with('/')
            && !v.contains(":/")
            && !v.chars().any(char::is_control)
        {
            facts.push(format!("{label} {}", plain(v)));
        }
    }
    if facts.is_empty() {
        String::new()
    } else {
        format!(" ({})", facts.join(", "))
    }
}

#[derive(Default)]
struct SyntaxInventory {
    public: BTreeSet<String>,
    functions: usize,
    calls: BTreeSet<String>,
    caller: Option<String>,
    tests: usize,
    signals: BTreeSet<&'static str>,
}

impl SyntaxInventory {
    fn signature(&mut self, sig: &syn::Signature, vis: &syn::Visibility) {
        self.functions += 1;
        if matches!(vis, syn::Visibility::Public(_)) {
            self.public.insert(plain(&sig.ident.to_string()));
        }
        if sig.asyncness.is_some() {
            self.signals.insert("async functions");
        }
        if let syn::ReturnType::Type(_, ty) = &sig.output
            && let syn::Type::Path(path) = ty.as_ref()
            && path
                .path
                .segments
                .last()
                .is_some_and(|s| s.ident == "Result")
        {
            self.signals.insert("Result return types");
        }
    }
}
impl<'ast> syn::visit::Visit<'ast> for SyntaxInventory {
    fn visit_item_fn(&mut self, f: &'ast syn::ItemFn) {
        self.signature(&f.sig, &f.vis);
        if f.attrs.iter().any(|a| a.path().is_ident("test")) {
            self.tests += 1;
        }
        if f.sig.ident == "main" {
            self.signals.insert("main function");
        }
        let owner = self.caller.replace(f.sig.ident.to_string());
        syn::visit::visit_item_fn(self, f);
        self.caller = owner;
    }
    fn visit_impl_item_fn(&mut self, f: &'ast syn::ImplItemFn) {
        self.signature(&f.sig, &f.vis);
        let owner = self.caller.replace(f.sig.ident.to_string());
        syn::visit::visit_impl_item_fn(self, f);
        self.caller = owner;
    }
    fn visit_item_static(&mut self, item: &'ast syn::ItemStatic) {
        self.signals.insert("static storage");
        syn::visit::visit_item_static(self, item);
    }
    fn visit_expr_try(&mut self, e: &'ast syn::ExprTry) {
        self.signals.insert("early return via the try operator");
        syn::visit::visit_expr_try(self, e);
    }
    fn visit_expr_call(&mut self, e: &'ast syn::ExprCall) {
        if let syn::Expr::Path(p) = e.func.as_ref() {
            if let (Some(caller), Some(callee)) = (&self.caller, p.path.get_ident()) {
                self.calls.insert(format!(
                    "{} calls {}",
                    plain(caller),
                    plain(&callee.to_string())
                ));
            }
            let mut parts = p.path.segments.iter().rev();
            if let (Some(op), Some(ns)) = (parts.next(), parts.next()) {
                match (ns.ident.to_string().as_str(), op.ident.to_string().as_str()) {
                    ("fs", "read" | "read_to_string" | "read_dir") => {
                        self.signals.insert("filesystem read calls");
                    }
                    ("fs", "write" | "rename" | "remove_file" | "create_dir_all") => {
                        self.signals.insert("filesystem mutation calls");
                    }
                    ("Command", "new") => {
                        self.signals.insert("command construction");
                    }
                    _ => (),
                }
            }
        }
        syn::visit::visit_expr_call(self, e);
    }
}

fn describe_interfaces(text: &mut String, name: &str, bytes: &[u8]) -> Result<(), String> {
    use syn::visit::Visit;
    if Path::new(name)
        .extension()
        .is_none_or(|e| !e.eq_ignore_ascii_case("rs"))
    {
        text.push_str("  - Interface observation unsupported by this renderer.\n");
        return Ok(());
    }
    let parsed = if let Ok(source) = std::str::from_utf8(bytes) {
        crate::observation::admit_rust(source).map_err(str::to_owned)?;
        crate::observation::input_retention::preflight_input(source.len())
            .map_err(|e| e.to_string())?;
        syn::parse_file(source).ok()
    } else {
        None
    };
    let Some(file) = parsed else {
        text.push_str("  - Rust interface observation incomplete.\n");
        return Ok(());
    };
    let mut inventory = SyntaxInventory::default();
    inventory.visit_file(&file);
    if inventory.functions > 0 {
        let _ = writeln!(
            text,
            "  - {} function or method definitions",
            inventory.functions
        );
    }
    if !inventory.calls.is_empty() {
        let _ = writeln!(
            text,
            "  - Call expressions (sample, targets unresolved): {}",
            inventory
                .calls
                .into_iter()
                .take(3)
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    let count = inventory.public.len();
    if count > 0 {
        let names = inventory
            .public
            .into_iter()
            .take(8)
            .collect::<Vec<_>>()
            .join(", ");
        let extra = if count > 8 {
            format!(" and {} more", count - 8)
        } else {
            String::new()
        };
        let _ = writeln!(text, "  - Public function and method names: {names}{extra}");
    }
    if !inventory.signals.is_empty() {
        let _ = writeln!(
            text,
            "  - Syntax: {}",
            inventory.signals.into_iter().collect::<Vec<_>>().join(", ")
        );
    }
    if inventory.tests > 0 {
        let _ = writeln!(
            text,
            "  - {} test declarations. Execution status unknown.",
            inventory.tests
        );
    }
    Ok(())
}

fn initial_documentation(
    files: &BTreeMap<String, Vec<u8>>,
    contracts: &BTreeMap<String, ModuleContract>,
) -> Result<BTreeMap<String, String>, String> {
    // Initial creation belongs to migration, never to companion synchronization.
    // Generate parent catalogs against the complete proposed tree.
    let mut staged = files.clone();
    let mut proposed = BTreeMap::new();
    for (module, contract) in contracts {
        let path = child_path(module, "README.md");
        if !files.contains_key(&path) {
            let name = plain(contract.display_name());
            let text = format!(
                "# {name}\n\n## Purpose\n\n{UNAVAILABLE_EXPLANATION}\n\n## Responsibility\n\n{UNAVAILABLE_EXPLANATION}\n\n## Scope\n\n### Includes\n\n{UNAVAILABLE_EXPLANATION}\n\n### Excludes\n\n{UNAVAILABLE_EXPLANATION}\n"
            );
            staged.insert(path.clone(), text.as_bytes().to_vec());
            proposed.insert(path, text);
        }
    }
    for (path, text) in generate_documentation(&staged)? {
        if !files.contains_key(&path) {
            proposed.insert(path, text);
        }
    }
    Ok(proposed)
}

/// Constructs review-only canonical guidance using this owner's exact Module and file catalogs.
/// Existing documents are never overwritten. Text states observation limits rather than inventing
/// architectural promises, behavior, permission, or successful execution.
pub(crate) fn propose_canonical_documentation(
    files: &BTreeMap<String, Vec<u8>>,
) -> Result<BTreeMap<String, String>, String> {
    let paths = files.keys().cloned().collect::<BTreeSet<_>>();
    let profiles = FilingSystemProfiles::standard();
    let index =
        CanonicalModuleIndex::from_paths(paths.iter().map(String::as_str), |module, name| {
            profiles.registered_directory(module, name)
        });
    let contracts = proposed_documentation_contracts(files, &index)?;
    if contracts
        .get("")
        .and_then(ModuleContract::ecosystem)
        .is_some_and(|e| crate::standard::has_generated_docs(e.standard().edition()))
    {
        return initial_documentation(files, &contracts);
    }
    let by_id = contracts
        .iter()
        .map(|(path, c)| (c.id(), (path, c.display_name())))
        .collect::<BTreeMap<_, _>>();
    let mut output = BTreeMap::new();
    for (module, contract) in &contracts {
        let readme = child_path(module, "README.md");
        if !files.contains_key(&readme) {
            let text = proposed_readme(module, contract, &by_id)?;
            output.insert(readme, text);
        }
        for (attribute, name, title, sections) in [
            (
                "code",
                "code_docs.md",
                "Code",
                &["Role", "Execution", "State", "Failure Semantics"][..],
            ),
            (
                "data",
                "data_docs.md",
                "Data",
                &["Role", "Origin", "Semantics", "Validity", "Lifecycle"][..],
            ),
            (
                "info",
                "info_docs.md",
                "Info",
                &["Role", "Production", "Semantics", "Lifecycle"][..],
            ),
        ] {
            let element = child_path(module, physical_element(attribute));
            let path = child_path(&child_path(module, "_docs"), name);
            if !has_descendant(&paths, &element) || files.contains_key(&path) {
                continue;
            }
            let mut text = format!("# {title}\n");
            for section in sections {
                let _ = write!(
                    text,
                    "\n## {section}\n\nThe reviewed {attribute} inventory belongs to this Module. Its contract and applicable schemas retain authority; this mechanically proposed description establishes neither behavioral guarantees nor execution evidence.\n"
                );
            }
            text.push_str("\n## Files\n");
            for entry in element_catalog_entries(&paths, &element, attribute) {
                if entry.ends_with('/') {
                    let _ = write!(
                        text,
                        "\n### `{entry}`\n\nContains the exact reviewed {attribute} scope. Individual content retains its applicable declared semantics and limitations.\n"
                    );
                } else {
                    let _ = write!(
                        text,
                        "\n### [`{entry}`](../{}/{entry})\n\nContains this reviewed {attribute} unit. Its observed presence is distinct from authored intent, permission, and successful execution.\n",
                        physical_element(attribute)
                    );
                }
            }
            output.insert(path, text);
        }
        let children = index.get(module).map_or(&[][..], |m| m.children());
        let path = child_path(&child_path(module, "_docs"), "modules_docs.md");
        if !children.is_empty() && !files.contains_key(&path) {
            let mut text="# Modules\n\n## Composition\n\nThe immediate reviewed child boundaries compose this Module without replacing their independent contracts.\n\n## Modules\n".to_owned();
            for child in children {
                let name = contracts
                    .get(child)
                    .ok_or_else(|| format!("child `{child}` has no contract"))?
                    .display_name();
                let relative = child.strip_prefix(&format!("{module}/")).unwrap_or(child);
                let _ = write!(
                    text,
                    "\n### [{name}](../{relative}/README.md)\n\nOwns the explicitly reviewed child scope. Its implementation does not define new permissions or guarantees.\n"
                );
            }
            text.push_str("\n## Coordination\n\nCross-Module obligations and permitted relationships remain explicit contract authority. This catalog records containment and does not infer dependency permission.\n");
            output.insert(path, text);
        }
    }
    Ok(output)
}

fn proposed_readme(
    module: &str,
    contract: &ModuleContract,
    by_id: &BTreeMap<&str, (&String, &str)>,
) -> Result<String, String> {
    let mut text = format!(
        "# {}\n\n## Purpose\n\nThis Module records the explicitly reviewed architectural boundary named in its contract.\n\n## Responsibility\n\nOwn the declared source scope without inferring additional behavior or permission from its implementation.\n\n## Scope\n\n### Includes\n\nThe source and immediate child Modules admitted by the reviewed contract and current filing profile.\n\n### Excludes\n\nUnstated behavioral guarantees, external approval, and responsibilities owned by other Modules.\n\n## Relationships\n\n",
        contract.display_name()
    );
    let relationships = authoritative_relationships(contract);
    if relationships.is_empty() {
        text.push_str("The contract declares no outbound Module relationship. Observed references do not create permission.\n\n");
    }
    for (id, kinds) in relationships {
        let (target, name) = by_id
            .get(id.as_str())
            .ok_or_else(|| format!("reviewed relationship `{id}` has no unique target"))?;
        let from = module
            .split('/')
            .filter(|p| !p.is_empty())
            .collect::<Vec<_>>();
        let to = target
            .split('/')
            .filter(|p| !p.is_empty())
            .collect::<Vec<_>>();
        let common = from.iter().zip(&to).take_while(|(a, b)| a == b).count();
        let link = std::iter::repeat_n("..", from.len() - common)
            .chain(to[common..].iter().copied())
            .chain(["README.md"])
            .collect::<Vec<_>>()
            .join("/");
        let types = kinds
            .iter()
            .map(|k| format!("`{}`", k.as_str()))
            .collect::<Vec<_>>()
            .join(", ");
        let _ = write!(
            text,
            "### [{name}]({link})\n\n**Types:** {types}\n\nThis relationship projects the reviewed contract; its rationale remains subject to owner review.\n\n"
        );
    }
    text.push_str("## Guarantees\n\nOnly explicit authored guarantees govern this Module. This generated guidance establishes no implementation proof or runtime assurance.\n");
    Ok(text)
}

fn proposed_documentation_contracts(
    files: &BTreeMap<String, Vec<u8>>,
    index: &CanonicalModuleIndex,
) -> Result<BTreeMap<String, ModuleContract>, String> {
    let contracts = index
        .paths()
        .into_iter()
        .map(|module| {
            let path = child_path(&module, "contract.json");
            let bytes = files
                .get(&path)
                .ok_or_else(|| format!("canonical Module `{module}` has no reviewed contract"))?;
            let contract = ModuleContract::from_json_str(
                std::str::from_utf8(bytes).map_err(|e| e.to_string())?,
            )
            .map_err(|e| e.to_string())?;
            Ok((module, contract))
        })
        .collect::<Result<BTreeMap<_, _>, String>>()?;
    if contracts
        .values()
        .map(ModuleContract::id)
        .collect::<BTreeSet<_>>()
        .len()
        != contracts.len()
    {
        return Err(
            "IDENTITY_AMBIGUOUS: duplicate Module identity cannot be projected into documentation"
                .into(),
        );
    }
    Ok(contracts)
}

/// Extracts the canonical direct-Code-file responsibility catalog using the
/// same structural `CommonMark` model as documentation conformance.
///
/// Source Architecture consumes this projection instead of parsing Markdown or
/// introducing another responsibility manifest. Repository documentation
/// conformance remains responsible for the catalog/filesystem bijection.
///
/// # Errors
///
/// Returns the offending documentation path when canonical Markdown is not
/// UTF-8. Structural invalidity is reported by [`evaluate_repository_documentation`].
pub fn code_file_responsibilities(
    files: &BTreeMap<String, Vec<u8>>,
    ccg: &ContractCoherencyGraph,
) -> Result<Vec<CodeFileResponsibility>, String> {
    owned_code_file_responsibilities(files, ccg, &[])
}

pub(crate) fn owned_code_file_responsibilities(
    files: &BTreeMap<String, Vec<u8>>,
    ccg: &ContractCoherencyGraph,
    owners: &[SourceOwnership],
) -> Result<Vec<CodeFileResponsibility>, String> {
    let mut logical = BTreeMap::<&str, BTreeSet<&str>>::new();
    for owner in owners
        .iter()
        .filter(|owner| owner.basis() == SourceOwnershipBasis::LogicalPathBinding)
    {
        logical
            .entry(owner.owner())
            .or_default()
            .insert(owner.source_path());
    }
    let mut entries = Vec::new();
    for (module_id, module) in ccg.modules() {
        let module_path = module.path();
        if crate::standard::has_generated_docs(ccg.standard_edition()) {
            for (name, intent) in module.contract().file_responsibilities() {
                let path = if let Some(paths) = logical.get(module_id.as_str()) {
                    if !paths.contains(name.as_str()) {
                        continue;
                    }
                    name.clone()
                } else {
                    child_path(&child_path(module_path, "_code"), name)
                };
                if files.contains_key(&path) {
                    entries.push(CodeFileResponsibility::new(
                        path,
                        module_id,
                        module.contract_path(),
                        intent,
                    ));
                }
            }
            continue;
        }
        let documentation_path = child_path(&child_path(module_path, "_docs"), "code_docs.md");
        let Some(bytes) = files.get(&documentation_path) else {
            continue;
        };
        let source = std::str::from_utf8(bytes)
            .map_err(|_| format!("canonical Markdown `{documentation_path}` is not UTF-8"))?;
        let document = MarkdownDocument::parse(source)
            .map_err(|detail| format!("{documentation_path}: {detail}"))?;
        let headings = document
            .headings
            .iter()
            .filter(|heading| heading.level == 3 && heading.parent_h2.as_deref() == Some("Files"))
            .collect::<Vec<_>>();
        let mut seen = BTreeSet::new();
        let duplicates = headings
            .iter()
            .filter_map(|heading| {
                let name = heading.text.as_str();
                (!seen.insert(name)).then_some(name)
            })
            .collect::<BTreeSet<_>>();
        for heading in headings {
            // Logical modules own project-relative sources via declared bindings.
            // Markdown may describe those paths, but cannot assign ownership.
            let path = if let Some(paths) = logical.get(module_id.as_str()) {
                if !paths.contains(heading.text.as_str()) {
                    continue;
                }
                heading.text.clone()
            } else {
                child_path(&child_path(module_path, "_code"), &heading.text)
            };
            if duplicates.contains(heading.text.as_str())
                || heading.links.len() != 1
                || heading.codes.as_slice() != [heading.text.as_str()]
                || resolve_relative(&documentation_path, &heading.links[0]).as_deref()
                    != Some(path.as_str())
            {
                continue;
            }
            let responsibility = document
                .paragraphs_for_h3(heading.index)
                .iter()
                .map(|paragraph| paragraph.text.trim())
                .filter(|text| is_substantive(text))
                .collect::<Vec<_>>()
                .join("\n\n");
            if responsibility.is_empty() {
                continue;
            }
            entries.push(CodeFileResponsibility::new(
                path,
                module_id,
                &documentation_path,
                responsibility,
            ));
        }
    }
    entries.sort();
    entries.dedup();
    Ok(entries)
}

/// Deterministic machine-readable documentation-conformance report.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DocumentationConformanceReport {
    schema_version: u16,
    rule_id: String,
    outcome: DocumentationOutcome,
    summary: DocumentationSummary,
    findings: Vec<CanonicalFinding>,
}

impl DocumentationConformanceReport {
    /// Returns whether every implemented documentation check passed.
    #[must_use]
    pub fn is_success(&self) -> bool {
        self.outcome == DocumentationOutcome::Pass
    }

    /// Returns deterministic conformance metrics.
    #[must_use]
    pub const fn summary(&self) -> &DocumentationSummary {
        &self.summary
    }

    /// Returns canonical findings in deterministic order.
    #[must_use]
    pub fn findings(&self) -> &[CanonicalFinding] {
        &self.findings
    }

    /// Serializes the report as stable pretty JSON.
    ///
    /// # Errors
    ///
    /// Returns a serialization error if the version-one report cannot be represented.
    pub fn to_json_pretty(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    /// Returns the deterministic rule-execution detail used by snapshot audit.
    #[must_use]
    pub fn execution_detail(&self) -> String {
        format!(
            "Evaluator inspected {} Modules and {} canonical Markdown files; filesystem/documentation entries code {}/{}, data {}/{}, info {}/{}, modules {}/{}; relationship/documentation entries {}/{}; broken or stale links {}; structural Markdown violations {}; unexpected docs files {}; missing canonical docs {}; findings {}.",
            self.summary.modules_inspected,
            self.summary.markdown_files_inspected,
            self.summary.documented_code_elements,
            self.summary.physical_code_elements,
            self.summary.documented_data_elements,
            self.summary.physical_data_elements,
            self.summary.documented_info_elements,
            self.summary.physical_info_elements,
            self.summary.documented_child_modules,
            self.summary.physical_child_modules,
            self.summary.documented_relationships,
            self.summary.contract_relationships,
            self.summary.broken_or_stale_links,
            self.summary.structural_markdown_violations,
            self.summary.unexpected_docs_files,
            self.summary.missing_canonical_docs,
            self.findings.len(),
        )
    }
}

/// Implemented documentation-conformance result.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum DocumentationOutcome {
    Pass,
    Fail,
}

/// Exact deterministic counts produced by documentation evaluation.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
pub struct DocumentationSummary {
    modules_inspected: usize,
    markdown_files_inspected: usize,
    physical_code_elements: usize,
    documented_code_elements: usize,
    physical_data_elements: usize,
    documented_data_elements: usize,
    physical_info_elements: usize,
    documented_info_elements: usize,
    physical_child_modules: usize,
    documented_child_modules: usize,
    contract_relationships: usize,
    documented_relationships: usize,
    relationship_violations: usize,
    broken_or_stale_links: usize,
    structural_markdown_violations: usize,
    unexpected_docs_files: usize,
    missing_canonical_docs: usize,
}

impl DocumentationSummary {
    /// Returns the number of physical Modules inspected.
    #[must_use]
    pub const fn modules_inspected(&self) -> usize {
        self.modules_inspected
    }

    /// Returns the number of present canonical Markdown files parsed.
    #[must_use]
    pub const fn markdown_files_inspected(&self) -> usize {
        self.markdown_files_inspected
    }

    /// Returns physical and documented direct Code element counts.
    #[must_use]
    pub const fn code_bijection(&self) -> (usize, usize) {
        (self.physical_code_elements, self.documented_code_elements)
    }

    /// Returns physical and documented direct Data element counts.
    #[must_use]
    pub const fn data_bijection(&self) -> (usize, usize) {
        (self.physical_data_elements, self.documented_data_elements)
    }

    /// Returns physical and documented direct Info element counts.
    #[must_use]
    pub const fn info_bijection(&self) -> (usize, usize) {
        (self.physical_info_elements, self.documented_info_elements)
    }

    /// Returns physical and documented immediate child Module counts.
    #[must_use]
    pub const fn module_bijection(&self) -> (usize, usize) {
        (self.physical_child_modules, self.documented_child_modules)
    }

    /// Returns authoritative and documented outbound relationship target counts.
    #[must_use]
    pub const fn relationship_bijection(&self) -> (usize, usize) {
        (self.contract_relationships, self.documented_relationships)
    }

    /// Returns README/contract relationship synchronization violations.
    #[must_use]
    pub const fn relationship_violations(&self) -> usize {
        self.relationship_violations
    }

    /// Returns broken or stale relative-link count.
    #[must_use]
    pub const fn broken_or_stale_links(&self) -> usize {
        self.broken_or_stale_links
    }

    /// Returns structural Markdown violation count.
    #[must_use]
    pub const fn structural_markdown_violations(&self) -> usize {
        self.structural_markdown_violations
    }

    /// Returns unexpected `_docs/` file count.
    #[must_use]
    pub const fn unexpected_docs_files(&self) -> usize {
        self.unexpected_docs_files
    }

    /// Returns missing canonical Markdown file count.
    #[must_use]
    pub const fn missing_canonical_docs(&self) -> usize {
        self.missing_canonical_docs
    }
}

/// Reads a stabilized repository and evaluates its canonical Module documentation.
///
/// Every byte is checked against the supplied snapshot before evaluation, so a
/// post-snapshot repository mutation becomes an error rather than new evidence.
///
/// # Errors
///
/// Returns [`DocumentationEvaluationError`] for I/O, snapshot mismatch, or
/// canonical finding construction failure.
pub fn evaluate_repository_documentation(
    root: impl AsRef<Path>,
    snapshot: &RepositorySnapshot,
    ccg: &ContractCoherencyGraph,
    standard_edition: &str,
) -> Result<DocumentationConformanceReport, DocumentationEvaluationError> {
    let root = root.as_ref();
    let mut files = BTreeMap::new();
    for observed in snapshot.files() {
        let absolute = root.join(observed.path());
        let bytes = fs::read(&absolute).map_err(|source| DocumentationEvaluationError::Io {
            path: absolute,
            source,
        })?;
        let size = u64::try_from(bytes.len())
            .map_err(|_| DocumentationEvaluationError::SnapshotMismatch(observed.path().into()))?;
        let digest = format!("sha256:{:x}", Sha256::digest(&bytes));
        if size != observed.size() || digest != observed.sha256() {
            return Err(DocumentationEvaluationError::SnapshotMismatch(
                observed.path().into(),
            ));
        }
        files.insert(observed.path().to_owned(), bytes);
    }
    evaluate_documentation_snapshot_files(&files, snapshot, ccg, standard_edition)
}

/// Evaluates exact immutable bytes through the same documentation producer.
/// This boundary performs no discovery and never reads candidate bytes from disk.
pub(crate) fn evaluate_documentation_snapshot_files(
    files: &BTreeMap<String, Vec<u8>>,
    snapshot: &RepositorySnapshot,
    ccg: &ContractCoherencyGraph,
    standard_edition: &str,
) -> Result<DocumentationConformanceReport, DocumentationEvaluationError> {
    if files.len() != snapshot.files().len() {
        return Err(DocumentationEvaluationError::SnapshotMismatch(
            "source inventory".into(),
        ));
    }
    for observed in snapshot.files() {
        let bytes = files.get(observed.path()).ok_or_else(|| {
            DocumentationEvaluationError::SnapshotMismatch(observed.path().into())
        })?;
        let size = u64::try_from(bytes.len())
            .map_err(|_| DocumentationEvaluationError::SnapshotMismatch(observed.path().into()))?;
        let digest = format!("sha256:{:x}", Sha256::digest(bytes));
        if size != observed.size() || digest != observed.sha256() {
            return Err(DocumentationEvaluationError::SnapshotMismatch(
                observed.path().into(),
            ));
        }
    }
    evaluate_documentation_files_with_ccg(files, standard_edition, Some(ccg))
        .map_err(DocumentationEvaluationError::Finding)
}

/// Evaluates an in-memory repository file inventory.
///
/// This boundary supports specification-authored conformance fixtures without
/// assigning temporary filesystem behavior normative meaning.
///
/// # Errors
///
/// Returns [`FindingError`] if canonical finding construction fails.
pub fn evaluate_documentation_files(
    files: &BTreeMap<String, Vec<u8>>,
    standard_edition: &str,
) -> Result<DocumentationConformanceReport, FindingError> {
    evaluate_documentation_files_with_ccg(files, standard_edition, None)
}

fn evaluate_documentation_files_with_ccg(
    files: &BTreeMap<String, Vec<u8>>,
    standard_edition: &str,
    ccg: Option<&ContractCoherencyGraph>,
) -> Result<DocumentationConformanceReport, FindingError> {
    let definition = RuleFindingDefinition::new(
        REPO_DOCS_RULE_ID,
        1,
        FindingCategory::Documentation,
        if crate::standard::has_generated_docs(standard_edition) {
            "Restore the ordered developer README and contract intent, resolve broken links and review the exact companion differences with fortress docs preview before sync."
        } else {
            REMEDIATION
        },
    )?;
    let evaluator =
        EvaluatorProvenance::new("fortress-core/documentation", env!("CARGO_PKG_VERSION"))?;
    let paths: BTreeSet<String> = files.keys().cloned().collect();
    let profiles = FilingSystemProfiles::standard();
    let module_index =
        CanonicalModuleIndex::from_paths(paths.iter().map(String::as_str), |module, name| {
            profiles.registered_directory(module, name)
        });
    let modules = module_index.paths();
    let mut context = EvaluationContext {
        files,
        paths: &paths,
        modules: &modules,
        module_index: &module_index,
        definition: &definition,
        evaluator: &evaluator,
        standard_edition,
        findings: Vec::new(),
        summary: DocumentationSummary {
            modules_inspected: modules.len(),
            ..DocumentationSummary::default()
        },
        parsed: BTreeMap::new(),
        contracts: BTreeMap::new(),
        contract_paths: BTreeMap::new(),
        ccg,
    };

    context.validate_structural_surfaces()?;
    context.load_contracts()?;
    context.validate_contract_graph()?;
    context.parse_markdown()?;
    if crate::standard::has_generated_docs(standard_edition) {
        context.validate_generated()?;
    } else {
        context.validate_markdown_documents()?;
    }
    context.validate_all_links()?;

    context.findings.sort();
    context.findings.dedup();
    Ok(DocumentationConformanceReport {
        schema_version: 1,
        rule_id: REPO_DOCS_RULE_ID.into(),
        outcome: if context.findings.is_empty() {
            DocumentationOutcome::Pass
        } else {
            DocumentationOutcome::Fail
        },
        summary: context.summary,
        findings: context.findings,
    })
}

struct EvaluationContext<'a> {
    files: &'a BTreeMap<String, Vec<u8>>,
    paths: &'a BTreeSet<String>,
    modules: &'a BTreeSet<String>,
    module_index: &'a CanonicalModuleIndex,
    definition: &'a RuleFindingDefinition,
    evaluator: &'a EvaluatorProvenance,
    standard_edition: &'a str,
    findings: Vec<CanonicalFinding>,
    summary: DocumentationSummary,
    parsed: BTreeMap<String, MarkdownDocument>,
    contracts: BTreeMap<String, ModuleContract>,
    contract_paths: BTreeMap<String, String>,
    ccg: Option<&'a ContractCoherencyGraph>,
}

impl EvaluationContext<'_> {
    fn validate_structural_surfaces(&mut self) -> Result<(), FindingError> {
        for module in self.modules {
            let readme = child_path(module, "README.md");
            if !self.paths.contains(&readme) {
                self.summary.missing_canonical_docs += 1;
                self.structural_finding(
                    &readme,
                    "MISSING_README",
                    format!(
                        "Module `{}` is missing canonical `README.md`.",
                        module_name(module)
                    ),
                )?;
            }
            let contract = child_path(module, "contract.json");
            if !self.paths.contains(&contract) {
                self.structural_finding(
                    &contract,
                    "MISSING_CONTRACT",
                    format!(
                        "Module `{}` is missing canonical `contract.json`.",
                        module_name(module)
                    ),
                )?;
            }

            if crate::standard::has_generated_docs(self.standard_edition) {
                continue;
            }
            for (physical, documentation) in [
                ("_code", "code_docs.md"),
                ("_data", "data_docs.md"),
                ("_info", "info_docs.md"),
            ] {
                let attribute_exists = has_descendant(self.paths, &child_path(module, physical));
                let documentation_path = child_path(&child_path(module, "_docs"), documentation);
                let documentation_exists = self.paths.contains(&documentation_path);
                if attribute_exists && !documentation_exists {
                    self.summary.missing_canonical_docs += 1;
                    self.structural_finding(
                        &documentation_path,
                        "MISSING_ELEMENT_DOCUMENTATION",
                        format!(
                            "Module `{}` has `{physical}/` but is missing `_docs/{documentation}`.",
                            module_name(module)
                        ),
                    )?;
                } else if !attribute_exists && documentation_exists {
                    self.structural_finding(
                        &documentation_path,
                        "ORPHAN_ELEMENT_DOCUMENTATION",
                        format!(
                            "Module `{}` has `_docs/{documentation}` without `{physical}/`.",
                            module_name(module)
                        ),
                    )?;
                }
            }

            let has_children = self
                .module_index
                .get(module)
                .is_some_and(|entry| !entry.children().is_empty());
            let modules_document = child_path(&child_path(module, "_docs"), "modules_docs.md");
            let has_modules_document = self.paths.contains(&modules_document);
            if has_children && !has_modules_document {
                self.summary.missing_canonical_docs += 1;
                self.structural_finding(
                    &modules_document,
                    "MISSING_MODULES_DOCUMENTATION",
                    format!(
                        "Module `{}` has direct children but is missing `_docs/modules_docs.md`.",
                        module_name(module)
                    ),
                )?;
            } else if !has_children && has_modules_document {
                self.structural_finding(
                    &modules_document,
                    "ORPHAN_MODULES_DOCUMENTATION",
                    format!(
                        "Module `{}` has `_docs/modules_docs.md` without direct child Modules.",
                        module_name(module)
                    ),
                )?;
            }

            let docs = child_path(module, "_docs");
            for path in self.paths.iter().filter(|path| is_descendant(path, &docs)) {
                let relative = path.strip_prefix(&format!("{docs}/")).unwrap_or(path);
                if relative.contains('/') || !CANONICAL_DOCS.contains(&relative) {
                    self.summary.unexpected_docs_files += 1;
                    self.structural_finding(
                        path,
                        "UNEXPECTED_DOCUMENTATION_PATH",
                        format!("Documentation path `{path}` is not an applicable direct canonical Module documentation file."),
                    )?;
                }
            }
        }
        Ok(())
    }

    fn load_contracts(&mut self) -> Result<(), FindingError> {
        if let Some(ccg) = self.ccg {
            for module in ccg.modules().values() {
                self.contract_paths.insert(
                    module.contract().id().to_owned(),
                    module.contract_path().to_owned(),
                );
                self.contracts
                    .insert(module.path().to_owned(), module.contract().clone());
            }
            self.summary.contract_relationships = ccg
                .expected_readme_relationships()
                .values()
                .map(BTreeMap::len)
                .sum();
            return Ok(());
        }
        for module in self.modules {
            let path = child_path(module, "contract.json");
            let Some(bytes) = self.files.get(&path) else {
                continue;
            };
            let Ok(source) = std::str::from_utf8(bytes) else {
                self.structural_finding(
                    &path,
                    "CONTRACT_NOT_UTF8",
                    format!("Module contract `{path}` is not valid UTF-8."),
                )?;
                continue;
            };
            let contract = match ModuleContract::from_json_str(source) {
                Ok(contract) => contract,
                Err(error) => {
                    self.structural_finding(
                        &path,
                        "CONTRACT_INVALID",
                        format!("Module contract `{path}` is invalid: {error}"),
                    )?;
                    continue;
                }
            };
            if let Some(first_path) = self.contract_paths.get(contract.id()) {
                self.structural_finding(
                    &path,
                    "DUPLICATE_MODULE_IDENTITY",
                    format!(
                        "Module identity `{}` duplicates the contract at `{first_path}`.",
                        contract.id()
                    ),
                )?;
                continue;
            }
            self.contract_paths.insert(contract.id().into(), path);
            self.contracts.insert(module.clone(), contract);
        }
        self.summary.contract_relationships = self
            .contracts
            .values()
            .map(|contract| authoritative_relationships(contract).len())
            .sum();
        Ok(())
    }

    fn validate_contract_graph(&mut self) -> Result<(), FindingError> {
        if self.ccg.is_some() {
            return Ok(());
        }
        let identities: BTreeSet<String> = self
            .contracts
            .values()
            .map(|contract| contract.id().to_owned())
            .collect();
        let contracts: Vec<(String, String, Vec<String>)> = self
            .contracts
            .iter()
            .map(|(module, contract)| {
                (
                    module.clone(),
                    contract.id().into(),
                    contract
                        .requires()
                        .iter()
                        .map(|requirement| requirement.provider().to_owned())
                        .collect(),
                )
            })
            .collect();
        let declared_targets: Vec<(String, String, String)> = self
            .contracts
            .iter()
            .flat_map(|(module, contract)| {
                contract
                    .requires()
                    .iter()
                    .map(crate::contract_coherency::RequiredCapability::provider)
                    .chain(
                        contract
                            .relationships()
                            .iter()
                            .map(crate::contract_coherency::ModuleRelationship::target),
                    )
                    .map(|target| (module.clone(), contract.id().to_owned(), target.to_owned()))
            })
            .collect();
        for (module, source, target) in declared_targets {
            if !identities.contains(&target) {
                self.structural_finding(
                    &child_path(&module, "contract.json"),
                    &semantic_discriminator("STALE_RELATIONSHIP", &target),
                        format!("Module `{source}` declares a stale relationship to nonexistent Module `{target}`."),
                )?;
            }
        }
        if let Some(cycle) = dependency_cycle(&contracts) {
            let source = cycle.first().map_or("", String::as_str);
            let module = contracts
                .iter()
                .find(|(_, id, _)| id == source)
                .map_or("", |(module, _, _)| module.as_str());
            self.structural_finding(
                &child_path(module, "contract.json"),
                "DEPENDENCY_CYCLE",
                format!(
                    "Module `depends_on` relationships contain a prohibited cycle: {}.",
                    cycle.join(" -> ")
                ),
            )?;
        }
        Ok(())
    }

    fn parse_markdown(&mut self) -> Result<(), FindingError> {
        let names = if crate::standard::has_generated_docs(self.standard_edition) {
            crate::filing::GENERATED_DOCS
        } else {
            CANONICAL_DOCS
        };
        let canonical: Vec<String> = self
            .modules
            .iter()
            .flat_map(|module| {
                std::iter::once(child_path(module, "README.md")).chain(
                    names
                        .iter()
                        .map(|name| child_path(&child_path(module, "_docs"), name)),
                )
            })
            .filter(|path| self.paths.contains(path))
            .collect();
        self.summary.markdown_files_inspected = canonical.len();
        for path in canonical {
            let bytes = &self.files[&path];
            let Ok(source) = std::str::from_utf8(bytes) else {
                self.structural_finding(
                    &path,
                    "MARKDOWN_NOT_UTF8",
                    format!("Canonical Markdown `{path}` is not valid UTF-8."),
                )?;
                continue;
            };
            match MarkdownDocument::parse(source) {
                Ok(document) => {
                    self.parsed.insert(path, document);
                }
                Err(detail) => {
                    self.structural_finding(&path, "MARKDOWN_RESOURCE_LIMIT", detail.into())?;
                }
            }
        }
        Ok(())
    }

    fn validate_generated(&mut self) -> Result<(), FindingError> {
        // Older editions group edges by README target. Draft.5 projects each typed declaration.
        self.summary.contract_relationships = 0;
        for module in self.modules {
            self.validate_readme(module)?;
        }
        let expected = match generate_documentation(self.files) {
            Ok(map) => map,
            Err(detail) => {
                return self.structural_finding("contract.json", "GENERATION_INPUT", detail);
            }
        };
        for module in self.modules {
            let docs = child_path(module, "_docs");
            let exact = |name: &str| {
                let path = child_path(&docs, name);
                expected
                    .get(&path)
                    .is_some_and(|text| self.files.get(&path).is_some_and(|b| b == text.as_bytes()))
            };
            if let Some(contract) = self.contracts.get(module) {
                let code = contract.file_responsibilities().count();
                self.summary.physical_code_elements += code;
                if exact("code.md") {
                    self.summary.documented_code_elements += code;
                }
                let children = self
                    .module_index
                    .get(module)
                    .map_or(0, |m| m.children().len());
                let edges = contract.requires().len() + contract.relationships().len();
                self.summary.physical_child_modules += children;
                self.summary.contract_relationships += edges;
                if exact("mods.md") {
                    self.summary.documented_child_modules += children;
                    self.summary.documented_relationships += edges;
                } else {
                    self.summary.relationship_violations += edges;
                }
            }
            let data =
                element_catalog_entries(self.paths, &child_path(module, "_data"), "data").len();
            let info =
                element_catalog_entries(self.paths, &child_path(module, "_info"), "info").len();
            self.summary.physical_data_elements += data;
            self.summary.physical_info_elements += info;
            if exact("data.md") {
                self.summary.documented_data_elements += data;
            }
            if exact("info.md") {
                self.summary.documented_info_elements += info;
            }
            for path in self.paths.iter().filter(|p| is_descendant(p, &docs)) {
                if !expected.contains_key(path) {
                    self.summary.unexpected_docs_files += 1;
                    self.structural_finding(
                        path,
                        "ORPHAN_DOCUMENTATION",
                        format!("Unexpected generated path {path}"),
                    )?;
                }
            }
        }
        for (path, text) in expected {
            match self.files.get(&path) {
                None => {
                    self.summary.missing_canonical_docs += 1;
                    self.structural_finding(
                        &path,
                        "MISSING_GENERATED",
                        format!("Missing generated document {path}"),
                    )?;
                }
                Some(actual) if actual != text.as_bytes() => self.structural_finding(
                    &path,
                    "STALE_GENERATED",
                    format!("Generated bytes differ at {path}"),
                )?,
                _ => {}
            }
        }
        Ok(())
    }

    fn validate_markdown_documents(&mut self) -> Result<(), FindingError> {
        let modules: Vec<String> = self.modules.iter().cloned().collect();
        for module in modules {
            self.validate_readme(&module)?;
            for (attribute, documentation, h1, h2) in [
                (
                    "code",
                    "code_docs.md",
                    "Code",
                    &["Role", "Execution", "State", "Failure Semantics", "Files"][..],
                ),
                (
                    "data",
                    "data_docs.md",
                    "Data",
                    &[
                        "Role",
                        "Origin",
                        "Semantics",
                        "Validity",
                        "Lifecycle",
                        "Files",
                    ][..],
                ),
                (
                    "info",
                    "info_docs.md",
                    "Info",
                    &["Role", "Production", "Semantics", "Lifecycle", "Files"][..],
                ),
            ] {
                let path = child_path(&child_path(&module, "_docs"), documentation);
                if self.parsed.contains_key(&path) {
                    self.validate_element_document(&module, attribute, &path, h1, h2)?;
                }
            }
            let modules_path = child_path(&child_path(&module, "_docs"), "modules_docs.md");
            if self.parsed.contains_key(&modules_path) {
                self.validate_modules_document(&module, &modules_path)?;
            }
        }
        Ok(())
    }

    fn record_missing_explanations(
        &mut self,
        path: &str,
        document: &MarkdownDocument,
    ) -> Result<(), FindingError> {
        for paragraph in &document.paragraphs {
            if paragraph.text.trim() == UNAVAILABLE_EXPLANATION {
                let section = paragraph
                    .h3
                    .and_then(|index| {
                        document
                            .headings
                            .iter()
                            .find(|h| h.index == index)
                            .map(|h| h.text.as_str())
                    })
                    .or(paragraph.h2.as_deref())
                    .unwrap_or("README");
                self.finding(
                        path,
                        &semantic_discriminator("README_EXPLANATION_UNAVAILABLE", section),
                        format!("Developer explanation unavailable for `{section}`. Replace the declaration with authored text to complete documentation."),
                    )?;
            }
        }
        Ok(())
    }

    fn validate_readme(&mut self, module: &str) -> Result<(), FindingError> {
        let path = child_path(module, "README.md");
        let Some(document) = self.parsed.get(&path).cloned() else {
            return Ok(());
        };
        let expected_h1 = self.contracts.get(module).map_or_else(
            || module_name(module).to_owned(),
            |contract| contract.display_name().to_owned(),
        );
        let current = crate::standard::has_generated_docs(self.standard_edition);
        let mut sections = vec!["Purpose", "Responsibility", "Scope"];
        if current {
            for name in ["Rationale", "Semantics", "Constraints"] {
                if document
                    .headings
                    .iter()
                    .any(|h| h.level == 2 && h.text == name)
                {
                    sections.push(name);
                }
            }
            if std::str::from_utf8(&self.files[&path]).is_ok_and(|s| {
                Parser::new(s).any(|event| matches!(event, Event::Html(_) | Event::InlineHtml(_)))
            }) {
                self.markdown_finding(
                    &path,
                    "README_HTML",
                    "Use ordinary Markdown without embedded generation regions.".into(),
                )?;
            }
        } else {
            sections.extend(["Relationships", "Guarantees"]);
        }
        self.validate_common(&path, &document, &expected_h1, &sections)?;
        let scope_h3: Vec<&Heading> = document
            .headings
            .iter()
            .filter(|heading| heading.level == 3 && heading.parent_h2.as_deref() == Some("Scope"))
            .collect();
        if scope_h3
            .iter()
            .map(|heading| heading.text.as_str())
            .collect::<Vec<_>>()
            != ["Includes", "Excludes"]
        {
            self.markdown_finding(
                &path,
                "README_SCOPE_STRUCTURE",
                "README `Scope` must contain exactly `Includes` then `Excludes`.".into(),
            )?;
        }
        for heading in &document.headings {
            if heading.level == 3
                && !matches!(
                    heading.parent_h2.as_deref(),
                    Some("Scope" | "Relationships")
                )
            {
                self.markdown_finding(
                    &path,
                    &semantic_discriminator("README_H3_PARENT", &heading.text),
                    format!(
                        "H3 `{}` is not allowed beneath README section `{}`.",
                        heading.text,
                        heading.parent_h2.as_deref().unwrap_or("none")
                    ),
                )?;
            }
        }
        if current {
            self.record_missing_explanations(&path, &document)?;
            for heading in scope_h3 {
                if !document
                    .paragraphs_for_h3(heading.index)
                    .iter()
                    .any(|p| is_substantive(&p.text))
                {
                    self.markdown_finding(
                        &path,
                        &semantic_discriminator("EMPTY_SCOPE", &heading.text),
                        "Explain both included and excluded responsibilities.".into(),
                    )?;
                }
            }
            return Ok(());
        }
        self.validate_relationship_projection(module, &path, &document)
    }

    #[allow(clippy::too_many_lines)]
    fn validate_relationship_projection(
        &mut self,
        module: &str,
        path: &str,
        document: &MarkdownDocument,
    ) -> Result<(), FindingError> {
        let findings_before = self.findings.len();
        let mut documented = BTreeMap::<String, Vec<ResolvedRelationshipType>>::new();
        for heading in document.headings.iter().filter(|heading| {
            heading.level == 3 && heading.parent_h2.as_deref() == Some("Relationships")
        }) {
            self.summary.documented_relationships += 1;
            if heading.links.len() != 1 {
                self.markdown_finding(
                    path,
                    &semantic_discriminator("RELATIONSHIP_LINK_COUNT", &heading.text),
                    format!(
                        "Relationship heading `{}` must contain exactly one Module README link.",
                        heading.text
                    ),
                )?;
                continue;
            }
            let Some(target_path) = resolve_relative(path, &heading.links[0]) else {
                continue;
            };
            let Some((target_display_name, target_id)) = self
                .contracts
                .iter()
                .find(|(candidate, _)| child_path(candidate, "README.md") == target_path)
                .map(|(_, contract)| {
                    (contract.display_name().to_owned(), contract.id().to_owned())
                })
            else {
                continue;
            };
            if heading.text != target_display_name {
                self.markdown_finding(
                    path,
                    &semantic_discriminator("RELATIONSHIP_DISPLAY_NAME", &target_id),
                    format!(
                        "Relationship link text `{}` does not match target display name `{}`.",
                        heading.text, target_display_name
                    ),
                )?;
            }
            let paragraphs = document.paragraphs_for_h3(heading.index);
            let Some(types_paragraph) = paragraphs.first() else {
                self.markdown_finding(
                    path,
                    &semantic_discriminator("RELATIONSHIP_TYPES_MISSING", &target_id),
                    format!(
                        "Relationship `{}` has no canonical Types paragraph.",
                        heading.text
                    ),
                )?;
                continue;
            };
            let types: Vec<ResolvedRelationshipType> = types_paragraph
                .codes
                .iter()
                .filter_map(|value| match value.as_str() {
                    "depends_on" => Some(ResolvedRelationshipType::DependsOn),
                    "verifies" => Some(ResolvedRelationshipType::Verifies),
                    _ => None,
                })
                .collect();
            let expected_text = format!(
                "Types: {}",
                types
                    .iter()
                    .map(|kind| kind.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            if types.is_empty() || types_paragraph.text.trim() != expected_text {
                self.markdown_finding(
                    path,
                    &semantic_discriminator("RELATIONSHIP_TYPES_INVALID", &target_id),
                    format!("Relationship `{}` must begin with canonical `Types:` and code-formatted supported relationship types.", heading.text),
                )?;
            }
            if paragraphs
                .iter()
                .skip(1)
                .all(|paragraph| !is_substantive(&paragraph.text))
            {
                self.markdown_finding(
                    path,
                    &semantic_discriminator("RELATIONSHIP_RATIONALE_MISSING", &target_id),
                    format!(
                        "Relationship `{}` must explain why the relationship exists.",
                        heading.text
                    ),
                )?;
            }
            if documented.insert(target_id.clone(), types).is_some() {
                self.markdown_finding(
                    path,
                    &semantic_discriminator("RELATIONSHIP_DUPLICATE", &target_id),
                    format!("Relationship target `{target_id}` is documented more than once."),
                )?;
            }
        }

        if let Some(contract) = self.contracts.get(module) {
            let authoritative: BTreeMap<String, Vec<ResolvedRelationshipType>> = self
                .ccg
                .and_then(|ccg| ccg.expected_readme_relationships().get(contract.id()))
                .cloned()
                .unwrap_or_else(|| authoritative_relationships(contract))
                .into_iter()
                .map(|(target, types)| (target, types.into_iter().collect()))
                .collect();
            for (target, types) in &authoritative {
                match documented.get(target) {
                    None => self.markdown_finding(
                        path,
                        &semantic_discriminator("RELATIONSHIP_PROJECTION_MISSING", target),
                        format!("Contract relationship to `{target}` is missing from README `Relationships`."),
                    )?,
                    Some(documented_types) if documented_types != types => self.markdown_finding(
                        path,
                        &semantic_discriminator("RELATIONSHIP_PROJECTION_TYPES", target),
                        format!("README relationship types for `{target}` do not match the Module contract."),
                    )?,
                    Some(_) => {}
                }
            }
            for target in documented.keys() {
                if !authoritative.contains_key(target) {
                    self.markdown_finding(
                        path,
                        &semantic_discriminator("RELATIONSHIP_WITHOUT_AUTHORITY", target),
                        format!(
                            "README relationship to `{target}` has no Module contract authority."
                        ),
                    )?;
                }
            }
        }
        self.summary.relationship_violations += self.findings.len() - findings_before;
        Ok(())
    }

    fn validate_element_document(
        &mut self,
        module: &str,
        attribute: &str,
        path: &str,
        h1: &str,
        h2: &[&str],
    ) -> Result<(), FindingError> {
        let document = self.parsed[path].clone();
        self.validate_common(path, &document, h1, h2)?;
        for heading in &document.headings {
            if heading.level == 3 && heading.parent_h2.as_deref() != Some("Files") {
                self.markdown_finding(
                    path,
                    &semantic_discriminator("ELEMENT_H3_PARENT", &heading.text),
                    format!(
                        "H3 `{}` is allowed only beneath `Files` in `{}`.",
                        heading.text,
                        file_name(path)
                    ),
                )?;
            }
        }
        let physical = element_catalog_entries(
            self.paths,
            &child_path(module, physical_element(attribute)),
            attribute,
        );
        let mut documented = BTreeSet::new();
        for heading in document
            .headings
            .iter()
            .filter(|heading| heading.level == 3 && heading.parent_h2.as_deref() == Some("Files"))
        {
            if !documented.insert(heading.text.clone()) {
                self.markdown_finding(
                    path,
                    &semantic_discriminator("CATALOG_ENTRY_DUPLICATE", &heading.text),
                    format!(
                        "File entry `{}` is documented more than once.",
                        heading.text
                    ),
                )?;
            }
            let structured_catalog =
                matches!(attribute, "data" | "info") && heading.text.ends_with('/');
            let valid_projection = if structured_catalog {
                heading.links.is_empty() && heading.codes.as_slice() == [heading.text.as_str()]
            } else {
                heading.links.len() == 1
                    && heading.codes.as_slice() == [heading.text.as_str()]
                    && resolve_relative(path, heading.links.first().map_or("", String::as_str))
                        == Some(child_path(
                            &child_path(module, physical_element(attribute)),
                            &heading.text,
                        ))
            };
            if !valid_projection {
                self.markdown_finding(
                    path,
                    &semantic_discriminator("CATALOG_ENTRY_PROJECTION", &heading.text),
                    if structured_catalog {
                        format!("Structured `{attribute}` catalog entry `{}` must be one code-formatted role/ or role/collection/ scope without a leaf-file link.", heading.text)
                    } else {
                        format!("File entry `{}` must link its code-formatted filename to the direct `{attribute}/` element.", heading.text)
                    },
                )?;
            }
            if document
                .paragraphs_for_h3(heading.index)
                .iter()
                .all(|paragraph| !is_substantive(&paragraph.text))
            {
                self.markdown_finding(
                    path,
                    &semantic_discriminator("CATALOG_ENTRY_DESCRIPTION", &heading.text),
                    format!(
                        "File entry `{}` lacks a substantive contribution description.",
                        heading.text
                    ),
                )?;
            }
        }
        match attribute {
            "code" => {
                self.summary.physical_code_elements += physical.len();
                self.summary.documented_code_elements += documented.len();
            }
            "data" => {
                self.summary.physical_data_elements += physical.len();
                self.summary.documented_data_elements += documented.len();
            }
            "info" => {
                self.summary.physical_info_elements += physical.len();
                self.summary.documented_info_elements += documented.len();
            }
            _ => {}
        }
        self.validate_bijection(path, attribute, &physical, &documented)
    }

    #[allow(clippy::too_many_lines)]
    fn validate_modules_document(&mut self, module: &str, path: &str) -> Result<(), FindingError> {
        let document = self.parsed[path].clone();
        self.validate_common(
            path,
            &document,
            "Modules",
            &["Composition", "Modules", "Coordination"],
        )?;
        for heading in &document.headings {
            if heading.level == 3 && heading.parent_h2.as_deref() != Some("Modules") {
                self.markdown_finding(
                    path,
                    &semantic_discriminator("MODULES_H3_PARENT", &heading.text),
                    format!(
                        "H3 `{}` is allowed only beneath `Modules` in `modules_docs.md`.",
                        heading.text
                    ),
                )?;
            }
        }
        let physical: BTreeSet<String> = self
            .module_index
            .get(module)
            .map_or(&[][..], |entry| entry.children())
            .iter()
            .map(|child| child.rsplit('/').next().unwrap_or(child).to_owned())
            .collect();
        let mut documented = BTreeSet::new();
        for heading in document
            .headings
            .iter()
            .filter(|heading| heading.level == 3 && heading.parent_h2.as_deref() == Some("Modules"))
        {
            let Some(link) = heading.links.first() else {
                self.markdown_finding(
                    path,
                    &semantic_discriminator("CHILD_MODULE_LINK_MISSING", &heading.text),
                    format!(
                        "Child Module heading `{}` must link to its canonical README.",
                        heading.text
                    ),
                )?;
                continue;
            };
            let resolved = resolve_relative(path, link);
            let expected_child = self
                .module_index
                .get(module)
                .map_or(&[][..], |entry| entry.children())
                .iter()
                .find(|child| {
                    child_path(child, "README.md") == resolved.clone().unwrap_or_default()
                });
            let Some(child) = expected_child else {
                self.markdown_finding(
                    path,
                    &semantic_discriminator("CHILD_MODULE_NOT_IMMEDIATE", &heading.text),
                    format!("Child Module entry `{}` does not identify an immediate physical child README.", heading.text),
                )?;
                continue;
            };
            let child_name = child.rsplit('/').next().unwrap_or(child).to_owned();
            if !documented.insert(child_name.clone()) {
                self.markdown_finding(
                    path,
                    &semantic_discriminator("CHILD_MODULE_DUPLICATE", &child_name),
                    format!("Child Module `{child_name}` is documented more than once."),
                )?;
            }
            if heading.links.len() != 1 {
                self.markdown_finding(
                    path,
                    &semantic_discriminator("CHILD_MODULE_LINK_COUNT", &child_name),
                    format!(
                        "Child Module heading `{}` must contain exactly one canonical README link.",
                        heading.text
                    ),
                )?;
            }
            if let Some(contract) = self.contracts.get(child)
                && heading.text != contract.display_name()
            {
                self.markdown_finding(
                    path,
                    &semantic_discriminator("CHILD_MODULE_DISPLAY_NAME", &child_name),
                    format!(
                        "Child Module link text `{}` does not match `{}`.",
                        heading.text,
                        contract.display_name()
                    ),
                )?;
            }
            if document
                .paragraphs_for_h3(heading.index)
                .iter()
                .all(|paragraph| !is_substantive(&paragraph.text))
            {
                self.markdown_finding(
                    path,
                    &semantic_discriminator("CHILD_MODULE_DESCRIPTION", &child_name),
                    format!(
                        "Child Module `{}` lacks a substantive contribution description.",
                        heading.text
                    ),
                )?;
            }
        }
        self.summary.physical_child_modules += physical.len();
        self.summary.documented_child_modules += documented.len();
        self.validate_bijection(path, "modules", &physical, &documented)
    }

    fn validate_bijection(
        &mut self,
        path: &str,
        attribute: &str,
        physical: &BTreeSet<String>,
        documented: &BTreeSet<String>,
    ) -> Result<(), FindingError> {
        for missing in physical.difference(documented) {
            self.markdown_finding(
                path,
                &semantic_discriminator(
                    "PHYSICAL_CATALOG_ENTRY_MISSING",
                    &format!("{attribute}:{missing}"),
                ),
                format!("Physical `{attribute}` element `{missing}` is missing from the canonical documentation catalog."),
            )?;
        }
        for phantom in documented.difference(physical) {
            self.markdown_finding(
                path,
                &semantic_discriminator(
                    "DOCUMENTED_CATALOG_ENTRY_MISSING",
                    &format!("{attribute}:{phantom}"),
                ),
                format!("Documented `{attribute}` element `{phantom}` does not exist as a direct physical element."),
            )?;
        }
        Ok(())
    }

    fn validate_common(
        &mut self,
        path: &str,
        document: &MarkdownDocument,
        expected_h1: &str,
        expected_h2: &[&str],
    ) -> Result<(), FindingError> {
        let h1: Vec<&Heading> = document
            .headings
            .iter()
            .filter(|heading| heading.level == 1)
            .collect();
        if h1.len() != 1 || h1.first().is_none_or(|heading| heading.text != expected_h1) {
            self.markdown_finding(
                path,
                "CANONICAL_H1",
                format!("Canonical Markdown must contain exactly one H1 `# {expected_h1}`."),
            )?;
        }
        if document
            .headings
            .first()
            .is_none_or(|heading| heading.level != 1)
        {
            self.markdown_finding(
                path,
                "CANONICAL_H1_POSITION",
                "The canonical H1 must be the first heading.".into(),
            )?;
        }
        let actual_h2: Vec<&str> = document
            .headings
            .iter()
            .filter(|heading| heading.level == 2)
            .map(|heading| heading.text.as_str())
            .collect();
        if actual_h2 != expected_h2 {
            self.markdown_finding(
                path,
                "CANONICAL_H2_SEQUENCE",
                format!(
                    "H2 sections must be exactly `{}` in canonical order.",
                    expected_h2.join("`, `")
                ),
            )?;
        }
        for heading in document
            .headings
            .iter()
            .filter(|heading| heading.level >= 4)
        {
            self.markdown_finding(
                path,
                &semantic_discriminator("PROHIBITED_HEADING_DEPTH", &heading.text),
                format!(
                    "Heading `{}` uses prohibited H{} depth.",
                    heading.text, heading.level
                ),
            )?;
        }
        for section in expected_h2 {
            if !document.section_is_substantive(section) {
                self.markdown_finding(
                    path,
                    &semantic_discriminator("EMPTY_REQUIRED_SECTION", section),
                    format!("Required section `{section}` has no substantive content."),
                )?;
            }
        }
        for placeholder in document.placeholders() {
            self.markdown_finding(
                path,
                &semantic_discriminator("PLACEHOLDER_CONTENT", placeholder),
                format!("Canonical Markdown contains placeholder content `{placeholder}`."),
            )?;
        }
        if document.empty_list_items > 0 {
            self.markdown_finding(
                path,
                "EMPTY_LIST_ITEMS",
                format!(
                    "Canonical Markdown contains {} empty list item(s).",
                    document.empty_list_items
                ),
            )?;
        }
        Ok(())
    }

    fn validate_all_links(&mut self) -> Result<(), FindingError> {
        let parsed: Vec<(String, Vec<String>)> = self
            .parsed
            .iter()
            .map(|(path, document)| (path.clone(), document.links.clone()))
            .collect();
        for (path, links) in parsed {
            for link in links {
                if is_external_or_fragment(&link) {
                    continue;
                }
                if resolve_relative(&path, &link).is_none_or(|target| !self.paths.contains(&target))
                {
                    self.summary.broken_or_stale_links += 1;
                    self.finding(
                        &path,
                        &semantic_discriminator("BROKEN_RELATIVE_LINK", &link),
                        format!("Relative Markdown link `{link}` is broken or stale."),
                    )?;
                }
            }
        }
        Ok(())
    }

    fn structural_finding(
        &mut self,
        path: &str,
        discriminator: &str,
        message: String,
    ) -> Result<(), FindingError> {
        self.finding(path, discriminator, message)
    }

    fn markdown_finding(
        &mut self,
        path: &str,
        discriminator: &str,
        message: String,
    ) -> Result<(), FindingError> {
        self.summary.structural_markdown_violations += 1;
        self.finding(path, discriminator, message)
    }

    fn finding(
        &mut self,
        path: &str,
        discriminator: &str,
        message: String,
    ) -> Result<(), FindingError> {
        self.findings.push(CanonicalFinding::failure(
            self.definition.clone(),
            FindingOccurrence::new(Vec::new(), FindingLocation::at_path(path)?, message)?
                .with_discriminator(discriminator)?,
            self.evaluator.clone(),
            self.standard_edition,
        )?);
        Ok(())
    }
}

fn semantic_discriminator(kind: &str, target: &str) -> String {
    format!("{kind}:{:x}", Sha256::digest(target.as_bytes()))
}

#[derive(Clone, Debug)]
struct MarkdownDocument {
    headings: Vec<Heading>,
    paragraphs: Vec<Paragraph>,
    links: Vec<String>,
    empty_list_items: usize,
}

impl MarkdownDocument {
    fn parse(source: &str) -> Result<Self, &'static str> {
        Self::parse_markdown(source, false)
    }

    #[allow(clippy::too_many_lines)]
    fn parse_markdown(source: &str, publication: bool) -> Result<Self, &'static str> {
        if source.len() > 4 * 1024 * 1024 {
            return Err("Markdown source exceeds 4 MiB admission");
        }
        let mut document = Self {
            headings: Vec::new(),
            paragraphs: Vec::new(),
            links: Vec::new(),
            empty_list_items: 0,
        };
        let mut heading: Option<HeadingBuilder> = None;
        let mut paragraph: Option<ParagraphBuilder> = None;
        let mut current_h2: Option<String> = None;
        let mut current_h3: Option<usize> = None;
        let mut list_items = Vec::new();

        let (mut retained, mut depth) = (0_usize, 0_usize);
        for (index, event) in Parser::new_ext(source, Options::all()).enumerate() {
            let text_bytes = match &event {
                Event::Text(text)
                | Event::Code(text)
                | Event::InlineHtml(text)
                | Event::Html(text) => text.len(),
                Event::Start(Tag::Link { dest_url, .. }) => dest_url.len(),
                Event::Start(Tag::Image { dest_url, .. }) if publication => dest_url.len(),
                _ => 0,
            };
            let context_bytes =
                if matches!(&event, Event::Start(Tag::Heading { .. } | Tag::Paragraph)) {
                    current_h2.as_ref().map_or(0, String::len)
                } else {
                    0
                };
            retained = retained
                .saturating_add(64)
                .saturating_add(text_bytes.saturating_mul(4))
                .saturating_add(context_bytes);
            if matches!(&event, Event::Start(_)) {
                depth += 1;
            }
            if matches!(&event, Event::End(_)) {
                depth = depth.saturating_sub(1);
            }
            if index >= 1_000_000 || retained > 32 * 1024 * 1024 || depth > 128 {
                return Err("Markdown event, nesting or retained-unit admission exhausted");
            }
            match event {
                Event::Start(Tag::Heading { level, id, .. }) => {
                    heading = Some(HeadingBuilder {
                        anchor: if publication {
                            id.map(pulldown_cmark::CowStr::into_string)
                        } else {
                            None
                        },
                        level: heading_level(level),
                        text: String::new(),
                        links: Vec::new(),
                        codes: Vec::new(),
                        parent_h2: current_h2.clone(),
                    });
                }
                Event::End(TagEnd::Heading(_)) => {
                    if let Some(builder) = heading.take() {
                        let index = document.headings.len();
                        let complete = Heading {
                            anchor: builder.anchor,
                            index,
                            level: builder.level,
                            text: builder.text.trim().to_owned(),
                            links: builder.links,
                            codes: builder.codes,
                            parent_h2: builder.parent_h2,
                        };
                        match complete.level {
                            1 => {
                                current_h2 = None;
                                current_h3 = None;
                            }
                            2 => {
                                current_h2 = Some(complete.text.clone());
                                current_h3 = None;
                            }
                            3 => current_h3 = Some(index),
                            _ => {}
                        }
                        document.headings.push(complete);
                    }
                }
                Event::Start(Tag::Paragraph) => {
                    paragraph = Some(ParagraphBuilder {
                        text: String::new(),
                        codes: Vec::new(),
                        h2: current_h2.clone(),
                        h3: current_h3,
                    });
                }
                Event::End(TagEnd::Paragraph) => {
                    if let Some(builder) = paragraph.take() {
                        document.paragraphs.push(Paragraph {
                            text: builder.text.trim().to_owned(),
                            codes: builder.codes,
                            h2: builder.h2,
                            h3: builder.h3,
                        });
                    }
                }
                Event::Start(Tag::Item) => list_items.push(false),
                Event::End(TagEnd::Item) => {
                    if !list_items.pop().unwrap_or(false) {
                        document.empty_list_items += 1;
                    }
                }
                Event::Start(Tag::Image { dest_url, .. }) if publication => {
                    document.links.push(dest_url.into_string());
                }
                Event::Start(Tag::Link {
                    dest_url,
                    link_type,
                    ..
                }) if link_type != pulldown_cmark::LinkType::Email => {
                    let destination = dest_url.into_string();
                    document.links.push(destination.clone());
                    if let Some(builder) = &mut heading {
                        builder.links.push(destination);
                    }
                }
                Event::Text(text) | Event::InlineHtml(text) => {
                    if is_substantive(&text) {
                        list_items.fill(true);
                    }
                    if let Some(builder) = &mut heading {
                        builder.text.push_str(&text);
                    }
                    if let Some(builder) = &mut paragraph {
                        builder.text.push_str(&text);
                    }
                }
                Event::Code(code) => {
                    if is_substantive(&code) {
                        list_items.fill(true);
                    }
                    if let Some(builder) = &mut heading {
                        builder.text.push_str(&code);
                        builder.codes.push(code.to_string());
                    }
                    if let Some(builder) = &mut paragraph {
                        builder.text.push_str(&code);
                        builder.codes.push(code.to_string());
                    }
                }
                Event::SoftBreak | Event::HardBreak => {
                    if let Some(builder) = &mut paragraph {
                        builder.text.push(' ');
                    }
                }
                _ => {}
            }
        }
        Ok(document)
    }

    fn section_is_substantive(&self, h2: &str) -> bool {
        self.paragraphs
            .iter()
            .any(|paragraph| paragraph.h2.as_deref() == Some(h2) && is_substantive(&paragraph.text))
    }

    fn paragraphs_for_h3(&self, index: usize) -> Vec<&Paragraph> {
        self.paragraphs
            .iter()
            .filter(|paragraph| paragraph.h3 == Some(index))
            .collect()
    }

    fn placeholders(&self) -> BTreeSet<&'static str> {
        let text = self
            .headings
            .iter()
            .map(|heading| heading.text.as_str())
            .chain(
                self.paragraphs
                    .iter()
                    .map(|paragraph| paragraph.text.as_str()),
            )
            .collect::<Vec<_>>()
            .join(" ")
            .to_ascii_lowercase();
        PLACEHOLDERS
            .iter()
            .copied()
            .filter(|placeholder| contains_phrase(&text, placeholder))
            .collect()
    }
}

#[derive(Clone, Debug)]
struct Heading {
    anchor: Option<String>,
    index: usize,
    level: u8,
    text: String,
    links: Vec<String>,
    codes: Vec<String>,
    parent_h2: Option<String>,
}

struct HeadingBuilder {
    anchor: Option<String>,
    level: u8,
    text: String,
    links: Vec<String>,
    codes: Vec<String>,
    parent_h2: Option<String>,
}

#[derive(Clone, Debug)]
struct Paragraph {
    text: String,
    codes: Vec<String>,
    h2: Option<String>,
    h3: Option<usize>,
}

struct ParagraphBuilder {
    text: String,
    codes: Vec<String>,
    h2: Option<String>,
    h3: Option<usize>,
}

fn heading_level(level: HeadingLevel) -> u8 {
    match level {
        HeadingLevel::H1 => 1,
        HeadingLevel::H2 => 2,
        HeadingLevel::H3 => 3,
        HeadingLevel::H4 => 4,
        HeadingLevel::H5 => 5,
        HeadingLevel::H6 => 6,
    }
}

fn direct_files(paths: &BTreeSet<String>, directory: &str) -> BTreeSet<String> {
    paths
        .iter()
        .filter(|path| parent_path(path) == Some(directory))
        .map(|path| file_name(path).to_owned())
        .collect()
}

fn element_catalog_entries(
    paths: &BTreeSet<String>,
    directory: &str,
    attribute: &str,
) -> BTreeSet<String> {
    if !matches!(attribute, "data" | "info") {
        return direct_files(paths, directory);
    }
    let prefix = format!("{directory}/");
    paths
        .iter()
        .filter_map(|path| {
            let relative = path.strip_prefix(&prefix)?;
            let segments: Vec<&str> = relative.split('/').collect();
            match segments.as_slice() {
                [file] => Some((*file).to_owned()),
                [role, _file] => Some(format!("{role}/")),
                [role, collection, ..] => Some(format!("{role}/{collection}/")),
                [] => None,
            }
        })
        .collect()
}

fn physical_element(semantic: &str) -> &str {
    match semantic {
        "code" => "_code",
        "data" => "_data",
        "info" => "_info",
        _ => semantic,
    }
}

fn has_descendant(paths: &BTreeSet<String>, directory: &str) -> bool {
    paths.iter().any(|path| is_descendant(path, directory))
}

fn is_descendant(path: &str, directory: &str) -> bool {
    path.strip_prefix(directory)
        .is_some_and(|suffix| suffix.starts_with('/'))
}

fn child_path(parent: &str, child: &str) -> String {
    if parent.is_empty() {
        child.to_owned()
    } else {
        format!("{parent}/{child}")
    }
}

fn parent_path(path: &str) -> Option<&str> {
    path.rsplit_once('/').map(|(parent, _)| parent)
}

fn file_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn module_name(module: &str) -> &str {
    if module.is_empty() { "." } else { module }
}

pub(crate) fn substantive_payload(value: &str) -> bool {
    let text = value.trim_matches(|c: char| !c.is_alphanumeric());
    !text.is_empty()
        && !PLACEHOLDERS
            .iter()
            .any(|marker| text.eq_ignore_ascii_case(marker))
}

pub(crate) fn passive_markdown(bytes: &[u8]) -> bool {
    passive_publication(bytes, false)
}

pub(crate) fn passive_publication(bytes: &[u8], illustrative: bool) -> bool {
    let Ok(source) = std::str::from_utf8(bytes) else {
        return false;
    };
    if source.len() > 4 * 1024 * 1024
        || source.contains('\0')
        || source
            .trim_start_matches('\u{feff}')
            .trim_start()
            .starts_with("#!")
    {
        return false;
    }
    // Markdown also parses complete programs as paragraphs. Unquoted
    // source delimiters make a passive reading uncertain. Inline code
    // spans are literal examples, never evidence of execution.
    let mut open = false;
    let mut example = false;
    for event in Parser::new_ext(source, Options::all()) {
        match event {
            Event::Start(Tag::CodeBlock(pulldown_cmark::CodeBlockKind::Fenced(language)))
                if illustrative && matches!(language.as_ref(), "go" | "rust" | "text") =>
            {
                example = true;
            }
            Event::End(TagEnd::CodeBlock) => example = false,
            Event::Text(_) if example => {}
            Event::Html(_) | Event::InlineHtml(_) | Event::Start(Tag::CodeBlock(_)) => {
                return false;
            }
            Event::Text(text) => {
                open |= text.contains('{');
                if (open && text.contains('}'))
                    || text.contains("!(")
                    || text.trim_start().starts_with("#!")
                {
                    return false;
                }
            }
            _ => {}
        }
    }
    true
}

pub(crate) enum PublicationError {
    Invalid(&'static str),
    Unresolved(&'static str),
}

/// Section names and multiplicities for this immutable source view only.
pub(crate) type PublicationAnchors = BTreeMap<String, BTreeMap<String, usize>>;

fn section_anchors(document: &MarkdownDocument) -> BTreeMap<String, usize> {
    let mut anchors = BTreeMap::new();
    for heading in &document.headings {
        let id = heading.anchor.clone().unwrap_or_else(|| {
            heading
                .text
                .to_lowercase()
                .split_whitespace()
                .map(|word| {
                    word.chars()
                        .filter(|c| c.is_alphanumeric() || matches!(c, '-' | '_'))
                        .collect::<String>()
                })
                .filter(|word| !word.is_empty())
                .collect::<Vec<_>>()
                .join("-")
        });
        if !id.is_empty() {
            *anchors.entry(id).or_default() += 1;
        }
    }
    anchors
}

fn check_publication_section(
    target: &str,
    fragment: &str,
    files: &BTreeMap<String, Vec<u8>>,
    anchors: &mut PublicationAnchors,
) -> Result<(), PublicationError> {
    if Path::new(target)
        .extension()
        .and_then(std::ffi::OsStr::to_str)
        != Some("md")
        || fragment.contains('%')
    {
        return Err(PublicationError::Unresolved(
            "unsupported publication fragment syntax or target",
        ));
    }
    if !anchors.contains_key(target) {
        let bytes = files
            .get(target)
            .ok_or(PublicationError::Invalid("missing section target"))?;
        let text = std::str::from_utf8(bytes)
            .map_err(|_| PublicationError::Invalid("non-UTF-8 section target"))?;
        let doc =
            MarkdownDocument::parse_markdown(text, true).map_err(PublicationError::Unresolved)?;
        anchors.insert(target.to_owned(), section_anchors(&doc));
    }
    match anchors[target].get(fragment) {
        Some(1) => Ok(()),
        Some(_) => Err(PublicationError::Unresolved(
            "ambiguous publication section",
        )),
        None => Err(PublicationError::Invalid(
            "publication section does not resolve",
        )),
    }
}

/// Publications share the bounded parser and relative reference resolver with
/// companion documents, but have no compulsory companion headings or catalog.
pub(crate) fn inspect_publication(
    source: &str,
    path: &str,
    files: &BTreeMap<String, Vec<u8>>,
    required: &[String],
    anchors: &mut PublicationAnchors,
) -> Result<Vec<String>, PublicationError> {
    let document =
        MarkdownDocument::parse_markdown(source, true).map_err(PublicationError::Unresolved)?;
    if !anchors.contains_key(path) {
        anchors.insert(path.to_owned(), section_anchors(&document));
    }
    if !document
        .paragraphs
        .iter()
        .any(|p| substantive_payload(&p.text))
    {
        return Err(PublicationError::Invalid(
            "publication contains no substantive prose",
        ));
    }
    let headings = document
        .headings
        .iter()
        .map(|h| h.text.as_str())
        .collect::<BTreeSet<_>>();
    if required
        .iter()
        .any(|name| !headings.contains(name.as_str()))
    {
        return Err(PublicationError::Invalid(
            "required publication heading is missing",
        ));
    }
    let mut references = BTreeSet::new();
    for link in &document.links {
        if link.starts_with("https://")
            || link.starts_with("http://")
            || link.starts_with("mailto:")
        {
            continue;
        }
        let (relative, fragment) = link
            .split_once('#')
            .map_or((link.as_str(), None), |(p, f)| (p, Some(f)));
        if relative.contains(':') || relative.starts_with("//") {
            return Err(PublicationError::Unresolved(
                "unsupported publication link scheme",
            ));
        }
        let target = if relative.is_empty() && fragment.is_some() {
            path.to_owned()
        } else {
            resolve_relative(path, relative)
                .filter(|target| files.contains_key(target))
                .ok_or(PublicationError::Invalid(
                    "publication reference does not resolve",
                ))?
        };
        if let Some(section) = fragment.filter(|f| !f.is_empty()) {
            check_publication_section(&target, section, files, anchors)?;
        }
        if target != path {
            references.insert(target);
        }
    }
    Ok(references.into_iter().collect())
}

fn is_substantive(value: &str) -> bool {
    value.chars().any(char::is_alphanumeric)
}

fn contains_phrase(text: &str, phrase: &str) -> bool {
    text.match_indices(phrase).any(|(start, matched)| {
        let end = start + matched.len();
        let before = text[..start].chars().next_back();
        let after = text[end..].chars().next();
        before.is_none_or(|character| !character.is_ascii_alphanumeric())
            && after.is_none_or(|character| !character.is_ascii_alphanumeric())
    })
}

fn is_external_or_fragment(link: &str) -> bool {
    link.starts_with('#') || link.contains("://") || link.starts_with("mailto:")
}

fn resolve_relative(source_path: &str, link: &str) -> Option<String> {
    if is_external_or_fragment(link) {
        return None;
    }
    let link = link.split(['#', '?']).next().unwrap_or(link);
    if link.is_empty() || link.contains('\\') {
        return None;
    }
    let base = Path::new(source_path)
        .parent()
        .unwrap_or_else(|| Path::new(""));
    let combined = base.join(link);
    let mut segments = Vec::new();
    for component in combined.components() {
        match component {
            Component::Normal(segment) => segments.push(segment.to_string_lossy().into_owned()),
            Component::ParentDir => {
                segments.pop()?;
            }
            Component::CurDir => {}
            Component::Prefix(_) | Component::RootDir => return None,
        }
    }
    Some(segments.join("/"))
}

fn authoritative_relationships(
    contract: &ModuleContract,
) -> BTreeMap<String, BTreeSet<ResolvedRelationshipType>> {
    let mut relationships = BTreeMap::<String, BTreeSet<ResolvedRelationshipType>>::new();
    for requirement in contract.requires() {
        relationships
            .entry(requirement.provider().to_owned())
            .or_default()
            .insert(ResolvedRelationshipType::DependsOn);
    }
    for relationship in contract.relationships() {
        relationships
            .entry(relationship.target().to_owned())
            .or_default()
            .insert(ResolvedRelationshipType::Verifies);
    }
    relationships
}

fn dependency_cycle(contracts: &[(String, String, Vec<String>)]) -> Option<Vec<String>> {
    let adjacency: BTreeMap<&str, Vec<&str>> = contracts
        .iter()
        .map(|(_, id, dependencies)| {
            (
                id.as_str(),
                dependencies.iter().map(String::as_str).collect(),
            )
        })
        .collect();
    let mut states = HashMap::new();
    for start in adjacency.keys().copied() {
        if states.contains_key(start) {
            continue;
        }
        states.insert(start, VisitState::Visiting);
        let mut path = vec![start];
        let mut stack = vec![(start, 0_usize)];
        while let Some(&(node, next_offset)) = stack.last() {
            let dependencies = adjacency.get(node).map_or(&[][..], Vec::as_slice);
            let Some(&dependency) = dependencies.get(next_offset) else {
                states.insert(node, VisitState::Complete);
                stack.pop();
                path.pop();
                continue;
            };
            if let Some(last) = stack.last_mut() {
                last.1 += 1;
            }
            if !adjacency.contains_key(dependency) {
                continue;
            }
            match states
                .get(dependency)
                .copied()
                .unwrap_or(VisitState::Unseen)
            {
                VisitState::Unseen => {
                    states.insert(dependency, VisitState::Visiting);
                    path.push(dependency);
                    stack.push((dependency, 0));
                }
                VisitState::Visiting => {
                    let start = path.iter().position(|candidate| *candidate == dependency)?;
                    let mut cycle: Vec<String> = path[start..]
                        .iter()
                        .map(|candidate| (*candidate).to_owned())
                        .collect();
                    cycle.push(dependency.to_owned());
                    return Some(cycle);
                }
                VisitState::Complete => {}
            }
        }
    }
    None
}

#[derive(Clone, Copy)]
enum VisitState {
    Unseen,
    Visiting,
    Complete,
}

/// Explains why repository-bound documentation evaluation could not complete.
#[derive(Debug)]
pub enum DocumentationEvaluationError {
    /// A stabilized file could not be reread.
    Io {
        /// Absolute path used for the read.
        path: PathBuf,
        /// Underlying filesystem failure.
        source: std::io::Error,
    },
    /// Reread bytes did not match the stabilized snapshot.
    SnapshotMismatch(Box<str>),
    /// A canonical finding could not be constructed.
    Finding(FindingError),
}

impl Display for DocumentationEvaluationError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, source } => {
                write!(formatter, "failed to read {}: {source}", path.display())
            }
            Self::SnapshotMismatch(path) => write!(
                formatter,
                "documentation input `{path}` does not match the stabilized snapshot"
            ),
            Self::Finding(error) => {
                write!(
                    formatter,
                    "documentation finding normalization failed: {error}"
                )
            }
        }
    }
}

impl Error for DocumentationEvaluationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Finding(error) => Some(error),
            Self::SnapshotMismatch(_) => None,
        }
    }
}
