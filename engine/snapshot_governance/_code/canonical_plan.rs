//! Automatic canonical discovery uses the same reviewed proposal and transactional owner as onboarding.
use super::{
    BootstrapError, BootstrapGovernanceState, MigrationOperation, OnboardingAuthorityFile,
    OnboardingMode, OnboardingOptions, OnboardingProposal, Value, component_id,
    discover_repository_onboarding, invalid, json, observe_governance, observed_source,
    validate_configuration_mode,
};
use crate::contract_coherency::ModuleContract;
use crate::evaluation::RuleExecutionState;
use std::collections::BTreeMap;
use std::path::Path;

/// A repeated discovery never fabricates an executable migration or receipt.
#[derive(Debug)]
pub enum CanonicalDiscovery {
    /// Exact executable inputs still require review and authorization.
    Proposed(Box<OnboardingProposal>),
    /// The current repository requires no structural edits.
    Unchanged(Value),
}

/// Discovers a physical migration without an operator-supplied operation inventory.
/// The initial source adapter accepts a standalone Rust crate. Reinspection
/// applies to physical Draft.5 repositories regardless of implementation language.
/// # Errors
/// Refuses unsupported layouts, competing authority and unstable observations.
pub fn discover_canonical_migration(
    root: impl AsRef<Path>,
) -> Result<CanonicalDiscovery, BootstrapError> {
    let root = root.as_ref();
    let (files, fingerprint) = observed_source(root)?;
    match observe_governance(&files).0 {
        BootstrapGovernanceState::Declared => inspect_existing(root, &files, &fingerprint),
        BootstrapGovernanceState::Absent => {
            let options = standalone_rust(&files)?;
            let proposal = discover_repository_onboarding(root, &options)?;
            if proposal.source_fingerprint != fingerprint {
                return Err(invalid(
                    "STALE_SOURCE: repository changed during automatic discovery",
                ));
            }
            Ok(CanonicalDiscovery::Proposed(Box::new(proposal)))
        }
        BootstrapGovernanceState::Invalid => Err(invalid(
            "EXISTING_AUTHORITY_REQUIRES_REPAIR: preserve partial repository governance",
        )),
    }
}

fn inspect_existing(
    root: &Path,
    files: &BTreeMap<String, Vec<u8>>,
    fingerprint: &str,
) -> Result<CanonicalDiscovery, BootstrapError> {
    let configuration = files
        .get(crate::control_layout::PROJECT_CONFIGURATION_PATH)
        .ok_or_else(|| invalid("Missing physical repository configuration"))?;
    validate_configuration_mode(
        &serde_json::from_slice(configuration).map_err(invalid)?,
        OnboardingMode::Canonical,
    )?;
    let contract = files
        .get("contract.json")
        .ok_or_else(|| invalid("Missing root contract"))?;
    let contract = ModuleContract::from_json_str(std::str::from_utf8(contract).map_err(invalid)?)
        .map_err(invalid)?;
    if contract
        .ecosystem()
        .is_none_or(|e| e.standard().edition() != crate::standard::DOCS_EDITION)
    {
        return Err(invalid(
            "EDITION_CHANGE_REQUIRED: preserve the existing Standard binding",
        ));
    }
    let audit = crate::audit::audit_repository(root).map_err(invalid)?;
    let pending = audit
        .findings()
        .iter()
        .filter(|f| crate::documentation::pending_explanation(f))
        .collect::<Vec<_>>();
    for (id, count) in [("REPO-MODULE-001", 0), ("REPO-DOCS-001", pending.len())] {
        let expected = if count == 0 {
            RuleExecutionState::Passed
        } else {
            RuleExecutionState::Failed
        };
        if !audit.rules().iter().any(|rule| {
            rule.rule_id() == id && rule.state() == expected && rule.finding_count() == count
        }) {
            return Err(invalid(format!(
                "CANONICAL_REVIEW_REQUIRED: {id} has unresolved structural findings or unavailable evaluation"
            )));
        }
    }
    if observed_source(root)?.1 != fingerprint {
        return Err(invalid(
            "STALE_SOURCE: repository changed during structural inspection",
        ));
    }
    Ok(CanonicalDiscovery::Unchanged(json!({
        "state":"STRUCTURALLY_UNCHANGED","source_fingerprint":fingerprint,
        "audit_snapshot":audit.snapshot_fingerprint(),"operations":[],
        "outstanding_readme_explanations":pending,"certification":"NOT_ESTABLISHED",
        "project_code_execution":"NOT_RUN"
    })))
}

fn standalone_rust(files: &BTreeMap<String, Vec<u8>>) -> Result<OnboardingOptions, BootstrapError> {
    let mut inputs = files
        .iter()
        .filter(|(path, _)| path.as_str() != "README.md");
    let (source, bytes) = inputs
        .next()
        .filter(|(path, _)| Path::new(path).extension().is_some_and(|ext| ext == "rs"))
        .ok_or_else(|| invalid("UNSUPPORTED_TRANSFORMATION: expected a standalone Rust crate"))?;
    if inputs.next().is_some() {
        return Err(invalid(
            "UNSUPPORTED_TRANSFORMATION: additional source or configuration requires reference reconciliation",
        ));
    }
    let name = source
        .rsplit('/')
        .next()
        .ok_or_else(|| invalid("Missing source name"))?;
    let stem = name
        .strip_suffix(".rs")
        .ok_or_else(|| invalid("Missing .rs extension"))?;
    let ast = syn::parse_file(std::str::from_utf8(bytes).map_err(invalid)?).map_err(invalid)?;
    let mut guard = RelocationGuard::default();
    syn::visit::Visit::visit_file(&mut guard, &ast);
    if guard.ambiguous || ast.items.is_empty() || component_id(stem).is_empty() {
        return Err(invalid(
            "UNSUPPORTED_TRANSFORMATION: ambiguous crate identity or location-sensitive Rust syntax",
        ));
    }
    let display = stem.replace('_', " ");
    let id = format!("PF-{}", component_id(stem));
    let contract: ModuleContract = serde_json::from_value(json!({
        "$schema":"urn:fortress:schema:v8:module-contract","schema_version":8,
        "id":id,"display_name":display,
        "ecosystem":{"repository_grammar":1,"standard":{"id":"STD-FORTRESS-ENGINEERING","edition":crate::standard::DOCS_EDITION}},
        "provides":[],"requires":[],"relationships":[],"constraints":[],"guarantees":[],
        "features":[],"behavior":[],"file_responsibilities":{(name):"Contain the standalone Rust crate source."}
    })).map_err(invalid)?;
    let destination = format!("_code/{name}");
    let mut options = OnboardingOptions::new(Some(id), Some(display))
        .with_mode(OnboardingMode::Canonical)
        .with_authority_files(vec![OnboardingAuthorityFile {
            path: "contract.json".into(),
            content: contract.to_canonical_json().map_err(invalid)?,
        }]);
    if source != &destination {
        options = options.with_source_operations(vec![MigrationOperation::MovePath {
            source: source.clone(),
            destination,
            preimage: bytes.clone(),
        }]);
    }
    Ok(options)
}

#[derive(Default)]
struct RelocationGuard {
    ambiguous: bool,
}
impl<'ast> syn::visit::Visit<'ast> for RelocationGuard {
    fn visit_item_mod(&mut self, item: &'ast syn::ItemMod) {
        self.ambiguous |= item.content.is_none();
        syn::visit::visit_item_mod(self, item);
    }
    fn visit_macro(&mut self, _: &'ast syn::Macro) {
        self.ambiguous = true;
    }
    fn visit_attribute(&mut self, _: &'ast syn::Attribute) {
        self.ambiguous = true;
    }
}
