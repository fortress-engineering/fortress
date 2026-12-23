//! Automatic canonical discovery uses the same reviewed proposal and transactional owner as onboarding.
use super::{
    BootstrapError, BootstrapGovernanceState, MigrationOperation, OnboardingAuthorityFile,
    OnboardingMode, OnboardingOptions, OnboardingProposal, Value, component_id,
    discover_repository_onboarding, invalid, json, observe_governance, observed_source,
    validate_configuration_mode,
};
use crate::contract_coherency::ModuleContract;
use crate::evaluation::RuleExecutionState;
use std::collections::{BTreeMap, BTreeSet};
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
/// Supports standalone Rust, single-target Cargo packages with no dependencies, flat Go modules and closed Go applications, bounded Python libraries and passive Markdown. Reinspection
/// applies to physical Draft.5 and Draft.6 repositories regardless of implementation language.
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
            let options = discover_layout(&files)?;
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

/// Recover an automatic root Go migration's exact source pair for an external
/// observation host. The caller must independently authorize any code execution.
/// # Errors
/// Rejects stale targets, mismatched reviews and unsupported source layouts.
pub fn reviewed_go_sources(
    root: &Path,
    pin: &str,
) -> Result<(super::SourceView, super::SourceView), BootstrapError> {
    let proposal = load_go_review(root, pin)?;
    let plan = proposal
        .migration_plan
        .as_ref()
        .ok_or_else(|| invalid("Missing migration plan"))?;
    let (actual, _) = super::observe_onboarding_target(root, plan, pin)?;
    let original = go_preimage(&proposal, &actual)?;
    Ok((original, actual))
}

fn load_go_review(root: &Path, pin: &str) -> Result<OnboardingProposal, BootstrapError> {
    let path = super::ControlLayout::standard()
        .onboarding_proposal_path(pin)
        .ok_or_else(|| invalid("Invalid onboarding proposal digest"))?;
    let proposal =
        OnboardingProposal::from_json_str(&super::load_onboarding_record(&root.join(path))?)?;
    if proposal.digest() != pin
        || !proposal.is_ready()
        || proposal.mode != OnboardingMode::Canonical
    {
        return Err(invalid("Expected a ready pinned canonical migration"));
    }
    Ok(proposal)
}

fn go_preimage(
    proposal: &OnboardingProposal,
    target: &super::SourceView,
) -> Result<super::SourceView, BootstrapError> {
    let mut files = target.files().clone();
    for operation in &proposal.operations {
        let (path, postimage) = operation.destination().ok_or_else(unsupported_go_layout)?;
        if files.remove(path).as_deref() != Some(postimage) {
            return Err(invalid("Migration postimage mismatch"));
        }
    }
    for operation in &proposal.operations {
        if let Some((path, bytes)) = operation.original()
            && files.insert(path.to_owned(), bytes.to_vec()).is_some()
        {
            return Err(invalid("Overlapping migration preimages"));
        }
    }
    let original = super::SourceView::from_bytes(files).map_err(invalid)?;
    if original.digest() != proposal.base_source_ref
        || original.files().len() != proposal.source_inventory.len()
        || proposal.source_inventory.iter().any(|entry| {
            original.files().get(&entry.path).is_none_or(|bytes| {
                bytes.len() != entry.byte_count
                    || super::sha256_bytes(bytes) != entry.content_digest
            })
        })
    {
        return Err(invalid("Original inventory differs from reviewed source"));
    }
    if !original.files().contains_key("go.mod")
        || !target.files().contains_key("_code/go.mod")
        || super::canonical(&discover_layout(original.files())?)?
            != super::canonical(&proposal.request)?
    {
        return Err(unsupported_go_layout());
    }
    Ok(original)
}

/// Project the current canonical tree back onto its reviewed Go distribution paths.
/// Only unchanged layout transformations may be inverted. Ordinary source edits
/// come from the live tree and must reproduce the same automatic filing decisions.
/// # Errors
/// Refuses missing inputs, changed authority or dependency placement, unresolved
/// structural findings, stale documentation and non-round-tripping content.
pub fn canonical_go_distribution(
    root: &Path,
    pin: &str,
) -> Result<(super::SourceView, Value), BootstrapError> {
    let proposal = load_go_review(root, pin)?;
    let (current, fingerprint) = observed_source(root)?;
    let inspected = inspect_existing(root, &current, &fingerprint)?;
    let CanonicalDiscovery::Unchanged(inspection) = inspected else {
        return Err(unsupported_go_layout());
    };
    let mut target = current.clone();
    let mut edits = Tree::new();
    for op in &proposal.operations {
        let (dest, reviewed) = op.destination().ok_or_else(unsupported_go_layout)?;
        let live = target.get_mut(dest).ok_or_else(unsupported_go_layout)?;
        if live == reviewed {
            continue;
        }
        match op {
            MigrationOperation::MovePath { source, .. }
                if Path::new(source).extension().is_some_and(|ext| ext == "go") =>
            {
                edits.insert(source.clone(), live.clone());
            }
            MigrationOperation::CreateFile { .. }
                if dest.split('/').any(|part| part == "_docs") => {}
            _ => {
                return Err(invalid(format!(
                    "Changed Go distribution mapping at {dest}"
                )));
            }
        }
        *live = reviewed.to_vec();
    }
    let target = super::SourceView::from_bytes(target).map_err(invalid)?;
    let plan = proposal
        .migration_plan
        .as_ref()
        .ok_or_else(unsupported_go_layout)?;
    if target.digest() != plan.target_source_ref() {
        return Err(invalid(
            "Go distribution requires a reviewed source inventory",
        ));
    }
    let original = go_preimage(&proposal, &target)?;
    let mut files = original.files().clone();
    files.extend(edits);
    let mut options = proposal.request.clone();
    for operation in &mut options.source_operations {
        if let MigrationOperation::MovePath {
            source,
            destination,
            preimage,
        } = operation
        {
            let content = current.get(destination).ok_or_else(unsupported_go_layout)?;
            if files.get(source) != Some(content) {
                return Err(invalid("Go distribution path differs from live source"));
            }
            preimage.clone_from(content);
        }
    }
    if super::canonical(&discover_layout(&files)?)? != super::canonical(&options)? {
        return Err(invalid(
            "Go distribution would change the reviewed package or dependency layout",
        ));
    }
    let module = go_module_path(
        std::str::from_utf8(files.get("go.mod").ok_or_else(unsupported_go_layout)?)
            .map_err(invalid)?,
    )?
    .to_owned();
    let distribution = super::SourceView::from_bytes(files).map_err(invalid)?;
    let inventory = distribution
        .files()
        .iter()
        .map(|(path, bytes)| {
            json!({
                "path":path,"byte_count":bytes.len(),"content_digest":super::sha256_bytes(bytes)
            })
        })
        .collect::<Vec<_>>();
    let source = super::SourceView::from_bytes(current).map_err(invalid)?;
    let report = json!({"status":"GO_DISTRIBUTION_PREVIEW","proposal_digest":pin,
        "source_ref":source.digest(),"distribution_ref":distribution.digest(),
        "matches_original":distribution==original,"module":module,"files":inventory,
        "outstanding_readme_structure":inspection["outstanding_readme_structure"],
        "outstanding_readme_explanations":inspection["outstanding_readme_explanations"],
        "certification":"NOT_ESTABLISHED","project_code_execution":"NOT_RUN",
        "publication":"NOT_PERFORMED"});
    Ok((distribution, report))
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
        .is_none_or(|e| !crate::standard::has_generated_docs(e.standard().edition()))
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
    let authored = audit
        .findings()
        .iter()
        .filter(|f| crate::documentation::authored_readme_debt(f))
        .collect::<Vec<_>>();
    for (id, count) in [
        ("REPO-MODULE-001", 0),
        ("REPO-DOCS-001", pending.len() + authored.len()),
    ] {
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
        "outstanding_readme_structure":authored,"outstanding_readme_explanations":pending,"certification":"NOT_ESTABLISHED",
        "project_code_execution":"NOT_RUN"
    })))
}

fn rust_sources(
    files: &Tree,
    package: Option<(&str, &str)>,
) -> Result<OnboardingOptions, BootstrapError> {
    let mut candidates = BTreeMap::new();
    let mut referenced = std::collections::BTreeSet::new();
    for (source, bytes) in files
        .iter()
        .filter(|(path, _)| path.as_str() != "README.md")
    {
        let children = direct_rust_modules(source, bytes)?;
        for child in &children {
            if !files.contains_key(child) || !referenced.insert(child.clone()) {
                return Err(invalid(format!(
                    "UNRESOLVED_MODULE: missing or multiply owned {child}"
                )));
            }
        }
        candidates.insert(source.clone(), children);
    }
    let mut roots = candidates.keys().filter(|path| !referenced.contains(*path));
    let root = roots
        .next()
        .ok_or_else(|| invalid("UNRESOLVED_MODULE: no crate root"))?;
    if roots.next().is_some() || candidates[root].len() != referenced.len() {
        return Err(invalid(
            "UNSUPPORTED_TRANSFORMATION: expected exactly one crate root and its direct sibling modules",
        ));
    }
    let stem = Path::new(root)
        .file_stem()
        .and_then(|s| s.to_str())
        .ok_or_else(|| invalid("Missing crate name"))?;
    if component_id(stem).is_empty() {
        return Err(invalid("Missing crate identity"));
    }
    let mut duties = BTreeMap::new();
    let mut moves = Vec::new();
    for source in candidates.keys() {
        let name = source
            .rsplit('/')
            .next()
            .ok_or_else(|| invalid("Missing Rust source name"))?;
        let duty = if source == root {
            if package.is_some() {
                "Contain the Rust crate root.".to_owned()
            } else {
                "Contain the standalone Rust crate source.".to_owned()
            }
        } else {
            format!("Contain the Rust module declared by the crate root {stem}.rs.")
        };
        duties.insert(name, duty);
        let destination = format!("_code/{name}");
        if source != &destination {
            moves.push(MigrationOperation::MovePath {
                source: source.clone(),
                destination,
                preimage: files[source].clone(),
            });
        }
    }
    if let Some((name, expected)) = package {
        if root != expected {
            return Err(invalid(
                "UNRESOLVED_MODULE: Cargo target does not own this graph",
            ));
        }
        return code_plan(name, &duties, moves);
    }
    code_plan(stem, &duties, moves)
}

fn code_plan(
    stem: &str,
    duties: &BTreeMap<&str, String>,
    moves: Vec<MigrationOperation>,
) -> Result<OnboardingOptions, BootstrapError> {
    let display = stem.replace('_', " ");
    let id = format!("PF-{}", component_id(stem));
    let contract: ModuleContract = serde_json::from_value(json!({
        "$schema":"urn:fortress:schema:v8:module-contract","schema_version":8,
        "id":id,"display_name":display,
        "ecosystem":{"repository_grammar":1,"standard":{"id":"STD-FORTRESS-ENGINEERING","edition":crate::standard::DOCS_EDITION}},
        "provides":[],"requires":[],"relationships":[],"constraints":[],"guarantees":[],
        "features":[],"behavior":[],"file_responsibilities":duties
    })).map_err(invalid)?;
    Ok(OnboardingOptions::new(Some(id), Some(display))
        .with_mode(OnboardingMode::Canonical)
        .with_authority_files(vec![OnboardingAuthorityFile {
            path: "contract.json".into(),
            content: contract.to_canonical_json().map_err(invalid)?,
        }])
        .with_source_operations(moves))
}

/// Only direct ordinary mod declarations are rebased here. The pre- and
/// post-move filenames are identical and all members remain siblings.
fn direct_rust_modules(source: &str, bytes: &[u8]) -> Result<Vec<String>, BootstrapError> {
    if Path::new(source).extension().is_none_or(|ext| ext != "rs") {
        return Err(invalid(format!(
            "UNSUPPORTED_TRANSFORMATION: additional configuration or input at {source}"
        )));
    }
    let text = std::str::from_utf8(bytes).map_err(invalid)?;
    crate::observation::admit_rust(text).map_err(invalid)?;
    crate::observation::input_retention::preflight_input(text.len()).map_err(invalid)?;
    let ast = syn::parse_file(text).map_err(invalid)?;
    let mut guard = RelocationGuard::default();
    let mut children = Vec::new();
    for item in &ast.items {
        if let syn::Item::Mod(module) = item
            && module.content.is_none()
            && module.attrs.is_empty()
        {
            let name = module.ident.to_string();
            let stem = name.strip_prefix("r#").unwrap_or(&name);
            let dir = source.rsplit_once('/').map_or("", |(p, _)| p);
            children.push(super::sibling(dir, &format!("{stem}.rs")));
        } else {
            syn::visit::Visit::visit_item(&mut guard, item);
        }
    }
    if guard.ambiguous || ast.items.is_empty() || !ast.attrs.is_empty() {
        return Err(invalid(format!(
            "UNSUPPORTED_TRANSFORMATION: ambiguous or location-sensitive Rust syntax in {source}"
        )));
    }
    Ok(children)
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

fn publication_edges(
    files: &BTreeMap<String, Vec<u8>>,
) -> Result<BTreeMap<String, Vec<String>>, BootstrapError> {
    use crate::documentation::{PublicationAnchors, PublicationError, inspect_publication};
    let mut anchors = PublicationAnchors::new();
    files
        .iter()
        .map(|(path, bytes)| {
            let source = std::str::from_utf8(bytes).map_err(invalid)?;
            let references = inspect_publication(source, path, files, &[], &mut anchors).map_err(
                |e| match e {
                    PublicationError::Invalid(reason) | PublicationError::Unresolved(reason) => {
                        invalid(format!("UNRESOLVED_REFERENCE: {path}: {reason}"))
                    }
                },
            )?;
            Ok((path.clone(), references))
        })
        .collect()
}

fn publication_declarations(target: &Tree) -> Result<Vec<Value>, BootstrapError> {
    use crate::filing::{
        FilingGrammar, FilingInventoryEntry, FilingSystemProfiles, FilingViolationKind,
        analyze_filing_structure,
    };
    let mut inventory = target.keys().cloned().collect::<Vec<_>>();
    inventory.extend(["contract.json".into(), "_docs/data_docs.md".into()]);
    if !target.contains_key("README.md") {
        inventory.push("README.md".into());
    }
    let model = analyze_filing_structure(
        &inventory,
        &FilingSystemProfiles::standard(),
        FilingGrammar::Universal,
    );
    // Only physical filing is knowable here. The onboarding evaluator must
    // still establish substantive content from the resulting contract and bytes.
    if model
        .violations()
        .iter()
        .any(|f| f.kind() != FilingViolationKind::UnestablishedContent)
    {
        return Err(invalid(format!(
            "UNSUPPORTED_TRANSFORMATION: invalid publication filing: {:?}",
            model.violations()
        )));
    }
    let scopes = model
        .inventory()
        .entries()
        .iter()
        .filter_map(FilingInventoryEntry::content_scope)
        .collect::<std::collections::BTreeSet<_>>();
    let content = scopes.into_iter().map(|scope|json!({"scope":scope,"responsibility":"Contain the observed Markdown collection.","representation":{"kind":"markdown"}})).collect::<Vec<_>>();
    Ok(content)
}

/// Relocate a single Markdown collection only if the same authored links
/// still resolve to precisely the corresponding files and valid anchors.
fn documentary_collection(
    files: &BTreeMap<String, Vec<u8>>,
) -> Result<OnboardingOptions, BootstrapError> {
    // Drop only the shared directory prefix, keeping every relative path
    // between publications intact, even when separate sections reuse a name.
    let mut pages = files.keys().filter(|path| path.as_str() != "README.md");
    let first = pages.next().ok_or_else(|| invalid("Missing publication"))?;
    let mut prefix = first.rsplit_once('/').map_or("", |(dir, _)| dir);
    for path in pages {
        while !prefix.is_empty()
            && !path
                .strip_prefix(prefix)
                .is_some_and(|tail| tail.starts_with('/'))
        {
            prefix = prefix.rsplit_once('/').map_or("", |(dir, _)| dir);
        }
    }
    let mut paths = BTreeMap::new();
    let mut target = BTreeMap::new();
    let mut moves = Vec::new();
    for (path, bytes) in files {
        let destination = if path == "README.md" {
            path.clone()
        } else {
            if !crate::documentation::passive_markdown(bytes) {
                return Err(invalid(format!(
                    "UNSUPPORTED_TRANSFORMATION: {path} requires a reviewed content representation"
                )));
            }
            let name = if prefix.is_empty() {
                path.as_str()
            } else {
                path.strip_prefix(prefix)
                    .and_then(|tail| tail.strip_prefix('/'))
                    .ok_or_else(|| invalid("Missing publication name"))?
            };
            let new_path = format!("_data/document/{name}");
            if *path != new_path {
                moves.push(MigrationOperation::MovePath {
                    source: path.clone(),
                    destination: new_path.clone(),
                    preimage: bytes.clone(),
                });
            }
            new_path
        };
        if target.insert(destination.clone(), bytes.clone()).is_some() {
            return Err(invalid(format!("AMBIGUOUS_DESTINATION: {destination}")));
        }
        paths.insert(path.clone(), destination);
    }
    if target.keys().all(|p| p == "README.md") {
        return Err(invalid(
            "UNSUPPORTED_TRANSFORMATION: no publication files identified",
        ));
    }
    let before = publication_edges(files)?;
    let after = publication_edges(&target)?;
    for (source, links) in before {
        let mut mapped = links
            .iter()
            .map(|path| paths[path].clone())
            .collect::<Vec<_>>();
        mapped.sort();
        if after.get(&paths[&source]) != Some(&mapped) {
            return Err(invalid(format!("REFERENCE_CHANGED: {source}")));
        }
    }
    let content = publication_declarations(&target)?;
    let display = "Documents";
    let id = "PF-DOCUMENTS";
    let contract:ModuleContract=serde_json::from_value(json!({
        "$schema":crate::contract_coherency::CONTENT_CONTRACT_SCHEMA,"schema_version":5,
        "id":id,"display_name":display,
        "ecosystem":{"repository_grammar":1,"standard":{"id":"STD-FORTRESS-ENGINEERING","edition":crate::standard::DOCS_EDITION}},
        "provides":[],"requires":[],"relationships":[],"constraints":[],"guarantees":[],
        "features":[],"behavior":[],
        "content":content
    })).map_err(invalid)?;
    Ok(
        OnboardingOptions::new(Some(id.into()), Some(display.into()))
            .with_mode(OnboardingMode::Canonical)
            .with_source_operations(moves)
            .with_authority_files(vec![OnboardingAuthorityFile {
                path: "contract.json".into(),
                content: contract.to_canonical_json().map_err(invalid)?,
            }]),
    )
}

/// A closed, line-preserving subset of Wercker's Go script steps. Every
/// recognized command executes in the new module root. The engine never runs it.
fn wercker_go_steps(bytes: &[u8]) -> Result<Vec<u8>, BootstrapError> {
    let unknown = || invalid("UNSUPPORTED_TRANSFORMATION: unresolved Wercker build steps");
    let source = std::str::from_utf8(bytes).map_err(invalid)?;
    if source.len() > 65536
        || source.chars().any(|c| {
            c.is_control() && c != '\n' && c != '\r'
                || matches!(c, '\u{85}' | '\u{2028}' | '\u{2029}')
        })
    {
        return Err(unknown());
    }
    let mut output = String::new();
    let mut header = ["box: golang", "build:", "  steps:"].into_iter();
    let mut state = 0;
    let mut commands = 0;
    let mut setup = false;
    for raw in source.split_inclusive('\n') {
        let line = raw
            .strip_suffix("\r\n")
            .or_else(|| raw.strip_suffix('\n'))
            .unwrap_or(raw);
        if line.contains('\r') {
            return Err(unknown());
        }
        if line.trim_matches(' ').is_empty()
            || (line.trim_start_matches(' ').starts_with('#') && !line.starts_with("          "))
        {
            output.push_str(raw);
            continue;
        }
        if let Some(expected) = header.next() {
            if expected != line {
                return Err(unknown());
            }
        } else {
            match (state, line) {
                (0, "    - setup-go-workspace") if !setup && commands == 0 => setup = true,
                (0, "    - script:") => state = 1,
                (1, name)
                    if name.strip_prefix("        name: ").is_some_and(|title| {
                        title.starts_with(|c: char| c.is_ascii_alphabetic())
                            && title
                                .bytes()
                                .all(|c| c.is_ascii_alphanumeric() || b" -_".contains(&c))
                    }) =>
                {
                    state = 2;
                }
                (2, "        code: |") => state = 3,
                (
                    3,
                    "          go get"
                    | "          go build ./..."
                    | "          go test ./..."
                    | "          go vet ./..."
                    | "          go install ./...",
                ) => {
                    output.push_str("          cd _code && ");
                    output.push_str(&raw[10..]);
                    commands += 1;
                    state = 0;
                    continue;
                }
                _ => return Err(unknown()),
            }
        }
        output.push_str(raw);
    }
    if commands == 0 || state != 0 {
        return Err(unknown());
    }
    Ok(output.into_bytes())
}

fn go_project(
    files: &Tree,
    manifest: &str,
    bytes: &[u8],
) -> Result<OnboardingOptions, BootstrapError> {
    if manifest != "go.mod" {
        return flat_go_module(files, manifest, bytes);
    }
    let mut inputs = Tree::new();
    for (name, content) in files {
        match name.as_str() {
            "LICENSE" | "LICENSE.md" | "wercker.yml" => (),
            _ => {
                inputs.insert(name.clone(), content.clone());
            }
        }
    }
    let mut plan = if inputs.keys().any(|p| p.contains('/')) {
        if files.contains_key("wercker.yml") {
            return Err(unsupported_go_layout());
        }
        go_application(&inputs, bytes)?
    } else {
        flat_go_module(&inputs, manifest, bytes)?
    };
    if let Some(workflow) = files.get("wercker.yml") {
        let [authority] = plan.authority_files.as_mut_slice() else {
            return Err(unsupported_go_layout());
        };
        let mut contract: Value = serde_json::from_str(&authority.content).map_err(invalid)?;
        contract["ecosystem"]["standard"]["edition"] = json!(crate::standard::CI_EDITION);
        authority.content = serde_json::from_value::<ModuleContract>(contract)
            .map_err(invalid)?
            .to_canonical_json()
            .map_err(invalid)?;
        let mut operations = std::mem::take(&mut plan.source_operations);
        operations.push(MigrationOperation::ReplaceFile {
            path: "wercker.yml".into(),
            preimage: workflow.clone(),
            postimage: wercker_go_steps(workflow)?,
        });
        plan = plan.with_source_operations(operations);
    }
    Ok(plan)
}

/// Preserve one Go package as a physical unit with its own manifest. This is
/// a filing decision only. Package semantics still require the native worker.
fn flat_go_module(
    files: &BTreeMap<String, Vec<u8>>,
    manifest: &str,
    bytes: &[u8],
) -> Result<OnboardingOptions, BootstrapError> {
    let module = go_module_path(std::str::from_utf8(bytes).map_err(invalid)?)?;
    let prefix = manifest
        .strip_suffix("go.mod")
        .ok_or_else(|| invalid("Missing go.mod"))?;
    let mut duties = BTreeMap::new();
    let mut moves = Vec::new();
    let mut package = None;
    let mut test_packages = std::collections::BTreeSet::new();
    for (path, bytes) in files {
        if path == "README.md" {
            continue;
        }
        let name = path
            .strip_prefix(prefix)
            .filter(|name| !name.contains('/'))
            .ok_or_else(|| invalid("UNSUPPORTED_TRANSFORMATION: expected one flat Go module"))?;
        let duty = if name == "go.mod" {
            "Declare the observed Go module path and any explicit language version."
        } else if Path::new(name).extension().is_some_and(|ext| ext == "go") {
            let text = std::str::from_utf8(bytes).map_err(invalid)?;
            if text.contains("//go:")
                || text.contains("// +build")
                || text.contains(r#""C""#)
                || text.contains("runtime.Caller")
                || text.contains("go:embed")
                || text.contains("#cgo")
                || text.trim().is_empty()
                || name.starts_with(['.', '_'])
            {
                return Err(invalid(format!(
                    "UNSUPPORTED_TRANSFORMATION: {name} requires native build context"
                )));
            }
            let declared = go_package_header(text).ok_or_else(|| {
                invalid(format!(
                    "UNSUPPORTED_TRANSFORMATION: incomplete Go package structure in {name}"
                ))
            })?;
            if name.ends_with("_test.go") {
                test_packages.insert(declared);
            } else if package
                .replace(declared)
                .is_some_and(|prior| prior != declared)
            {
                return Err(invalid(
                    "AMBIGUOUS_OWNERSHIP: multiple Go packages in the same directory",
                ));
            }
            "Contain Go source beside its original module manifest."
        } else {
            return Err(invalid(format!(
                "UNSUPPORTED_TRANSFORMATION: unresolved Go input {path}"
            )));
        };
        duties.insert(name, duty.to_owned());
        let destination = format!("_code/{name}");
        if path != &destination {
            moves.push(MigrationOperation::MovePath {
                source: path.clone(),
                destination,
                preimage: bytes.clone(),
            });
        }
    }
    let Some(package) = package else {
        return Err(invalid(
            "UNSUPPORTED_TRANSFORMATION: missing Go package source",
        ));
    };
    let external = format!("{package}_test");
    if test_packages
        .iter()
        .any(|name| *name != package && *name != external)
    {
        return Err(invalid(
            "AMBIGUOUS_OWNERSHIP: test files refer to a different Go package",
        ));
    }
    code_plan(module.rsplit('/').next().unwrap_or(module), &duties, moves)
}

/// Preserve an omitted Go version exactly. Reject additional directives such as
/// local replacements and toolchain requests without native resolution.
fn go_module_path(text: &str) -> Result<&str, BootstrapError> {
    let mut lines = text.lines().map(str::trim).filter(|line| !line.is_empty());
    let path = lines
        .next()
        .and_then(|line| line.strip_prefix("module "))
        .map(str::trim)
        .filter(|path| {
            path.split('/').all(|part| {
                !component_id(part).is_empty()
                    && part
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            })
        })
        .ok_or_else(|| invalid("UNSUPPORTED_TRANSFORMATION: unsupported Go module identity"))?;
    let Some(directive) = lines.next() else {
        return Ok(path);
    };
    let version = directive.strip_prefix("go 1.");
    if !version.is_some_and(|version| {
        version.split('.').count() <= 2
            && version
                .split('.')
                .all(|field| !field.is_empty() && field.bytes().all(|b| b.is_ascii_digit()))
    }) || lines.next().is_some()
    {
        return Err(invalid(
            "UNSUPPORTED_TRANSFORMATION: Go directives require separate resolution",
        ));
    }
    Ok(path)
}

type Tree = BTreeMap<String, Vec<u8>>;

type GoGraph = BTreeMap<String, BTreeSet<String>>;

fn unsupported_go_layout() -> BootstrapError {
    invalid(
        "UNSUPPORTED_TRANSFORMATION: expected one closed Go command with direct sibling library packages",
    )
}

// Import strings come only from parsed import specs, never comments, call
// arguments or identifiers. Require literal canonical paths without escapes.
fn local_go_imports(
    text: &str,
    module: &str,
    owner: &str,
    is_test_file: bool,
    edges: &mut BTreeSet<String>,
) -> Result<bool, BootstrapError> {
    let (tree, package) =
        crate::go_observation::go_file_syntax(text).ok_or_else(unsupported_go_layout)?;
    if !is_test_file && (owner.is_empty() != (package == "main")) {
        return Err(unsupported_go_layout());
    }
    let root = tree.root_node();
    let mut cursor = root.walk();
    for declaration in root
        .named_children(&mut cursor)
        .filter(|n| n.kind() == "import_declaration")
    {
        let mut pending = vec![declaration];
        while let Some(node) = pending.pop() {
            if node.kind() == "import_spec" {
                let path = node
                    .child_by_field_name("path")
                    .and_then(|n| text.get(n.byte_range()))
                    .ok_or_else(unsupported_go_layout)?;
                let value = path
                    .strip_prefix('"')
                    .and_then(|s| s.strip_suffix('"'))
                    .or_else(|| path.strip_prefix('`').and_then(|s| s.strip_suffix('`')))
                    .ok_or_else(unsupported_go_layout)?;
                if value == "C"
                    || value == module
                    || value.split('/').any(|part| {
                        part.is_empty()
                            || !part
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
                            || matches!(part, "." | "..")
                    })
                {
                    return Err(unsupported_go_layout());
                }
                if let Some(child) = value.strip_prefix(module).and_then(|s| s.strip_prefix('/')) {
                    if child != owner || !is_test_file || !package.ends_with("_test") {
                        edges.insert(child.to_owned());
                    }
                } else if value
                    .split('/')
                    .next()
                    .is_none_or(|first| first.contains('.'))
                {
                    return Err(invalid(format!(
                        "UNRESOLVED_MODULE: external Go import {value}"
                    )));
                }
            } else {
                let mut children = node.walk();
                pending.extend(node.named_children(&mut children).filter(|n| !n.is_extra()));
            }
        }
    }
    if is_test_file || !owner.is_empty() {
        return Ok(false);
    }
    let mut entries = root.named_children(&mut cursor).filter(|node| {
        node.kind() == "function_declaration"
            && node
                .child_by_field_name("name")
                .is_some_and(|n| text.get(n.byte_range()) == Some("main"))
    });
    let Some(entry) = entries.next() else {
        return Ok(false);
    };
    if entries.next().is_some()
        || entry.child_by_field_name("body").is_none()
        || entry.child_by_field_name("result").is_some()
        || entry.child_by_field_name("type_parameters").is_some()
        || entry.child_by_field_name("parameters").is_none_or(|args| {
            let mut walk = args.walk();
            args.named_children(&mut walk).any(|n| !n.is_extra())
        })
    {
        return Err(unsupported_go_layout());
    }
    Ok(true)
}

// Local replacements in a dependency's go.mod do not propagate. Each consuming
// module must bind the full reachable set while retaining direct vs indirect use.
fn go_closure(graph: &GoGraph, owner: &str) -> Result<BTreeSet<String>, BootstrapError> {
    let mut seen = BTreeSet::new();
    let mut pending: Vec<_> = graph[owner].iter().collect();
    while let Some(child) = pending.pop() {
        if child == owner {
            return Err(invalid("AMBIGUOUS_OWNERSHIP: cyclic Go package imports"));
        }
        if seen.insert(child.clone()) {
            pending.extend(graph.get(child).ok_or_else(|| {
                invalid(format!("UNRESOLVED_MODULE: missing Go package {child}"))
            })?);
        }
    }
    Ok(seen)
}

fn go_links(module: &str, owner: &str, graph: &GoGraph) -> Result<String, BootstrapError> {
    use std::fmt::Write as _;
    let closure = go_closure(graph, owner)?;
    if owner.is_empty() && closure.len() + 1 != graph.len() {
        return Err(unsupported_go_layout());
    }
    let mut links = String::new();
    let up = if owner.is_empty() { ".." } else { "../.." };
    for child in closure {
        let indirect = if graph[owner].contains(&child) {
            ""
        } else {
            " // indirect"
        };
        writeln!(links, "\nrequire {module}/{child} v0.0.0{indirect}").map_err(invalid)?;
        writeln!(links, "replace {module}/{child} => {up}/{child}/_code").map_err(invalid)?;
    }
    Ok(links)
}

fn go_groups(
    files: &Tree,
    module: &str,
) -> Result<(BTreeMap<String, Tree>, GoGraph), BootstrapError> {
    let mut groups = BTreeMap::<String, Tree>::new();
    let mut graph = GoGraph::new();
    let mut entry_count = 0;
    for (path, bytes) in files {
        if path == "go.mod" {
            continue;
        }
        let (owner, name) = path.split_once('/').unwrap_or(("", path));
        if !owner.is_empty()
            && (!crate::module_index::is_module_name(owner)
                || matches!(owner, "vendor" | "testdata")
                || owner
                    .strip_prefix('v')
                    .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())))
        {
            return Err(unsupported_go_layout());
        }
        if name.contains('/')
            || (name != "README.md" && Path::new(name).extension().is_none_or(|ext| ext != "go"))
        {
            return Err(unsupported_go_layout());
        }
        groups
            .entry(owner.into())
            .or_default()
            .insert(name.into(), bytes.clone());
        if name != "README.md"
            && local_go_imports(
                std::str::from_utf8(bytes).map_err(invalid)?,
                module,
                owner,
                name.ends_with("_test.go"),
                graph.entry(owner.into()).or_default(),
            )?
        {
            entry_count += 1;
        }
    }
    if entry_count != 1
        || !graph.contains_key("")
        || graph.len() != groups.len()
        || graph.len() > 64
    {
        return Err(unsupported_go_layout());
    }
    Ok((groups, graph))
}

fn go_application(files: &Tree, manifest: &[u8]) -> Result<OnboardingOptions, BootstrapError> {
    let text = std::str::from_utf8(manifest).map_err(invalid)?;
    let module = go_module_path(text)?;
    if !module
        .split('/')
        .next()
        .is_some_and(|host| host.contains('.'))
        || !text.lines().any(|l| l.trim() == "go 1.22")
    {
        return Err(unsupported_go_layout());
    }
    let (mut groups, graph) = go_groups(files, module)?;
    let mut root = groups.remove("").ok_or_else(unsupported_go_layout)?;
    root.insert("go.mod".into(), manifest.to_vec());
    let mut options = flat_go_module(&root, "go.mod", manifest)?;
    let id = options
        .project_id
        .as_ref()
        .ok_or_else(unsupported_go_layout)?;
    let mut moves = std::mem::take(&mut options.source_operations);
    let original = moves
        .iter_mut()
        .find(|op| matches!(op,MigrationOperation::MovePath{source,..} if source=="go.mod"))
        .ok_or_else(unsupported_go_layout)?;
    *original = MigrationOperation::MoveAndEdit {
        source: "go.mod".into(),
        destination: "_code/go.mod".into(),
        preimage: manifest.to_vec(),
        postimage: format!("{text}\n{}", go_links(module, "", &graph)?).into_bytes(),
    };
    for (owner, mut group) in groups {
        let header = format!("module {module}/{owner}\n\ngo 1.22\n");
        group.insert("go.mod".into(), header.as_bytes().to_vec());
        let child = flat_go_module(&group, "go.mod", header.as_bytes())?;
        options
            .authority_files
            .push(child_contract(&child, id, &owner)?);
        for op in child.source_operations {
            let MigrationOperation::MovePath {
                source,
                destination,
                preimage,
            } = op
            else {
                return Err(unsupported_go_layout());
            };
            let destination = format!("{owner}/{destination}");
            if source == "go.mod" {
                moves.push(MigrationOperation::CreateFile {
                    path: destination,
                    postimage: format!("{header}{}", go_links(module, &owner, &graph)?)
                        .into_bytes(),
                });
            } else {
                moves.push(MigrationOperation::MovePath {
                    source: format!("{owner}/{source}"),
                    destination,
                    preimage,
                });
            }
        }
    }
    Ok(options.with_source_operations(moves))
}

fn unit_options(files: &Tree) -> Result<OnboardingOptions, BootstrapError> {
    if files
        .keys()
        .any(|path| Path::new(path).extension().is_some_and(|ext| ext == "py"))
    {
        return python_library(files);
    }
    if let Some(manifest) = files.get("Cargo.toml") {
        return cargo_package(files, manifest);
    }
    if files.contains_key("schema.json") {
        return record_collection(files);
    }
    if let Some((manifest, bytes)) = files
        .iter()
        .find(|(path, _)| Path::new(path).file_name().is_some_and(|f| f == "go.mod"))
    {
        go_project(files, manifest, bytes)
    } else if files
        .keys()
        .all(|path| Path::new(path).extension().is_some_and(|ext| ext == "md"))
    {
        documentary_collection(files)
    } else {
        rust_sources(files, None)
    }
}

fn child_contract(
    options: &OnboardingOptions,
    id: &str,
    group: &str,
) -> Result<OnboardingAuthorityFile, BootstrapError> {
    let [authority] = options.authority_files.as_slice() else {
        return Err(invalid("AMBIGUOUS_AUTHORITY: expected one child contract"));
    };
    let mut child: Value = serde_json::from_str(&authority.content).map_err(invalid)?;
    let body = child
        .as_object_mut()
        .ok_or_else(|| invalid("Invalid child contract"))?;
    body.remove("ecosystem");
    body.insert("id".into(), json!(format!("{id}-{}", component_id(group))));
    body.insert("display_name".into(), json!(group));
    let child: ModuleContract = serde_json::from_value(child).map_err(invalid)?;
    Ok(OnboardingAuthorityFile {
        path: format!("{group}/contract.json"),
        content: child.to_canonical_json().map_err(invalid)?,
    })
}

/// Separate top-level source groups may become siblings only when each
/// independently admits a complete relocation. Never drop an unknown file.
fn discover_layout(files: &Tree) -> Result<OnboardingOptions, BootstrapError> {
    let mut groups = BTreeMap::<&str, Tree>::new();
    for (path, bytes) in files {
        if path == "README.md" {
            continue;
        }
        let Some((group, name)) = path.split_once('/') else {
            return unit_options(files);
        };
        if !crate::module_index::is_module_name(group) {
            return unit_options(files);
        }
        groups
            .entry(group)
            .or_default()
            .insert(name.to_owned(), bytes.clone());
    }
    if groups.len() < 2
        || files
            .keys()
            .all(|p| Path::new(p).extension().is_some_and(|ext| ext == "md"))
    {
        return unit_options(files);
    }
    let id = "PF-WORKSPACE";
    let display = "Workspace";
    let contract:ModuleContract=serde_json::from_value(json!({
        "$schema":crate::contract_coherency::MODULE_CONTRACT_SCHEMA_V2,"schema_version":2,
        "id":id,"display_name":display,
        "ecosystem":{"repository_grammar":1,"standard":{"id":"STD-FORTRESS-ENGINEERING","edition":crate::standard::DOCS_EDITION}},
        "provides":[],"requires":[],"relationships":[],"constraints":[],"guarantees":[],
        "features":[],"behavior":[]
    })).map_err(invalid)?;
    let mut artifacts = vec![OnboardingAuthorityFile {
        path: "contract.json".into(),
        content: contract.to_canonical_json().map_err(invalid)?,
    }];
    let mut moves = Vec::new();
    for (group, unit) in groups {
        if unit.contains_key("wercker.yml")
            || unit.contains_key("LICENSE")
            || unit.contains_key("LICENSE.md")
        {
            return Err(invalid(
                "UNSUPPORTED_TRANSFORMATION: project-root metadata in a child Module",
            ));
        }
        let options = unit_options(&unit)?;
        artifacts.push(child_contract(&options, id, group)?);
        for mut op in options.source_operations {
            match &mut op {
                MigrationOperation::MovePath {
                    source,
                    destination,
                    ..
                }
                | MigrationOperation::MoveAndEdit {
                    source,
                    destination,
                    ..
                } => {
                    source.insert_str(0, &format!("{group}/"));
                    destination.insert_str(0, &format!("{group}/"));
                }
                MigrationOperation::CreateFile { path, .. }
                    if path == "_data/cargo_config.toml" =>
                {
                    path.insert_str(0, &format!("{group}/"));
                }
                _ => {
                    return Err(invalid(
                        "UNSUPPORTED_TRANSFORMATION: cannot prefix non-relocation operation",
                    ));
                }
            }
            moves.push(op);
        }
    }
    Ok(
        OnboardingOptions::new(Some(id.into()), Some(display.into()))
            .with_mode(OnboardingMode::Canonical)
            .with_authority_files(artifacts)
            .with_source_operations(moves),
    )
}

/// Admit only an existing schema and a flat set of JSON records with one
/// declared, required string identity. Preserve the schema and record bytes.
fn record_collection(files: &Tree) -> Result<OnboardingOptions, BootstrapError> {
    const SCHEMA: &str = "schema.json";
    const TARGET: &str = "_data/schema/record.json";
    const SCOPE: &str = "_data/dataset";
    let schema: Value = crate::wire::parse_strict_json_bytes(&files[SCHEMA]).map_err(invalid)?;
    let candidates = ["id", "key"]
        .into_iter()
        .filter(|key| {
            schema["properties"][*key]["type"] == "string"
                && schema["required"]
                    .as_array()
                    .is_some_and(|required| required.iter().any(|r| r == *key))
        })
        .collect::<Vec<_>>();
    let [identity] = candidates.as_slice() else {
        return Err(invalid(
            "AMBIGUOUS_IDENTITY: expected exactly one required string id or key",
        ));
    };
    let mut paths = Vec::new();
    let mut moves = vec![MigrationOperation::MovePath {
        source: SCHEMA.into(),
        destination: TARGET.into(),
        preimage: files[SCHEMA].clone(),
    }];
    for (path, bytes) in files {
        if matches!(path.as_str(), SCHEMA | "README.md") {
            continue;
        }
        let name = path
            .strip_prefix("records/")
            .filter(|name| {
                !name.contains('/') && Path::new(name).extension().is_some_and(|e| e == "json")
            })
            .ok_or_else(|| {
                invalid(format!(
                    "UNSUPPORTED_TRANSFORMATION: {path} is outside the flat record collection"
                ))
            })?;
        paths.push(path.as_str());
        moves.push(MigrationOperation::MovePath {
            source: path.clone(),
            destination: format!("{SCOPE}/{name}"),
            preimage: bytes.clone(),
        });
    }
    if !crate::placement::validate_record_inputs(files, SCHEMA, &paths, identity) {
        return Err(invalid(
            "INVALID_COLLECTION: verify the existing schema, records and unique identities",
        ));
    }
    let display = "Records";
    let id = "PF-RECORDS";
    let contract:ModuleContract=serde_json::from_value(json!({
        "$schema":crate::contract_coherency::CONTENT_CONTRACT_SCHEMA,"schema_version":5,
        "id":id,"display_name":display,
        "ecosystem":{"repository_grammar":1,"standard":{"id":"STD-FORTRESS-ENGINEERING","edition":crate::standard::DOCS_EDITION}},
        "provides":[],"requires":[],"relationships":[],"constraints":[],"guarantees":[],
        "features":[],"behavior":[],
        "content":[{"scope":SCOPE,"responsibility":"Contain the observed JSON records under their supplied schema.","representation":{"kind":"records","schema":TARGET,"identity":identity}}]
    })).map_err(invalid)?;
    Ok(
        OnboardingOptions::new(Some(id.into()), Some(display.into()))
            .with_mode(OnboardingMode::Canonical)
            .with_source_operations(moves)
            .with_authority_files(vec![OnboardingAuthorityFile {
                path: "contract.json".into(),
                content: contract.to_canonical_json().map_err(invalid)?,
            }]),
    )
}

/// Bind one conventional Cargo target to the retained source graph. Do not
/// infer paths for workspaces, build scripts, alternate targets or dependencies.
fn cargo_package(files: &Tree, manifest: &[u8]) -> Result<OnboardingOptions, BootstrapError> {
    let unsupported = || {
        invalid(
            "UNSUPPORTED_TRANSFORMATION: expected a single default Cargo target with explicit package identity and no external inputs",
        )
    };
    if manifest.len() > 65_536 {
        return Err(invalid("RESOURCE_LIMIT: package metadata"));
    }
    let table: toml::Table =
        toml::from_str(std::str::from_utf8(manifest).map_err(invalid)?).map_err(invalid)?;
    let package = table
        .get("package")
        .and_then(toml::Value::as_table)
        .ok_or_else(unsupported)?;
    let name = package
        .get("name")
        .and_then(toml::Value::as_str)
        .ok_or_else(unsupported)?;
    if table.iter().any(|(key, value)| {
        key != "package"
            && !(key == "dependencies" && value.as_table().is_some_and(toml::Table::is_empty))
    }) || package.len() != 3
        || !matches!(
            package.get("edition").and_then(toml::Value::as_str),
            Some("2018" | "2021" | "2024")
        )
        || package
            .get("version")
            .and_then(toml::Value::as_str)
            .is_none_or(|s| semver::Version::parse(s).is_err())
        || !name.starts_with(|c: char| c.is_ascii_alphabetic())
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(unsupported());
    }
    let (target, section) = match (
        files.contains_key("src/lib.rs"),
        files.contains_key("src/main.rs"),
    ) {
        (true, false) => ("src/lib.rs", "[lib]".to_owned()),
        (false, true) => ("src/main.rs", format!("[[bin]]\nname = \"{name}\"")),
        _ => return Err(unsupported()),
    };
    let sources = files
        .iter()
        .filter(|(p, _)| !matches!(p.as_str(), "Cargo.toml" | "Cargo.lock" | "README.md"))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let mut options = rust_sources(&sources, Some((name, target)))?;
    let mut moves = std::mem::take(&mut options.source_operations);
    let mut postimage = manifest.to_vec();
    let filename = target.trim_start_matches("src/");
    postimage
        .extend_from_slice(format!("\n{section}\npath = \"../_code/{filename}\"\n").as_bytes());
    moves.push(MigrationOperation::MoveAndEdit {
        source: "Cargo.toml".into(),
        destination: "_data/Cargo.toml".into(),
        preimage: manifest.to_vec(),
        postimage,
    });
    moves.push(MigrationOperation::CreateFile {
        path: "_data/cargo_config.toml".into(),
        postimage: b"[resolver]\nlockfile-path = \"_info/Cargo.lock\"\n".to_vec(),
    });
    if let Some(lock) = files.get("Cargo.lock") {
        moves.push(MigrationOperation::MovePath {
            source: "Cargo.lock".into(),
            destination: "_info/Cargo.lock".into(),
            preimage: lock.clone(),
        });
    }
    Ok(options.with_source_operations(moves))
}

/// This is a structural admission check only. Native build and behavior
/// evidence still require the selected Go toolchain and target context.
fn go_package_header(text: &str) -> Option<&str> {
    let (_, name) = crate::go_observation::go_file_syntax(text)?;
    if name == "_"
        || !name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        || matches!(
            name,
            "break"
                | "default"
                | "func"
                | "interface"
                | "select"
                | "case"
                | "defer"
                | "go"
                | "map"
                | "struct"
                | "chan"
                | "else"
                | "goto"
                | "package"
                | "switch"
                | "const"
                | "fallthrough"
                | "if"
                | "range"
                | "type"
                | "continue"
                | "for"
                | "import"
                | "return"
                | "var"
        )
    {
        return None;
    }
    let mut stack = Vec::new();
    let mut bytes = text.bytes().peekable();
    while let Some(b) = bytes.next() {
        match b {
            0 => return None,
            b'/' if bytes.next_if_eq(&b'/').is_some() => {
                bytes.find(|&ch| ch == b'\n');
            }
            b'/' if bytes.next_if_eq(&b'*').is_some() => loop {
                if bytes.next()? == b'*' && bytes.next_if_eq(&b'/').is_some() {
                    break;
                }
            },
            b'"' | b'\'' | b'`' => loop {
                let ch = bytes.next()?;
                if ch == b {
                    break;
                }
                if b != b'`' {
                    if ch == b'\n' {
                        return None;
                    }
                    if ch == b'\\' && bytes.next()? == b'\n' {
                        return None;
                    }
                }
            },
            b'(' | b'[' | b'{' => {
                if stack.len() >= 1024 {
                    return None;
                }
                stack.push(match b {
                    b'(' => b')',
                    b'[' => b']',
                    _ => b'}',
                });
            }
            b')' | b']' | b'}' if stack.pop()? != b => return None,
            _ => {}
        }
    }
    stack.is_empty().then_some(name)
}

// Structural admission only. Single-argument arithmetic functions, optionally
// calling explicitly imported sibling functions. No strings, reflective names,
// side effects at module entry, package initializers or outside imports.
fn python_name(name: &str) -> bool {
    name.len() <= 80
        && name.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
        && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
        && !"False None True and as assert async await break class continue def del elif else except finally for from global if import in is lambda nonlocal not or pass raise return try while with yield"
            .split_ascii_whitespace().any(|keyword| keyword == name)
}

fn python_expression(expr: &str, arg: &str, imports: &BTreeMap<&str, &str>) -> bool {
    let mut term = true;
    // Bound the depth of a left-associated CPython expression before relocation.
    for (index, token) in expr.split_ascii_whitespace().enumerate() {
        if index >= 127 {
            return false;
        }
        let valid = if term {
            token == arg
                || token == "0"
                || (token.len() <= 20
                    && !token.starts_with('0')
                    && token.bytes().all(|c| c.is_ascii_digit()))
                || token.split_once('(').is_some_and(|(name, tail)| {
                    imports.contains_key(name) && tail.strip_suffix(')') == Some(arg)
                })
        } else {
            matches!(token, "+" | "-" | "*" | "//" | "%")
        };
        if !valid {
            return false;
        }
        term = !term;
    }
    !term
}

#[derive(Default)]
struct PythonUnit<'a> {
    functions: std::collections::BTreeSet<&'a str>,
    imports: BTreeMap<&'a str, &'a str>,
}

fn python_unit(bytes: &[u8]) -> Option<PythonUnit<'_>> {
    if bytes.len() > 128 * 1024 {
        return None;
    }
    let text = std::str::from_utf8(bytes).ok()?;
    if text
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\n' | '\r'))
    {
        return None;
    }
    let mut unit = PythonUnit::default();
    let mut pending = None;
    for (index, raw) in text.lines().enumerate() {
        if raw.contains('\r') || (index < 2 && raw.contains("coding")) {
            return None;
        }
        let line = raw.split('#').next()?.trim_end_matches(' ');
        if line.is_empty() {
            continue;
        }
        if !line.is_ascii() {
            return None;
        }
        if let Some(arg) = pending.take() {
            let expr = line.strip_prefix("    return ")?;
            if !python_expression(expr, arg, &unit.imports) {
                return None;
            }
        } else if let Some(import) = line.strip_prefix("from ") {
            let (module, name) = import.split_once(" import ")?;
            if !unit.functions.is_empty()
                || !python_name(module)
                || !python_name(name)
                || unit.imports.insert(name, module).is_some()
            {
                return None;
            }
        } else {
            let (name, arg) = line
                .strip_prefix("def ")?
                .strip_suffix("):")?
                .split_once('(')?;
            if !python_name(name)
                || !python_name(arg)
                || unit.imports.contains_key(name)
                || unit.imports.contains_key(arg)
                || unit.functions.len() >= 32
                || !unit.functions.insert(name)
            {
                return None;
            }
            pending = Some(arg);
        }
    }
    (pending.is_none() && !unit.functions.is_empty()).then_some(unit)
}

fn python_library(files: &Tree) -> Result<OnboardingOptions, BootstrapError> {
    let unsupported = || {
        invalid(
            "UNSUPPORTED_TRANSFORMATION: expected flat Python arithmetic functions with direct sibling imports",
        )
    };
    if files.len() > 65 {
        return Err(unsupported());
    }
    let mut units = BTreeMap::new();
    let mut duties = BTreeMap::new();
    let mut moves = Vec::new();
    let mut names = std::collections::BTreeSet::new();
    for (path, bytes) in files {
        if path == "README.md" {
            continue;
        }
        let stem = path
            .strip_suffix(".py")
            .filter(|s| python_name(s))
            .ok_or_else(unsupported)?;
        if !names.insert(stem.to_ascii_lowercase()) {
            return Err(unsupported());
        }
        let unit = python_unit(bytes).ok_or_else(unsupported)?;
        duties.insert(
            path.as_str(),
            format!(
                "Define the Python functions {}.",
                unit.functions
                    .iter()
                    .copied()
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        );
        units.insert(stem, unit);
        moves.push(MigrationOperation::MovePath {
            source: path.clone(),
            destination: format!("_code/{path}"),
            preimage: bytes.clone(),
        });
    }
    // Each explicit import is one edge, including multiple names from one
    // sibling. A unique entry point and full traversal establish ownership.
    let mut incoming: BTreeMap<_, usize> = units.keys().map(|&name| (name, 0)).collect();
    for unit in units.values() {
        for (&function, &module) in &unit.imports {
            if !units
                .get(module)
                .is_some_and(|child| child.functions.contains(function))
            {
                return Err(invalid(format!(
                    "UNRESOLVED_MODULE: no local definition for {module}.{function}"
                )));
            }
            *incoming.get_mut(module).ok_or_else(unsupported)? += 1;
        }
    }
    let mut ready: Vec<_> = incoming
        .iter()
        .filter_map(|(&name, &count)| (count == 0).then_some(name))
        .collect();
    let [root] = ready.as_slice() else {
        return Err(invalid(
            "AMBIGUOUS_AUTHORITY: expected exactly one Python import root",
        ));
    };
    let root = *root;
    let mut visited = 0;
    while let Some(name) = ready.pop() {
        visited += 1;
        for &module in units[name].imports.values() {
            let count = incoming.get_mut(module).ok_or_else(unsupported)?;
            *count -= 1;
            if *count == 0 {
                ready.push(module);
            }
        }
    }
    if visited != units.len() {
        return Err(invalid("UNSUPPORTED_TRANSFORMATION: cyclic Python imports"));
    }
    code_plan(root, &duties, moves)
}
