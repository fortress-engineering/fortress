//! Parent-local self-application evidence for recursive Module grammar and documentation.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use fortress_core::documentation::evaluate_documentation_files;
use fortress_core::observation::{ObservationPolicy, observe_repository};
use fortress_core::placement::evaluate_module_grammar;

fn repository_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// `T-AF-SNAPSHOT-GOVERNANCE-0001-R10-001`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R10
#[test]
fn fortress_documentation_is_complete_synchronized_and_deterministic() {
    let root = repository_root();
    let policy = ObservationPolicy::new([".git"]).expect("self exclusion validates");
    let observation = observe_repository(&root, &policy).expect("repository observes");
    let files: BTreeMap<String, Vec<u8>> = observation
        .files()
        .iter()
        .map(|file| {
            let bytes = fs::read(root.join(file.path()))
                .unwrap_or_else(|error| panic!("failed to read {}: {error}", file.path()));
            (file.path().to_owned(), bytes)
        })
        .collect();
    let first = evaluate_documentation_files(&files, "1.0.0-draft.5")
        .expect("documentation evaluation completes");
    let second = evaluate_documentation_files(&files, "1.0.0-draft.5")
        .expect("documentation evaluation repeats");
    assert!(
        first.is_success(),
        "documentation findings: {:#?}",
        first.findings()
    );
    assert_eq!(first, second);
    assert_eq!(first.summary().modules_inspected(), 55);
    assert!(files.contains_key("engine/information_flow/testing/_docs/data_docs.md"));
    for path in [
        "cli/agent_integration/README.md",
        "cli/agent_integration/_docs/code_docs.md",
        "cli/agent_integration/_docs/data_docs.md",
        "cli/agent_integration/_docs/mods_docs.md",
        "cli/agent_integration/testing/README.md",
        "cli/agent_integration/testing/_docs/code_docs.md",
        "engine/migration_governance/README.md",
        "engine/migration_governance/_docs/code_docs.md",
        "engine/migration_governance/_docs/data_docs.md",
        "engine/migration_governance/_docs/mods_docs.md",
        "engine/migration_governance/testing/README.md",
        "engine/migration_governance/testing/_docs/code_docs.md",
        "engine/implementation_observation/_docs/data_docs.md",
        "engine/semantic_analysis/testing/_docs/data_docs.md",
        "engine/source_architecture/testing/_docs/data_docs.md",
    ] {
        assert!(
            files.contains_key(path),
            "missing registered Module document: {path}"
        );
    }
    assert_eq!(first.summary().markdown_files_inspected(), 208);
    assert_eq!(
        first.summary().code_bijection().0,
        first.summary().code_bijection().1
    );
    assert_eq!(
        first.summary().data_bijection().0,
        first.summary().data_bijection().1
    );
    assert_eq!(
        first.summary().info_bijection().0,
        first.summary().info_bijection().1
    );
    assert_eq!(
        first.summary().module_bijection().0,
        first.summary().module_bijection().1
    );
    assert_eq!(
        first.summary().relationship_bijection().0,
        first.summary().relationship_bijection().1
    );
    assert_eq!(first.summary().code_bijection(), (388, 388));
    assert_eq!(first.summary().relationship_bijection(), (250, 250));
    assert_eq!(first.summary().broken_or_stale_links(), 0);
    assert_eq!(first.summary().structural_markdown_violations(), 0);
    assert_eq!(first.summary().unexpected_docs_files(), 0);
    assert_eq!(first.summary().missing_canonical_docs(), 0);
    println!(
        "{}",
        first
            .to_json_pretty()
            .expect("documentation report serializes")
    );
}

/// `T-AF-SNAPSHOT-GOVERNANCE-0001-R09-003`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R09
#[test]
fn fortress_physical_tree_satisfies_recursive_module_grammar() {
    let root = repository_root();
    let policy = ObservationPolicy::new([".git"]).expect("self exclusion validates");
    let observation = observe_repository(&root, &policy).expect("repository observes");
    let paths: Vec<String> = observation
        .files()
        .iter()
        .map(|file| file.path().to_owned())
        .collect();
    let findings = evaluate_module_grammar(&paths, "1.0.0-draft.5")
        .expect("recursive grammar evaluation completes");
    assert!(findings.is_empty(), "grammar findings: {findings:#?}");
}
