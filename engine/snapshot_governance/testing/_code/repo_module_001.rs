//! Implementation exercise of specification-authored `REPO-MODULE-001` fixtures.

use std::fs;
use std::path::{Path, PathBuf};

use fortress_core::placement::evaluate_module_grammar;
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Deserialize)]
struct Fixture {
    observed_paths: Vec<String>,
}

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../snapshot_governance/testing/_data")
}

fn read(relative: &str) -> String {
    let path = root().join(relative);
    fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("failed to read {}: {error}", path.display()))
}

fn load(relative: &str) -> Vec<String> {
    serde_json::from_str::<Fixture>(&read(relative))
        .expect("fixture JSON loads")
        .observed_paths
}

fn projection(findings: &[fortress_core::finding::CanonicalFinding]) -> Value {
    Value::Array(
        findings
            .iter()
            .map(|finding| {
                json!({
                    "path": finding.location().path(),
                    "message": finding.message(),
                })
            })
            .collect(),
    )
}

/// `T-REPO-MODULE-001-R01-001`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R09
#[test]
fn recursive_composite_and_atomic_modules_pass() {
    let paths = load("module_valid.json");
    let findings = evaluate_module_grammar(&paths, "1.0.0-draft.1").expect("evaluation completes");
    assert!(findings.is_empty());
}

/// `T-REPO-MODULE-001-R01-002`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R09
#[test]
fn invalid_recursive_grammar_matches_expected_findings() {
    let paths = load("module_invalid.json");
    let first = evaluate_module_grammar(&paths, "1.0.0-draft.1").expect("evaluation completes");
    let second = evaluate_module_grammar(&paths, "1.0.0-draft.1").expect("evaluation repeats");
    assert_eq!(first, second, "canonical findings must be deterministic");
    assert!(
        first
            .iter()
            .all(|finding| finding.finding_fingerprint().starts_with("sha256:"))
    );
    let expected: Value =
        serde_json::from_str(&read("module_expected.json")).expect("expected JSON loads");
    assert_eq!(projection(&first), expected);
}

/// `T-REPO-MODULE-001-R01-003`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R09
#[test]
fn one_atomic_child_is_the_minimum_recursive_boundary() {
    let paths = load("module_boundary.json");
    let findings = evaluate_module_grammar(&paths, "1.0.0-draft.1").expect("evaluation completes");
    assert!(findings.is_empty());
}

/// `T-REPO-MODULE-001-R01-004`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R09
#[test]
fn bounded_data_info_failures_are_exact_and_deterministic() {
    let paths = [
        "README.md",
        "contract.json",
        "_code/main.rs",
        "_data/config.json",
        "_data/schema/request.json",
        "_docs/code_docs.md",
        "_docs/data_docs.md",
        "_docs/info_docs.md",
        "_info/cache/item.json",
    ]
    .map(str::to_owned);
    let findings = evaluate_module_grammar(&paths, "1.0.0-draft.1").expect("evaluation completes");
    assert_eq!(
        projection(&findings),
        json!([
          {
            "path": "_data",
            "message": "MIXED_FLAT_AND_STRUCTURED_ELEMENT: Module `.` Element `data` path `_data` violates an Element is either flat or role-structured; expected all direct files or all canonical role directories."
          },
          {
            "path": "_info/cache",
            "message": "UNKNOWN_INFO_ROLE: Module `.` Element `info` path `_info/cache` violates structured Elements begin with a frozen canonical role; expected report/snapshot/graph/index/manifest/evidence/metric/log."
          }
        ])
    );
}

/// `T-REPO-MODULE-001-R01-005`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R09
#[test]
fn terminal_publications_require_owned_substantive_bytes_and_bound_intent() {
    use fortress_core::contract_coherency::{
        ContractStandardIndex, compile_contract_coherency_graph,
    };
    use fortress_core::placement::{ContentObservation, assess_governed_content};
    let standard = "STD-FORTRESS-ENGINEERING";
    let edition = "1.0.0-draft.4";
    let index = ContractStandardIndex::new(standard, edition, ["REPO-MODULE-001"]);
    for (scope, file) in [
        ("_data", "_data/book.md"),
        ("_data/document", "_data/document/book.md"),
        ("_data/document/history", "_data/document/history/book.md"),
        (
            "_data/document/history",
            "_data/document/history/part_000001/book.md",
        ),
    ] {
        let mut files = publication_files(scope, file, standard, edition);
        let compiled = compile_contract_coherency_graph(&files, &index, None);
        let graph = compiled.graph().unwrap();
        let accepted = assess_governed_content(&files, graph).unwrap();
        assert!(
            accepted.filing.is_valid(),
            "{:?}",
            accepted.filing.violations()
        );
        assert!(matches!(
            accepted.observations[file],
            ContentObservation::Substantive { .. }
        ));
        assert_eq!(accepted, assess_governed_content(&files, graph).unwrap());
        let mut changed = files.clone();
        changed.remove("_docs/data_docs.md");
        assert!(
            !assess_governed_content(&changed, graph)
                .unwrap()
                .filing
                .is_valid()
        );
        changed.clone_from(&files);
        changed.insert("_docs/book.md".into(), files[file].clone());
        assert!(
            !assess_governed_content(&changed, graph)
                .unwrap()
                .filing
                .is_valid()
        );
        for body in [
            "",
            "   ",
            "# Origins",
            "# Origins\n\nTODO",
            "# Origins\n\n<!-- empty -->",
            "# Different\n\nBody",
            "# Origins\n\nSee [later](missing.md).",
        ] {
            files.insert(file.into(), body.as_bytes().to_vec());
            let report = assess_governed_content(&files, graph).unwrap();
            assert!(!report.filing.is_valid(), "{body}");
            assert!(matches!(
                report.observations[file],
                ContentObservation::Invalid { .. }
            ));
        }
        files.insert(file.into(), b"#!/bin/sh\necho hidden".to_vec());
        let ambiguous = assess_governed_content(&files, graph).unwrap();
        assert!(matches!(
            ambiguous.observations[file],
            ContentObservation::Unresolved { .. }
        ));
        files.remove(file);
        assert!(
            !assess_governed_content(&files, graph)
                .unwrap()
                .filing
                .is_valid()
        );
        files.get_mut("contract.json").unwrap().push(b' ');
        assert!(assess_governed_content(&files, graph).is_err());
    }
}

fn publication_files(
    scope: &str,
    file: &str,
    standard: &str,
    edition: &str,
) -> std::collections::BTreeMap<String, Vec<u8>> {
    use fortress_core::contract_coherency::ModuleContract;
    use std::collections::BTreeMap;
    let mut declaration = json!({
        "scope":scope, "responsibility":"Publication",
        "representation":{"kind":"markdown","sections":["Origins"]}
    });
    if scope == "_data" {
        declaration["role"] = json!("document");
    }
    let contract: ModuleContract = serde_json::from_value(json!({
        "$schema":"urn:fortress:schema:v5:module-contract", "schema_version":5,
        "id":"PF-BOOK","display_name":"Book",
        "ecosystem":{"repository_grammar":1,"standard":{"id":standard,"edition":edition}},
        "provides":[],"requires":[],"relationships":[],"constraints":[],"guarantees":[],
        "features":[],"behavior":[],"content":[declaration]
    }))
    .unwrap();
    BTreeMap::from([
        (
            "contract.json".to_owned(),
            contract.to_canonical_json().unwrap().into_bytes(),
        ),
        ("README.md".into(), b"# Book\n".to_vec()),
        ("_docs/data_docs.md".into(), b"# Data\n".to_vec()),
        (
            file.into(),
            b"# Origins\n\nThis chapter describes the first edition.\n".to_vec(),
        ),
    ])
}
