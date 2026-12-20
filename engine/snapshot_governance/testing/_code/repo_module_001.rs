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
            "# Origins\n\nSee [later](#missing).",
            "# Origins\n\nThe map is missing. ![Map](missing.png)",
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

/// `T-REPO-MODULE-001-R01-006`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R09
#[test]
fn dataset_membership_and_identity_cross_mechanical_partitions() {
    use fortress_core::contract_coherency::{
        ContractStandardIndex, ModuleContract, compile_contract_coherency_graph,
    };
    use fortress_core::placement::{ContentObservation, assess_governed_content};
    use std::collections::BTreeMap;

    let standard = "STD-FORTRESS-ENGINEERING";
    let edition = "1.0.0-draft.4";
    let index = ContractStandardIndex::new(standard, edition, ["REPO-MODULE-001"]);
    let schema = "_data/schema/language.json";
    let scope = "_data/dataset/languages";
    let contract: ModuleContract = serde_json::from_value(json!({
        "$schema":"urn:fortress:schema:v5:module-contract","schema_version":5,
        "id":"PF-INDEX","display_name":"Languages",
        "ecosystem":{"repository_grammar":1,"standard":{"id":standard,"edition":edition}},
        "provides":[],"requires":[],"relationships":[],"constraints":[],"guarantees":[],
        "features":[],"behavior":[],"content":[{"scope":scope, "responsibility":"Language index",
            "representation":{"kind":"records","identity":"key","schema":schema,"members":["go","rust"]}}]
    })).unwrap();
    let first = format!("{scope}/part_000001/entry.json");
    let second = format!("{scope}/part_000002/entry.json");
    let mut files = BTreeMap::from([
        (
            "contract.json".into(),
            contract.to_canonical_json().unwrap().into_bytes(),
        ),
        ("README.md".into(), b"# Languages\n".to_vec()),
        ("_docs/data_docs.md".into(), b"# Data\n".to_vec()),
        (
            schema.into(),
            serde_json::to_vec(&json!({
                "$schema":"https://json-schema.org/draft/2020-12/schema",
                "$id":"urn:example:language:v1","type":"object","required":["key","revision"],
                "properties":{"key":{"type":"string"},"revision":{"type":"integer","minimum":1}}
            }))
            .unwrap(),
        ),
        (first.clone(), br#"{"key":"rust","revision":1}"#.to_vec()),
        (second.clone(), br#"{"key":"go","revision":1}"#.to_vec()),
    ]);
    let compilation = compile_contract_coherency_graph(&files, &index, None);
    let graph = compilation.graph().unwrap();
    let assess = |input: &BTreeMap<String, Vec<u8>>| assess_governed_content(input, graph).unwrap();
    let original = assess(&files);
    assert!(original.filing.is_valid(), "{:?}", original.observations);
    assert_eq!(original.observations.len(), 3);
    assert!(
        matches!(&original.observations[&second], ContentObservation::Record {identity,schema: dependency,..} if identity=="go" && dependency==schema)
    );
    let good = files.remove(&second).unwrap();
    assert!(!assess(&files).filing.is_valid());
    for record in [
        r#"{"key":"rust","revision":2}"#,
        r#"{"key":"other","revision":2}"#,
        r#"{"key":"go","revision":0}"#,
        r#"{"key":"go","revision":"1"}"#,
        r#"{"key":"foreign","key":"go","revision":1}"#,
        r#"{"key":"go"}"#,
    ] {
        files.insert(second.clone(), record.as_bytes().to_vec());
        let report = assess(&files);
        assert!(!report.filing.is_valid(), "{record}");
        if record.contains("rust") {
            for path in [&first, &second] {
                assert!(matches!(
                    report.observations[path],
                    ContentObservation::Invalid { .. }
                ));
            }
        }
    }
    files.insert(second, good);
    let prior = files.remove(schema).unwrap();
    assert!(!assess(&files).filing.is_valid());
    for invalid in [
        "{}",
        r#"{"type":"bad"}"#,
        r#"{"type":"object"}"#,
        r#"{"type":"object","$ref":"https://example.invalid/schema"}"#,
    ] {
        files.insert(schema.into(), invalid.as_bytes().to_vec());
        assert!(!assess(&files).filing.is_valid());
    }
    files.insert(schema.into(), prior);
    assert_eq!(assess(&files), original);
    check_large_index(files, &index);
}

fn check_large_index(
    mut files: std::collections::BTreeMap<String, Vec<u8>>,
    index: &fortress_core::contract_coherency::ContractStandardIndex,
) {
    use fortress_core::contract_coherency::{ModuleContract, compile_contract_coherency_graph};
    use fortress_core::placement::{ContentObservation, assess_governed_content};
    let mut contract: Value = serde_json::from_slice(&files["contract.json"]).unwrap();
    contract["content"][0]["representation"]
        .as_object_mut()
        .unwrap()
        .remove("members");
    let declaration: ModuleContract = serde_json::from_value(contract).unwrap();
    files.insert(
        "contract.json".into(),
        declaration.to_canonical_json().unwrap().into_bytes(),
    );
    let key = |i: usize| format!("_data/dataset/languages/part_{i:06}/entry.json");
    for i in 1..=2_000 {
        files.insert(
            key(i),
            serde_json::to_vec(&json!({"key":i.to_string(),"revision":1})).unwrap(),
        );
    }
    let compilation = compile_contract_coherency_graph(&files, index, None);
    let graph = compilation.graph().unwrap();
    let original = assess_governed_content(&files, graph).unwrap();
    assert!(original.filing.is_valid());
    assert_eq!(
        original
            .observations
            .values()
            .filter(|fact| matches!(fact, ContentObservation::Record { .. }))
            .count(),
        2_000
    );
    let prior = files.insert(key(2_000), files[&key(1)].clone()).unwrap();
    let duplicate = assess_governed_content(&files, graph).unwrap();
    assert!(!duplicate.filing.is_valid());
    for i in [1, 2_000] {
        assert!(matches!(
            duplicate.observations[&key(i)],
            ContentObservation::Invalid { .. }
        ));
    }
    files.insert(key(2_000), prior);
    assert_eq!(assess_governed_content(&files, graph).unwrap(), original);
}

/// `T-REPO-MODULE-001-R01-008`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R09
#[test]
fn original_bytes_and_reproduced_indexes_have_independent_obligations() {
    use fortress_core::contract_coherency::{
        ContractStandardIndex, ModuleContract, compile_contract_coherency_graph,
    };
    use fortress_core::placement::{ContentObservation, ExecutionScope, assess_governed_content};
    use std::collections::BTreeMap;
    let standard = "STD-FORTRESS-ENGINEERING";
    let edition = "1.0.0-draft.4";
    let index = ContractStandardIndex::new(standard, edition, ["REPO-MODULE-001"]);
    let entry = "_data/dataset/licenses/entry.json";
    let schema = "_data/schema/license.json";
    let notice = "_data/reference/notice.txt";
    let output = "_info/index/licenses.json";
    let contract: ModuleContract = serde_json::from_value(json!({
        "$schema":"urn:fortress:schema:v5:module-contract","schema_version":5,
        "id":"PF-INDEX","display_name":"Licenses",
        "ecosystem":{"repository_grammar":1,"standard":{"id":standard,"edition":edition}},
        "provides":[],"requires":[],"relationships":[],"constraints":[],"guarantees":[],
        "features":[],"behavior":[],"content":[
            {"scope":"_data/dataset/licenses","responsibility":"Reviewed assessments",
            "representation":{"kind":"records","identity":"id","schema":schema}},
            {"scope":"_data/reference","responsibility":"Original materials",
            "representation":{"kind":"external","manifest":entry}},
            {"scope":"_info/index","responsibility":"Record lookup",
            "representation":{"kind":"derived","inputs":["_data/dataset/licenses"]}}
        ]
    }))
    .unwrap();
    let mut files=BTreeMap::from([
        ("contract.json".into(),contract.to_canonical_json().unwrap().into_bytes()),
        ("README.md".into(),b"# Licenses\n".to_vec()),
        ("_docs/data_docs.md".into(),b"# Data\n".to_vec()),
        ("_docs/info_docs.md".into(),b"# Information\n".to_vec()),
        (schema.into(),br#"{"type":"object","required":["id","revision"],"properties":{"revision":{"type":"integer","minimum":1}}}"#.to_vec()),
        (entry.into(),br#"{"id":"sample","revision":1,"source":"bf3de42235b86b963e6f4c36532b9b77ae0a7ab0c1821c9d4289e7ae7642e023","assessment":"unresolved"}"#.to_vec()),
        (notice.into(),b"Original notice.\n".to_vec()),
        (output.into(),br#"["sample"]"#.to_vec()),
    ]);
    let compilation = compile_contract_coherency_graph(&files, &index, None);
    let graph = compilation.graph().unwrap();
    let assess = |input: &BTreeMap<String, Vec<u8>>| assess_governed_content(input, graph).unwrap();
    let original = assess(&files);
    assert_eq!(
        original.execution_scope,
        ExecutionScope::ContentOnly,
        "{original:?}"
    );
    assert!(
        matches!(&original.observations[notice],ContentObservation::External{manifest,..} if manifest==entry)
    );
    assert!(
        matches!(&original.observations[output],ContentObservation::DerivedIndex{inputs,..} if inputs.contains_key(entry))
    );
    for (changed, bytes, failing) in [
        (
            entry,
            r#"{"id":"sample","revision":1,"assessment":"unresolved"}"#,
            notice,
        ),
        (notice, "Edited notice.\n", notice),
        (notice, "Original notice.\r\n", notice),
        (output, r#"["other"]"#, output),
        (output, "[\"sample\"]\n", output),
    ] {
        let saved = files
            .insert(changed.into(), bytes.as_bytes().to_vec())
            .unwrap();
        let altered = assess(&files);
        assert_eq!(altered.execution_scope, ExecutionScope::Unresolved);
        assert!(matches!(
            altered.observations[failing],
            ContentObservation::Invalid { .. }
        ));
        files.insert(changed.into(), saved);
    }
    assert_eq!(original, assess(&files));
}

/// `T-REPO-MODULE-001-R01-009`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R09
#[test]
fn publication_references_validate_sections_and_preserve_uncertainty() {
    use fortress_core::contract_coherency::{
        ContractStandardIndex, compile_contract_coherency_graph,
    };
    use fortress_core::placement::{ContentObservation, assess_governed_content};
    let standard = "STD-FORTRESS-ENGINEERING";
    let edition = "1.0.0-draft.4";
    let index = ContractStandardIndex::new(standard, edition, ["REPO-MODULE-001"]);
    let file = "_data/document/book.md";
    let target = "_data/document/details.md";
    let mut files = publication_files("_data/document", file, standard, edition);
    files.insert(
        file.into(),
        b"# Origins\n\nSee [here](#origins) and [the archive](details.md#first-edition).".to_vec(),
    );
    let compilation = compile_contract_coherency_graph(&files, &index, None);
    let graph = compilation.graph().unwrap();
    let observe = |files: &std::collections::BTreeMap<String, Vec<u8>>| {
        assess_governed_content(files, graph)
            .unwrap()
            .observations
            .remove(file)
            .unwrap()
    };
    for heading in ["## First Edition", "## Archive {#first-edition}"] {
        files.insert(
            target.into(),
            format!("# Origins\n\n{heading}\n\nThe archive is preserved.").into_bytes(),
        );
        assert!(
            matches!(observe(&files),ContentObservation::Substantive{references} if references==[target])
        );
    }
    files.insert(
        target.into(),
        b"# Origins\n\nThe heading was removed.".to_vec(),
    );
    assert!(matches!(
        observe(&files),
        ContentObservation::Invalid { .. }
    ));
    files.insert(
        target.into(),
        b"# Origins\n\n## First Edition\n\nPrint.\n\n## First Edition\n\nDigital.".to_vec(),
    );
    assert!(matches!(
        observe(&files),
        ContentObservation::Unresolved { .. }
    ));
    files.insert(
        file.into(),
        b"# Origins\n\nSee [unknown](custom://source).".to_vec(),
    );
    assert!(matches!(
        observe(&files),
        ContentObservation::Unresolved { .. }
    ));
}

/// `T-REPO-MODULE-001-R01-010`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R09
#[test]
fn publication_examples_require_bound_responsibility_and_inert_fences() {
    use fortress_core::contract_coherency::ModuleContract;
    use fortress_core::contract_coherency::{
        ContractStandardIndex, compile_contract_coherency_graph,
    };
    use fortress_core::placement::ExecutionScope;
    use fortress_core::placement::assess_governed_content;
    let standard = "STD-FORTRESS-ENGINEERING";
    let edition = "1.0.0-draft.4";
    let index = ContractStandardIndex::new(standard, edition, ["REPO-MODULE-001"]);
    let file = "_data/document/book.md";
    let mut book = publication_files("_data/document", file, standard, edition);
    let compiled = compile_contract_coherency_graph(&book, &index, None);
    let graph = compiled.graph().unwrap();
    let mut value: serde_json::Value = serde_json::from_slice(&book["contract.json"]).unwrap();
    let example = "# Origins\n\nThe entry point.\n\n```go\npackage main\nfunc main() {}\n```\n";
    book.insert(file.into(), example.as_bytes().to_vec());
    assert_eq!(
        assess_governed_content(&book, graph)
            .unwrap()
            .execution_scope,
        ExecutionScope::Unresolved
    );
    value["content"][0]["representation"]["block"] = serde_json::json!("illustrative");
    let legacy: ModuleContract = serde_json::from_value(value.clone()).unwrap();
    assert!(ModuleContract::from_json_str(&legacy.to_canonical_json().unwrap()).is_err());
    value["$schema"] = serde_json::json!("urn:fortress:schema:v6:module-contract");
    value["schema_version"] = serde_json::json!(6);
    for (role, expected) in [
        ("illustrative", ExecutionScope::ContentOnly),
        ("executed", ExecutionScope::Unresolved),
    ] {
        value["content"][0]["representation"]["block"] = serde_json::json!(role);
        let contract: ModuleContract = serde_json::from_value(value.clone()).unwrap();
        book.insert(
            "contract.json".into(),
            contract.to_canonical_json().unwrap().into_bytes(),
        );
        let compilation = compile_contract_coherency_graph(&book, &index, None);
        let bound = compilation.graph().unwrap();
        for (source, scope) in [
            (example.to_string(), expected),
            (
                example.replace("```go", "```go run"),
                ExecutionScope::Unresolved,
            ),
            (
                format!("{example}\n<script>run()</script>"),
                ExecutionScope::Unresolved,
            ),
            (
                format!("{example}\nfunc main() {{}}"),
                ExecutionScope::Unresolved,
            ),
        ] {
            book.insert(file.into(), source.into_bytes());
            assert_eq!(
                assess_governed_content(&book, bound)
                    .unwrap()
                    .execution_scope,
                scope
            );
        }
    }
}

/// `T-REPO-MODULE-001-R01-011`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R09
#[test]
fn native_build_inputs_require_observed_code_and_cannot_realize_a_module() {
    use fortress_core::contract_coherency::{
        ContractStandardIndex, compile_contract_coherency_graph,
    };
    use fortress_core::placement::{ContentObservation, ExecutionScope, assess_governed_content};
    let standard = "STD-FORTRESS-ENGINEERING";
    let edition = "1.0.0-draft.4";
    let index = ContractStandardIndex::new(standard, edition, ["REPO-MODULE-001"]);
    let mut files = publication_files(
        "_data/document",
        "_data/document/book.md",
        standard,
        edition,
    );
    let compiled = compile_contract_coherency_graph(&files, &index, None);
    let graph = compiled.graph().unwrap();
    let manifest = "_data/Cargo.toml";
    files.insert(
        manifest.into(),
        b"[package]\nname='example'\nversion='0.1.0'\n[lib]\npath='../_code/lib.rs'\n".to_vec(),
    );
    files.remove("_data/document/book.md");
    assert!(
        !assess_governed_content(&files, graph)
            .unwrap()
            .filing
            .is_valid()
    );
    files.insert("_docs/code_docs.md".into(), b"# Code\n".to_vec());
    files.insert("_code/other.rs".into(), b"pub fn other() {}\n".to_vec());
    let unbound = assess_governed_content(&files, graph).unwrap();
    assert!(matches!(
        unbound.observations[manifest],
        ContentObservation::Unresolved { .. }
    ));
    files.insert("_code/lib.rs".into(), b"pub fn example() {}\n".to_vec());
    let bound = assess_governed_content(&files, graph).unwrap();
    assert!(matches!(
        bound.observations[manifest],
        ContentObservation::NativeBuildInput { .. }
    ));
    assert_eq!(bound.execution_scope, ExecutionScope::Executable);
}

/// `T-REPO-MODULE-001-R01-012`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R09
#[test]
fn record_references_bind_identity_to_the_declared_owner_and_scope() {
    use fortress_core::contract_coherency::{
        ContractStandardIndex, compile_contract_coherency_graph,
    };
    use fortress_core::placement::{ContentObservation, ExecutionScope, assess_governed_content};
    use std::collections::BTreeMap;
    let standard = "STD-FORTRESS-ENGINEERING";
    let edition = "1.0.0-draft.4";
    let index = ContractStandardIndex::new(standard, edition, ["REPO-MODULE-001"]);
    let scope = "_data/dataset/items";
    let schema = "_data/schema/item.json";
    let (root, child) = linked_contracts(standard, edition, scope, schema);
    let origin = format!("{scope}/index.json");
    let target = format!("records/{scope}/part_000001/primary.json");
    let definition = br#"{"type":"object","required":["id"]}"#.to_vec();
    let mut files = BTreeMap::from([
        ("contract.json".into(), root),
        ("records/contract.json".into(), child),
        ("README.md".into(), b"# Index\n".to_vec()),
        ("records/README.md".into(), b"# Records\n".to_vec()),
        ("_docs/data_docs.md".into(), b"# Data\n".to_vec()),
        ("records/_docs/data_docs.md".into(), b"# Data\n".to_vec()),
        ("_docs/modules_docs.md".into(), b"# Modules\n".to_vec()),
        (schema.into(), definition.clone()),
        (format!("records/{schema}"), definition),
        (
            origin.clone(),
            br#"{"id":"index","related":["primary"]}"#.to_vec(),
        ),
        (
            target.clone(),
            br#"{"id":"primary","related":"index"}"#.to_vec(),
        ),
    ]);
    let compiled = compile_contract_coherency_graph(&files, &index, None);
    let graph = compiled.graph().unwrap();
    let assess = |input: &BTreeMap<String, Vec<u8>>| assess_governed_content(input, graph).unwrap();
    let report = assess(&files);
    assert_eq!(
        report.execution_scope,
        ExecutionScope::ContentOnly,
        "{:?}",
        report.observations
    );
    for (path, expected) in [(&origin, &target), (&target, &origin)] {
        assert!(
            matches!(&report.observations[path],ContentObservation::Record{references,..} if references["related"]==[expected.as_str()])
        );
    }
    for broken in [
        r#"{"id":"index","related":"index"}"#,
        r#"{"id":"index"}"#,
        r#"{"id":"index","related":123}"#,
    ] {
        let mut changed = files.clone();
        changed.insert(origin.clone(), broken.as_bytes().to_vec());
        assert!(matches!(
            assess(&changed).observations[&origin],
            ContentObservation::Invalid { .. }
        ));
    }
    let mut changed = files.clone();
    changed.insert(
        format!("records/{scope}/part_000002/second.json"),
        files[&target].clone(),
    );
    assert!(matches!(
        assess(&changed).observations[&origin],
        ContentObservation::Invalid { .. }
    ));
    files.insert(
        format!("records/{schema}"),
        br#"{"$schema":"urn:unknown"}"#.to_vec(),
    );
    assert!(matches!(
        assess(&files).observations[&origin],
        ContentObservation::Unresolved { .. }
    ));
}

fn linked_contracts(
    standard: &str,
    edition: &str,
    scope: &str,
    schema: &str,
) -> (Vec<u8>, Vec<u8>) {
    use fortress_core::contract_coherency::ModuleContract;
    use serde_json::json;
    let mut declaration = json!({
        "$schema":"urn:fortress:schema:v7:module-contract","schema_version":7,
        "id":"PF-INDEX","display_name":"Index",
        "ecosystem":{"repository_grammar":1,"standard":{"id":standard,"edition":edition}},
        "provides":[],"requires":[],"relationships":[],"constraints":[],"guarantees":[],
        "features":[],"behavior":[],"content":[{"scope":scope,"responsibility":"Related items",
            "representation":{"kind":"records","identity":"id","schema":schema,
                "references":[{"field":"related","module":"PF-RECORDS","scope":scope}]}}]
    });
    let encode = |value| {
        serde_json::from_value::<ModuleContract>(value)
            .unwrap()
            .to_canonical_json()
            .unwrap()
            .into_bytes()
    };
    let root = encode(declaration.clone());
    declaration.as_object_mut().unwrap().remove("ecosystem");
    declaration["id"] = json!("PF-RECORDS");
    declaration["content"][0]["representation"]["references"][0]["module"] = json!("PF-INDEX");
    let child = encode(declaration.clone());
    declaration["$schema"] = json!("urn:fortress:schema:v5:module-contract");
    declaration["schema_version"] = json!(5);
    assert!(
        ModuleContract::from_json_str(&String::from_utf8(encode(declaration)).unwrap()).is_err()
    );
    (root, child)
}
