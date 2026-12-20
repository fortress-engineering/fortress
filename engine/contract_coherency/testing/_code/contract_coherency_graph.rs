//! Conformance evidence for canonical Module Contract v2 resolution.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use fortress_core::audit::compile_repository_ccg;
use fortress_core::contract_coherency::{
    CcgCompilation, CcgObservedTestFact, CcgTestClassification, ContractStandardIndex,
    GovernanceTerritoryError, GovernanceTerritoryResolver, LogicalModuleContractSource,
    ModuleContract, ModuleContractLoadError, compile_contract_coherency_graph,
    compile_contract_coherency_graph_with_logical_modules,
};
use fortress_core::standard::{StandardBundle, StandardLoadError};
use serde::Deserialize;
use serde_json::{Value, json};

const STANDARD_ID: &str = "STD-FORTRESS-ENGINEERING";
const STANDARD_EDITION: &str = "1.0.0-draft.1";
const RULE_ID: &str = "STD-ID-001";

#[derive(Deserialize)]
struct EcosystemFixture {
    standard: FixtureStandard,
    tests: Vec<String>,
    expected: FixtureExpected,
    contracts: Vec<FixtureContract>,
}

#[derive(Deserialize)]
struct FixtureStandard {
    id: String,
    edition: String,
    rules: Vec<String>,
}

#[derive(Deserialize)]
struct FixtureExpected {
    modules: usize,
    capabilities: usize,
    features: usize,
    requirements: usize,
    guarantees: usize,
    checkpoints: usize,
    direct_requirements: usize,
    relationships: usize,
}

#[derive(Deserialize)]
struct FixtureContract {
    path: String,
    contract: Value,
}

fn fixture_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../contract_coherency/testing/_data")
}

fn ecosystem() -> Value {
    json!({
        "repository_grammar": 1,
        "standard": {
            "id": STANDARD_ID,
            "edition": STANDARD_EDITION
        }
    })
}

fn contract(id: &str, display_name: &str, root: bool) -> Value {
    let mut value = json!({
        "$schema": "urn:fortress:schema:v2:module-contract",
        "schema_version": 2,
        "id": id,
        "display_name": display_name,
        "provides": [],
        "requires": [],
        "relationships": [],
        "constraints": [],
        "guarantees": [],
        "features": [],
        "behavior": []
    });
    if root {
        value["ecosystem"] = ecosystem();
    }
    value
}

fn canonical(value: &Value) -> String {
    serde_json::from_value::<ModuleContract>(value.clone())
        .expect("fixture has the contract wire shape")
        .to_canonical_json()
        .expect("contract serializes")
}

fn files(contracts: &[(&str, Value)]) -> BTreeMap<String, Vec<u8>> {
    contracts
        .iter()
        .map(|(path, value)| ((*path).to_owned(), canonical(value).into_bytes()))
        .collect()
}

fn standard() -> ContractStandardIndex {
    ContractStandardIndex::new(STANDARD_ID, STANDARD_EDITION, [RULE_ID])
}

fn rule_document(id: &str, implies: &[&str], conflicts_with: &[&str]) -> String {
    serde_json::to_string(&json!({
        "$schema": "urn:fortress:schema:v1:rule",
        "schema_version": 1,
        "id": id,
        "title": id,
        "status": "draft",
        "statement": "Synthetic rule statement.",
        "rationale": "Synthetic rule rationale.",
        "failure_prevented": "Synthetic failure class.",
        "applicability": "Synthetic ecosystem.",
        "category": "contract",
        "integrity_tier": 1,
        "evaluation": "Synthetic logical evaluation.",
        "required_capabilities": [],
        "logic": {"implies": implies, "conflicts_with": conflicts_with},
        "finding": {"message": "Synthetic finding.", "location": "repository"},
        "remediation": "Correct the synthetic rule logic.",
        "valid_example": "Satisfiable rules.",
        "invalid_example": "Contradictory rules.",
        "exception_policy": "No exceptions.",
        "introduced": "1.0.0-draft.1",
        "history": ["Synthetic CCG conformance record."]
    }))
    .expect("synthetic rule serializes")
}

fn standard_with_rules(
    declarations: &[(&str, &[&str], &[&str])],
) -> Result<StandardBundle, StandardLoadError> {
    let paths = declarations
        .iter()
        .map(|(id, _, _)| format!("rules/{id}.json"))
        .collect::<Vec<_>>();
    let manifest = serde_json::to_string(&json!({
        "$schema": "urn:fortress:schema:v1:standard-manifest",
        "schema_version": 1,
        "id": STANDARD_ID,
        "title": "Synthetic Standard",
        "edition": STANDARD_EDITION,
        "status": "draft",
        "release_digest": null,
        "rules": paths
    }))
    .expect("synthetic standard manifest serializes");
    let sources = declarations
        .iter()
        .map(|(id, implies, conflicts)| rule_document(id, implies, conflicts))
        .collect::<Vec<_>>();
    let documents = paths
        .iter()
        .zip(&sources)
        .map(|(path, source)| (path.as_str(), source.as_str()))
        .collect::<Vec<_>>();
    StandardBundle::from_json_documents(&manifest, &documents)
}

fn resolve(contracts: &[(&str, Value)], tests: Option<&BTreeSet<String>>) -> CcgCompilation {
    let documents = files(contracts);
    let observed = tests.map(|tests| observed_test_facts(tests, &documents));
    compile_contract_coherency_graph(&documents, &standard(), observed.as_deref())
}

fn observed_test_facts(
    tests: &BTreeSet<String>,
    documents: &BTreeMap<String, Vec<u8>>,
) -> Vec<CcgObservedTestFact> {
    let contracts = documents
        .iter()
        .filter(|(path, _)| path.as_str() == "contract.json" || path.ends_with("/contract.json"))
        .map(|(path, bytes)| {
            (
                path,
                ModuleContract::from_json_str(
                    std::str::from_utf8(bytes).expect("contract fixture is UTF-8"),
                )
                .expect("contract fixture parses"),
            )
        })
        .collect::<Vec<_>>();
    tests
        .iter()
        .map(|id| {
            let declaration = contracts.iter().find_map(|(path, contract)| {
                contract.features().iter().find_map(|feature| {
                    feature.requirements().iter().find_map(|requirement| {
                        requirement
                            .tests()
                            .iter()
                            .any(|test| test == id)
                            .then(|| ((*path).as_str(), requirement.id()))
                    })
                })
            });
            let (path, classification, requirement) = declaration.map_or_else(
                || {
                    (
                        "testing/_code/fixture.rs".into(),
                        CcgTestClassification::Infrastructure,
                        None,
                    )
                },
                |(contract_path, requirement)| {
                    let module = contract_path.strip_suffix("/contract.json").unwrap_or("");
                    let testing = if module.is_empty() {
                        "testing".into()
                    } else {
                        format!("{module}/testing")
                    };
                    (
                        format!("{testing}/_code/fixture.rs"),
                        CcgTestClassification::Conformance,
                        Some(requirement.to_owned()),
                    )
                },
            );
            CcgObservedTestFact::new(
                id,
                path,
                id.trim_start_matches("T-").to_ascii_lowercase(),
                classification,
                requirement,
            )
        })
        .collect()
}

fn messages(resolution: &CcgCompilation) -> String {
    resolution
        .violations()
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n")
}

fn assert_violation(contracts: &[(&str, Value)], needle: &str) {
    let result = resolve(contracts, Some(&BTreeSet::new()));
    assert!(!result.is_success());
    let actual = messages(&result);
    assert!(actual.contains(needle), "expected `{needle}` in:\n{actual}");
}

fn provider_contract() -> Value {
    let mut provider = contract("AF-PROVIDER-0001", "Provider", false);
    provider["provides"] = json!([{
        "id": "CAP-PROVIDER",
        "version": "0.1.0",
        "visibility": "project"
    }]);
    provider
}

fn consumer_contract() -> Value {
    let mut consumer = contract("TF-CONSUMER-0001", "Consumer", false);
    consumer["requires"] = json!([{
        "provider": "AF-PROVIDER-0001",
        "capability": "CAP-PROVIDER",
        "version": "^0.1.0"
    }]);
    consumer
}

fn owned_feature_contract(id: &str, feature: &str, requirement: &str, test: &str) -> Value {
    let mut value = contract(id, "Feature Owner", false);
    value["features"] = json!([{
        "id": feature,
        "version": "0.1.0",
        "requirements": [{
            "id": requirement,
            "statement": "The modeled behavior remains deterministic.",
            "tests": [test]
        }]
    }]);
    value
}

fn testing_contract(id: &str, target: &str, feature: &str) -> Value {
    let mut value = contract(id, "Testing", false);
    value["relationships"] = json!([{
        "type": "verifies",
        "target": target,
        "subjects": [feature]
    }]);
    value
}

fn checkpoint(
    id: &str,
    feature: &str,
    kind: &str,
    outcome: Option<&str>,
    transitions: &Value,
) -> Value {
    let mut value = json!({
        "id": id,
        "feature": feature,
        "kind": kind,
        "transitions": transitions.clone()
    });
    if let Some(outcome) = outcome {
        value["outcome"] = Value::String(outcome.to_owned());
    }
    value
}

fn load_ecosystem_fixture(name: &str) -> EcosystemFixture {
    let source = fs::read_to_string(fixture_root().join(name)).expect("ecosystem fixture reads");
    serde_json::from_str(&source).expect("ecosystem fixture parses")
}

/// `T-AF-CONTRACT-COHERENCY-0001-R01-001`
/// Fortress requirement: AF-CONTRACT-COHERENCY-0001-R01
#[test]
fn local_contract_shape_and_canonical_bytes_are_strict() {
    let minimal = canonical(&contract("AF-MINIMAL-0001", "Minimal", false));
    assert!(ModuleContract::from_json_str(&minimal).is_ok());
    let root = canonical(&contract("PF-CONTRACT-TEST", "Contract Test", true));
    assert!(ModuleContract::from_json_str(&root).is_ok());

    let v1 = "{\"$schema\":\"urn:fortress:schema:v1:module-contract\",\"schema_version\":1}";
    assert!(matches!(
        ModuleContract::from_json_str(v1),
        Err(ModuleContractLoadError::UnsupportedSchemaVersion(Some(1)))
    ));
    assert!(matches!(
        ModuleContract::from_json_str(root.trim_end()),
        Err(ModuleContractLoadError::NoncanonicalSerialization)
    ));

    let malformed_version = canonical(&{
        let mut value = provider_contract();
        value["provides"][0]["version"] = json!("not-semver");
        value
    });
    assert!(ModuleContract::from_json_str(&malformed_version).is_err());

    let invalid_visibility = canonical(&provider_contract()).replace("\"project\"", "\"private\"");
    assert!(ModuleContract::from_json_str(&invalid_visibility).is_err());

    let mut malformed_requirement = consumer_contract();
    malformed_requirement["requires"][0]["version"] = json!("not-a-range");
    assert!(ModuleContract::from_json_str(&canonical(&malformed_requirement)).is_err());

    let mut unknown_relationship = contract("TF-VERIFIER-0001", "Verifier", false);
    unknown_relationship["relationships"] = json!([{
        "type": "verifies",
        "target": "AF-PROVIDER-0001",
        "subjects": []
    }]);
    let unknown_relationship =
        canonical(&unknown_relationship).replace("\"type\": \"verifies\"", "\"type\": \"governs\"");
    assert!(ModuleContract::from_json_str(&unknown_relationship).is_err());

    let mut self_requirement = provider_contract();
    self_requirement["requires"] = json!([{
        "provider": "AF-PROVIDER-0001",
        "capability": "CAP-PROVIDER",
        "version": "^0.1.0"
    }]);
    assert!(ModuleContract::from_json_str(&canonical(&self_requirement)).is_err());
}

/// `T-AF-CONTRACT-COHERENCY-0001-R02-001`
/// Fortress requirement: AF-CONTRACT-COHERENCY-0001-R02
#[test]
#[allow(clippy::too_many_lines)]
fn ecosystem_resolution_rejects_incoherent_intent() {
    let root = contract("PF-CONTRACT-TEST", "Contract Test", true);
    let provider = provider_contract();
    let consumer = consumer_contract();

    assert_violation(
        &[(
            "contract.json",
            contract("PF-CONTRACT-TEST", "Contract Test", false),
        )],
        "root contract must declare ecosystem interpretation",
    );

    let mut descendant_ecosystem = provider.clone();
    descendant_ecosystem["ecosystem"] = ecosystem();
    assert_violation(
        &[
            ("contract.json", root.clone()),
            ("provider/contract.json", descendant_ecosystem),
        ],
        "descendant contract must not author ecosystem interpretation",
    );

    let mut wrong_standard = root.clone();
    wrong_standard["ecosystem"]["standard"]["edition"] = json!("9.0.0");
    assert_violation(
        &[("contract.json", wrong_standard)],
        "does not match loaded registry",
    );

    let duplicate_id = contract("PF-CONTRACT-TEST", "Duplicate", false);
    assert_violation(
        &[
            ("contract.json", root.clone()),
            ("duplicate/contract.json", duplicate_id),
        ],
        "duplicates",
    );

    let mut second_provider = contract("AF-SECOND-0001", "Second", false);
    second_provider["provides"] = provider["provides"].clone();
    assert_violation(
        &[
            ("contract.json", root.clone()),
            ("provider/contract.json", provider.clone()),
            ("second/contract.json", second_provider),
        ],
        "capability ID `CAP-PROVIDER` duplicates",
    );

    let mut missing_provider = consumer.clone();
    missing_provider["requires"][0]["provider"] = json!("AF-MISSING-0001");
    assert_violation(
        &[
            ("contract.json", root.clone()),
            ("consumer/contract.json", missing_provider),
        ],
        "provider Module `AF-MISSING-0001` does not exist",
    );

    let mut missing_capability = consumer.clone();
    missing_capability["requires"][0]["capability"] = json!("CAP-MISSING");
    assert_violation(
        &[
            ("contract.json", root.clone()),
            ("provider/contract.json", provider.clone()),
            ("consumer/contract.json", missing_capability),
        ],
        "capability `CAP-MISSING` does not exist",
    );

    let mut incompatible = consumer.clone();
    incompatible["requires"][0]["version"] = json!("^1.0.0");
    assert_violation(
        &[
            ("contract.json", root.clone()),
            ("provider/contract.json", provider.clone()),
            ("consumer/contract.json", incompatible),
        ],
        "does not satisfy `^1.0.0`",
    );

    let mut missing_target = contract("TF-VERIFIER-0001", "Verifier", false);
    missing_target["relationships"] = json!([{
        "type": "verifies",
        "target": "AF-MISSING-0001",
        "subjects": []
    }]);
    assert_violation(
        &[
            ("contract.json", root.clone()),
            ("verifier/contract.json", missing_target),
        ],
        "target Module `AF-MISSING-0001` does not exist",
    );

    let mut self_relationship = contract("TF-VERIFIER-0001", "Verifier", false);
    self_relationship["relationships"] = json!([{
        "type": "verifies",
        "target": "TF-VERIFIER-0001",
        "subjects": []
    }]);
    assert!(ModuleContract::from_json_str(&canonical(&self_relationship)).is_err());

    let mut duplicate_relationship = contract("TF-VERIFIER-0001", "Verifier", false);
    duplicate_relationship["relationships"] = json!([
        {"type": "verifies", "target": "AF-PROVIDER-0001", "subjects": []},
        {"type": "verifies", "target": "AF-PROVIDER-0001", "subjects": []}
    ]);
    assert!(ModuleContract::from_json_str(&canonical(&duplicate_relationship)).is_err());

    let mut unknown_subject = contract("TF-VERIFIER-0001", "Verifier", false);
    unknown_subject["relationships"] = json!([{
        "type": "verifies",
        "target": "AF-PROVIDER-0001",
        "subjects": ["GUA-MISSING"]
    }]);
    assert_violation(
        &[
            ("contract.json", root.clone()),
            ("provider/contract.json", provider.clone()),
            ("verifier/contract.json", unknown_subject),
        ],
        "verification subject `GUA-MISSING`",
    );

    let mut unknown_constraint = provider.clone();
    unknown_constraint["constraints"] = json!([{"rule": "REPO-MISSING-001", "scope": "self"}]);
    assert_violation(
        &[
            ("contract.json", root.clone()),
            ("provider/contract.json", unknown_constraint),
        ],
        "does not exist in selected standard",
    );

    let mut constrained_root = root.clone();
    constrained_root["constraints"] = json!([{"rule": RULE_ID, "scope": "subtree"}]);
    let mut redundant_child = provider.clone();
    redundant_child["constraints"] = json!([{"rule": RULE_ID, "scope": "subtree"}]);
    assert_violation(
        &[
            ("contract.json", constrained_root),
            ("provider/contract.json", redundant_child),
        ],
        "redundantly redeclares an inherited obligation",
    );

    let requirement = "AF-PROVIDER-FEATURE-0001-R01";
    let test = "T-CONTRACT-PROVIDER-R01-001";
    let mut guarantees = owned_feature_contract(
        "AF-PROVIDER-0001",
        "AF-PROVIDER-FEATURE-0001",
        requirement,
        test,
    );
    guarantees["guarantees"] = json!([{
        "id": "GUA-PROVIDER-INTEGRITY",
        "subject": {"kind": "feature", "id": "AF-MISSING-FEATURE-0001"},
        "requirements": [requirement]
    }]);
    assert!(ModuleContract::from_json_str(&canonical(&guarantees)).is_err());
    guarantees["guarantees"][0]["subject"]["id"] = json!("AF-PROVIDER-FEATURE-0001");
    guarantees["guarantees"][0]["requirements"] = json!(["AF-MISSING-FEATURE-0001-R01"]);
    assert!(ModuleContract::from_json_str(&canonical(&guarantees)).is_err());

    let feature_a = owned_feature_contract(
        "AF-PROVIDER-0001",
        "AF-SHARED-FEATURE-0001",
        "AF-SHARED-FEATURE-0001-R01",
        "T-SHARED-FEATURE-R01-001",
    );
    let feature_b = owned_feature_contract(
        "AF-SECOND-0001",
        "AF-SHARED-FEATURE-0001",
        "AF-SHARED-FEATURE-0001-R01",
        "T-SHARED-FEATURE-R01-001",
    );
    let evidence = BTreeSet::from(["T-SHARED-FEATURE-R01-001".to_owned()]);
    let duplicates = resolve(
        &[
            ("contract.json", root.clone()),
            ("provider/contract.json", feature_a),
            ("second/contract.json", feature_b),
        ],
        Some(&evidence),
    );
    assert!(messages(&duplicates).contains("Feature ID `AF-SHARED-FEATURE-0001` duplicates"));
    assert!(
        messages(&duplicates).contains("requirement ID `AF-SHARED-FEATURE-0001-R01` duplicates")
    );

    let unknown_test = owned_feature_contract(
        "AF-PROVIDER-0001",
        "AF-PROVIDER-FEATURE-0001",
        requirement,
        test,
    );
    assert_violation(
        &[
            ("contract.json", root.clone()),
            ("provider/contract.json", unknown_test),
        ],
        "does not exist in the supported evidence inventory",
    );

    let feature = "AF-BEHAVIOR-FEATURE-0001";
    let mut behavior = owned_feature_contract(
        "AF-PROVIDER-0001",
        feature,
        "AF-BEHAVIOR-FEATURE-0001-R01",
        "T-BEHAVIOR-FEATURE-R01-001",
    );
    behavior["behavior"] = json!([
        checkpoint(
            "CHK-FLOW-START",
            feature,
            "trigger",
            None,
            &json!([{"target": "CHK-FLOW-TERMINAL"}])
        ),
        checkpoint(
            "CHK-FLOW-TERMINAL",
            feature,
            "terminal",
            Some("done"),
            &json!([])
        )
    ]);
    let behavior_tests = BTreeSet::from(["T-BEHAVIOR-FEATURE-R01-001".to_owned()]);
    let valid_behavior = resolve(
        &[
            ("contract.json", root.clone()),
            ("provider/contract.json", behavior.clone()),
            (
                "provider/testing/contract.json",
                testing_contract("AF-PROVIDER-TESTING-0001", "AF-PROVIDER-0001", feature),
            ),
        ],
        Some(&behavior_tests),
    );
    assert!(
        valid_behavior.is_success(),
        "valid behavior must resolve: {}",
        messages(&valid_behavior)
    );

    let mut unknown_feature = behavior.clone();
    unknown_feature["behavior"][0]["feature"] = json!("AF-MISSING-FEATURE-0001");
    assert_violation(
        &[
            ("contract.json", root.clone()),
            ("provider/contract.json", unknown_feature),
        ],
        "Feature `AF-MISSING-FEATURE-0001` does not exist",
    );

    let mut invalid_decision = behavior.clone();
    invalid_decision["behavior"][0] = checkpoint(
        "CHK-FLOW-START",
        feature,
        "decision",
        None,
        &json!([
            {"outcome": "same", "target": "CHK-FLOW-TERMINAL"},
            {"outcome": "same", "target": "CHK-FLOW-TERMINAL"}
        ]),
    );
    assert!(ModuleContract::from_json_str(&canonical(&invalid_decision)).is_err());

    let mut second_feature = behavior.clone();
    second_feature["features"]
        .as_array_mut()
        .expect("array")
        .push(json!({
            "id": "AF-SECOND-FEATURE-0001",
            "version": "0.1.0",
            "requirements": [{
                "id": "AF-SECOND-FEATURE-0001-R01",
                "statement": "Second behavior exists.",
                "tests": ["T-SECOND-FEATURE-R01-001"]
            }]
        }));
    second_feature["behavior"][1]["feature"] = json!("AF-SECOND-FEATURE-0001");
    let cross_tests = BTreeSet::from([
        "T-BEHAVIOR-FEATURE-R01-001".to_owned(),
        "T-SECOND-FEATURE-R01-001".to_owned(),
    ]);
    let cross = resolve(
        &[
            ("contract.json", root.clone()),
            ("provider/contract.json", second_feature),
        ],
        Some(&cross_tests),
    );
    assert!(messages(&cross).contains("crosses from Feature"));

    let mut cycle_a = provider_contract();
    cycle_a["requires"] = json!([{
        "provider": "AF-SECOND-0001",
        "capability": "CAP-SECOND",
        "version": "^0.1.0"
    }]);
    let mut cycle_b = contract("AF-SECOND-0001", "Second", false);
    cycle_b["provides"] = json!([{
        "id": "CAP-SECOND",
        "version": "0.1.0",
        "visibility": "project"
    }]);
    cycle_b["requires"] = json!([{
        "provider": "AF-PROVIDER-0001",
        "capability": "CAP-PROVIDER",
        "version": "^0.1.0"
    }]);
    let direct_cycle = resolve(
        &[
            ("contract.json", root.clone()),
            ("provider/contract.json", cycle_a),
            ("second/contract.json", cycle_b),
        ],
        None,
    );
    assert!(
        direct_cycle
            .violations()
            .iter()
            .any(|violation| violation.code() == "CCG-DEPENDENCY-CYCLE")
    );

    let mut transitive_a = provider_contract();
    transitive_a["requires"] = json!([{
        "provider": "AF-SECOND-0001",
        "capability": "CAP-SECOND",
        "version": "^0.1.0"
    }]);
    let mut transitive_b = contract("AF-SECOND-0001", "Second", false);
    transitive_b["provides"] = json!([{
        "id": "CAP-SECOND",
        "version": "0.1.0",
        "visibility": "project"
    }]);
    transitive_b["requires"] = json!([{
        "provider": "AF-THIRD-0001",
        "capability": "CAP-THIRD",
        "version": "^0.1.0"
    }]);
    let mut transitive_c = contract("AF-THIRD-0001", "Third", false);
    transitive_c["provides"] = json!([{
        "id": "CAP-THIRD",
        "version": "0.1.0",
        "visibility": "project"
    }]);
    transitive_c["requires"] = json!([{
        "provider": "AF-PROVIDER-0001",
        "capability": "CAP-PROVIDER",
        "version": "^0.1.0"
    }]);
    let transitive_cycle = resolve(
        &[
            ("contract.json", root.clone()),
            ("provider/contract.json", transitive_a),
            ("second/contract.json", transitive_b),
            ("third/contract.json", transitive_c),
        ],
        None,
    );
    assert!(
        transitive_cycle
            .violations()
            .iter()
            .any(|violation| violation.code() == "CCG-DEPENDENCY-CYCLE")
    );

    let conflict_standard = standard_with_rules(&[
        ("REPO-A-001", &[], &["REPO-B-001"]),
        ("REPO-B-001", &[], &[]),
    ])
    .expect("conflict declarations are satisfiable until jointly applied");
    let mut explicit_conflict = root.clone();
    explicit_conflict["constraints"] = json!([
        {"rule": "REPO-A-001", "scope": "self"},
        {"rule": "REPO-B-001", "scope": "self"}
    ]);
    let result = compile_contract_coherency_graph(
        &files(&[("contract.json", explicit_conflict)]),
        &ContractStandardIndex::from_bundle(&conflict_standard),
        None,
    );
    assert!(
        result
            .violations()
            .iter()
            .any(|violation| violation.code() == "CCG-CONSTRAINT-CONFLICT")
    );

    let mut inherited_root = root.clone();
    inherited_root["constraints"] = json!([{"rule": "REPO-A-001", "scope": "subtree"}]);
    let mut inherited_child = contract("AF-CHILD-0001", "Child", false);
    inherited_child["constraints"] = json!([{"rule": "REPO-B-001", "scope": "self"}]);
    let result = compile_contract_coherency_graph(
        &files(&[
            ("contract.json", inherited_root),
            ("child/contract.json", inherited_child),
        ]),
        &ContractStandardIndex::from_bundle(&conflict_standard),
        None,
    );
    assert!(result.violations().iter().any(|violation| {
        violation.code() == "CCG-CONSTRAINT-CONFLICT" && violation.path() == "child/contract.json"
    }));

    let implication_standard = standard_with_rules(&[
        ("REPO-A-001", &["REPO-B-001"], &[]),
        ("REPO-B-001", &["REPO-C-001"], &[]),
        ("REPO-C-001", &[], &[]),
    ])
    .expect("transitive implication standard is satisfiable");
    let mut implied_root = root.clone();
    implied_root["constraints"] = json!([{"rule": "REPO-A-001", "scope": "self"}]);
    let implied = compile_contract_coherency_graph(
        &files(&[("contract.json", implied_root)]),
        &ContractStandardIndex::from_bundle(&implication_standard),
        None,
    );
    let implied_document: Value = serde_json::from_str(
        &implied
            .graph()
            .expect("implication graph exists")
            .to_canonical_json()
            .expect("implication graph serializes"),
    )
    .expect("implication graph parses");
    assert!(
        implied_document["constraints"]["effective"]
            .as_array()
            .expect("effective constraints")
            .iter()
            .any(|constraint| constraint["rule"] == "REPO-C-001")
    );

    let induced_standard = standard_with_rules(&[
        ("REPO-A-001", &["REPO-B-001"], &[]),
        ("REPO-B-001", &[], &["REPO-C-001"]),
        ("REPO-C-001", &[], &[]),
    ])
    .expect("implication is satisfiable until C is jointly applied");
    let mut induced_root = root;
    induced_root["constraints"] = json!([
        {"rule": "REPO-A-001", "scope": "self"},
        {"rule": "REPO-C-001", "scope": "self"}
    ]);
    let induced = compile_contract_coherency_graph(
        &files(&[("contract.json", induced_root)]),
        &ContractStandardIndex::from_bundle(&induced_standard),
        None,
    );
    assert!(
        induced
            .violations()
            .iter()
            .any(|violation| violation.code() == "CCG-CONSTRAINT-CONFLICT")
    );

    let inherently_unsatisfiable = standard_with_rules(&[
        ("REPO-A-001", &["REPO-B-001"], &["REPO-B-001"]),
        ("REPO-B-001", &[], &[]),
    ]);
    assert!(inherently_unsatisfiable.is_err());

    let unknown_implication = standard_with_rules(&[("REPO-A-001", &["REPO-MISSING-001"], &[])]);
    assert!(unknown_implication.is_err());

    let implication_cycle = standard_with_rules(&[
        ("REPO-A-001", &["REPO-B-001"], &[]),
        ("REPO-B-001", &["REPO-A-001"], &[]),
    ])
    .expect("an implication cycle without a conflict is satisfiable");
    let mut cyclic_root = contract("PF-CONTRACT-TEST", "Contract Test", true);
    cyclic_root["constraints"] = json!([{"rule": "REPO-A-001", "scope": "self"}]);
    let cyclic = compile_contract_coherency_graph(
        &files(&[("contract.json", cyclic_root)]),
        &ContractStandardIndex::from_bundle(&implication_cycle),
        None,
    );
    assert!(
        cyclic.is_success(),
        "satisfiable implication cycle compiles: {}",
        messages(&cyclic)
    );
    let cyclic_document: Value = serde_json::from_str(
        &cyclic
            .graph()
            .expect("cycle graph exists")
            .to_canonical_json()
            .expect("cycle graph serializes"),
    )
    .expect("cycle graph parses");
    assert_eq!(
        cyclic_document["constraints"]["effective"]
            .as_array()
            .expect("effective constraints")
            .len(),
        2
    );
}

/// `T-AF-CONTRACT-COHERENCY-0001-R03-001`
/// Fortress requirement: AF-CONTRACT-COHERENCY-0001-R03
#[test]
fn simple_and_complex_ecosystems_resolve_deterministically() {
    for name in ["contract_simple.json", "contract_complex.json"] {
        let fixture = load_ecosystem_fixture(name);
        let documents = fixture
            .contracts
            .iter()
            .map(|document| {
                (
                    document.path.clone(),
                    canonical(&document.contract).into_bytes(),
                )
            })
            .collect::<BTreeMap<_, _>>();
        let tests = fixture.tests.into_iter().collect::<BTreeSet<_>>();
        let observed = observed_test_facts(&tests, &documents);
        let standard = ContractStandardIndex::new(
            fixture.standard.id,
            fixture.standard.edition,
            fixture.standard.rules,
        );
        let first = compile_contract_coherency_graph(&documents, &standard, Some(&observed));
        let second = compile_contract_coherency_graph(&documents, &standard, Some(&observed));
        assert_eq!(first, second, "{name} resolution must repeat exactly");
        let resolved = first
            .graph()
            .unwrap_or_else(|| panic!("{name} must resolve: {:#?}", first.violations()));
        assert_eq!(resolved.modules().len(), fixture.expected.modules);
        assert_eq!(resolved.capabilities().len(), fixture.expected.capabilities);
        assert_eq!(resolved.features().len(), fixture.expected.features);
        assert_eq!(resolved.requirements().len(), fixture.expected.requirements);
        assert_eq!(resolved.guarantees().len(), fixture.expected.guarantees);
        assert_eq!(resolved.checkpoints().len(), fixture.expected.checkpoints);
        assert_eq!(
            resolved.direct_requirements().len(),
            fixture.expected.direct_requirements
        );
        assert_eq!(
            resolved.relationships().len(),
            fixture.expected.relationships
        );
        assert!(
            resolved
                .modules()
                .values()
                .all(|module| module.digest().starts_with("sha256:"))
        );
        assert!(
            first.is_success(),
            "{name} must be semantically coherent: {}",
            messages(&first)
        );
    }
}

/// `T-AF-CONTRACT-COHERENCY-0001-R01-002`
/// Fortress requirement: AF-CONTRACT-COHERENCY-0001-R01
#[test]
fn source_and_derived_facts_retain_precise_provenance() {
    let root = contract("PF-PROVENANCE", "Provenance", true);
    let result = resolve(&[("contract.json", root)], Some(&BTreeSet::new()));
    assert!(
        result.is_success(),
        "minimal graph compiles: {}",
        messages(&result)
    );
    let graph = result.graph().expect("graph exists");
    let document: Value = serde_json::from_str(&graph.to_canonical_json().expect("CCG serializes"))
        .expect("CCG JSON parses");
    assert_eq!(
        document["modules"][0]["provenance"]["path"],
        "contract.json"
    );
    assert_eq!(document["modules"][0]["provenance"]["pointer"], "/");
    assert!(
        document["derivations"]
            .as_array()
            .expect("derivations are an array")
            .iter()
            .all(|derivation| {
                !derivation["input_facts"]
                    .as_array()
                    .expect("input facts")
                    .is_empty()
                    && !derivation["provenance_closure"]
                        .as_array()
                        .expect("provenance closure")
                        .is_empty()
            })
    );
}

/// `T-AF-CONTRACT-COHERENCY-0001-R02-002`
/// Fortress requirement: AF-CONTRACT-COHERENCY-0001-R02
#[test]
fn complex_graph_derives_closure_without_capability_reexport() {
    let fixture = load_ecosystem_fixture("contract_complex.json");
    let documents = fixture
        .contracts
        .iter()
        .map(|document| {
            (
                document.path.clone(),
                canonical(&document.contract).into_bytes(),
            )
        })
        .collect::<BTreeMap<_, _>>();
    let tests = fixture.tests.into_iter().collect::<BTreeSet<_>>();
    let observed = observed_test_facts(&tests, &documents);
    let result = compile_contract_coherency_graph(
        &documents,
        &ContractStandardIndex::new(
            fixture.standard.id,
            fixture.standard.edition,
            fixture.standard.rules,
        ),
        Some(&observed),
    );
    assert!(
        result.is_success(),
        "complex graph is coherent: {}",
        messages(&result)
    );
    let graph = result.graph().expect("graph exists");
    let document: Value = serde_json::from_str(&graph.to_canonical_json().expect("CCG serializes"))
        .expect("CCG JSON parses");
    assert!(
        !document["relationships"]["inverse_consumers"]
            .as_array()
            .expect("inverse consumers")
            .is_empty()
    );
    assert!(
        document["relationships"]["dependency_reachability"]
            .as_array()
            .expect("dependency reachability")
            .iter()
            .any(|fact| fact["direct"] == false)
    );
    assert!(
        document["relationships"]["reachable_capabilities"]
            .as_array()
            .expect("reachable capabilities")
            .iter()
            .all(|fact| fact["reexported"] == false)
    );
    assert!(
        document["guarantees"]
            .as_array()
            .expect("guarantees")
            .iter()
            .all(|guarantee| {
                guarantee["complete_declared_verification_obligations"] == true
                    && !guarantee["support_topology"]
                        .as_array()
                        .expect("support topology")
                        .is_empty()
            })
    );
    assert!(
        document["verification"]["requirement_support"]
            .as_array()
            .expect("requirement support")
            .iter()
            .all(|support| support["complete_declared_support"] == true)
    );
    assert!(
        document["constraints"]["effective"]
            .as_array()
            .expect("effective constraints")
            .iter()
            .any(|constraint| {
                constraint["module"] == "TF-APPLICATION-INTERFACE-0001"
                    && constraint["rule"] == RULE_ID
                    && constraint["origins"][0]["kind"] == "inherited"
                    && constraint["origins"][0]["declared_by"] == "PF-COMPLEX"
            })
    );
    assert_eq!(
        document["coherency"]["unsupported_semantics"],
        json!([
            "arbitrary_natural_language_requirement_contradiction",
            "general_behavioral_satisfiability",
            "source_code_dependency_realization",
            "lowest_semantic_ownership_from_runtime_consumers",
            "security_information_flow_proof",
            "arbitrary_theorem_proving"
        ])
    );
    assert_eq!(document["coherency"]["status"], "coherent");
}

/// `T-AF-CONTRACT-COHERENCY-0001-R03-002`
/// Fortress requirement: AF-CONTRACT-COHERENCY-0001-R03
#[test]
fn canonical_graph_bytes_and_digest_repeat_exactly() {
    let root = contract("PF-DETERMINISTIC", "Deterministic", true);
    let first = resolve(&[("contract.json", root.clone())], Some(&BTreeSet::new()));
    let second = resolve(&[("contract.json", root)], Some(&BTreeSet::new()));
    let first_graph = first.graph().expect("first graph exists");
    let second_graph = second.graph().expect("second graph exists");
    let first_bytes = first_graph
        .to_canonical_json()
        .expect("first CCG serializes");
    let second_bytes = second_graph
        .to_canonical_json()
        .expect("second CCG serializes");
    assert_eq!(first_bytes, second_bytes);
    assert_eq!(
        first_graph.digest().expect("first digest"),
        second_graph.digest().expect("second digest")
    );
    assert!(first_bytes.ends_with('\n'));
    assert!(!first_bytes.contains('\r'));

    let repository = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let self_graph = compile_repository_ccg(&repository).expect("Fortress self-CCG compiles");
    let generated = self_graph
        .to_canonical_json()
        .expect("Fortress self-CCG serializes");
    let repeated = compile_repository_ccg(&repository)
        .expect("Fortress self-CCG repeats")
        .to_canonical_json()
        .expect("repeated Fortress self-CCG serializes");
    assert_eq!(generated, repeated, "self-CCG bytes must repeat exactly");
}

/// `T-LOGICAL-MODULE-CCG-001`
/// Fortress classification: infrastructure
#[test]
fn logical_contracts_join_the_same_ccg_identity_space() {
    let root = contract("PF-FIXTURE", "Fixture", true);
    let logical = contract("AF-PAYMENTS-0001", "Payments", false);
    let files = BTreeMap::from([
        ("contract.json".to_owned(), canonical(&root).into_bytes()),
        (
            "_data/logical_modules/payments/contract.json".to_owned(),
            canonical(&logical).into_bytes(),
        ),
    ]);
    let sources = [LogicalModuleContractSource::new(
        "AF-PAYMENTS-0001",
        "_data/logical_modules/payments/contract.json",
        "PF-FIXTURE",
    )];
    let result =
        compile_contract_coherency_graph_with_logical_modules(&files, &standard(), None, &sources);
    let graph = result.graph().expect("logical CCG compiles");
    assert_eq!(graph.modules().len(), 2);
    assert_eq!(
        graph
            .modules()
            .get("AF-PAYMENTS-0001")
            .expect("logical Module")
            .parent_id(),
        Some("PF-FIXTURE")
    );

    let invalid = [LogicalModuleContractSource::new(
        "AF-UNKNOWN-0001",
        "_data/logical_modules/payments/contract.json",
        "PF-FIXTURE",
    )];
    let failure =
        compile_contract_coherency_graph_with_logical_modules(&files, &standard(), None, &invalid);
    assert!(!failure.is_success());
    assert!(messages(&failure).contains("does not match indexed Module"));
}

/// `T-DISTRIBUTED-CONTRACT-TERRITORY-001`
/// Fortress classification: infrastructure
#[test]
fn physical_and_logical_contract_territories_resolve_without_path_inference() {
    let root = contract("PF-FIXTURE", "Fixture", true);
    let physical = contract("AF-PHYSICAL-0001", "Physical", false);
    let broad = contract("AF-BROAD-0001", "Broad", false);
    let nested = contract("AF-NESTED-0001", "Nested", false);
    let files = BTreeMap::from([
        ("contract.json".to_owned(), canonical(&root).into_bytes()),
        (
            "physical/contract.json".to_owned(),
            canonical(&physical).into_bytes(),
        ),
        (
            "_data/logical_modules/broad/contract.json".to_owned(),
            canonical(&broad).into_bytes(),
        ),
        (
            "_data/logical_modules/nested/contract.json".to_owned(),
            canonical(&nested).into_bytes(),
        ),
    ]);
    let sources = [
        LogicalModuleContractSource::with_directory_bindings(
            "AF-BROAD-0001",
            "_data/logical_modules/broad/contract.json",
            "PF-FIXTURE",
            ["crates", "vendor/broad"],
        ),
        LogicalModuleContractSource::with_directory_bindings(
            "AF-NESTED-0001",
            "_data/logical_modules/nested/contract.json",
            "PF-FIXTURE",
            ["crates/printer"],
        ),
    ];
    let result =
        compile_contract_coherency_graph_with_logical_modules(&files, &standard(), None, &sources);
    let graph = result.graph().expect("governance territories compile");
    let resolver = graph.governance_territories();
    assert_eq!(
        resolver
            .resolve("_data/function_contracts.json")
            .expect("root physical contract resolves"),
        "PF-FIXTURE"
    );
    assert_eq!(
        resolver
            .resolve("physical/_data/state_contracts.json")
            .expect("physical Module contract resolves"),
        "AF-PHYSICAL-0001"
    );
    assert_eq!(
        resolver
            .resolve("vendor/broad/data/environment_contracts.json")
            .expect("second logical directory resolves"),
        "AF-BROAD-0001"
    );
    assert_eq!(
        resolver
            .resolve("crates/printer/data/function_contracts.json")
            .expect("most-specific nested directory resolves"),
        "AF-NESTED-0001"
    );

    let paths = [
        "crates/printer/data/behavior_realization_contracts.json",
        "crates/printer/data/environment_contracts.json",
        "crates/printer/data/function_contracts.json",
        "crates/printer/data/state_contracts.json",
    ];
    for file_name in [
        "behavior_realization_contracts.json",
        "environment_contracts.json",
        "function_contracts.json",
        "state_contracts.json",
    ] {
        let ownership = resolver
            .discover(paths, file_name)
            .expect("all loaders share one territory resolver");
        assert_eq!(ownership.len(), 1);
        assert_eq!(ownership[0].module(), "AF-NESTED-0001");
    }
}

/// `T-DISTRIBUTED-CONTRACT-TERRITORY-002`
/// Fortress classification: infrastructure
#[test]
fn file_bindings_and_cargo_territories_cannot_author_distributed_contracts() {
    let root = contract("PF-FIXTURE", "Fixture", true);
    let logical = contract("AF-FILE-0001", "File", false);
    let files = BTreeMap::from([
        ("contract.json".to_owned(), canonical(&root).into_bytes()),
        (
            "_data/logical_modules/file/contract.json".to_owned(),
            canonical(&logical).into_bytes(),
        ),
    ]);
    let sources = [LogicalModuleContractSource::new(
        "AF-FILE-0001",
        "_data/logical_modules/file/contract.json",
        "PF-FIXTURE",
    )];
    let result =
        compile_contract_coherency_graph_with_logical_modules(&files, &standard(), None, &sources);
    let resolver = result
        .graph()
        .expect("exact-file logical Module still compiles")
        .governance_territories();
    assert!(matches!(
        resolver.resolve("legacy/_data/function_contracts.json"),
        Err(GovernanceTerritoryError::UnownedContract(_))
    ));
    assert!(matches!(
        resolver.resolve("crates/unmapped/_data/state_contracts.json"),
        Err(GovernanceTerritoryError::UnownedContract(_))
    ));
}

/// `T-DISTRIBUTED-CONTRACT-TERRITORY-003`
/// Fortress classification: infrastructure
#[test]
fn equal_physical_and_logical_territories_fail_deterministically() {
    let root = contract("PF-FIXTURE", "Fixture", true);
    let physical = contract("AF-PHYSICAL-0001", "Physical", false);
    let logical = contract("AF-LOGICAL-0001", "Logical", false);
    let files = BTreeMap::from([
        ("contract.json".to_owned(), canonical(&root).into_bytes()),
        (
            "shared/contract.json".to_owned(),
            canonical(&physical).into_bytes(),
        ),
        (
            "_data/logical_modules/logical/contract.json".to_owned(),
            canonical(&logical).into_bytes(),
        ),
    ]);
    let sources = [LogicalModuleContractSource::with_directory_bindings(
        "AF-LOGICAL-0001",
        "_data/logical_modules/logical/contract.json",
        "PF-FIXTURE",
        ["shared"],
    )];
    let first =
        compile_contract_coherency_graph_with_logical_modules(&files, &standard(), None, &sources);
    let second =
        compile_contract_coherency_graph_with_logical_modules(&files, &standard(), None, &sources);
    assert!(!first.is_success());
    assert_eq!(messages(&first), messages(&second));
    assert!(messages(&first).contains("assigned with equal authority"));
    assert!(messages(&first).contains("AF-LOGICAL-0001"));
    assert!(messages(&first).contains("AF-PHYSICAL-0001"));
}

/// `T-DISTRIBUTED-CONTRACT-RELOCATION-001`
/// Fortress classification: infrastructure
#[test]
fn logical_contract_ownership_survives_repository_relative_relocation() {
    let module = "AF-RELOCATABLE-0001";
    let old = GovernanceTerritoryResolver::new(
        [("PF-FIXTURE".into(), String::new())],
        &[LogicalModuleContractSource::with_directory_bindings(
            module,
            "_data/logical_modules/relocatable/contract.json",
            "PF-FIXTURE",
            ["old/path"],
        )],
    )
    .expect("old territory compiles");
    let new = GovernanceTerritoryResolver::new(
        [("PF-FIXTURE".into(), String::new())],
        &[LogicalModuleContractSource::with_directory_bindings(
            module,
            "_data/logical_modules/relocatable/contract.json",
            "PF-FIXTURE",
            ["new/path"],
        )],
    )
    .expect("new territory compiles");
    assert_eq!(
        old.resolve("old/path/data/function_contracts.json")
            .expect("old placement resolves"),
        module
    );
    assert_eq!(
        new.resolve("new/path/data/function_contracts.json")
            .expect("new placement resolves"),
        module
    );
    assert!(matches!(
        GovernanceTerritoryResolver::new(
            [("PF-FIXTURE".into(), String::new())],
            &[LogicalModuleContractSource::with_directory_bindings(
                module,
                "_data/logical_modules/relocatable/contract.json",
                "PF-FIXTURE",
                ["C:/machine/repository"],
            )],
        ),
        Err(GovernanceTerritoryError::InvalidTerritory(_))
    ));
}

/// `T-DISTRIBUTED-CONTRACT-TERRITORY-STRESS-001`
/// Fortress classification: infrastructure
#[test]
fn governance_territory_resolution_scales_to_thousands_of_contract_paths() {
    let logical = (0..1_000)
        .map(|index| {
            LogicalModuleContractSource::with_directory_bindings(
                format!("AF-STRESS-{index:04}"),
                format!("_data/logical_modules/{index:04}/contract.json"),
                "PF-FIXTURE",
                [format!("native/{index:04}"), format!("vendor/{index:04}")],
            )
        })
        .collect::<Vec<_>>();
    let resolver =
        GovernanceTerritoryResolver::new([("PF-FIXTURE".into(), String::new())], &logical)
            .expect("stress territories compile");
    let paths = (0..1_000)
        .flat_map(|index| {
            [
                format!("native/{index:04}/data/function_contracts.json"),
                format!("native/{index:04}/data/state_contracts.json"),
                format!("vendor/{index:04}/data/environment_contracts.json"),
                format!("vendor/{index:04}/data/behavior_realization_contracts.json"),
            ]
        })
        .collect::<Vec<_>>();
    for path in &paths {
        assert!(resolver.resolve(path).is_ok());
    }
    assert_eq!(paths.len(), 4_000);
}

/// `T-CANONICAL-MODULE-ATTEMPT-001`
/// Fortress classification: infrastructure
#[test]
fn malformed_direct_child_contract_remains_an_invalid_module_attempt() {
    let root = contract("PF-FIXTURE", "Fixture", true);
    let files = BTreeMap::from([
        ("contract.json".to_owned(), canonical(&root).into_bytes()),
        ("child/contract.json".to_owned(), b"{not-json".to_vec()),
        ("child/README.md".to_owned(), b"# Child\n".to_vec()),
        ("child/_code/lib.rs".to_owned(), Vec::new()),
    ]);
    let result = compile_contract_coherency_graph(&files, &standard(), None);
    assert!(!result.is_success());
    assert!(result.violations().iter().any(|violation| {
        violation.path() == "child/contract.json"
            && violation
                .message()
                .contains("Module Contract JSON is invalid")
    }));
}

fn native_requirement_contract() -> Value {
    let mut value = contract("AF-NATIVE-0001", "Native Math", false);
    value["$schema"] = json!("urn:fortress:schema:v4:module-contract");
    value["schema_version"] = json!(4);
    value["features"] = json!([{
        "id":"AF-NATIVE-MATH", "version":"1.0.0", "requirements":[{
            "id":"AF-NATIVE-0001-R01", "statement":"Addition returns the mathematical sum.",
            "tests":[], "external_verification":"SUCCESSFUL_EXECUTION"
        }]
    }]);
    value
}

/// `T-AF-CONTRACT-COHERENCY-0001-R01-003`
/// Fortress requirement: AF-CONTRACT-COHERENCY-0001-R01
#[test]
fn native_requirement_intent_does_not_invent_stable_test_ids() {
    let value = native_requirement_contract();
    let schema: Value = serde_json::from_slice(
        &fs::read(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../contract_coherency/_data/module_contract_schema_v4.json"),
        )
        .unwrap(),
    )
    .unwrap();
    jsonschema::draft202012::validate(&schema, &value).unwrap();
    let encoded = canonical(&value);
    let parsed = ModuleContract::from_json_str(&encoded).unwrap();
    let requirement = &parsed.features()[0].requirements()[0];
    assert!(requirement.tests().is_empty());
    assert!(requirement.external_verification().is_some());
    assert_eq!(parsed.to_canonical_json().unwrap(), encoded);
    assert!(!encoded.contains("T-AF-NATIVE"));
}

/// `T-AF-CONTRACT-COHERENCY-0001-R01-004`
/// Fortress requirement: AF-CONTRACT-COHERENCY-0001-R01
#[test]
fn historical_contracts_keep_strict_test_identity_requirements() {
    for version in [2, 3] {
        let mut value = native_requirement_contract();
        value["$schema"] = json!(format!("urn:fortress:schema:v{version}:module-contract"));
        value["schema_version"] = json!(version);
        assert!(ModuleContract::from_json_str(&canonical(&value)).is_err());
        value["features"][0]["requirements"][0]
            .as_object_mut()
            .unwrap()
            .remove("external_verification");
        assert!(ModuleContract::from_json_str(&canonical(&value)).is_err());
        value["features"][0]["requirements"][0]["tests"] = json!(["T-NATIVE-LEGACY-001"]);
        let encoded = canonical(&value);
        let parsed = ModuleContract::from_json_str(&encoded).unwrap();
        assert_eq!(parsed.to_canonical_json().unwrap(), encoded);
        assert!(
            parsed.features()[0].requirements()[0]
                .external_verification()
                .is_none()
        );
    }
}

/// `T-AF-CONTRACT-COHERENCY-0001-R01-005`
/// Fortress requirement: AF-CONTRACT-COHERENCY-0001-R01
#[test]
fn empty_or_unknown_native_verification_intent_never_weakens_contract() {
    let mut value = native_requirement_contract();
    value["features"][0]["requirements"][0]
        .as_object_mut()
        .unwrap()
        .remove("external_verification");
    let schema: Value = serde_json::from_slice(
        &fs::read(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../contract_coherency/_data/module_contract_schema_v4.json"),
        )
        .unwrap(),
    )
    .unwrap();
    assert!(jsonschema::draft202012::validate(&schema, &value).is_err());
    assert!(ModuleContract::from_json_str(&canonical(&value)).is_err());
    value["features"][0]["requirements"][0]["external_verification"] = json!("TRUST_ME");
    assert!(serde_json::from_value::<ModuleContract>(value).is_err());
    let mut value = native_requirement_contract();
    value["features"][0]["requirements"][0]["tests"] = json!(["not_a_fortress_test_id"]);
    assert!(ModuleContract::from_json_str(&canonical(&value)).is_err());
}

/// `T-AF-CONTRACT-COHERENCY-0001-R01-006`
/// Fortress requirement: AF-CONTRACT-COHERENCY-0001-R01
#[test]
fn ccg_reports_native_authoring_without_invented_observed_execution() {
    let mut owner = native_requirement_contract();
    owner["provides"] =
        json!([{"id":"CAP-NATIVE-MATH", "version":"1.0.0", "visibility":"project"}]);
    let fixture = files(&[
        ("contract.json", contract("PF-ROOT", "Root", true)),
        ("math/contract.json", owner),
        (
            "math/testing/contract.json",
            testing_contract("AF-NATIVE-TESTING-0001", "AF-NATIVE-0001", "AF-NATIVE-MATH"),
        ),
    ]);
    let compiled = compile_contract_coherency_graph(&fixture, &standard(), Some(&[]));
    assert!(compiled.is_success(), "{}", messages(&compiled));
    let graph = compiled.graph().unwrap();
    assert!(
        graph.requirements()["AF-NATIVE-0001-R01"]
            .external_verification()
            .is_some()
    );
    let value: Value = serde_json::from_str(&graph.to_canonical_json().unwrap()).unwrap();
    let schema: Value = serde_json::from_slice(
        &fs::read(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../contract_coherency/_data/graph_schema_v2.json"),
        )
        .unwrap(),
    )
    .unwrap();
    jsonschema::draft202012::validate(&schema, &value).unwrap();
    assert_eq!(value["schema_version"], 2);
    let requirement = value["requirements"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == "AF-NATIVE-0001-R01")
        .unwrap();
    assert_eq!(requirement["external_verification"], "SUCCESSFUL_EXECUTION");
    let support = value["verification"]["requirement_support"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["requirement"] == "AF-NATIVE-0001-R01")
        .unwrap();
    assert_eq!(support["declared_tests"], json!([]));
    assert_eq!(support["observed_tests"], json!([]));
    assert_eq!(support["complete_declared_support"], false);
}

/// `T-AF-CONTRACT-COHERENCY-0001-R01-007`
/// Fortress requirement: AF-CONTRACT-COHERENCY-0001-R01
#[test]
fn collection_contracts_are_canonical_and_edition_bound() {
    let mut value = contract("PF-INDEX", "Index", true);
    let edition = "1.0.0-draft.4";
    value["ecosystem"]["standard"]["edition"] = json!(edition);
    value["$schema"] = json!("urn:fortress:schema:v5:module-contract");
    value["schema_version"] = json!(5);
    let schema: Value = serde_json::from_slice(
        &fs::read(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../contract_coherency/_data/module_contract_schema_v5.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let current = ContractStandardIndex::new(STANDARD_ID, edition, [RULE_ID]);
    let doc = json!({"scope":"_data/document/history","responsibility":"History of computing","representation":{"kind":"markdown","sections":["Timeline"]}});
    let records = json!({"scope":"_data/dataset/languages","responsibility":"Language entries","representation":{"kind":"records","schema":"_data/schema/language.json","identity":"id","members":["go","rust"]}});
    let flat = json!({"scope":"_data","role":"document","responsibility":"Publication","representation":{"kind":"markdown"}});
    for content in [json!([flat]), json!([records, doc])] {
        value["content"] = content;
        jsonschema::draft202012::validate(&schema, &value).unwrap();
        let wire = canonical(&value);
        let parsed = ModuleContract::from_json_str(&wire).unwrap();
        assert_eq!(parsed.to_canonical_json().unwrap(), wire);
        assert_eq!(
            parsed.content().len(),
            value["content"].as_array().unwrap().len()
        );
        let compiled = compile_contract_coherency_graph(
            &files(&[("contract.json", value.clone())]),
            &current,
            None,
        );
        assert!(compiled.graph().is_some(), "{:?}", compiled.violations());
    }
    let mut old = value.clone();
    old["ecosystem"]["standard"]["edition"] = json!(STANDARD_EDITION);
    assert!(resolve(&[("contract.json", old)], None).graph().is_none());
    for version in 2..=4 {
        let mut prior = value.clone();
        prior["$schema"] = json!(format!("urn:fortress:schema:v{version}:module-contract"));
        prior["schema_version"] = json!(version);
        assert!(ModuleContract::from_json_str(&canonical(&prior)).is_err());
    }
    for invalid in [json!([]), json!([doc, doc]), json!([doc, records])] {
        value["content"] = invalid;
        assert!(ModuleContract::from_json_str(&canonical(&value)).is_err());
    }
    for scope in [
        "_docs",
        "_data",
        "_data/document/history/part_000001",
        "_data/document/document",
        "_data/document_v2/history_v2",
        "_data/dataset",
        "_info/document",
        "_data/../escape",
    ] {
        value["content"] = json!([doc]);
        value["content"][0]["scope"] = json!(scope);
        assert!(
            ModuleContract::from_json_str(&canonical(&value)).is_err(),
            "{scope}"
        );
    }
    value["content"] = json!([doc]);
    value["content"][0]["role"] = json!("document");
    assert!(ModuleContract::from_json_str(&canonical(&value)).is_err());
    value["content"] = json!([records]);
    value["content"][0]["representation"]["schema"] = json!("_data/../out.json");
    assert!(ModuleContract::from_json_str(&canonical(&value)).is_err());
}
