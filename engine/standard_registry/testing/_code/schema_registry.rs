//! Structural validation for versioned schemas and the draft standard bundle.
//!
//! This validates the live manifest and registered JSON Schema 2020-12 files.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use fortress_core::program_semantics::ContextKnowledge;
use fortress_core::proof::{EvidenceReference, ProofExpression, ProofGraph, ProofOperator};
use fortress_core::semantic_analysis::FunctionEffect;
use fortress_core::standard::StandardRegistry;
use fortress_core::state_effect_analysis::{
    SummaryAuthorityClass, SummaryContext, SummaryEffectBound, SummaryOutcome,
};
use serde_json::Value;

const NATIVE_SCHEMAS: &[&str] = &[
    "engine/project_model/_data/layout_report_schema_v2.json",
    "engine/state_effect_analysis/_data/state_contract_schema_v2.json",
    "engine/semantic_analysis/_data/function_contract_schema_v6.json",
    "engine/environmental_semantics/_data/environment_contract_schema_v3.json",
    "engine/snapshot_governance/_data/python_fs_policy_v1.json",
    "engine/snapshot_governance/_data/go_fs_policy_v1.json",
    "engine/snapshot_governance/_data/go_env_policy_v1.json",
    "cli/_data/python_fs_registration_v1.json",
    "engine/snapshot_governance/_data/python_fs_schema_v1.json",
    "cli/_data/python_env_registration_v1.json",
    "engine/snapshot_governance/_data/python_env_source_v1.json",
    "engine/snapshot_governance/_data/python_env_effect_v1.json",
    "engine/snapshot_governance/_data/python_env_policy_v1.json",
    "cli/_data/go_fs_registration_v1.json",
    "engine/snapshot_governance/_data/go_fs_schema_v1.json",
    "cli/_data/go_env_registration_v1.json",
    "engine/snapshot_governance/_data/go_env_schema_v1.json",
    "cli/_data/native_return_schema_v1.json",
    "cli/_data/native_return_schema_v2.json",
    "cli/_data/native_program_host_v1.json",
    "cli/_data/native_program_schema_v1.json",
    "cli/_data/native_program_returns_v1.json",
    "cli/_data/native_program_returns_v2.json",
    "cli/_data/program_model_composition_v1.json",
    "cli/_data/program_domain_composition_v1.json",
    "cli/_data/program_call_composition_v1.json",
    "cli/_data/program_flow_composition_v1.json",
    "cli/_data/program_event_composition_v1.json",
    "cli/_data/program_event_composition_v2.json",
    "cli/_data/environment_composition_host_v1.json",
    "cli/_data/environment_composition_schema_v1.json",
    "engine/semantic_analysis/_data/native_return_schema_v1.json",
    "cli/_data/native_candidate_host_v1.json",
    "cli/_data/native_candidate_host_v3.json",
    "cli/_data/native_candidate_host_v4.json",
    "cli/_data/native_candidate_host_v2.json",
    "engine/snapshot_governance/_data/native_candidate_body_v1.json",
    "engine/snapshot_governance/_data/native_candidate_body_v3.json",
    "engine/snapshot_governance/_data/native_candidate_body_v4.json",
    "engine/snapshot_governance/_data/native_candidate_body_v2.json",
    "cli/_data/native_candidate_overlay_v1.json",
    "cli/_data/native_candidate_overlay_v3.json",
    "cli/_data/native_candidate_overlay_v4.json",
    "cli/_data/native_candidate_overlay_v2.json",
    "cli/_data/native_sensitivity_schema_v1.json",
    "cli/_data/native_flow_schema_v1.json",
    "cli/_data/go_test_registration_v1.json",
    "engine/implementation_observation/_data/native_dependency_schema_v1.json",
    "engine/program_semantics/_data/go_test_schema_v1.json",
    "engine/snapshot_governance/_data/go_dependency_schema_v1.json",
    "engine/snapshot_governance/_data/go_dependency_schema_v2.json",
    "engine/snapshot_governance/_data/dependency_intent_schema_v1.json",
    "engine/snapshot_governance/_data/python_metadata_schema_v1.json",
    "engine/snapshot_governance/_data/python_metadata_schema_v2.json",
    "engine/snapshot_governance/_data/go_workspace_schema_v1.json",
    "engine/program_semantics/_data/go_call_schema_v1.json",
    "engine/snapshot_governance/_data/candidate_call_ownership_v1.json",
    "engine/snapshot_governance/_data/native_call_ownership_v1.json",
    "engine/snapshot_governance/_data/native_call_sensitivity_v1.json",
    "engine/snapshot_governance/_data/native_call_topology_v1.json",
    "engine/snapshot_governance/_data/go_call_return_v1.json",
    "engine/snapshot_governance/_data/python_call_return_v1.json",
    "engine/snapshot_governance/_data/python_test_schema_v1.json",
    "engine/source_architecture/_data/native_region_schema_v1.json",
    "engine/source_architecture/_data/native_region_schema_v2.json",
    "cli/_data/go_body_registration_v1.json",
    "engine/program_semantics/_data/go_body_schema_v1.json",
    "engine/program_semantics/_data/go_body_schema_v2.json",
    "cli/_data/go_collector_schema_v1.json",
    "cli/_data/go_collector_schema_v2.json",
    "cli/_data/go_collector_schema_v3.json",
    "cli/_data/go_collector_schema_v4.json",
    "cli/_data/go_collector_schema_v5.json",
    "cli/_data/go_collector_schema_v6.json",
    "cli/_data/go_collector_schema_v7.json",
    "cli/_data/go_collector_schema_v8.json",
    "cli/_data/go_collector_schema_v9.json",
    "cli/_data/go_command_host_v1.json",
    "engine/snapshot_governance/_data/go_command_build_v1.json",
    "cli/_data/go_command_host_v2.json",
    "engine/snapshot_governance/_data/go_command_domains_v1.json",
    "cli/_data/python_lexical_schema_v1.json",
    "cli/_data/python_scalar_schema_v1.json",
    "cli/_data/python_scalar_schema_v2.json",
    "cli/_data/scalar_worker_schema_v1.json",
    "cli/_data/python_scope_schema_v1.json",
    "cli/_data/python_import_schema_v1.json",
    "cli/_data/python_dependency_schema_v1.json",
    "cli/_data/python_worker_schema_v1.json",
    "engine/program_semantics/_data/go_observation_schema_v1.json",
    "engine/program_semantics/_data/go_observation_schema_v2.json",
    "engine/program_semantics/_data/go_observation_schema_v3.json",
    "engine/program_semantics/_data/go_observation_schema_v4.json",
    "engine/program_semantics/_data/go_observation_schema_v5.json",
    "engine/program_semantics/_data/go_observation_schema_v6.json",
    "engine/program_semantics/_data/go_observation_schema_v7.json",
    "engine/program_semantics/_data/go_observation_schema_v8.json",
    "engine/program_semantics/_data/go_observation_schema_v9.json",
    "engine/program_semantics/_data/program_model_schema_v8.json",
    "engine/program_semantics/_data/program_model_schema_v9.json",
    "engine/program_semantics/_data/program_model_schema_v10.json",
];

/// Returns the checked-out repository root.
fn repository_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// Reads and parses one repository-relative JSON file.
fn read_json(relative_path: &str) -> Value {
    let path = repository_root().join(relative_path);
    let source = fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("failed to read {}: {error}", path.display()));
    serde_json::from_str(&source)
        .unwrap_or_else(|error| panic!("failed to parse {}: {error}", path.display()))
}

/// `T-AF-STANDARD-REGISTRY-0001-R03-001`
/// Fortress requirement: AF-STANDARD-REGISTRY-0001-R03
#[test]
fn registered_schemas_are_unique_json_schema_documents() {
    let manifest = read_json("engine/standard_registry/_data/schema_manifest.json");
    let paths = manifest["schemas"]
        .as_array()
        .expect("schema manifest must contain a schemas array");
    let mut identities = HashSet::with_capacity(paths.len());

    assert_eq!(paths.len(), 192 + NATIVE_SCHEMAS.len());
    assert_eq!(
        read_json("engine/migration_governance/_data/migration_plan_schema_v3.json")["$id"],
        "urn:fortress:derived:v3:migration-plan"
    );
    assert_eq!(
        read_json("engine/snapshot_governance/_data/candidate_request_schema_v2.json")["$id"],
        "urn:fortress:derived:v2:candidate-request"
    );
    assert_eq!(
        read_json("engine/snapshot_governance/_data/hypothetical_evaluation_schema_v2.json")["$id"],
        "urn:fortress:derived:v2:hypothetical-evaluation"
    );
    assert_eq!(
        read_json("engine/snapshot_governance/_data/onboarding_request_schema_v2.json")["$id"],
        "urn:fortress:schema:v2:repository-onboarding-request"
    );
    assert_eq!(
        read_json("engine/snapshot_governance/_data/bootstrap_proposal_schema_v3.json")["$id"],
        "urn:fortress:schema:v3:repository-bootstrap-proposal"
    );

    let returns = "engine/snapshot_governance/_data/return_edit_schema_v1.json";
    assert!(paths.iter().any(|entry| entry == returns));
    assert_eq!(
        read_json(returns)["$id"],
        "urn:fortress:derived:v1:return-edit-request"
    );
    let edits = "engine/snapshot_governance/_data/source_edit_schema_v1.json";
    assert!(paths.iter().any(|entry| entry == edits));
    assert_eq!(
        read_json(edits)["$id"],
        "urn:fortress:derived:v1:source-edit-request"
    );
    let links = "engine/contract_coherency/_data/module_contract_schema_v7.json";
    assert!(paths.iter().any(|entry| entry == links));
    assert_eq!(
        read_json(links)["$id"],
        "urn:fortress:schema:v7:module-contract"
    );
    let blocks = "engine/contract_coherency/_data/module_contract_schema_v6.json";
    assert!(paths.iter().any(|entry| entry == blocks));
    assert_eq!(
        read_json(blocks)["$id"],
        "urn:fortress:schema:v6:module-contract"
    );
    let content = "engine/contract_coherency/_data/module_contract_schema_v5.json";
    assert!(paths.iter().any(|entry| entry == content));
    assert_eq!(
        read_json(content)["$id"],
        "urn:fortress:schema:v5:module-contract"
    );
    for &path in NATIVE_SCHEMAS {
        assert!(paths.iter().any(|entry| entry == path));
    }
    assert!(
        paths
            .iter()
            .any(|path| path == "cli/_data/package_manifest_schema_v1.json")
    );
    assert!(paths.iter().any(
        |path| path == "engine/snapshot_governance/_data/security_qualification_schema_v1.json"
    ));
    for extension in [
        "engine/project_model/_data/layout_extension_schema_v1.json",
        "engine/certification/_data/adapter_exchange_schema_v1.json",
        "cli/_data/collector_report_schema_v1.json",
        "cli/_data/scalar_worker_schema_v1.json",
        "cli/_data/python_scalar_schema_v1.json",
    ] {
        assert!(paths.iter().any(|path| path == extension));
    }
    let manifest_schema =
        read_json("engine/standard_registry/_data/schema_manifest_schema_v2.json");
    jsonschema::draft202012::validate(&manifest_schema, &manifest)
        .expect("live schema manifest must validate under its advertised version");
    for path in paths {
        let relative = path.as_str().expect("schema path must be a string");
        let schema = read_json(relative);
        assert_eq!(
            schema["$schema"], "https://json-schema.org/draft/2020-12/schema",
            "unexpected JSON Schema dialect for {relative}"
        );
        let identity = schema["$id"]
            .as_str()
            .unwrap_or_else(|| panic!("schema {relative} has no string $id"));
        assert!(
            identities.insert(identity.to_owned()),
            "schema identity `{identity}` is duplicated"
        );
        jsonschema::draft202012::meta::validate(&schema)
            .unwrap_or_else(|error| panic!("invalid JSON Schema at {relative}: {error}"));
    }
    state_effect_summary_schema_preserves_typed_contexts();
    go_effect_contracts_use_registered_policy_vocabulary();
}

fn go_effect_contracts_use_registered_policy_vocabulary() {
    use serde_json::json;
    let schema = read_json("engine/semantic_analysis/_data/function_contract_schema_v6.json");
    let rust = read_json("engine/semantic_analysis/_data/function_contract_schema_v5.json");
    let validator = jsonschema::draft202012::options()
        .with_resource(
            rust["$id"].as_str().unwrap().to_owned(),
            jsonschema::Resource::from_contents(rust.clone()).unwrap(),
        )
        .build(&schema)
        .unwrap();
    let mut doc = json!({
        "$schema":schema["$id"], "schema_version":6, "functions":[{
            "symbol":"go_function:v1:example.test/sample##Read", "requires":[], "ensures":[],
            "state_requires":[], "state_ensures":[], "effects":{"allowed":["filesystem.read"]}
        }]
    });
    validator.validate(&doc).unwrap();
    assert!(!jsonschema::draft202012::is_valid(
        &rust["$defs"]["symbol"],
        &doc["functions"][0]["symbol"]
    ));
    for (field, invalid) in [
        ("effects", Value::Null),
        ("effects", json!({"allowed":["unknown"]})),
        ("symbol", json!("go_function:v1:Read")),
        ("requires", json!([{}])),
    ] {
        let original = doc["functions"][0][field].take();
        doc["functions"][0][field] = invalid;
        assert!(!validator.is_valid(&doc));
        doc["functions"][0][field] = original;
    }
    doc["functions"][0]["effects"] = Value::Null;
    doc["functions"][0]["ensures"] =
        json!([{"return":true,"domain":{"kind":"boolean","include":[false]}}]);
    validator.validate(&doc).unwrap();
    for invalid in [json!([]), json!([false, true]), json!([0])] {
        doc["functions"][0]["ensures"][0]["domain"]["include"] = invalid;
        assert!(!validator.is_valid(&doc));
    }
    doc["functions"][0]["ensures"] = json!([]);
    doc["functions"][0]["symbol"] =
        json!("go_function:v1:example.test/sample#*example.test/sample.Gate#Unlock");
    doc["functions"][0]["state_ensures"] = json!([{"target":"self","state":"STATE-OPEN"}]);
    validator.validate(&doc).unwrap();
    doc["functions"][0]["state_ensures"][0]["target"] = json!("return");
    assert!(!validator.is_valid(&doc));
    let prior = read_json("engine/state_effect_analysis/_data/state_contract_schema_v1.json");
    let schema = read_json("engine/state_effect_analysis/_data/state_contract_schema_v2.json");
    let states = jsonschema::draft202012::options()
        .with_resource(
            prior["$id"].as_str().unwrap().to_owned(),
            jsonschema::Resource::from_contents(prior).unwrap(),
        )
        .build(&schema)
        .unwrap();
    states.validate(&json!({"$schema":schema["$id"],"schema_version":2,"types":[{
        "type":"go_nominal:v1:example.test/sample.Gate",
        "states":[{"id":"STATE-OPEN","when":[{"field":"Open","domain":{"kind":"boolean","include":[true]}}]}]
    }]})).unwrap();
}

#[allow(clippy::too_many_lines)]
fn state_effect_summary_schema_preserves_typed_contexts() {
    let schema = read_json("engine/state_effect_analysis/_data/state_effect_schema_v5.json");
    let digest = format!("sha256:{}", "a".repeat(64));
    let context = SummaryContext {
        source_digest: ContextKnowledge::Known(digest.clone()),
        version: ContextKnowledge::Known("1.97.1".into()),
        target: ContextKnowledge::Known("x86_64-unknown-linux-gnu".into()),
        features: ContextKnowledge::Known(Vec::new()),
        type_bindings: ContextKnowledge::Known(vec!["T=u8".into()]),
    };
    let outcome = SummaryOutcome {
        selected_summary_id: Some("qualified-operation".into()),
        catalog_digest: digest.clone(),
        authority: Some(SummaryAuthorityClass::Qualified),
        upper_bound: SummaryEffectBound::Known(vec![FunctionEffect::FilesystemRead]),
        premise_refs: vec!["qualification:exact-operation".into()],
        assumption_refs: Vec::new(),
        reasons: Vec::new(),
    };
    let mut document = serde_json::json!({
        "$schema": "urn:fortress:schema:v5:state-effect-analysis", "schema_version": 5,
        "semantic_version": "5.0.0", "project_id": null,
        "psm_digest": digest.clone(), "semantic_analysis_digest": digest.clone(),
        "state_contract_digest": digest.clone(), "function_contract_digest": digest.clone(),
        "operation_summary_catalog_digest": digest,
        "effect_catalog": [], "violations": [], "coverage": {}, "unsupported_semantics": [],
        "direct_effect_counts": {}, "transitive_effect_counts": {},
        "direct_capability_counts": {}, "transitive_capability_counts": {},
        "summaries": [{"effect_evidence": [], "operation_summaries": [{
            "operation_site_id": format!("rust_operation_site:v1:sha256:{}", "b".repeat(64)),
            "operation": "std::fs::read", "context": context, "outcome": outcome,
            "observation_refs": ["source-context:exact-observation"]
        }]}]
    });
    jsonschema::draft202012::validate(&schema, &document)
        .expect("typed exact summary context and bound validate");
    let summary_path = "/summaries/0/operation_summaries/0";
    for (field, invalid) in [
        ("context/source_digest/value", serde_json::json!([])),
        (
            "context/source_digest/value",
            serde_json::json!("invalid-digest"),
        ),
        ("context/version/value", serde_json::json!(["1.97.1"])),
        ("context/version/value", serde_json::json!("")),
        ("context/target/value", serde_json::json!([])),
        ("context/features/value", serde_json::json!("feature")),
        ("context/features/value", serde_json::json!(["x", "x"])),
        ("context/features/value", serde_json::json!([1])),
        ("context/type_bindings/value", serde_json::json!("T=u8")),
        ("context/type_bindings/value", serde_json::json!([""])),
        (
            "context/type_bindings/value",
            serde_json::json!(["T=u8", "T=u8"]),
        ),
        (
            "outcome/upper_bound/effects",
            serde_json::json!(["unregistered.effect"]),
        ),
        (
            "outcome/upper_bound/effects",
            serde_json::json!(["filesystem.read", "filesystem.read"]),
        ),
    ] {
        let mut malformed = document.clone();
        *malformed
            .pointer_mut(&format!("{summary_path}/{field}"))
            .expect("fixture field") = invalid;
        assert!(
            jsonschema::draft202012::validate(&schema, &malformed).is_err(),
            "summary schema must reject invalid {field}"
        );
    }
    document["summaries"][0]["operation_summaries"][0]["context"] =
        serde_json::to_value(SummaryContext::default()).expect("unknown context serializes");
    document["summaries"][0]["operation_summaries"][0]["outcome"]["upper_bound"] =
        serde_json::to_value(SummaryEffectBound::Unknown).expect("unknown bound serializes");
    jsonschema::draft202012::validate(&schema, &document)
        .expect("explicit unknown context and bound remain valid");
    let mut malformed_unknown = document.clone();
    malformed_unknown["summaries"][0]["operation_summaries"][0]["context"]["features"]["value"] =
        serde_json::json!([]);
    assert!(jsonschema::draft202012::validate(&schema, &malformed_unknown).is_err());
    document["summaries"][0]["operation_summaries"][0]["context"] =
        serde_json::to_value(SummaryContext {
            features: ContextKnowledge::Known(Vec::new()),
            type_bindings: ContextKnowledge::Known(Vec::new()),
            ..SummaryContext::default()
        })
        .expect("known empty context sets serialize");
    document["summaries"][0]["operation_summaries"][0]["outcome"]["upper_bound"] =
        serde_json::to_value(SummaryEffectBound::Known(Vec::new()))
            .expect("empty bound serializes");
    jsonschema::draft202012::validate(&schema, &document)
        .expect("known empty sets and established empty bound remain distinct from unknown");
}

/// `T-AF-STANDARD-REGISTRY-0001-R03-010`
/// Fortress requirement: AF-STANDARD-REGISTRY-0001-R03
#[test]
fn proof_writer_validates_against_advertised_schema() {
    let schema = read_json("engine/finding_model/_data/proof_graph_schema_v1.json");
    let graph = ProofGraph::new(
        "root",
        vec![ProofExpression {
            node_id: "root".to_owned(),
            operator: ProofOperator::Leaf,
            required_refs: vec![EvidenceReference::new("evidence:a").expect("stable evidence ID")],
            children: Vec::new(),
        }],
    );
    let instance = serde_json::to_value(graph).expect("proof graph serializes");
    jsonschema::draft202012::validate(&schema, &instance)
        .expect("emitted proof graph must match its advertised schema");
}

/// `T-AF-STANDARD-REGISTRY-0001-R03-011`
/// Fortress requirement: AF-STANDARD-REGISTRY-0001-R03
#[test]
fn local_certificate_writer_validates_against_advertised_schema() {
    let schema = read_json("engine/snapshot_governance/_data/quality_certificate_schema_v3.json");
    let digest = format!("sha256:{}", "a".repeat(64));
    let certificate = serde_json::json!({
        "$schema": "urn:fortress:derived:v3:local-quality-certificate",
        "schema_version": 3,
        "semantic_version": "quality-certificate-v3.0",
        "project": "PF-FORTRESS",
        "profile": "fortress-complete-local-v1",
        "claim": "LOCAL_QUALITY_GATES_PASS",
        "trust": {
            "level": "untrusted-local",
            "tamper_evidence": "SHA-256",
            "authenticity": "UNVERIFIED",
            "limitation": "local digest evidence is not an authenticated signature"
        },
        "source": {
            "fingerprint": digest.clone(),
            "file_count": 1,
            "excluded_self": "quality-certificate",
            "excluded_derived_artifacts": ["ccg"]
        },
        "toolchain": {
            "rust": "1.97.1",
            "cargo_config": "_data/cargo_config.toml",
            "resolver_lockfile": "_info/Cargo.lock",
            "build_artifacts": "external-temporary-directory",
            "derived_projections": "external-subject-addressed-cache"
        },
        "gates": [{"id": "FORMAT", "status": "PASS", "command": "cargo fmt --check"}],
        "artifacts": [{"id": "ccg", "digest": digest.clone(), "bytes": 1, "storage": "LOCAL_MATERIALIZATION"}],
        "audit_json_digest": digest.clone(),
        "certificate_stamp": digest
    });
    jsonschema::draft202012::validate(&schema, &certificate)
        .expect("emitted local certificate must match its advertised schema");
}

/// `T-AF-STANDARD-REGISTRY-0001-R03-012`
/// Fortress requirement: AF-STANDARD-REGISTRY-0001-R03
#[test]
fn compatibility_catalog_covers_every_registered_schema_version() {
    let schema = read_json("engine/standard_registry/_data/compatibility_catalog_schema_v1.json");
    let catalog = read_json("engine/standard_registry/_data/compatibility_catalog_v1.json");
    jsonschema::draft202012::validate(&schema, &catalog).expect("catalog wire shape");
    let manifest = read_json("engine/standard_registry/_data/schema_manifest.json");
    let entries = catalog["entries"].as_array().expect("catalog entries");
    let paths = manifest["schemas"].as_array().expect("schema paths");
    assert_eq!(entries.len(), paths.len());
    let mut seen = HashSet::new();
    for entry in entries {
        let path = entry["schema_path"].as_str().expect("schema path");
        assert!(
            seen.insert(path.to_owned()),
            "duplicate catalog path {path}"
        );
        assert_eq!(entry["schema_id"], read_json(path)["$id"]);
        for role in ["writer", "reader"] {
            if let Some(source) = entry[role]["source"].as_str() {
                assert!(
                    repository_root().join(source).is_file(),
                    "missing {role} source {source}"
                );
            }
        }
        if entry["writer"]["status"] == "RETIRED" && entry["reader"]["status"] == "UNSUPPORTED" {
            assert_eq!(entry["migration"], "REQUIRED_BEFORE_USE");
        }
    }
    assert!(
        paths
            .iter()
            .all(|path| seen.contains(path.as_str().expect("path")))
    );
}

/// `T-AF-STANDARD-REGISTRY-0001-R05-001`
/// Fortress requirement: AF-STANDARD-REGISTRY-0001-R05
#[test]
fn full_snapshot_certification_profile_cannot_hide_mandatory_evidence() {
    let profile = read_json("engine/standard_registry/_data/cert_full_snapshot_v1.json");
    assert_eq!(profile["id"], "CERT-FULL-SNAPSHOT-V1");
    for property in [
        "require_all_applicable_rules",
        "require_all_requirement_tests",
        "require_behavioral_realization",
        "require_generated_verification",
        "require_current_artifacts",
    ] {
        assert_eq!(
            profile[property], true,
            "full profile weakened `{property}`"
        );
    }
}

/// `T-AF-STANDARD-REGISTRY-0001-R03-016`
/// Fortress requirement: AF-STANDARD-REGISTRY-0001-R03
#[test]
fn authored_call_schema_requires_consistent_return_evidence() {
    use serde_json::json;

    let schema = read_json("cli/_data/native_return_schema_v2.json");
    let body = read_json("engine/program_semantics/_data/go_body_schema_v1.json");
    let resource = body["$id"]
        .as_str()
        .expect("body schema identity")
        .to_owned();
    let validator = jsonschema::draft202012::options()
        .with_resource(resource, jsonschema::Resource::from_contents(body).unwrap())
        .build(&schema)
        .expect("authored return schema");
    let digest = format!("sha256:{}", "a".repeat(64));
    let occurrence = format!("native_body_occurrence:v1:{digest}");
    let report = json!({
        "$schema":schema["$id"],"schema_version":2,
        "scope":"ACTUAL_ORIGINAL_SOURCE_SCOPED_NATIVE_BOOLEAN_CALL_RETURN",
        "runtime_execution":"NOT_RUN","authority_scope":"ORIGINAL_DECLARED_LOGICAL_MODULE",
        "canonical_finding_or_certificate":"NOT_ISSUED",
        "source_binding":{
            "source_view_ref":digest,"source_manifest_digest":digest,"authority_binding_digest":digest,
        },
        "subject":{
            "status":"LINKED","language":"python","namespace":"source","function":"subject",
            "source_path":"_code/source.py","source_ref":digest,"origin_ref":digest,"exchange_ref":digest,
            "slot_ref":format!("python_lexical_callable_slot:v1:{digest}"),
            "link_ref":format!("native_callable_owned_link:v1:{digest}"),
            "body_occurrence":occurrence,"original_declared_owner":"AF-EXACT-CALL-0001",
            "evaluation_key":{
                "source_manifest_digest":digest,"program_context_digest":digest,"authority_binding_digest":digest,
            },
        },
        "comparison":{
            "status":"OBSERVED","author":"AF-EXACT-CALL-0001",
            "contract_path":"authoring/app/data/native_function_contracts.json","contract_ref":digest,
            "required_return":true,"observed_return":"MATCHES_REQUIRED_VALUE",
        },
        "call_evaluation":{
            "status":"COMPLETE","occurrence":occurrence,"parameters":[],"returns":[true],
            "dependency_occurrences":[],
        },
    });
    for (required, derived, returns) in [
        (true, "MATCHES_REQUIRED_VALUE", true),
        (false, "MATCHES_REQUIRED_VALUE", false),
        (true, "EXCLUDES_REQUIRED_VALUE", false),
        (false, "EXCLUDES_REQUIRED_VALUE", true),
    ] {
        let mut variant = report.clone();
        variant["comparison"]["required_return"] = json!(required);
        variant["comparison"]["observed_return"] = json!(derived);
        variant["call_evaluation"]["returns"] = json!([returns]);
        validator
            .validate(&variant)
            .expect("consistent finite return");
        variant["call_evaluation"]["returns"] = json!([!returns]);
        assert!(
            !validator.is_valid(&variant),
            "contradicting return {variant}"
        );
        variant["call_evaluation"] = Value::Null;
        assert!(!validator.is_valid(&variant), "missing proof {variant}");
    }

    let mut unresolved = report;
    unresolved["comparison"]["observed_return"] = json!("UNRESOLVED");
    assert!(
        !validator.is_valid(&unresolved),
        "unresolved with complete evaluation"
    );
    unresolved["call_evaluation"] = Value::Null;
    validator.validate(&unresolved).expect("honest uncertainty");
}

/// `T-AF-STANDARD-REGISTRY-0001-R03-015`
/// Fortress requirement: AF-STANDARD-REGISTRY-0001-R03
#[test]
fn installed_profiles_and_active_project_selection_match_registered_schemas() {
    let application_policy =
        read_json("engine/standard_registry/_data/application_assessment_policy_v1.json");
    let application_schema =
        read_json("engine/standard_registry/_data/assessment_policy_schema_v1.json");
    jsonschema::draft202012::validate(&application_schema, &application_policy)
        .expect("application predicate policy validates");
    let registry = StandardRegistry::draft_1_0();
    for rules in application_policy["dimension_rule_sets"]
        .as_object()
        .unwrap()
        .values()
    {
        for rule in rules.as_array().unwrap() {
            assert!(registry.find(rule.as_str().unwrap()).is_some());
        }
    }
    let profile_schema =
        read_json("engine/standard_registry/_data/governance_profile_schema_v1.json");
    let profiles = read_json("engine/standard_registry/_data/governance_profiles_v1.json");
    jsonschema::draft202012::validate(&profile_schema, &profiles)
        .expect("installed profiles validate");

    let project_schema = read_json("engine/project_model/_data/project_schema_v4.json");
    let project = read_json("__fortress/.fsconfig");
    jsonschema::draft202012::validate(&project_schema, &project)
        .expect("active project profile selection validates");
}

/// `T-AF-STANDARD-REGISTRY-0001-R03-002`
/// Fortress requirement: AF-STANDARD-REGISTRY-0001-R03
#[test]
fn draft_manifest_agrees_with_implemented_registry() {
    let manifest = read_json("engine/standard_registry/_data/standard_manifest.json");
    let registry = StandardRegistry::draft_1_0();
    assert_eq!(manifest["edition"], registry.edition());
    assert_eq!(manifest["status"], "draft");
    assert!(manifest["release_digest"].is_null());

    let declared_rules = manifest["rules"]
        .as_array()
        .expect("standard manifest must contain rules");
    assert_eq!(declared_rules.len(), registry.rules().len());
    for relative_path in declared_rules {
        let relative_path = relative_path
            .as_str()
            .expect("standard rule path must be a string");
        let rule = read_json(relative_path);
        let id = rule["id"].as_str().expect("rule must have a string ID");
        assert!(
            registry.find(id).is_some(),
            "declared rule `{id}` is not implemented"
        );
    }
}

/// `T-AF-STANDARD-REGISTRY-0001-R03-003`
/// Fortress requirement: AF-STANDARD-REGISTRY-0001-R03
#[test]
fn standard_instance_schemas_allow_declared_schema_references() {
    let rule_schema = read_json("engine/standard_registry/_data/rule_schema_v1.json");
    assert!(rule_schema["properties"]["$schema"].is_object());
    let manifest_schema =
        read_json("engine/standard_registry/_data/standard_manifest_schema_v1.json");
    assert!(manifest_schema["properties"]["$schema"].is_object());

    let manifest = read_json("engine/standard_registry/_data/standard_manifest.json");
    assert!(manifest["$schema"].is_string());
    for relative_path in manifest["rules"]
        .as_array()
        .expect("standard manifest must contain rules")
    {
        let relative_path = relative_path
            .as_str()
            .expect("standard rule path must be a string");
        let rule = read_json(relative_path);
        assert!(rule["$schema"].is_string());
    }
}

/// `T-AF-STANDARD-REGISTRY-0001-R03-004`
/// Fortress requirement: AF-STANDARD-REGISTRY-0001-R03
#[test]
fn local_schema_references_resolve_from_their_documents() {
    fn collect_json_documents(directory: &Path, documents: &mut Vec<PathBuf>) {
        let entries = fs::read_dir(directory)
            .unwrap_or_else(|error| panic!("failed to read {}: {error}", directory.display()));
        for entry in entries {
            let entry = entry.unwrap_or_else(|error| {
                panic!(
                    "failed to read entry under {}: {error}",
                    directory.display()
                )
            });
            let path = entry.path();
            let file_type = entry
                .file_type()
                .unwrap_or_else(|error| panic!("failed to inspect {}: {error}", path.display()));
            if file_type.is_symlink() {
                continue;
            }
            if file_type.is_dir() {
                let name = entry.file_name();
                if name != ".git" && name != "target" {
                    collect_json_documents(&path, documents);
                }
            } else if path
                .extension()
                .is_some_and(|extension| extension == "json")
            {
                documents.push(path);
            }
        }
    }

    let root = repository_root();
    let mut documents = Vec::new();
    collect_json_documents(&root, &mut documents);
    documents.sort_unstable();

    for path in documents {
        let source = fs::read_to_string(&path)
            .unwrap_or_else(|error| panic!("failed to read {}: {error}", path.display()));
        let document: Value = serde_json::from_str(&source)
            .unwrap_or_else(|error| panic!("failed to parse {}: {error}", path.display()));
        let Some(reference) = document["$schema"].as_str() else {
            continue;
        };
        if reference.starts_with("https://") || reference.starts_with("urn:") {
            continue;
        }

        let resolved = path
            .parent()
            .expect("JSON document path must have a parent")
            .join(reference);
        assert!(
            resolved.is_file(),
            "local schema reference `{reference}` from {} does not resolve",
            path.display()
        );
    }
}
