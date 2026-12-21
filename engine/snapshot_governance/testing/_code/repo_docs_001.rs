//! Specification-authored conformance for `REPO-DOCS-001`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use fortress_core::contract_coherency::ModuleContract;
use fortress_core::documentation::evaluate_documentation_files;
use serde::Deserialize;
use serde_json::json;

const EDITION: &str = "1.0.0-draft.1";

fn data_path(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(format!("../snapshot_governance/testing/_data/{name}"))
}

fn fixture<T: for<'de> Deserialize<'de>>(name: &str) -> T {
    let path = data_path(name);
    let source = fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("failed to read {}: {error}", path.display()));
    serde_json::from_str(&source)
        .unwrap_or_else(|error| panic!("failed to parse {}: {error}", path.display()))
}

fn bytes(value: impl Into<String>) -> Vec<u8> {
    value.into().into_bytes()
}

fn contract(id: &str, display_name: &str, relationships: &serde_json::Value) -> Vec<u8> {
    let capability = format!(
        "CAP-{}",
        id.split('-')
            .skip(1)
            .take_while(|segment| !segment.bytes().all(|byte| byte.is_ascii_digit()))
            .collect::<Vec<_>>()
            .join("-")
    );
    let groups = relationships
        .as_array()
        .expect("relationship fixture is array");
    let requires = groups
        .iter()
        .filter(|group| {
            group["types"]
                .as_array()
                .is_some_and(|types| types.iter().any(|kind| kind == "depends_on"))
        })
        .map(|group| {
            let target = group["target"].as_str().expect("target is string");
            let target_capability = format!(
                "CAP-{}",
                target
                    .split('-')
                    .skip(1)
                    .take_while(|segment| !segment.bytes().all(|byte| byte.is_ascii_digit()))
                    .collect::<Vec<_>>()
                    .join("-")
            );
            json!({
                "provider": target,
                "capability": target_capability,
                "version": "^0.1.0"
            })
        })
        .collect::<Vec<_>>();
    let verifies = groups
        .iter()
        .filter(|group| {
            group["types"]
                .as_array()
                .is_some_and(|types| types.iter().any(|kind| kind == "verifies"))
        })
        .map(|group| {
            json!({
                "type": "verifies",
                "target": group["target"],
                "subjects": []
            })
        })
        .collect::<Vec<_>>();
    let value = json!({
        "$schema": "urn:fortress:schema:v2:module-contract",
        "schema_version": 2,
        "id": id,
        "display_name": display_name,
        "provides": [{"id": capability, "version": "0.1.0", "visibility": "project"}],
        "requires": requires,
        "relationships": verifies,
        "constraints": [],
        "guarantees": [],
        "features": [],
        "behavior": []
    });
    let contract: ModuleContract =
        serde_json::from_value(value).expect("fixture contract deserializes");
    contract
        .to_canonical_json()
        .expect("fixture contract serializes")
        .into_bytes()
}

fn readme(name: &str, relationships: &str) -> Vec<u8> {
    bytes(format!(
        "# {name}\n\n## Purpose\n\nProvide a durable governed responsibility to its parent system.\n\n## Responsibility\n\nFulfill the boundary represented by this Module independently of implementation choices.\n\n## Scope\n\n### Includes\n\nThe directly governed behavior and elements needed for this responsibility.\n\n### Excludes\n\nAdjacent responsibilities owned by explicitly separate Modules.\n\n## Relationships\n\n{relationships}\n\n## Guarantees\n\nPreserve deterministic, inspectable behavior and fail explicitly when its contract cannot be fulfilled.\n"
    ))
}

fn code_docs(files: &[&str]) -> Vec<u8> {
    let entries = files
        .iter()
        .map(|file| {
            format!(
                "### [`{file}`](../_code/{file})\n\nContributes the directly owned executable behavior represented by this Code element.\n"
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    bytes(format!(
        "# Code\n\n## Role\n\nRealize the Module responsibility through directly owned executable logic.\n\n## Execution\n\nThe Code is invoked through its public boundary, processes validated inputs deterministically, and returns after producing its result.\n\n## State\n\nExecution is stateless except for process-local values required by one invocation.\n\n## Failure Semantics\n\nFailures are returned explicitly to the caller without converting incomplete work into success.\n\n## Files\n\n{entries}"
    ))
}

fn data_docs(files: &[&str]) -> Vec<u8> {
    let entries = files
        .iter()
        .map(|file| {
            format!(
                "### [`{file}`](../_data/{file})\n\nSupplies an authored input whose meaning is governed by this Module.\n"
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    bytes(format!(
        "# Data\n\n## Role\n\nProvide persisted computational inputs directly owned by the Module.\n\n## Origin\n\nThese inputs are project-authored under the Module contract.\n\n## Semantics\n\nEach file supplies validated declarative meaning consumed by the Module.\n\n## Validity\n\nData is consumable only when its structure, identity, and references satisfy the applicable schema.\n\n## Lifecycle\n\nMaintainers update the Data when its governed meaning changes and review it with its consumers.\n\n## Files\n\n{entries}"
    ))
}

fn structured_data_docs(scopes: &[&str]) -> Vec<u8> {
    let entries = scopes
        .iter()
        .map(|scope| {
            format!(
                "### `{scope}`\n\nDescribes the governed collection as a whole while the machine inventory retains every leaf file.\n"
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    bytes(format!(
        "# Data\n\n## Role\n\nProvide persisted computational inputs directly owned by the Module.\n\n## Origin\n\nThese inputs are project-authored under the Module contract.\n\n## Semantics\n\nEach collection supplies validated declarative meaning consumed by the Module.\n\n## Validity\n\nData is consumable only when its structure, identity, and references satisfy the applicable schema.\n\n## Lifecycle\n\nMaintainers update the Data when its governed meaning changes and review it with its consumers.\n\n## Files\n\n{entries}"
    ))
}

fn info_docs(files: &[&str]) -> Vec<u8> {
    let entries = files
        .iter()
        .map(|file| {
            format!(
                "### [`{file}`](../_info/{file})\n\nPersists the deterministic output produced by the Module computation.\n"
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    bytes(format!(
        "# Info\n\n## Role\n\nPersist computational output that must survive the producing invocation.\n\n## Production\n\nThe Module produces each output from validated governed inputs.\n\n## Semantics\n\nThe output records the exact result of its identified computation and supports only the conclusions declared by that producer.\n\n## Lifecycle\n\nOutputs are replaced by deterministic regeneration and retained only while their provenance remains valid.\n\n## Files\n\n{entries}"
    ))
}

fn modules_docs(children: &[(&str, &str)]) -> Vec<u8> {
    let entries = children
        .iter()
        .map(|(directory, display)| {
            format!(
                "### [{display}](../{directory}/README.md)\n\nOwns one independently governed contribution to the parent responsibility.\n"
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    bytes(format!(
        "# Modules\n\n## Composition\n\nThe parent separates durable child responsibilities so each boundary can be governed independently.\n\n## Modules\n\n{entries}\n## Coordination\n\nThe immediate children combine their distinct outputs through the parent boundary without duplicating their contract graph.\n"
    ))
}

fn atomic() -> BTreeMap<String, Vec<u8>> {
    BTreeMap::from([
        (
            "README.md".into(),
            readme(
                "Atomic",
                "This Module declares no outbound architectural relationships.",
            ),
        ),
        (
            "contract.json".into(),
            contract("AF-ATOMIC-0001", "Atomic", &json!([])),
        ),
        ("_code/main.rs".into(), bytes("pub fn run() {}\n")),
        ("_docs/code_docs.md".into(), code_docs(&["main.rs"])),
    ])
}

fn add_child(files: &mut BTreeMap<String, Vec<u8>>, directory: &str, id: &str, display: &str) {
    files.insert(
        format!("{directory}/README.md"),
        readme(
            display,
            "This Module declares no outbound architectural relationships.",
        ),
    );
    files.insert(
        format!("{directory}/contract.json"),
        contract(id, display, &json!([])),
    );
    files.insert(
        format!("{directory}/_code/lib.rs"),
        bytes("pub fn child() {}\n"),
    );
    files.insert(
        format!("{directory}/_docs/code_docs.md"),
        code_docs(&["lib.rs"]),
    );
}

fn composite() -> BTreeMap<String, Vec<u8>> {
    let mut files = BTreeMap::from([
        (
            "README.md".into(),
            readme(
                "Composite",
                "This Module declares no outbound architectural relationships.",
            ),
        ),
        (
            "contract.json".into(),
            contract("AF-COMPOSITE-0001", "Composite", &json!([])),
        ),
        (
            "_docs/modules_docs.md".into(),
            modules_docs(&[("child", "Child")]),
        ),
    ]);
    add_child(&mut files, "child", "AF-CHILD-0001", "Child");
    files
}

fn all_elements() -> BTreeMap<String, Vec<u8>> {
    let mut files = composite();
    files.insert("_code/main.rs".into(), bytes("pub fn run() {}\n"));
    files.insert("_data/input.json".into(), bytes("{}\n"));
    files.insert("_info/result.json".into(), bytes("{}\n"));
    files.insert("_docs/code_docs.md".into(), code_docs(&["main.rs"]));
    files.insert("_docs/data_docs.md".into(), data_docs(&["input.json"]));
    files.insert("_docs/info_docs.md".into(), info_docs(&["result.json"]));
    files
}

fn relational(types: &[&str]) -> BTreeMap<String, Vec<u8>> {
    let serialized_types = types.iter().map(|kind| json!(kind)).collect::<Vec<_>>();
    let types_text = types
        .iter()
        .map(|kind| format!("`{kind}`"))
        .collect::<Vec<_>>()
        .join(", ");
    let mut files = BTreeMap::from([
        (
            "README.md".into(),
            readme(
                "Consumer",
                &format!(
                    "### [Provider](provider/README.md)\n\n**Types:** {types_text}\n\nProvides governed behavior required by the consumer boundary."
                ),
            ),
        ),
        (
            "contract.json".into(),
            contract(
                "AF-CONSUMER-0001",
                "Consumer",
                &json!([{ "target": "AF-PROVIDER-0001", "types": serialized_types }]),
            ),
        ),
        ("_code/main.rs".into(), bytes("pub fn run() {}\n")),
        ("_docs/code_docs.md".into(), code_docs(&["main.rs"])),
        (
            "_docs/modules_docs.md".into(),
            modules_docs(&[("provider", "Provider")]),
        ),
    ]);
    add_child(&mut files, "provider", "AF-PROVIDER-0001", "Provider");
    files
}

fn replace(files: &mut BTreeMap<String, Vec<u8>>, path: &str, old: &str, new: &str) {
    let source = String::from_utf8(files[path].clone()).expect("fixture Markdown is UTF-8");
    assert!(
        source.contains(old),
        "fixture replacement source missing: {old}"
    );
    files.insert(path.into(), bytes(source.replacen(old, new, 1)));
}

#[derive(Deserialize)]
struct ValidFixture {
    cases: Vec<String>,
}

#[derive(Deserialize)]
struct InvalidFixture {
    cases: Vec<InvalidCase>,
}

#[derive(Deserialize)]
struct InvalidCase {
    name: String,
    expected: String,
}

#[derive(Deserialize)]
struct BoundaryFixture {
    case: String,
}

/// `T-REPO-DOCS-001-R01-001`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R10
#[test]
fn valid_documentation_fixtures_pass() {
    let fixture: ValidFixture = fixture("documentation_valid.json");
    for name in fixture.cases {
        let files = match name.as_str() {
            "minimal_atomic_module" => atomic(),
            "pure_composite_module" => composite(),
            "module_with_all_element_types" => all_elements(),
            _ => panic!("unknown valid fixture case: {name}"),
        };
        let report = evaluate_documentation_files(&files, EDITION)
            .expect("documentation evaluation completes");
        assert!(report.is_success(), "{name}: {:#?}", report.findings());
    }
}

#[allow(clippy::too_many_lines)]
fn invalid_case(name: &str) -> BTreeMap<String, Vec<u8>> {
    let mut files = match name {
        "missing_data_entry" | "missing_info_entry" => all_elements(),
        "missing_child_module"
        | "phantom_child_module"
        | "grandchild_cataloged_by_parent"
        | "broken_child_readme_link" => composite(),
        "contract_relationship_missing_readme"
        | "readme_relationship_absent_contract"
        | "mismatched_relationship_type"
        | "stale_renamed_module_relationship"
        | "duplicate_relationship_target"
        | "dependency_cycle" => relational(&["depends_on"]),
        _ => atomic(),
    };
    match name {
        "missing_readme" => {
            files.remove("README.md");
        }
        "missing_contract" => {
            files.remove("contract.json");
        }
        "missing_companion_docs" => {
            files.remove("_docs/code_docs.md");
        }
        "orphan_companion_docs" => {
            files.insert("_docs/data_docs.md".into(), data_docs(&["input.json"]));
        }
        "extra_file_under_docs" => {
            files.insert("_docs/notes.md".into(), bytes("# Notes\n"));
        }
        "subdirectory_under_docs" => {
            files.insert("_docs/archive/note.md".into(), bytes("# Note\n"));
        }
        "wrong_h1" => replace(&mut files, "README.md", "# Atomic", "# Wrong"),
        "missing_h2" => replace(
            &mut files,
            "README.md",
            "\n## Guarantees\n\nPreserve deterministic, inspectable behavior and fail explicitly when its contract cannot be fulfilled.\n",
            "\n",
        ),
        "reordered_h2" => {
            let source = readme(
                "Atomic",
                "This Module declares no outbound architectural relationships.",
            );
            let source = String::from_utf8(source).expect("fixture readme is UTF-8");
            let purpose =
                "## Purpose\n\nProvide a durable governed responsibility to its parent system.";
            let responsibility = "## Responsibility\n\nFulfill the boundary represented by this Module independently of implementation choices.";
            files.insert(
                "README.md".into(),
                bytes(
                    source
                        .replace(purpose, "ORDER_MARKER")
                        .replace(responsibility, purpose)
                        .replace("ORDER_MARKER", responsibility),
                ),
            );
        }
        "extra_h2" => {
            let source = String::from_utf8(files["README.md"].clone()).expect("UTF-8");
            files.insert(
                "README.md".into(),
                bytes(format!(
                    "{source}\n## Notes\n\nAdditional taxonomy is forbidden.\n"
                )),
            );
        }
        "illegal_h3" => replace(
            &mut files,
            "README.md",
            "## Purpose\n\n",
            "## Purpose\n\n### Detail\n\nArchitectural detail.\n\n",
        ),
        "h4_heading" => {
            let source = String::from_utf8(files["_docs/code_docs.md"].clone()).expect("UTF-8");
            files.insert(
                "_docs/code_docs.md".into(),
                bytes(format!("{source}\n#### Detail\n\nForbidden depth.\n")),
            );
        }
        "empty_required_section" => replace(
            &mut files,
            "README.md",
            "## Purpose\n\nProvide a durable governed responsibility to its parent system.\n\n## Responsibility",
            "## Purpose\n\n## Responsibility",
        ),
        "placeholder_content" => replace(
            &mut files,
            "README.md",
            "Provide a durable governed responsibility to its parent system.",
            "TBD.",
        ),
        "missing_code_entry" => replace(
            &mut files,
            "_docs/code_docs.md",
            "### [`main.rs`](../_code/main.rs)\n\nContributes the directly owned executable behavior represented by this Code element.\n",
            "",
        ),
        "phantom_code_entry" => {
            let source = String::from_utf8(files["_docs/code_docs.md"].clone()).expect("UTF-8");
            files.insert(
                "_docs/code_docs.md".into(),
                bytes(format!("{source}\n### [`ghost.rs`](../_code/ghost.rs)\n\nClaims a nonexistent Code contribution.\n")),
            );
        }
        "missing_data_entry" => replace(
            &mut files,
            "_docs/data_docs.md",
            "### [`input.json`](../_data/input.json)\n\nSupplies an authored input whose meaning is governed by this Module.\n",
            "",
        ),
        "missing_info_entry" => replace(
            &mut files,
            "_docs/info_docs.md",
            "### [`result.json`](../_info/result.json)\n\nPersists the deterministic output produced by the Module computation.\n",
            "",
        ),
        "missing_child_module" => replace(
            &mut files,
            "_docs/modules_docs.md",
            "### [Child](../child/README.md)\n\nOwns one independently governed contribution to the parent responsibility.\n\n",
            "",
        ),
        "phantom_child_module" => replace(
            &mut files,
            "_docs/modules_docs.md",
            "## Coordination",
            "### [Ghost](../ghost/README.md)\n\nClaims a nonexistent child contribution.\n\n## Coordination",
        ),
        "grandchild_cataloged_by_parent" => {
            files.insert(
                "child/_docs/modules_docs.md".into(),
                modules_docs(&[("grandchild", "Grandchild")]),
            );
            files.insert(
                "child/grandchild/README.md".into(),
                readme(
                    "Grandchild",
                    "This Module declares no outbound architectural relationships.",
                ),
            );
            files.insert(
                "child/grandchild/contract.json".into(),
                contract("AF-GRANDCHILD-0001", "Grandchild", &json!([])),
            );
            files.insert(
                "child/grandchild/_code/lib.rs".into(),
                bytes("pub fn grandchild() {}\n"),
            );
            files.insert(
                "child/grandchild/_docs/code_docs.md".into(),
                code_docs(&["lib.rs"]),
            );
            replace(
                &mut files,
                "_docs/modules_docs.md",
                "## Coordination",
                "### [Grandchild](../child/grandchild/README.md)\n\nCatalogs a grandchild at the wrong parent.\n\n## Coordination",
            );
        }
        "broken_child_readme_link" => replace(
            &mut files,
            "_docs/modules_docs.md",
            "../child/README.md",
            "../renamed/README.md",
        ),
        "contract_relationship_missing_readme" => replace(
            &mut files,
            "README.md",
            "### [Provider](provider/README.md)\n\n**Types:** `depends_on`\n\nProvides governed behavior required by the consumer boundary.",
            "This Module has no human relationship projection.",
        ),
        "readme_relationship_absent_contract" => {
            files.insert(
                "contract.json".into(),
                contract("AF-CONSUMER-0001", "Consumer", &json!([])),
            );
        }
        "mismatched_relationship_type" => replace(
            &mut files,
            "README.md",
            "**Types:** `depends_on`",
            "**Types:** `verifies`",
        ),
        "stale_renamed_module_relationship" => replace(
            &mut files,
            "contract.json",
            "AF-PROVIDER-0001",
            "AF-RENAMED-0001",
        ),
        "self_relationship" => {
            files.insert(
                "contract.json".into(),
                contract(
                    "AF-ATOMIC-0001",
                    "Atomic",
                    &json!([{ "target": "AF-ATOMIC-0001", "types": ["depends_on"] }]),
                ),
            );
        }
        "duplicate_relationship_target" => {
            files.insert(
                "contract.json".into(),
                contract(
                    "AF-CONSUMER-0001",
                    "Consumer",
                    &json!([
                        { "target": "AF-PROVIDER-0001", "types": ["verifies"] },
                        { "target": "AF-PROVIDER-0001", "types": ["verifies"] }
                    ]),
                ),
            );
        }
        "dependency_cycle" => {
            files.insert(
                "provider/contract.json".into(),
                contract(
                    "AF-PROVIDER-0001",
                    "Provider",
                    &json!([{ "target": "AF-CONSUMER-0001", "types": ["depends_on"] }]),
                ),
            );
            replace(
                &mut files,
                "provider/README.md",
                "This Module declares no outbound architectural relationships.",
                "### [Consumer](../../README.md)\n\n**Types:** `depends_on`\n\nRequires the consumer and creates a prohibited dependency cycle.",
            );
        }
        _ => panic!("unknown invalid fixture case: {name}"),
    }
    files
}

/// `T-REPO-DOCS-001-R01-002`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R10
#[test]
fn invalid_documentation_fixtures_fail_with_specific_findings() {
    let fixture: InvalidFixture = fixture("documentation_invalid.json");
    for case in fixture.cases {
        let files = invalid_case(&case.name);
        let report = evaluate_documentation_files(&files, EDITION)
            .expect("documentation evaluation completes");
        assert!(!report.is_success(), "{} unexpectedly passed", case.name);
        assert!(
            report
                .findings()
                .iter()
                .any(|finding| finding.message().contains(&case.expected)),
            "{} did not contain `{}`: {:#?}",
            case.name,
            case.expected,
            report.findings()
        );
    }
}

/// `T-REPO-DOCS-001-R01-003`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R10
#[test]
fn boundary_fixture_groups_multiple_relationship_types_by_target() {
    let fixture: BoundaryFixture = fixture("documentation_boundary.json");
    assert_eq!(fixture.case, "valid_multi_relationship_target");
    let files = relational(&["depends_on", "verifies"]);
    let report =
        evaluate_documentation_files(&files, EDITION).expect("documentation evaluation completes");
    assert!(report.is_success(), "{:#?}", report.findings());
}

/// `T-REPO-DOCS-001-R01-004`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R10
#[test]
fn structured_data_catalog_documents_collection_without_leaf_explosion() {
    let mut files = atomic();
    files.insert(
        "_data/dataset/historical_events_v3/part_000001/a.json".into(),
        bytes("{}\n"),
    );
    files.insert(
        "_data/dataset/historical_events_v3/part_000002/b.json".into(),
        bytes("{}\n"),
    );
    files.insert(
        "_docs/data_docs.md".into(),
        structured_data_docs(&["dataset/historical_events_v3/"]),
    );
    let report =
        evaluate_documentation_files(&files, EDITION).expect("documentation evaluation completes");
    assert!(report.is_success(), "{:#?}", report.findings());
    assert_eq!(report.summary().data_bijection(), (1, 1));
}

const GENERATED_EDITION: &str = "1.0.0-draft.5";

fn authored_fixture() -> BTreeMap<String, Vec<u8>> {
    let mut files = all_elements();
    files.retain(|path, _| !path.contains("_docs/"));
    for (prefix, name) in [("", "main.rs"), ("child/", "lib.rs")] {
        let path = format!("{prefix}contract.json");
        let mut value: serde_json::Value = serde_json::from_slice(&files[&path]).unwrap();
        value["$schema"] = json!("urn:fortress:schema:v8:module-contract");
        value["schema_version"] = json!(8);
        if prefix.is_empty() {
            value["ecosystem"] = json!({"repository_grammar":1,"standard":{"id":"STD-FORTRESS-ENGINEERING","edition":GENERATED_EDITION}});
        }
        value["file_responsibilities"] =
            json!({(name):"Route reviewed events to the local queue."});
        let contract: ModuleContract = serde_json::from_value(value).unwrap();
        files.insert(path, contract.to_canonical_json().unwrap().into_bytes());
        let path = format!("{prefix}README.md");
        let source = std::str::from_utf8(&files[&path]).unwrap();
        let (body, _) = source.split_once("## Relationships").unwrap();
        files.insert(
            path,
            bytes(format!(
                "{body}## Constraints\n\nOnly reviewed events may enter the queue.\n"
            )),
        );
    }
    files
}

/// `T-REPO-DOCS-001-R01-005`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R10
#[test]
fn generated_companions_are_exact_and_cannot_author_their_inputs() {
    use fortress_core::documentation::generate_documentation;
    let mut files = authored_fixture();
    let original = files["README.md"].clone();
    let mut pending = files.clone();
    let path = "child/README.md";
    let authored = String::from_utf8(pending[path].clone()).unwrap();
    let unknown = authored.replace(
        "Fulfill the boundary represented by this Module independently of implementation choices.",
        "No comment.",
    );
    assert_ne!(unknown, authored);
    pending.insert(path.into(), bytes(&unknown));
    let generated = generate_documentation(&pending).unwrap();
    assert!(generated["_docs/mods.md"].contains("No comment."));
    pending.extend(generated.into_iter().map(|(p, t)| (p, bytes(t))));
    let report = evaluate_documentation_files(&pending, GENERATED_EDITION).unwrap();
    assert!(!report.is_success());
    assert_eq!(report.findings().len(), 1);
    assert!(
        report.findings()[0]
            .violation_discriminator()
            .unwrap()
            .starts_with("README_EXPLANATION_UNAVAILABLE:")
    );
    assert!(
        fortress_core::documentation::documentation_operations(&pending)
            .unwrap()
            .is_empty()
    );
    assert!(fortress_core::documentation::review_readmes(&files, &pending, None).is_err());
    pending.remove("_docs/mods.md");
    let repairs = fortress_core::documentation::documentation_operations(&pending).unwrap();
    assert!(
        matches!(repairs.as_slice(), [fortress_core::migration_governance::MigrationOperation::CreateFile {path,..}] if path == "_docs/mods.md")
    );
    pending.insert(
        path.into(),
        bytes(unknown.replace("### Excludes", "### Other")),
    );
    assert!(fortress_core::documentation::documentation_operations(&pending).is_err());

    let first = generate_documentation(&files).unwrap();
    assert_eq!(first.len(), 5);
    let mut info = files.clone();
    info.insert(
        "_info/Cargo.lock".into(),
        bytes("# This file is automatically @generated by Cargo.\n"),
    );
    assert!(generate_documentation(&info).unwrap()["_docs/info.md"].contains("Cargo as producer"));
    info.insert("_info/Cargo.lock".into(), bytes("unknown"));
    assert!(!generate_documentation(&info).unwrap()["_docs/info.md"].contains("Cargo as producer"));
    assert!(first["_docs/mods.md"].contains("Fulfill the boundary"));
    assert!(first["_docs/code.md"].contains("Route reviewed events"));
    assert!(!first.contains_key("child/_docs/mods.md"));
    let check = |input: &BTreeMap<String, Vec<u8>>| {
        evaluate_documentation_files(input, GENERATED_EDITION).unwrap()
    };
    assert!(!check(&files).is_success());
    files.extend(first.iter().map(|(p, t)| (p.clone(), bytes(t))));
    let report = check(&files);
    assert!(report.is_success(), "{report:?}");
    assert_eq!(files["README.md"], original);
    for path in first.keys() {
        let mut changed = files.clone();
        changed.get_mut(path).unwrap().push(b' ');
        assert!(!check(&changed).is_success());
        assert_eq!(generate_documentation(&changed).unwrap(), first);
        changed.remove(path);
        assert!(!check(&changed).is_success());
    }
    for name in [
        "modules_docs.md",
        "mods_docs.md",
        "code_docs.md",
        "data_docs.md",
        "info_docs.md",
        "modules.md",
    ] {
        let path = format!("_docs/{name}");
        files.insert(path.clone(), bytes("legacy"));
        assert!(!check(&files).is_success());
        assert!(fortress_core::documentation::documentation_operations(&files).is_err());
        files.remove(&path);
    }
    files.insert("_code/extra.rs".into(), bytes("fn extra() {}"));
    assert!(generate_documentation(&files).is_err());
    files.remove("_code/extra.rs");
    files.insert("_data/added.json".into(), bytes("{}"));
    let next = generate_documentation(&files).unwrap();
    assert_eq!(
        next.iter()
            .filter(|(p, t)| first.get(*p) != Some(*t))
            .map(|(p, _)| p.as_str())
            .collect::<Vec<_>>(),
        ["_docs/data.md"]
    );
    assert!(!check(&files).is_success());
}

/// `T-REPO-DOCS-001-R01-006`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R10
#[test]
fn reviewed_operations_are_selective_and_leave_authored_bytes_alone() {
    use fortress_core::documentation::{documentation_operations, generate_documentation};
    use fortress_core::migration_governance::MigrationOperation;
    let mut files = authored_fixture();
    let expected = generate_documentation(&files).unwrap();
    let plan = documentation_operations(&files).unwrap();
    assert_eq!(plan.len(), 5);
    for op in plan {
        let MigrationOperation::CreateFile { path, postimage } = op else {
            panic!("expected new file")
        };
        assert_eq!(expected[&path].as_bytes(), postimage);
        files.insert(path, postimage);
    }
    assert!(documentation_operations(&files).unwrap().is_empty());
    let summary = evaluate_documentation_files(&files, GENERATED_EDITION).unwrap();
    assert_eq!(summary.summary().code_bijection(), (2, 2));
    assert_eq!(summary.summary().module_bijection(), (1, 1));
    files.remove("_info/result.json");
    assert!(
        matches!(documentation_operations(&files).unwrap().as_slice(),[MigrationOperation::DeleteOwnedFile{path,owner_ref,..}] if path=="_docs/info.md" && owner_ref=="AF-COMPOSITE-0001")
    );
    files.insert(
        "_docs/notes.md".into(),
        bytes("Keep this developer decision."),
    );
    assert!(documentation_operations(&files).is_err());
    assert!(documentation_operations(&composite()).is_err());
}

/// `T-REPO-DOCS-001-R01-007`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R10
#[test]
fn atomic_relationships_and_authored_changes_have_local_effects() {
    use fortress_core::documentation::generate_documentation;
    let mut files = authored_fixture();
    let path = "child/contract.json";
    let mut value: serde_json::Value = serde_json::from_slice(&files[path]).unwrap();
    value["requires"] =
        json!([{"provider":"AF-COMPOSITE-0001","capability":"CAP-COMPOSITE","version":"^0.1.0"}]);
    let contract: ModuleContract = serde_json::from_value(value).unwrap();
    files.insert(
        path.into(),
        contract.to_canonical_json().unwrap().into_bytes(),
    );
    let first = generate_documentation(&files).unwrap();
    assert!(first["child/_docs/mods.md"].contains("CAP-COMPOSITE"));
    replace(
        &mut files,
        "child/README.md",
        "Fulfill the boundary",
        "Enforce the boundary",
    );
    let second = generate_documentation(&files).unwrap();
    assert_eq!(
        first
            .iter()
            .filter(|(p, t)| second.get(*p) != Some(*t))
            .map(|(p, _)| p.as_str())
            .collect::<Vec<_>>(),
        ["_docs/mods.md"]
    );
    files.extend(second.into_iter().map(|(p, t)| (p, t.into_bytes())));
    let report = evaluate_documentation_files(&files, GENERATED_EDITION).unwrap();
    assert!(report.is_success(), "{report:?}");
    assert_eq!(report.summary().relationship_bijection(), (1, 1));
    for suffix in [
        "\n## Semantics\n\nOut of sequence.\n",
        "\n<!-- generated -->\n",
        "\n## Relationships\n\nDuplicate intent.\n",
    ] {
        let mut copy = files.clone();
        copy.get_mut("README.md")
            .unwrap()
            .extend_from_slice(suffix.as_bytes());
        assert!(
            !evaluate_documentation_files(&copy, GENERATED_EDITION)
                .unwrap()
                .is_success()
        );
    }
}

/// `T-REPO-DOCS-001-R01-008`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R10
#[test]
fn reviewed_intent_is_scoped_without_forcing_prose_rewrites() {
    use fortress_core::documentation::{generate_documentation, review_readmes};
    let mut original = authored_fixture();
    let refresh = |files: &mut BTreeMap<String, Vec<u8>>| {
        files.extend(
            generate_documentation(files)
                .unwrap()
                .into_iter()
                .map(|(p, s)| (p, s.into_bytes())),
        );
    };
    refresh(&mut original);
    let mut current = original.clone();
    let data = current.remove("child/_code/lib.rs").unwrap();
    current.insert("child/_code/entry.rs".into(), data);
    replace(&mut current, "child/contract.json", "lib.rs", "entry.rs");
    refresh(&mut current);
    assert_eq!(
        review_readmes(&original, &current, None).unwrap()["status"],
        "UNAFFECTED"
    );
    replace(
        &mut current,
        "child/contract.json",
        "local queue",
        "external archive",
    );
    refresh(&mut current);
    let review = review_readmes(&original, &current, None).unwrap();
    assert_eq!(review["status"], "REVIEW_REQUIRED");
    assert_eq!(
        review["affected"],
        json!({"child/README.md":["file_responsibilities"]})
    );
    let confirmed = review_readmes(&original, &current, review["review_ref"].as_str()).unwrap();
    assert_eq!(confirmed["status"], "REVIEWER_CONFIRMED");
    assert_eq!(confirmed["independent_accuracy"], "UNVERIFIED");
    assert_eq!(current["child/README.md"], original["child/README.md"]);
    replace(
        &mut current,
        "child/README.md",
        "Only reviewed",
        "Only independently reviewed",
    );
    assert!(review_readmes(&original, &current, review["review_ref"].as_str()).is_err());
}

/// `T-REPO-DOCS-001-R01-009`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R10
#[test]
fn migration_keeps_every_original_and_blocks_stale_review() {
    use fortress_core::documentation::migrate_documentation;
    let original = all_elements();
    let reviewed = authored_fixture();
    let preview = migrate_documentation(&original, &reviewed, None).unwrap();
    assert_eq!(preview["status"], "KNOWLEDGE_REVIEW_REQUIRED");
    for (path, content) in &original {
        if path.contains("_docs/") || path.ends_with("README.md") {
            assert_eq!(
                preview["documents"][path]["original"]
                    .as_str()
                    .unwrap()
                    .as_bytes(),
                content
            );
        }
    }
    let confirmed = preview["review_ref"].as_str();
    let operations = migrate_documentation(&original, &reviewed, confirmed).unwrap();
    let operations: Vec<fortress_core::migration_governance::MigrationOperation> =
        serde_json::from_value(operations).unwrap();
    assert_eq!(
        Some(operations.len() as u64),
        preview["operation_count"].as_u64()
    );
    let mut prior = reviewed.clone();
    for (path, body) in fortress_core::documentation::generate_documentation(&reviewed).unwrap() {
        prior.insert(path.replace(".md", "_docs.md"), body.into_bytes());
    }
    let rename = migrate_documentation(&prior, &reviewed, None).unwrap();
    assert_eq!(rename["documents"].as_object().unwrap().len(), 5);
    assert_eq!(rename["operation_count"], 10);
    assert!(fortress_core::documentation::documentation_operations(&prior).is_err());
    let mut changed = original;
    changed
        .get_mut("_docs/data_docs.md")
        .unwrap()
        .extend_from_slice(b"Preserve new intent.");
    assert!(migrate_documentation(&changed, &reviewed, confirmed).is_err());
    changed.insert("_docs/private.md".into(), bytes("Authored guidance."));
    assert!(migrate_documentation(&changed, &reviewed, None).is_err());
}
