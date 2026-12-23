//! Repository-level evidence for Fortress's initial self-governance model.
//!
//! These tests prove structural agreement among current declarations and code.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use fortress_cli::command::CommandRegistry;
use fortress_core::contract_coherency::{
    CcgObservedTestFact, ContractCoherencyGraph, ContractStandardIndex,
    compile_contract_coherency_graph,
};
use fortress_core::control_layout::ControlLayout;
use fortress_core::observation::{ObservationPolicy, observe_repository};
use fortress_core::project::ProjectConfiguration;
use fortress_core::rust_test_analyzer::analyze_rust_source;
use serde_json::Value;

const SELF_MODEL_RULES: [&str; 23] = [
    "ARCH-DEPENDENCY-001",
    "ARCH-OWNERSHIP-001",
    "ARCH-REALIZATION-001",
    "ARCH-SEMANTIC-001",
    "BEHAVIOR-BYPASS-001",
    "BEHAVIOR-FLOW-001",
    "BEHAVIOR-REALIZATION-001",
    "CONTRACT-COHERENCY-001",
    "PROGRAM-DOMAIN-001",
    "PROGRAM-EFFECT-001",
    "PROGRAM-ENVIRONMENT-001",
    "PROGRAM-INFOFLOW-001",
    "PROGRAM-RECOVERY-001",
    "PROGRAM-RETRY-001",
    "PROGRAM-STATE-001",
    "REPO-DOCS-001",
    "REPO-MODULE-001",
    "REPO-REFERENCE-001",
    "SOURCE-ARTIFACT-001",
    "SOURCE-PROFILE-001",
    "STD-ID-001",
    "TEST-BOUNDARY-001",
    "TEST-TRACEABILITY-001",
];

/// Returns the checked-out repository root for integration fixtures.
fn repository_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// Reads and parses a repository-relative JSON document.
fn read_json(relative_path: &str) -> Value {
    let path = repository_root().join(relative_path);
    let source = fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("failed to read {}: {error}", path.display()));
    serde_json::from_str(&source)
        .unwrap_or_else(|error| panic!("failed to parse {}: {error}", path.display()))
}

/// Returns an object member as an array or fails with its model location.
fn array_member<'a>(document: &'a Value, name: &str) -> &'a [Value] {
    document[name]
        .as_array()
        .unwrap_or_else(|| panic!("self-model member `{name}` must be an array"))
}

/// `T-AF-BOOTSTRAP-GOVERNANCE-0001-R01-001`
/// Fortress requirement: AF-BOOTSTRAP-GOVERNANCE-0001-R01
#[test]
fn declared_project_loads_and_references_existing_documents() {
    let source = fs::read_to_string(repository_root().join("__fortress/.fsconfig"))
        .expect("self project configuration must be readable");
    let project = ProjectConfiguration::from_json_str(&source)
        .expect("self project configuration must validate");
    assert!(project.observation_exclusions().is_empty());
    let manifest = read_json("engine/standard_registry/_data/standard_manifest_v5.json");
    assert_eq!(manifest["edition"], "1.0.0-draft.5");
    let mut ids = array_member(&manifest, "rules")
        .iter()
        .map(|path| {
            read_json(path.as_str().expect("rule path"))["id"]
                .as_str()
                .expect("rule identity")
                .to_owned()
        })
        .collect::<Vec<_>>();
    ids.sort();
    assert_eq!(ids, SELF_MODEL_RULES);
    assert!(repository_root().join("contract.json").is_file());
}

/// `T-AF-BOOTSTRAP-GOVERNANCE-0001-R01-002`
/// Fortress requirement: AF-BOOTSTRAP-GOVERNANCE-0001-R01
#[test]
fn declared_commands_match_the_implemented_registry() {
    let declared = read_json("cli/_data/commands.json");
    let declared_commands = array_member(&declared, "commands");
    let registry = CommandRegistry::builtin();

    assert_eq!(declared_commands.len(), registry.commands().len());
    for implemented in registry.commands() {
        let declaration = declared_commands
            .iter()
            .find(|candidate| candidate["id"] == implemented.id())
            .unwrap_or_else(|| panic!("command {} is not declared", implemented.id()));
        assert_eq!(declaration["name"], implemented.name());
        let aliases: Vec<&str> = declaration["aliases"]
            .as_array()
            .expect("command aliases must be an array")
            .iter()
            .map(|value| value.as_str().expect("command alias must be a string"))
            .collect();
        assert_eq!(aliases, implemented.aliases());
    }
}

/// `T-AF-BOOTSTRAP-GOVERNANCE-0001-R01-003`
/// Fortress requirement: AF-BOOTSTRAP-GOVERNANCE-0001-R01
#[test]
fn generated_certification_is_not_authored_project_data() {
    assert!(!repository_root().join("_data/certification.json").exists());
    assert!(
        ControlLayout::standard()
            .artifact_logical_paths()
            .contains(&"_info/certification.json")
    );
}

/// `T-AF-BOOTSTRAP-GOVERNANCE-0001-R02-001`
/// Fortress requirement: AF-BOOTSTRAP-GOVERNANCE-0001-R02
#[test]
fn live_contract_ecosystem_resolves_completely() {
    let root = repository_root();
    let policy = ObservationPolicy::new([".git"]).expect("policy validates");
    let observation = observe_repository(&root, &policy).expect("repository observes");
    let files: BTreeMap<String, Vec<u8>> = observation
        .files()
        .iter()
        .map(|file| {
            (
                file.path().to_owned(),
                fs::read(root.join(file.path())).expect("observed file reads"),
            )
        })
        .collect();
    let mut test_ids = BTreeSet::new();
    let mut test_facts = Vec::new();
    for (path, bytes) in &files {
        if Path::new(path)
            .extension()
            .is_some_and(|extension| extension == "rs")
        {
            let source = std::str::from_utf8(bytes).expect("Rust source is UTF-8");
            for fact in analyze_rust_source(path, source).expect("Rust test facts analyze") {
                assert!(test_ids.insert(fact.id().to_owned()));
                test_facts.push(CcgObservedTestFact::from(&fact));
            }
        }
    }
    let resolution = compile_contract_coherency_graph(
        &files,
        &ContractStandardIndex::new(
            "STD-FORTRESS-ENGINEERING",
            "1.0.0-draft.5",
            SELF_MODEL_RULES,
        ),
        Some(&test_facts),
    );
    let resolved = resolution
        .graph()
        .unwrap_or_else(|| panic!("live contracts resolve: {:#?}", resolution.violations()));
    assert!(
        resolution.is_success(),
        "live CCG must be coherent: {:#?}",
        resolution.violations()
    );
    assert_eq!(resolved.modules().len(), 55);
    assert_eq!(resolved.capabilities().len(), 27);
    assert_eq!(resolved.features().len(), 28);
    assert_eq!(resolved.requirements().len(), 208);
    let source_region_tests = resolved.requirements()["TF-CLI-0001-R32"].tests();
    assert_eq!(source_region_tests, ["T-TF-CLI-0001-R32-001"]);
    assert_native_requirement_bindings(resolved);
    assert!(
        resolved
            .requirements()
            .contains_key("AF-STATE-EFFECT-ANALYSIS-0001-R06")
    );
    for id in REQUIRED_SELF_MODEL_REQUIREMENTS {
        assert!(resolved.requirements().contains_key(*id));
    }
    let admission = &resolved.requirements()["AF-SNAPSHOT-GOVERNANCE-0001-R26"];
    assert_eq!(admission.tests().len(), 8);
    assert_required_test_coverage(resolved);
    assert_eq!(resolved.guarantees().len(), 17);
    assert_eq!(resolved.checkpoints().len(), 10);
    assert_eq!(resolved.direct_requirements().len(), 223);
    assert!(resolved.direct_requirements().iter().any(|edge| {
        edge.consumer() == "AF-CERTIFICATION-0001"
            && edge.provider() == "AF-PROJECT-MODEL-0001"
            && edge.capability() == "CAP-PROJECT-MODEL"
    }));
    assert_eq!(resolved.relationships().len(), 27);
    assert!(
        resolved
            .modules()
            .values()
            .all(|module| module.digest().starts_with("sha256:"))
    );
    assert!(
        resolved
            .effective_constraints()
            .values()
            .all(|values| values.len() == 9)
    );
}

fn assert_native_requirement_bindings(resolved: &ContractCoherencyGraph) {
    assert_eq!(
        resolved.requirements()["AF-SNAPSHOT-GOVERNANCE-0001-R43"].tests(),
        ["T-AF-SNAPSHOT-GOVERNANCE-0001-R43-001"]
    );
    assert_eq!(
        resolved.requirements()["AF-SNAPSHOT-GOVERNANCE-0001-R44"].tests(),
        [
            "T-AF-SNAPSHOT-GOVERNANCE-0001-R44-001",
            "T-AF-SNAPSHOT-GOVERNANCE-0001-R44-002"
        ]
    );
    assert_eq!(
        resolved.requirements()["AF-SNAPSHOT-GOVERNANCE-0001-R45"].tests(),
        [
            "T-AF-SNAPSHOT-GOVERNANCE-0001-R45-001",
            "T-AF-SNAPSHOT-GOVERNANCE-0001-R45-002"
        ]
    );
    assert_eq!(
        resolved.requirements()["AF-SNAPSHOT-GOVERNANCE-0001-R46"].tests(),
        [
            "T-AF-SNAPSHOT-GOVERNANCE-0001-R46-001",
            "T-AF-SNAPSHOT-GOVERNANCE-0001-R46-002"
        ]
    );
    assert_eq!(
        resolved.requirements()["AF-SNAPSHOT-GOVERNANCE-0001-R47"].tests(),
        [
            "T-AF-SNAPSHOT-GOVERNANCE-0001-R47-001",
            "T-AF-SNAPSHOT-GOVERNANCE-0001-R47-002"
        ]
    );
    assert_eq!(
        resolved.requirements()["AF-SNAPSHOT-GOVERNANCE-0001-R48"].tests(),
        [
            "T-AF-SNAPSHOT-GOVERNANCE-0001-R48-001",
            "T-AF-SNAPSHOT-GOVERNANCE-0001-R48-002"
        ]
    );
    assert_eq!(
        resolved.requirements()["AF-SNAPSHOT-GOVERNANCE-0001-R49"].tests(),
        [
            "T-AF-SNAPSHOT-GOVERNANCE-0001-R49-001",
            "T-AF-SNAPSHOT-GOVERNANCE-0001-R49-002",
            "T-AF-SNAPSHOT-GOVERNANCE-0001-R49-003",
            "T-AF-SNAPSHOT-GOVERNANCE-0001-R49-004"
        ]
    );
    assert_eq!(
        resolved.requirements()["AF-PROGRAM-SEMANTICS-0001-R13"].tests(),
        ["T-AF-PROGRAM-SEMANTICS-0001-R13-001"]
    );
}

/// `T-AF-BOOTSTRAP-GOVERNANCE-0001-R02-002`
/// Fortress requirement: AF-BOOTSTRAP-GOVERNANCE-0001-R02
#[test]
fn real_reference_scope_has_authored_purity_and_nonvacuous_semantic_support() {
    use fortress_core::semantic_conformance::{PolicyDisposition, SemanticConformanceState};
    let root = repository_root();
    let source = fs::read_to_string(root.join("testing/semantic_oracle/contract.json")).unwrap();
    let contract =
        fortress_core::contract_coherency::ModuleContract::from_json_str(&source).unwrap();
    let policy = contract
        .semantic_policy()
        .expect("pure responsibility deliberately authors policy");
    assert_eq!(
        policy.effects().deny(),
        ["filesystem.write", "process.spawn"]
    );
    let reference =
        fs::read_to_string(root.join("testing/semantic_oracle/_code/oracle.rs")).unwrap();
    assert!(!reference.contains("use fortress_core"));
    let evaluated = fortress_core::audit::compile_repository_semantic_conformance(&root).unwrap();
    let module = evaluated
        .model()
        .module("AF-SEMANTIC-ORACLE-0001")
        .expect("real owned helper scope");
    assert_eq!(module.coverage().governed_source_files(), 1);
    assert_eq!(module.coverage().analysed_source_files(), 1);
    assert_eq!(module.conclusions().len(), 2);
    let defeaters = evaluated
        .model()
        .defeaters()
        .iter()
        .filter(|defeater| module.defeater_refs().contains(&defeater.id().to_owned()))
        .collect::<Vec<_>>();
    for claim in module.conclusions() {
        assert_eq!(claim.disposition(), PolicyDisposition::Deny);
        assert_eq!(
            claim.conformance(),
            Some(SemanticConformanceState::NoSupportedViolation),
            "authored purity requires complete independent semantic support: {claim:#?}; {defeaters:#?}"
        );
        assert_eq!(claim.coverage().ratio(), Some("1/1"));
    }
    for id in [
        "TF-CLI-0001",
        "AF-SNAPSHOT-GOVERNANCE-0001",
        "TEST-FORTRESS-0001",
    ] {
        assert!(
            evaluated
                .model()
                .module(id)
                .unwrap()
                .effective_policy()
                .is_none(),
            "I/O-owning responsibility stays deliberately undeclared: {id}"
        );
    }
}

fn assert_required_test_coverage(graph: &ContractCoherencyGraph) {
    for &(requirement, count) in REQUIRED_SELF_MODEL_TEST_COUNTS {
        assert_eq!(
            graph.requirements()[requirement].tests().len(),
            count,
            "{requirement}"
        );
    }
    for &(requirement, expected) in REQUIRED_SELF_MODEL_TESTS {
        assert!(
            graph.requirements()[requirement]
                .tests()
                .iter()
                .any(|test| test == expected)
        );
    }
}

const REQUIRED_SELF_MODEL_TESTS: &[(&str, &str)] = &[
    (
        "TF-AGENT-INTEGRATION-0001-R01",
        "T-TF-AGENT-INTEGRATION-0001-R01-009",
    ),
    (
        "TF-AGENT-INTEGRATION-0001-R01",
        "T-TF-AGENT-INTEGRATION-0001-R01-008",
    ),
    (
        "AF-MIGRATION-GOVERNANCE-0001-R04",
        "T-AF-MIGRATION-GOVERNANCE-0001-R04-006",
    ),
    (
        "AF-IMPLEMENTATION-OBSERVATION-0001-R01",
        "T-AF-IMPLEMENTATION-OBSERVATION-0001-R01-003",
    ),
    (
        "AF-SNAPSHOT-GOVERNANCE-0001-R23",
        "T-AF-SNAPSHOT-GOVERNANCE-0001-R23-039",
    ),
    (
        "AF-SNAPSHOT-GOVERNANCE-0001-R23",
        "T-AF-SNAPSHOT-GOVERNANCE-0001-R23-040",
    ),
    (
        "AF-SNAPSHOT-GOVERNANCE-0001-R23",
        "T-AF-SNAPSHOT-GOVERNANCE-0001-R23-035",
    ),
    (
        "AF-SNAPSHOT-GOVERNANCE-0001-R23",
        "T-AF-SNAPSHOT-GOVERNANCE-0001-R23-036",
    ),
    (
        "AF-SNAPSHOT-GOVERNANCE-0001-R23",
        "T-AF-SNAPSHOT-GOVERNANCE-0001-R23-037",
    ),
    (
        "AF-SNAPSHOT-GOVERNANCE-0001-R23",
        "T-AF-SNAPSHOT-GOVERNANCE-0001-R23-038",
    ),
    (
        "TF-AGENT-INTEGRATION-0001-R01",
        "T-TF-AGENT-INTEGRATION-0001-R01-007",
    ),
    (
        "AF-SNAPSHOT-GOVERNANCE-0001-R23",
        "T-AF-SNAPSHOT-GOVERNANCE-0001-R23-030",
    ),
    (
        "AF-SNAPSHOT-GOVERNANCE-0001-R23",
        "T-AF-SNAPSHOT-GOVERNANCE-0001-R23-031",
    ),
    (
        "AF-SNAPSHOT-GOVERNANCE-0001-R23",
        "T-AF-SNAPSHOT-GOVERNANCE-0001-R23-032",
    ),
    (
        "AF-SNAPSHOT-GOVERNANCE-0001-R23",
        "T-AF-SNAPSHOT-GOVERNANCE-0001-R23-033",
    ),
    (
        "AF-SNAPSHOT-GOVERNANCE-0001-R23",
        "T-AF-SNAPSHOT-GOVERNANCE-0001-R23-034",
    ),
    (
        "AF-CERTIFICATION-0001-R06",
        "T-AF-CERTIFICATION-0001-R06-018",
    ),
    (
        "AF-CERTIFICATION-0001-R06",
        "T-AF-CERTIFICATION-0001-R06-019",
    ),
    (
        "AF-SNAPSHOT-GOVERNANCE-0001-R28",
        "T-AF-SNAPSHOT-GOVERNANCE-0001-R28-034",
    ),
    (
        "AF-SNAPSHOT-GOVERNANCE-0001-R28",
        "T-AF-SNAPSHOT-GOVERNANCE-0001-R28-035",
    ),
    (
        "AF-STATE-EFFECT-ANALYSIS-0001-R08",
        "T-AF-STATE-EFFECT-ANALYSIS-0001-R08-008",
    ),
    (
        "AF-STATE-EFFECT-ANALYSIS-0001-R08",
        "T-AF-STATE-EFFECT-ANALYSIS-0001-R08-009",
    ),
    (
        "AF-SNAPSHOT-GOVERNANCE-0001-R29",
        "T-AF-SNAPSHOT-GOVERNANCE-0001-R29-021",
    ),
    (
        "AF-SNAPSHOT-GOVERNANCE-0001-R29",
        "T-AF-SNAPSHOT-GOVERNANCE-0001-R29-022",
    ),
    (
        "AF-STATE-EFFECT-ANALYSIS-0001-R08",
        "T-AF-STATE-EFFECT-ANALYSIS-0001-R08-007",
    ),
];

const REQUIRED_SELF_MODEL_TEST_COUNTS: &[(&str, usize)] = &[
    ("TF-AGENT-INTEGRATION-0001-R01", 9),
    ("TF-AGENT-INTEGRATION-0001-R02", 7),
    ("TF-AGENT-INTEGRATION-0001-R03", 2),
    ("TF-AGENT-INTEGRATION-0001-R04", 1),
    ("AF-MIGRATION-GOVERNANCE-0001-R08", 5),
    ("AF-CERTIFICATION-0001-R06", 19),
    ("AF-PROJECT-MODEL-0001-R06", 1),
    ("AF-IMPLEMENTATION-OBSERVATION-0001-R03", 3),
    ("AF-INFORMATION-FLOW-0001-R07", 2),
    ("AF-PROGRAM-SEMANTICS-0001-R11", 6),
    ("AF-PROGRAM-SEMANTICS-0001-R12", 1),
    ("AF-SEMANTIC-ANALYSIS-0001-R06", 3),
    ("AF-SEMANTIC-ANALYSIS-0001-R07", 2),
    ("AF-SEMANTIC-ANALYSIS-0001-R08", 3),
    ("AF-SNAPSHOT-GOVERNANCE-0001-R28", 35),
    ("AF-SNAPSHOT-GOVERNANCE-0001-R29", 22),
    ("AF-SNAPSHOT-GOVERNANCE-0001-R30", 9),
    ("AF-SNAPSHOT-GOVERNANCE-0001-R31", 4),
    ("AF-SNAPSHOT-GOVERNANCE-0001-R32", 3),
    ("AF-SNAPSHOT-GOVERNANCE-0001-R33", 3),
    ("AF-SNAPSHOT-GOVERNANCE-0001-R34", 1),
    ("AF-SNAPSHOT-GOVERNANCE-0001-R35", 2),
    ("AF-SNAPSHOT-GOVERNANCE-0001-R36", 2),
    ("AF-SNAPSHOT-GOVERNANCE-0001-R37", 2),
    ("AF-SNAPSHOT-GOVERNANCE-0001-R38", 2),
    ("AF-SNAPSHOT-GOVERNANCE-0001-R39", 2),
    ("AF-SNAPSHOT-GOVERNANCE-0001-R40", 2),
    ("AF-SNAPSHOT-GOVERNANCE-0001-R41", 2),
    ("AF-SNAPSHOT-GOVERNANCE-0001-R42", 2),
    ("AF-SOURCE-ARCHITECTURE-0001-R05", 6),
    ("AF-SOURCE-ARCHITECTURE-0001-R06", 3),
    ("AF-STANDARD-REGISTRY-0001-R03", 16),
    ("AF-STATE-EFFECT-ANALYSIS-0001-R08", 7),
    ("TF-CLI-0001-R31", 6),
    ("AF-REPOSITORY-OBSERVATION-0001-R01", 4),
    ("AF-REPOSITORY-OBSERVATION-0001-R02", 5),
    ("AF-REPOSITORY-OBSERVATION-0001-R03", 6),
    ("AF-REPOSITORY-OBSERVATION-0001-R04", 4),
];

const REQUIRED_SELF_MODEL_REQUIREMENTS: &[&str] = &[
    "AF-PROJECT-MODEL-0001-R06",
    "TF-EDITOR-0001-R01",
    "AF-SNAPSHOT-GOVERNANCE-0001-R27",
    "AF-SNAPSHOT-GOVERNANCE-0001-R25",
    "AF-PROGRAM-SEMANTICS-0001-R10",
    "AF-INFORMATION-FLOW-0001-R06",
    "TF-CLI-0001-R30",
    "AF-SNAPSHOT-GOVERNANCE-0001-R24",
    "TF-CLI-0001-R29",
    "AF-SNAPSHOT-GOVERNANCE-0001-R23",
    "TF-CLI-0001-R28",
    "AF-MIGRATION-GOVERNANCE-0001-R01",
    "AF-MIGRATION-GOVERNANCE-0001-R02",
    "AF-MIGRATION-GOVERNANCE-0001-R03",
    "AF-MIGRATION-GOVERNANCE-0001-R04",
    "AF-MIGRATION-GOVERNANCE-0001-R05",
    "AF-MIGRATION-GOVERNANCE-0001-R06",
    "AF-MIGRATION-GOVERNANCE-0001-R07",
    "AF-DEVELOPMENT-GOVERNANCE-0001-R02",
    "TF-CLI-0001-R26",
    "AF-CERTIFICATION-0001-R05",
    "TF-CLI-0001-R19",
    "AF-SNAPSHOT-GOVERNANCE-0001-R21",
    "TF-CLI-0001-R21",
    "AF-STATE-GOVERNANCE-0001-R01",
    "AF-STATE-GOVERNANCE-0001-R02",
    "AF-STATE-GOVERNANCE-0001-R03",
    "AF-STATE-GOVERNANCE-0001-R04",
    "AF-STATE-GOVERNANCE-0001-R05",
    "AF-STATE-GOVERNANCE-0001-R06",
    "TF-CLI-0001-R22",
];
