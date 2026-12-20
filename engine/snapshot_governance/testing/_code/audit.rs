//! End-to-end self-application evidence for the Snapshot Governance audit.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use fortress_core::affected_analysis::{
    AFFECTED_ANALYSIS_VERSION, IncrementalCacheState, IncrementalProjectionCache,
    ProjectionCacheKey, ProjectionKind,
};
use fortress_core::audit::{
    AUDIT_RESULT_SCHEMA_VERSION, audit_repository, compile_repository_environmental_analysis,
    compile_repository_information_flow_analysis, compile_repository_psm,
    compile_repository_realized_bfg, compile_repository_semantic_analysis,
    compile_repository_semantic_conformance, compile_repository_source_artifact_model,
    compile_repository_state_effect_analysis, inspect_repository_modules,
    prepare_repository_projection_cache,
};
use fortress_core::environmental_semantics::canonicalize_environment_contract_json;
use fortress_core::evaluation::RuleExecutionState;
use fortress_core::program_semantics::ExecutableSymbol;
use fortress_core::semantic_analysis::canonicalize_function_contract_json;
use fortress_core::semantic_conformance::SemanticConformanceState;

static NEXT_REPOSITORY: AtomicU64 = AtomicU64::new(0);

struct TestRepository(PathBuf);

impl TestRepository {
    fn new(name: &str) -> Self {
        let sequence = NEXT_REPOSITORY.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "fortress-observation-{name}-{}-{sequence}",
            std::process::id()
        ));
        fs::create_dir(&root).expect("test repository must be created");
        Self(root)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn write(&self, relative: &str, contents: &str) {
        let path = self.0.join(relative);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("test parent must be created");
        }
        fs::write(path, contents).expect("test file must be written");
    }
}

fn minimal_contract(id: &str, name: &str, root: bool) -> String {
    let ecosystem = if root {
        ",\n  \"ecosystem\": {\n    \"repository_grammar\": 1,\n    \"standard\": {\n      \"id\": \"STD-FORTRESS-ENGINEERING\",\n      \"edition\": \"1.0.0-draft.2\"\n    }\n  }"
    } else {
        ""
    };
    format!(
        "{{\n  \"$schema\": \"urn:fortress:schema:v2:module-contract\",\n  \"schema_version\": 2,\n  \"id\": \"{id}\",\n  \"display_name\": \"{name}\"{ecosystem},\n  \"provides\": [],\n  \"requires\": [],\n  \"relationships\": [],\n  \"constraints\": [],\n  \"guarantees\": [],\n  \"features\": [],\n  \"behavior\": []\n}}\n"
    )
}

fn semantic_contract(id: &str) -> String {
    format!(
        "{{\n  \"$schema\": \"urn:fortress:schema:v3:module-contract\",\n  \"schema_version\": 3,\n  \"id\": \"{id}\",\n  \"display_name\": \"{id}\",\n  \"provides\": [],\n  \"requires\": [],\n  \"relationships\": [],\n  \"constraints\": [],\n  \"guarantees\": [],\n  \"features\": [],\n  \"behavior\": [],\n  \"semantic_policy\": {{\n    \"default\": \"UNDECLARED\",\n    \"capabilities\": {{\n      \"allow\": [],\n      \"deny\": []\n    }},\n    \"effects\": {{\n      \"allow\": [],\n      \"deny\": [\n        \"filesystem.write\"\n      ]\n    }}\n  }}\n}}\n"
    )
}

fn assert_native_profile_has_no_filing_noise(repository: &Path) {
    let audit = audit_repository(repository).expect("native logical audit completes");
    for rule_id in [
        "REPO-DOCS-001",
        "REPO-MODULE-001",
        "TEST-BOUNDARY-001",
        "TEST-TRACEABILITY-001",
    ] {
        let execution = audit
            .rules()
            .iter()
            .find(|execution| execution.rule_id() == rule_id)
            .expect("Standard rule remains declared");
        assert!(!execution.applicable());
        assert_eq!(
            execution.applicability_reason(),
            Some("UNSELECTED_BY_GOVERNANCE_PROFILE")
        );
        assert!(
            audit
                .findings()
                .iter()
                .all(|finding| finding.rule_id() != rule_id)
        );
    }
}

/// `T-AUDIT-CACHE-SEMANTIC-PRODUCER-001`
/// Fortress classification: infrastructure
#[test]
fn audit_rejects_cache_entries_without_a_semantic_producer_binding() {
    let repository = TestRepository::new("audit-cache-producer");
    repository.write("src/lib.rs", "pub fn value() {}\n");
    let current = prepare_repository_projection_cache(repository.path(), ProjectionKind::Audit)
        .expect("current audit key");
    let legacy = format!("{AFFECTED_ANALYSIS_VERSION}+audit-v{AUDIT_RESULT_SCHEMA_VERSION}");
    let semantic_only = format!(
        "{legacy}+semantic-{}",
        fortress_core::semantic_analysis::SEMANTIC_ANALYSIS_VERSION
    );
    let before_test_scope = format!(
        "{semantic_only}+source-{}",
        fortress_core::source_architecture::SOURCE_ARCHITECTURE_SEMANTIC_VERSION
    );
    let storage = TestRepository::new("audit-cache-storage");
    let cache = IncrementalProjectionCache::new(storage.path(), "cache-producer-fixture")
        .expect("independent cache");
    for version in [&legacy, &semantic_only, &before_test_scope] {
        let prior = ProjectionCacheKey::new(
            ProjectionKind::Audit,
            "fortress-core/audit",
            version,
            current.key().dependencies().to_vec(),
        )
        .expect("prior audit key");
        cache.store(&prior, b"{}\n", 1).expect("retain prior audit");
        assert_eq!(
            cache.load(&prior).expect("load prior audit").state(),
            IncrementalCacheState::ReusableCurrent
        );
        assert_eq!(
            cache
                .load(current.key())
                .expect("load current audit")
                .state(),
            IncrementalCacheState::Stale
        );
    }
    let encoded = serde_json::to_value(current.key()).expect("serialize current key");
    let version = format!("{before_test_scope}+go-test-scope-1");
    assert_eq!(encoded["generator_version"], version);
}

/// `T-GO-SNAPSHOT-TEST-SCOPE-001`
/// Fortress classification: infrastructure
#[test]
fn go_production_files_preserve_test_evidence_but_go_test_candidates_require_observation() {
    let repository = TestRepository::new("go-test-scope");
    repository.write(
        "__fortress/.fsconfig",
        &fs::read_to_string(repository_root().join("__fortress/.fsconfig")).unwrap(),
    );
    repository.write(
        "contract.json",
        &minimal_contract("PF-MIXED", "Mixed", true),
    );
    repository.write("_code/base.rs", "pub fn ready() -> bool { true }\n");
    for (path, source, expected) in [
        (
            "_code/worker.go",
            "package main\nfunc TestName() {}\n",
            RuleExecutionState::Passed,
        ),
        (
            "_code/worker_test.go",
            "//go:build ignored\n\npackage main\nimport \"testing\"\nfunc TestX(t *testing.T) {}\n",
            RuleExecutionState::Unsupported,
        ),
    ] {
        repository.write(path, source);
        let report = audit_repository(repository.path()).unwrap();
        let state = |id: &str| {
            report
                .rules()
                .iter()
                .find(|rule| rule.rule_id() == id)
                .unwrap()
                .state()
        };
        assert_eq!(state("TEST-BOUNDARY-001"), expected);
        assert_eq!(state("TEST-TRACEABILITY-001"), expected);
        assert_eq!(state("PROGRAM-DOMAIN-001"), RuleExecutionState::Unsupported);
    }
}

/// `T-LOGICAL-MODULE-INTEGRATION-001`
/// Fortress classification: infrastructure
#[test]
fn logical_contracts_and_native_paths_feed_one_semantic_ownership_relation() {
    let repository = TestRepository::new("logical-module");
    repository.write(
        "Cargo.toml",
        "[package]\nname='native'\nversion='0.1.0'\nedition='2021'\n[lib]\npath='src/lib.rs'\n",
    );
    repository.write(
        "contract.json",
        &minimal_contract("PF-FIXTURE", "Fixture", true),
    );
    repository.write(
        "__fortress/.fsconfig",
        "{\n  \"$schema\": \"urn:fortress:schema:v3:project-configuration\",\n  \"schema_version\": 3,\n  \"observation_exclusions\": [\n    \".git\"\n  ],\n  \"logical_modules\": [\n    {\n      \"module\": \"AF-API-0001\",\n      \"contract\": \"_data/logical_modules/api/contract.json\",\n      \"parent\": \"PF-FIXTURE\",\n      \"bindings\": [\n        {\n          \"kind\": \"directory\",\n          \"path\": \"src/api\"\n        }\n      ]\n    },\n    {\n      \"module\": \"AF-CORE-0001\",\n      \"contract\": \"_data/logical_modules/core/contract.json\",\n      \"parent\": \"PF-FIXTURE\",\n      \"bindings\": [\n        {\n          \"kind\": \"directory\",\n          \"path\": \"src/core\"\n        }\n      ]\n    }\n  ]\n}\n",
    );
    repository.write(
        "_data/logical_modules/api/contract.json",
        &semantic_contract("AF-API-0001"),
    );
    repository.write(
        "_data/logical_modules/core/contract.json",
        &minimal_contract("AF-CORE-0001", "Core", false),
    );
    repository.write(
        "src/lib.rs",
        "pub mod api;\npub mod core;\npub mod utility;\n",
    );
    repository.write(
        "src/api/mod.rs",
        "pub fn submit() { std::fs::write(\"receipt.txt\", b\"ok\").unwrap(); }\n",
    );
    repository.write("src/core/mod.rs", "pub fn calculate() {}\n");
    repository.write("src/utility.rs", "pub fn utility() {}\n");

    let inspection = inspect_repository_modules(repository.path()).expect("Modules inspect");
    assert_eq!(
        inspection.modules().len(),
        3,
        "governance detail: {:?}",
        inspection.governance_detail()
    );
    assert_eq!(
        inspection
            .modules()
            .iter()
            .find(|module| module.module() == "AF-API-0001")
            .expect("API Module")
            .observed_sources(),
        1
    );
    assert_eq!(inspection.analysis_territories().len(), 1);
    assert_eq!(inspection.analysis_territories()[0].observed_sources(), 2);

    let psm = compile_repository_psm(repository.path()).expect("logical PSM compiles");
    let owners = psm
        .symbols()
        .iter()
        .map(ExecutableSymbol::fortress_module)
        .collect::<std::collections::BTreeSet<_>>();
    assert!(owners.contains("AF-API-0001"));
    assert!(owners.contains("AF-CORE-0001"));
    assert!(
        owners
            .iter()
            .any(|owner| owner.starts_with("SRC-ANALYSIS-CARGO-"))
    );

    let source = compile_repository_source_artifact_model(repository.path())
        .expect("logical Source Artifact Model compiles");
    let document: serde_json::Value = serde_json::from_str(
        &source
            .to_canonical_json()
            .expect("Source Artifact Model serializes"),
    )
    .expect("Source Artifact Model parses");
    assert!(document["artifacts"].as_array().is_some_and(|artifacts| {
        artifacts
            .iter()
            .any(|artifact| artifact["module_id"] == "AF-API-0001")
            && artifacts
                .iter()
                .any(|artifact| artifact["module_id"] == "AF-CORE-0001")
    }));

    let conformance = compile_repository_semantic_conformance(repository.path())
        .expect("logical semantic conformance compiles");
    let api = conformance
        .model()
        .module("AF-API-0001")
        .expect("API semantic policy conclusion");
    assert_eq!(api.state(), SemanticConformanceState::SupportedViolation);
    assert!(api.observations().iter().any(|observation| {
        observation.operation() == "std::fs::write" && observation.policy_disposition().is_some()
    }));

    assert_native_profile_has_no_filing_noise(repository.path());
}

fn mixed_native_artifact_repository(conflicting_binding: bool) -> TestRepository {
    let repository = TestRepository::new("mixed-native-artifacts");
    let mut declarations = vec![serde_json::json!({
        "module": "AF-NATIVE-0001", "parent": "PF-FIXTURE",
        "contract": "_data/logical_modules/native/contract.json",
        "bindings": [
            {"kind":"file","path":"left/guard.go"},
            {"kind":"directory","path":"pytools"},
            {"kind":"file","path":"right/guard.go"}
        ]
    })];
    if conflicting_binding {
        declarations.push(serde_json::json!({
            "module":"AF-OTHER-0001", "parent":"PF-FIXTURE",
            "contract":"_data/logical_modules/other/contract.json",
            "bindings":[{"kind":"file","path":"left/guard.go"}]
        }));
        repository.write(
            "_data/logical_modules/other/contract.json",
            &minimal_contract("AF-OTHER-0001", "Other", false),
        );
    }
    repository.write(
        "contract.json",
        &minimal_contract("PF-FIXTURE", "Fixture", true),
    );
    repository.write(
        "_data/logical_modules/native/contract.json",
        &minimal_contract("AF-NATIVE-0001", "Native", false),
    );
    repository.write(
        "__fortress/.fsconfig",
        &serde_json::to_string(&serde_json::json!({
            "$schema":"urn:fortress:schema:v3:project-configuration", "schema_version":3,
            "observation_exclusions":[".git"], "logical_modules": declarations
        }))
        .unwrap(),
    );
    repository.write(
        "left/guard.go",
        "package left\nfunc Allow() bool { return true }\n",
    );
    repository.write(
        "right/guard.go",
        "package right\nfunc Allow() bool { return false }\n",
    );
    repository.write("pytools/guard.py", "def allow():\n    return True\n");
    repository.write("outside/guard.py", "def allow():\n    return False\n");
    repository.write("scratch.rs", "pub fn scratch() {}\n");
    repository
}

/// `T-NATIVE-ARTIFACT-BOUND-OWNERSHIP-001`
/// Fortress classification: infrastructure
#[test]
fn logical_go_and_python_artifacts_keep_exact_paths_and_unsupported_profiles() {
    use fortress_core::source_architecture::{
        ArchetypeResolution, SourceArtifactOwnershipAuthority,
    };
    use sha2::{Digest, Sha256};

    let repository = mixed_native_artifact_repository(false);
    let inspection = inspect_repository_modules(repository.path()).expect("inspect declarations");
    let owner = inspection
        .modules()
        .iter()
        .find(|module| module.module() == "AF-NATIVE-0001")
        .unwrap_or_else(|| {
            panic!(
                "declared owner unavailable: {:?}",
                inspection.governance_detail()
            )
        });
    assert_eq!(owner.observed_sources(), 3);
    assert!(inspection.ownership_diagnostics().is_empty());
    let model = compile_repository_source_artifact_model(repository.path())
        .expect("compile source artifacts");
    assert_eq!(model.artifacts().len(), 3);
    let json: serde_json::Value =
        serde_json::from_str(&model.to_canonical_json().unwrap()).unwrap();
    let mut ids = std::collections::BTreeSet::new();
    for (path, language) in [
        ("left/guard.go", "go"),
        ("right/guard.go", "go"),
        ("pytools/guard.py", "python"),
    ] {
        let artifact = model
            .artifacts()
            .iter()
            .find(|artifact| artifact.path() == path)
            .expect("bound artifact");
        assert_eq!(artifact.module_id(), "AF-NATIVE-0001");
        assert_eq!(
            artifact.ownership_authority(),
            SourceArtifactOwnershipAuthority::DeclaredModule
        );
        assert!(
            ids.insert(artifact.id()),
            "exact native paths must disambiguate same-name artifacts"
        );
        assert_eq!(
            artifact.content_digest(),
            format!(
                "sha256:{:x}",
                Sha256::digest(fs::read(repository.path().join(path)).unwrap())
            )
        );
        assert_eq!(
            artifact.profile().status(),
            if language == "go" {
                ArchetypeResolution::ProfileUnsupported
            } else {
                ArchetypeResolution::ProfileNotRegistered
            }
        );
        let row = json["artifacts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["path"] == path)
            .unwrap();
        assert_eq!(row["language"], language);
        assert_eq!(row["module_relative_path"], path);
        assert_eq!(row["structural_observations"], serde_json::json!([]));
        assert_eq!(row["verification_relationships"], serde_json::json!([]));
    }
    let audit = audit_repository(repository.path()).expect("audit completes");
    let audit_json: serde_json::Value =
        serde_json::from_str(&audit.to_json_pretty().unwrap()).unwrap();
    assert_eq!(audit_json["governance"]["declared_source_owners"], 3);
    assert_eq!(audit_json["governance"]["analysis_source_owners"], 0);
    assert_eq!(audit_json["governance"]["project_authority"], "DECLARED");
    assert!(!repository.path().join("go.mod").exists());
    for rule_id in ["ARCH-REALIZATION-001", "PROGRAM-DOMAIN-001"] {
        let rule = audit
            .rules()
            .iter()
            .find(|rule| rule.rule_id() == rule_id)
            .expect("Go-dependent rule exists");
        assert_eq!(rule.state(), RuleExecutionState::Unsupported, "{rule_id}");
        assert!(
            rule.detail()
                .contains("lacks complete admitted Go semantic coverage")
        );
    }
    assert!(!audit.enforcement_success());
}

/// `T-NATIVE-ARTIFACT-AMBIGUITY-001`
/// Fortress classification: infrastructure
#[test]
fn conflicting_native_file_claims_have_no_artifact_owner() {
    let repository = mixed_native_artifact_repository(true);
    let inspection =
        inspect_repository_modules(repository.path()).expect("inspect conflicting declarations");
    assert_eq!(inspection.project_authority_state(), "INVALID");
    assert!(
        inspection
            .governance_detail()
            .is_some_and(|detail| detail.contains("left/guard.go"))
    );
    let model = compile_repository_source_artifact_model(repository.path())
        .expect("incomplete source model remains inspectable");
    assert!(model.artifacts().is_empty());
}

/// `T-NATIVE-ARTIFACT-AFFECTED-001`
/// Fortress classification: infrastructure
#[test]
fn a_go_edit_invalidates_semantic_projections_without_claiming_go_semantics() {
    let repository = mixed_native_artifact_repository(false);
    let key = |kind| {
        prepare_repository_projection_cache(repository.path(), kind)
            .unwrap()
            .key()
            .digest()
            .to_owned()
    };
    let artifact_key = key(ProjectionKind::SourceArtifacts);
    let psm_key = key(ProjectionKind::Psm);
    let affected =
        fortress_core::audit::compile_repository_affected_snapshot(repository.path()).unwrap();
    let dependencies = |id| {
        affected
            .units()
            .iter()
            .find(|unit| unit.id() == id)
            .unwrap()
            .dependencies()
    };
    assert!(
        dependencies("projection:source-artifacts").contains(&"source:left/guard.go".to_owned())
    );
    assert!(dependencies("module:AF-NATIVE-0001").contains(&"source:left/guard.go".to_owned()));
    assert!(dependencies("projection:psm").contains(&"source:left/guard.go".to_owned()));
    assert!(
        dependencies("source:left/guard.go").contains(&"authority:__fortress/.fsconfig".to_owned())
    );
    repository.write(
        "left/guard.go",
        "package left\nfunc Allow() bool { return false }\n",
    );
    assert_ne!(key(ProjectionKind::SourceArtifacts), artifact_key);
    assert_ne!(key(ProjectionKind::Psm), psm_key);
    let changed = fortress_core::audit::compile_repository_affected_snapshot(repository.path())
        .expect("changed Go snapshot");
    let analysis = fortress_core::affected_analysis::analyze_affected(&affected, &changed);
    assert!(
        analysis
            .affected_modules()
            .contains(&"AF-NATIVE-0001".to_owned())
    );
    assert!(analysis.affected_projections().contains(&"ccg".to_owned()));
    for projection in [
        "psm",
        "semantic",
        "state-effect",
        "information-flow",
        "audit",
    ] {
        assert!(
            analysis
                .affected_projections()
                .contains(&projection.to_owned()),
            "{projection}"
        );
    }
}

/// `T-NATIVE-GO-MANIFEST-AFFECTED-001`
/// Fortress classification: infrastructure
#[test]
fn a_go_module_manifest_edit_invalidates_its_declared_module() {
    let repository = mixed_native_artifact_repository(false);
    repository.write("go.mod", "module example.test/fixture\n\ngo 1.22\n");
    repository.write("go.work", "go 1.22\n\nuse .\n");
    let before = fortress_core::audit::compile_repository_affected_snapshot(repository.path())
        .expect("original Go module snapshot");
    let root = before
        .units()
        .iter()
        .find(|unit| unit.id() == "module:PF-FIXTURE")
        .unwrap();
    assert!(root.dependencies().contains(&"authority:go.mod".to_owned()));
    assert!(
        root.dependencies()
            .contains(&"authority:go.work".to_owned())
    );
    repository.write("go.mod", "module example.test/fixture\n\ngo 1.23\n");
    let changed = fortress_core::audit::compile_repository_affected_snapshot(repository.path())
        .expect("changed Go module snapshot");
    let analysis = fortress_core::affected_analysis::analyze_affected(&before, &changed);
    assert!(
        analysis
            .affected_modules()
            .contains(&"PF-FIXTURE".to_owned())
    );
    assert!(analysis.affected_projections().contains(&"ccg".to_owned()));
}

/// `T-AF-SNAPSHOT-GOVERNANCE-0001-R23-027`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R23
#[test]
fn go_checksum_and_nested_workspace_changes_invalidate_owned_source_and_module() {
    let repository = mixed_native_artifact_repository(false);
    write_nested_workspace_inputs(&repository);

    let key = |kind| {
        prepare_repository_projection_cache(repository.path(), kind)
            .unwrap()
            .key()
            .digest()
            .to_owned()
    };
    let psm_key = key(ProjectionKind::Psm);
    let semantic_key = key(ProjectionKind::Semantic);
    let before = fortress_core::audit::compile_repository_affected_snapshot(repository.path())
        .expect("original Go dependency snapshot");
    let dependencies = |id| {
        before
            .units()
            .iter()
            .find(|unit| unit.id() == id)
            .unwrap()
            .dependencies()
    };
    let source = dependencies("source:left/guard.go");
    for path in [
        "left/go.mod",
        "left/go.sum",
        "go.work",
        "go.work.sum",
        "left/go.work",
        "left/go.work.sum",
        "vendor/modules.txt",
        "left/vendor/modules.txt",
    ] {
        assert!(source.contains(&format!("authority:{path}")), "{path}");
    }
    assert!(!source.contains(&"authority:go.mod".to_owned()));
    assert!(!source.contains(&"authority:go.sum".to_owned()));
    assert!(!source.contains(&"authority:outside/go.work".to_owned()));
    let module = dependencies("module:AF-NATIVE-0001");
    assert!(module.contains(&"authority:left/go.sum".to_owned()));
    assert!(module.contains(&"authority:left/go.work.sum".to_owned()));
    assert!(!module.contains(&"authority:outside/go.work".to_owned()));
    assert!(module.contains(&"authority:vendor/modules.txt".to_owned()));
    assert!(!module.contains(&"authority:outside/vendor/modules.txt".to_owned()));

    repository.write("left/go.sum", "changed checksum\n");
    assert_ne!(key(ProjectionKind::Psm), psm_key);
    assert_ne!(key(ProjectionKind::Semantic), semantic_key);
    let changed = fortress_core::audit::compile_repository_affected_snapshot(repository.path())
        .expect("changed Go checksum snapshot");
    let analysis = fortress_core::affected_analysis::analyze_affected(&before, &changed);
    assert!(
        analysis
            .affected_modules()
            .contains(&"AF-NATIVE-0001".to_owned())
    );
    for projection in ["source-artifacts", "psm", "semantic", "state-effect"] {
        assert!(
            analysis
                .affected_projections()
                .contains(&projection.to_owned()),
            "{projection}"
        );
    }

    let prior = key(ProjectionKind::Psm);
    repository.write(
        "left/vendor/modules.txt",
        "## workspace\n# example.test/x v1.0.0\n",
    );
    assert_ne!(key(ProjectionKind::Psm), prior);
    let vendor_change =
        fortress_core::audit::compile_repository_affected_snapshot(repository.path()).unwrap();
    let impact = fortress_core::affected_analysis::analyze_affected(&changed, &vendor_change);
    assert!(
        impact
            .affected_modules()
            .contains(&"AF-NATIVE-0001".to_owned())
    );
    repository.write("left/vendor/modules.txt", "## workspace\n");
    repository.write("left/go.work.sum", "changed workspace checksum\n");
    let changed_again =
        fortress_core::audit::compile_repository_affected_snapshot(repository.path())
            .expect("changed Go workspace checksum snapshot");
    let analysis = fortress_core::affected_analysis::analyze_affected(&changed, &changed_again);
    assert!(
        analysis
            .affected_modules()
            .contains(&"AF-NATIVE-0001".to_owned())
    );
    for projection in ["source-artifacts", "psm", "semantic", "state-effect"] {
        assert!(
            analysis
                .affected_projections()
                .contains(&projection.to_owned()),
            "{projection}"
        );
    }
}

fn write_nested_workspace_inputs(repository: &TestRepository) {
    repository.write("go.mod", "module example.test/root\n\ngo 1.22\n");
    repository.write("go.sum", "root checksum\n");
    repository.write("left/go.mod", "module example.test/left\n\ngo 1.22\n");
    repository.write("left/go.sum", "left checksum\n");
    repository.write("go.work", "go 1.22\nuse ./left\n");
    repository.write("go.work.sum", "root workspace checksum\n");
    repository.write("left/go.work", "go 1.22\nuse .\n");
    repository.write("left/go.work.sum", "left workspace checksum\n");
    repository.write("outside/go.work", "go 1.22\nuse .\n");
    repository.write("vendor/modules.txt", "## workspace\n");
    repository.write("left/vendor/modules.txt", "## workspace\n");
    repository.write("outside/vendor/modules.txt", "## workspace\n");
}

/// `T-NATIVE-GO-PHYSICAL-MANIFEST-AFFECTED-001`
/// Fortress classification: infrastructure
#[test]
fn logical_module_tracks_the_physical_go_manifest_of_its_owned_source() {
    let repository = mixed_native_artifact_repository(false);
    repository.write("go.mod", "module example.test/root\n\ngo 1.22\n");
    repository.write("left/go.mod", "module example.test/left\n\ngo 1.22\n");
    let before = fortress_core::audit::compile_repository_affected_snapshot(repository.path())
        .expect("original physical Go module snapshot");
    let logical = before
        .units()
        .iter()
        .find(|unit| unit.id() == "module:AF-NATIVE-0001")
        .expect("declared logical Module");
    assert!(
        logical
            .dependencies()
            .contains(&"authority:_data/logical_modules/native/contract.json".to_owned())
    );
    assert!(
        logical
            .dependencies()
            .contains(&"authority:left/go.mod".to_owned())
    );
    repository.write("left/go.mod", "module example.test/left\n\ngo 1.23\n");
    let changed = fortress_core::audit::compile_repository_affected_snapshot(repository.path())
        .expect("changed physical Go module snapshot");
    let analysis = fortress_core::affected_analysis::analyze_affected(&before, &changed);
    assert!(
        analysis
            .affected_modules()
            .contains(&"AF-NATIVE-0001".to_owned())
    );
    repository.write(
        "_data/logical_modules/native/contract.json",
        &minimal_contract("AF-NATIVE-0001", "Updated Native", false),
    );
    let contract_changed =
        fortress_core::audit::compile_repository_affected_snapshot(repository.path())
            .expect("changed logical Module contract snapshot");
    let analysis = fortress_core::affected_analysis::analyze_affected(&changed, &contract_changed);
    assert!(
        analysis
            .affected_modules()
            .contains(&"AF-NATIVE-0001".to_owned())
    );
}

/// `T-NATIVE-PHYSICAL-OWNERSHIP-001`
/// Fortress classification: infrastructure
#[test]
fn physical_native_code_ownership_is_independent_of_responsibility_docs() {
    let repository = TestRepository::new("physical-native-ownership");
    repository.write(
        "contract.json",
        &minimal_contract("PF-FIXTURE", "Fixture", true),
    );
    repository.write(
        "native/contract.json",
        &minimal_contract("AF-NATIVE-0001", "Native", false),
    );
    repository.write("native/_code/check.go", "package native\n");
    repository.write("native/_code/check.py", "enabled = True\n");
    repository.write("outside/unowned.go", "package outside\n");
    repository.write("native/_data/unowned.py", "ignored = True\n");
    let undeclared = inspect_repository_modules(repository.path()).unwrap();
    assert_eq!(undeclared.project_authority_state(), "MISSING");
    assert!(
        undeclared
            .modules()
            .iter()
            .all(|module| module.observed_sources() == 0)
    );
    repository.write(
        "__fortress/.fsconfig",
        r#"{"$schema":"urn:fortress:schema:v3:project-configuration","schema_version":3,"observation_exclusions":[],"logical_modules":[]}"#,
    );
    let inspection = inspect_repository_modules(repository.path()).unwrap();
    assert_eq!(inspection.project_authority_state(), "DECLARED");
    let module = inspection
        .modules()
        .iter()
        .find(|module| module.module() == "AF-NATIVE-0001")
        .unwrap();
    assert_eq!(module.observed_sources(), 2);
    let inspect = || compile_repository_source_artifact_model(repository.path()).unwrap();
    let expected = ["native/_code/check.go", "native/_code/check.py"];
    let ownership = |model: &fortress_core::source_architecture::SourceArtifactModel| {
        let mut ids = Vec::new();
        for path in expected {
            let artifact = model
                .artifacts()
                .iter()
                .find(|row| row.path() == path)
                .unwrap();
            assert_eq!(artifact.module_id(), "AF-NATIVE-0001");
            ids.push(artifact.id().to_owned());
        }
        assert_eq!(model.artifacts().len(), expected.len());
        ids
    };
    let undocumented = ownership(&inspect());
    repository.write(
        "native/_docs/code_docs.md",
        "# Code\n\n## Files\n\n### `check.go`\n\nDeclares the native Go fixture package.\n\n### `check.py`\n\nDefines the flag used by the native Python fixture.\n",
    );
    assert_eq!(ownership(&inspect()), undocumented);
    let affected =
        fortress_core::audit::compile_repository_affected_snapshot(repository.path()).unwrap();
    for path in expected {
        let source = affected
            .units()
            .iter()
            .find(|unit| unit.id() == format!("source:{path}"))
            .unwrap();
        assert!(
            source
                .dependencies()
                .contains(&"authority:native/contract.json".to_owned())
        );
        assert!(
            source
                .dependencies()
                .contains(&"authority:__fortress/.fsconfig".to_owned())
        );
    }
}

fn write_nested_native_bindings(repository: &TestRepository, exact: &str) {
    let modules = [
        ("AF-BASE-0001", "PF-FIXTURE", "base", "directory", "src"),
        (
            "AF-DETAIL-0001",
            "AF-BASE-0001",
            "detail",
            "directory",
            "src/core",
        ),
        ("AF-EXACT-0001", "AF-DETAIL-0001", "exact", "file", exact),
    ];
    let declarations = modules.map(|(id, parent, directory, kind, path)| {
        let contract = format!("_data/logical_modules/{directory}/contract.json");
        repository.write(&contract, &minimal_contract(id, directory, false));
        serde_json::json!({
            "module":id,"parent":parent,"contract":contract,
            "bindings":[{"kind":kind,"path":path}]
        })
    });
    let configuration = serde_json::json!({
        "$schema":"urn:fortress:schema:v3:project-configuration",
        "schema_version":3,"observation_exclusions":[".git"],"logical_modules":declarations
    });
    repository.write("__fortress/.fsconfig", &configuration.to_string());
}

/// `T-NATIVE-OWNERSHIP-EXACT-PRECEDENCE-001`
/// Fortress classification: infrastructure
#[test]
fn native_owner_precedence_and_module_identity_survive_explicit_relocation() {
    for (suffix, bytes) in [("go", "package fixture\n"), ("py", "value = 1\n")] {
        let repository = TestRepository::new("nested-native-ownership");
        repository.write(
            "contract.json",
            &minimal_contract("PF-FIXTURE", "Fixture", true),
        );
        let general = format!("src/general.{suffix}");
        let nested = format!("src/core/nested.{suffix}");
        let exact = format!("src/core/exact.{suffix}");
        let moved = format!("src/core/relocated.{suffix}");
        let unowned = format!("outside/unowned.{suffix}");
        for path in [&general, &nested, &exact, &unowned] {
            repository.write(path, bytes);
        }
        write_nested_native_bindings(&repository, &exact);
        let original = compile_repository_source_artifact_model(repository.path()).unwrap();
        let original_exact = original
            .artifacts()
            .iter()
            .find(|row| row.path() == exact)
            .unwrap();
        fs::rename(
            repository.path().join(&exact),
            repository.path().join(&moved),
        )
        .unwrap();
        write_nested_native_bindings(&repository, &moved);
        let relocated = compile_repository_source_artifact_model(repository.path()).unwrap();
        let owners = |report: &fortress_core::source_architecture::SourceArtifactModel| {
            report
                .artifacts()
                .iter()
                .map(|artifact| (artifact.path().to_owned(), artifact.module_id().to_owned()))
                .collect::<std::collections::BTreeMap<_, _>>()
        };
        for (candidate, observed) in [(&exact, &original), (&moved, &relocated)] {
            let expected = [
                (general.clone(), "AF-BASE-0001".to_owned()),
                (nested.clone(), "AF-DETAIL-0001".to_owned()),
                (candidate.clone(), "AF-EXACT-0001".to_owned()),
            ]
            .into_iter()
            .collect::<std::collections::BTreeMap<_, _>>();
            assert_eq!(owners(observed), expected);
        }
        let relocated_exact = relocated
            .artifacts()
            .iter()
            .find(|row| row.path() == moved)
            .unwrap();
        assert_ne!(original_exact.id(), relocated_exact.id());
        assert_eq!(
            original_exact.content_digest(),
            relocated_exact.content_digest()
        );
    }
}

/// `T-DISTRIBUTED-CONTRACT-LOGICAL-LOADERS-001`
/// Fortress classification: infrastructure
#[test]
fn all_distributed_contract_loaders_accept_one_logical_module_territory() {
    let repository = TestRepository::new("logical-distributed-contracts");
    repository.write(
        "Cargo.toml",
        "[package]\nname='native'\nversion='0.1.0'\nedition='2021'\n[lib]\npath='native/lib.rs'\n",
    );
    repository.write(
        "contract.json",
        &minimal_contract("PF-FIXTURE", "Fixture", true),
    );
    repository.write(
        "__fortress/.fsconfig",
        "{\n  \"$schema\": \"urn:fortress:schema:v3:project-configuration\",\n  \"schema_version\": 3,\n  \"observation_exclusions\": [\n    \".git\"\n  ],\n  \"logical_modules\": [\n    {\n      \"module\": \"AF-NATIVE-0001\",\n      \"contract\": \"_data/logical_modules/native/contract.json\",\n      \"parent\": \"PF-FIXTURE\",\n      \"bindings\": [\n        {\n          \"kind\": \"directory\",\n          \"path\": \"native\"\n        }\n      ]\n    }\n  ]\n}\n",
    );
    repository.write(
        "_data/logical_modules/native/contract.json",
        &minimal_contract("AF-NATIVE-0001", "Native", false),
    );
    repository.write(
        "native/lib.rs",
        "pub fn governed(value: bool) -> bool { !value }\n",
    );

    let psm = compile_repository_psm(repository.path()).expect("logical PSM compiles");
    let symbol = psm
        .symbols()
        .iter()
        .find(|symbol| {
            symbol.fortress_module() == "AF-NATIVE-0001"
                && symbol.qualified_name().ends_with("::governed")
        })
        .expect("logical Module symbol exists")
        .id();
    let authored = format!(
        "{{\n  \"$schema\": \"urn:fortress:schema:v4:function-contracts\",\n  \"schema_version\": 4,\n  \"functions\": [\n    {{\n      \"symbol\": \"{symbol}\",\n      \"requires\": [],\n      \"ensures\": [],\n      \"state_requires\": [],\n      \"state_ensures\": [],\n      \"effects\": null\n    }}\n  ]\n}}\n"
    );
    let function_contract =
        canonicalize_function_contract_json("native/data/function_contracts.json", &authored)
            .expect("Function Contract canonicalizes");
    repository.write("native/data/function_contracts.json", &function_contract);
    repository.write(
        "native/data/state_contracts.json",
        "{\n  \"$schema\": \"urn:fortress:schema:v1:state-contracts\",\n  \"schema_version\": 1,\n  \"types\": []\n}\n",
    );
    let environment_contract = format!(
        "{{\n  \"$schema\": \"urn:fortress:schema:v1:environment-contracts\",\n  \"schema_version\": 1,\n  \"operations\": [\n    {{\n      \"id\": \"EX-NATIVE-READ\",\n      \"actor\": \"ENV-NATIVE\",\n      \"boundary\": \"{symbol}\",\n      \"retry_policy\": \"NEVER\",\n      \"retryable_outcomes\": [],\n      \"idempotency\": \"IDEMPOTENT\",\n      \"idempotency_key_parameter\": null,\n      \"delivery\": \"AT_MOST_ONCE\",\n      \"interruption_sensitive\": false,\n      \"atomicity\": \"UNKNOWN\",\n      \"effect_steps\": [],\n      \"recovery\": null,\n      \"outcomes\": [\n        {{\n          \"id\": \"EX-NATIVE-READ-SUCCESS\",\n          \"completion\": \"COMPLETED\",\n          \"response\": \"ONE_RESPONSE\",\n          \"timing\": \"UNBOUNDED\",\n          \"result\": \"SUCCESS\",\n          \"domain\": null,\n          \"information_flow\": [],\n          \"state\": null,\n          \"forbidden_effects\": [],\n          \"resource\": null,\n          \"handling\": null\n        }}\n      ]\n    }}\n  ]\n}}\n"
    );
    repository.write(
        "native/data/environment_contracts.json",
        &canonicalize_environment_contract_json(
            "native/data/environment_contracts.json",
            &environment_contract,
        )
        .expect("Environment Contract canonicalizes"),
    );
    repository.write(
        "native/data/behavior_realization_contracts.json",
        "{\n  \"$schema\": \"urn:fortress:schema:v1:behavior-realization-contracts\",\n  \"schema_version\": 1,\n  \"features\": []\n}\n",
    );

    let ccg = fortress_core::audit::compile_repository_ccg(repository.path())
        .expect("logical CCG compiles");
    for path in [
        "native/data/behavior_realization_contracts.json",
        "native/data/environment_contracts.json",
        "native/data/function_contracts.json",
        "native/data/state_contracts.json",
    ] {
        assert_eq!(
            ccg.governance_territories()
                .resolve(path)
                .expect("distributed contract resolves"),
            "AF-NATIVE-0001"
        );
    }
    let semantic = compile_repository_semantic_analysis(repository.path())
        .expect("logical Function Contract loads");
    assert_eq!(semantic.model().coverage().function_contracts(), 1);
    compile_repository_state_effect_analysis(repository.path())
        .expect("logical State Contract loads");
    compile_repository_information_flow_analysis(repository.path())
        .expect("logical Function Contract reaches Information Flow");
    compile_repository_environmental_analysis(repository.path())
        .expect("logical Environment Contract loads");
    compile_repository_realized_bfg(repository.path())
        .expect("logical Behavior-Realization Contract loads");
}

/// `T-DISTRIBUTED-CONTRACT-TARGET-OWNERSHIP-001`
/// Fortress classification: infrastructure
#[test]
fn logical_function_contract_rejects_a_foreign_module_target() {
    let repository = TestRepository::new("logical-contract-foreign-target");
    repository.write(
        "Cargo.toml",
        "[package]\nname='native'\nversion='0.1.0'\nedition='2021'\n[lib]\npath='src/lib.rs'\n",
    );
    repository.write(
        "contract.json",
        &minimal_contract("PF-FIXTURE", "Fixture", true),
    );
    repository.write(
        "__fortress/.fsconfig",
        "{\n  \"$schema\": \"urn:fortress:schema:v3:project-configuration\",\n  \"schema_version\": 3,\n  \"observation_exclusions\": [\n    \".git\"\n  ],\n  \"logical_modules\": [\n    {\n      \"module\": \"AF-ALPHA-0001\",\n      \"contract\": \"_data/logical_modules/alpha/contract.json\",\n      \"parent\": \"PF-FIXTURE\",\n      \"bindings\": [\n        {\n          \"kind\": \"directory\",\n          \"path\": \"src/alpha\"\n        }\n      ]\n    },\n    {\n      \"module\": \"AF-BETA-0001\",\n      \"contract\": \"_data/logical_modules/beta/contract.json\",\n      \"parent\": \"PF-FIXTURE\",\n      \"bindings\": [\n        {\n          \"kind\": \"directory\",\n          \"path\": \"src/beta\"\n        }\n      ]\n    }\n  ]\n}\n",
    );
    repository.write(
        "_data/logical_modules/alpha/contract.json",
        &minimal_contract("AF-ALPHA-0001", "Alpha", false),
    );
    repository.write(
        "_data/logical_modules/beta/contract.json",
        &minimal_contract("AF-BETA-0001", "Beta", false),
    );
    repository.write("src/lib.rs", "pub mod alpha;\npub mod beta;\n");
    repository.write("src/alpha/mod.rs", "pub fn alpha() {}\n");
    repository.write("src/beta/mod.rs", "pub fn beta() {}\n");
    let psm = compile_repository_psm(repository.path()).expect("logical PSM compiles");
    let beta = psm
        .symbols()
        .iter()
        .find(|symbol| {
            symbol.fortress_module() == "AF-BETA-0001"
                && symbol.qualified_name().ends_with("::beta")
        })
        .expect("beta symbol exists")
        .id();
    let authored = format!(
        "{{\n  \"$schema\": \"urn:fortress:schema:v4:function-contracts\",\n  \"schema_version\": 4,\n  \"functions\": [\n    {{\n      \"symbol\": \"{beta}\",\n      \"requires\": [],\n      \"ensures\": [],\n      \"state_requires\": [],\n      \"state_ensures\": [],\n      \"effects\": null\n    }}\n  ]\n}}\n"
    );
    repository.write(
        "src/alpha/data/function_contracts.json",
        &canonicalize_function_contract_json("src/alpha/data/function_contracts.json", &authored)
            .expect("Function Contract canonicalizes"),
    );
    let error = compile_repository_semantic_analysis(repository.path())
        .expect_err("cross-Module target must fail")
        .to_string();
    assert!(error.contains("in `AF-ALPHA-0001`"));
    assert!(error.contains("owned by `AF-BETA-0001`"));
}

impl Drop for TestRepository {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).expect("test repository must be removed");
    }
}

fn repository_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

// Both read-only assertions inspect the same ordinary Snapshot. Mutations
// and replay controls continue to create their own independent observations.
fn shared_self_audit() -> &'static fortress_core::audit::AuditResult {
    static RESULT: std::sync::OnceLock<fortress_core::audit::AuditResult> =
        std::sync::OnceLock::new();
    RESULT
        .get_or_init(|| audit_repository(repository_root()).expect("Fortress self-audit completes"))
}

/// `T-AF-SNAPSHOT-GOVERNANCE-0001-R08-001`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R08
#[test]
fn fortress_self_audit_distinguishes_evaluated_and_nonapplicable_rules() {
    let result = shared_self_audit();
    assert!(result.is_success(), "{:?}", result.findings());
    assert_eq!(result.rules().len(), 23);
    assert_eq!(result.summary().rules_evaluated(), 10);
    assert_eq!(result.summary().passed(), 10);
    assert_eq!(result.summary().not_applicable(), 1);
    let nonapplicable = result
        .rules()
        .iter()
        .filter(|rule| !rule.applicable())
        .collect::<Vec<_>>();
    assert_eq!(nonapplicable.len(), 1);
    assert_eq!(nonapplicable[0].rule_id(), "PROGRAM-INFOFLOW-001");
    assert_eq!(nonapplicable[0].state(), RuleExecutionState::NotApplicable);
    assert_eq!(
        nonapplicable[0].applicability_reason(),
        Some("NO_SELECTED_DECLARED_FLOW_SINKS")
    );
    assert_eq!(result.summary().failed(), 0);
    assert_eq!(result.summary().unsupported(), 12);
    assert!(result.findings().is_empty());
    assert!(
        result
            .unsupported_analysis()
            .contains(&"capability_to_symbol_realization".to_owned())
    );
    assert_eq!(result.is_success(), result.findings().is_empty());
}

/// `T-AF-SNAPSHOT-GOVERNANCE-0001-R14-001`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R14
#[test]
fn filesystem_boundary_success_and_failure_scenarios_are_current() {
    let evaluation = compile_repository_environmental_analysis(repository_root())
        .expect("self environmental analysis compiles");
    let ids = evaluation
        .model()
        .failure_test_obligations()
        .iter()
        .map(|obligation| {
            serde_json::to_value(obligation).expect("obligation serializes")["id"]
                .as_str()
                .expect("obligation ID")
                .to_owned()
        })
        .collect::<Vec<_>>();
    assert_eq!(ids, ["SCN-5A016EDD618E626E", "SCN-E881A0DBF2A76CE4"]);
    assert!(evaluation.environment_findings().is_empty());
}

/// `T-AF-SNAPSHOT-GOVERNANCE-0001-R13-001`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R13
#[test]
fn self_audit_reuses_one_applicable_intended_behavior_evaluation() {
    let result = shared_self_audit();
    let executions = result
        .rules()
        .iter()
        .filter(|rule| rule.rule_id() == "BEHAVIOR-FLOW-001")
        .collect::<Vec<_>>();
    assert_eq!(executions.len(), 1);
    assert!(executions[0].applicable());
    assert_eq!(executions[0].finding_count(), 0);
    assert!(executions[0].detail().contains("1 modeled Feature"));
}

/// `T-AF-SNAPSHOT-GOVERNANCE-0001-R08-002`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R08
#[test]
fn ungoverned_cargo_repository_reaches_semantic_observation_without_admission_files() {
    let repository = TestRepository::new("ungoverned-cargo");
    repository.write(
        "Cargo.toml",
        "[package]\nname='ordinary'\nversion='0.1.0'\nedition='2021'\n[lib]\npath='src/lib.rs'\n",
    );
    repository.write(
        "src/lib.rs",
        "pub mod runtime;\npub fn run(value: bool) -> bool { runtime::flip(value) }\n",
    );
    repository.write(
        "src/runtime/mod.rs",
        "pub fn flip(value: bool) -> bool { !value }\n",
    );
    repository.write("tests/plain.rs", "#[test]\nfn ordinary_test() {}\n");

    let psm =
        compile_repository_psm(repository.path()).expect("PSM observes ordinary Cargo layout");
    assert_eq!(psm.project_id(), None);
    let psm_json: serde_json::Value =
        serde_json::from_str(&psm.to_canonical_json().expect("PSM serializes"))
            .expect("PSM JSON parses");
    assert_eq!(psm_json["coverage"]["source_files"], 3);
    assert_eq!(psm_json["coverage"]["test_only_symbols"], 1);
    assert!(
        psm.symbols()
            .iter()
            .any(|symbol| symbol.qualified_name().ends_with("::flip"))
    );
    assert!(
        psm.symbols()
            .iter()
            .all(|symbol| symbol.fortress_module().starts_with("SRC-ANALYSIS-CARGO-"))
    );

    let source = compile_repository_source_artifact_model(repository.path())
        .expect("Source Architecture observes ordinary Cargo layout");
    let source_json: serde_json::Value =
        serde_json::from_str(&source.to_canonical_json().expect("source model serializes"))
            .expect("source model JSON parses");
    assert!(source_json["project_id"].is_null());
    assert_eq!(
        source_json["artifacts"]
            .as_array()
            .expect("artifacts")
            .len(),
        3
    );

    let state = compile_repository_state_effect_analysis(repository.path())
        .expect("State/Effect analysis consumes the observation-only PSM");
    assert!(state.model().coverage().functions() >= 2);

    let audit = audit_repository(repository.path())
        .expect("audit reports missing governance after semantic observation");
    assert!(!audit.is_success());
    let audit_json: serde_json::Value =
        serde_json::from_str(&audit.to_json_pretty().expect("audit serializes"))
            .expect("audit JSON parses");
    assert_eq!(audit_json["outcome"], "MISSING");
    assert_eq!(audit_json["governance"]["project_authority"], "ABSENT");
    assert_eq!(
        audit_json["governance"]["standard_authority"],
        "INSTALLED_UNBOUND"
    );
    assert_eq!(audit_json["governance"]["tests_missing_stable_id"], 1);
    assert!(
        audit_json["observation"]["psm_symbols"]
            .as_u64()
            .is_some_and(|count| count >= 2)
    );
}

/// `T-REPO-MODULE-001-R01-007`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R09
#[test]
fn audit_applies_the_selected_content_edition_without_inventing_execution() {
    use fortress_core::audit::prepare_repository_certification;
    use fortress_core::contract_coherency::ModuleContract;
    use serde_json::json;
    let repository = TestRepository::new("published-content");
    repository.write(
        "__fortress/.fsconfig",
        &fs::read_to_string(repository_root().join("__fortress/.fsconfig")).unwrap(),
    );
    let mut contract: serde_json::Value =
        serde_json::from_str(&minimal_contract("PF-BOOK", "Book", true)).unwrap();
    let edition = "1.0.0-draft.4";
    contract["ecosystem"]["standard"]["edition"] = json!(edition);
    contract["$schema"] = json!("urn:fortress:schema:v5:module-contract");
    contract["schema_version"] = json!(5);
    contract["content"] = json!([{"scope":"_data/document","responsibility":"Publication","representation":{"kind":"markdown"}}]);
    let authored: ModuleContract = serde_json::from_value(contract).unwrap();
    repository.write("contract.json", &authored.to_canonical_json().unwrap());
    repository.write("README.md", "# Book\n\n## Purpose\n\nPublish a history of the book.\n\n## Responsibility\n\nMaintain the text of the chapters.\n\n## Scope\n\n### Includes\n\nThe authored publication.\n\n### Excludes\n\nPrinting and distribution.\n\n## Relationships\n\nThe contract declares no outbound relationships.\n\n## Guarantees\n\nAll chapters belong to this edition.\n");
    repository.write("_docs/data_docs.md", "# Data\n\n## Role\n\nThe book contains historical chapters.\n\n## Origin\n\nEditors author the chapters.\n\n## Semantics\n\nEach chapter describes a period.\n\n## Validity\n\nRelative chapter links must resolve.\n\n## Lifecycle\n\nA revision replaces the text in place.\n\n## Files\n\n### `document/`\n\nThe authored chapters are the publication.\n");
    let publication = "_data/document/origins.md";
    let valid = "# Origins\n\nThe first edition appeared in April.\n";
    let audit = |text: &str, state| {
        repository.write(publication, text);
        let result = audit_repository(repository.path()).unwrap();
        assert_eq!(result.standard_edition(), edition);
        let rule = result
            .rules()
            .iter()
            .find(|rule| rule.rule_id() == "REPO-MODULE-001")
            .unwrap();
        assert_eq!(rule.state(), state, "{rule:?}");
        if state == RuleExecutionState::Failed {
            assert!(
                result
                    .findings()
                    .iter()
                    .any(|finding| finding.location().path() == Some(publication))
            );
        }
        result
    };

    let initial = audit(valid, RuleExecutionState::Passed);
    check_content_only_rules(&initial);
    check_content_cache_binding(&repository);
    let certify = || prepare_repository_certification(repository.path(), None);
    let digest = check_book_certificate(&repository);
    repository.write(
        publication,
        "# Origins\n\nRevised account of the first edition.\n",
    );
    assert_ne!(digest, check_book_certificate(&repository));
    audit("# Origins\n\nTODO\n", RuleExecutionState::Failed);
    audit(
        "# Origins\n\nSee [source](absent.md).",
        RuleExecutionState::Failed,
    );
    assert!(certify().is_err());
    let script = audit("#!/bin/sh\necho hidden", RuleExecutionState::Unsupported);
    assert!(
        script
            .rules()
            .iter()
            .any(|rule| rule.rule_id() == "PROGRAM-DOMAIN-001"
                && rule.state() == RuleExecutionState::Unsupported)
    );
    assert_eq!(
        initial.rules(),
        audit(valid, RuleExecutionState::Passed).rules()
    );
    assert_eq!(digest, check_book_certificate(&repository));
    check_publication_impact(&repository, publication, valid);
    check_disguised_programs(&repository, publication);
    let embedded = audit(
        "# Chapter\n\nMaterial.\n\n<script>run()</script>",
        RuleExecutionState::Unsupported,
    );
    assert!(
        embedded
            .rules()
            .iter()
            .any(|rule| rule.rule_id() == "PROGRAM-STATE-001"
                && rule.state() == RuleExecutionState::Unsupported)
    );
    assert!(certify().is_err());
    repository.write("_code/lib.rs", "pub fn index() -> usize { 1 }\n");
    repository.write("_docs/code_docs.md", "# Code\n");
    let hybrid = audit(valid, RuleExecutionState::Passed);
    check_hybrid_evidence(&repository, publication);
    assert!(
        hybrid
            .rules()
            .iter()
            .all(|rule| rule.applicability_reason() != Some("NO_EXECUTABLE_RESPONSIBILITY"))
    );
    assert!(
        hybrid
            .rules()
            .iter()
            .any(|rule| rule.rule_id() == "SOURCE-ARTIFACT-001" && rule.applicable())
    );
}

fn check_hybrid_evidence(repository: &TestRepository, publication: &str) {
    use fortress_core::audit::{
        CertificationPreparation, compile_repository_certification_bundle,
        prepare_repository_certification,
    };
    use fortress_core::certification::{CertificationStatus, RustSuiteExecution};
    // Synthetic input tests graph composition only. It grants no execution credit.
    let CertificationPreparation::Rust(source, _) =
        prepare_repository_certification(repository.path(), None).unwrap()
    else {
        panic!("hybrid subject lost execution");
    };
    let suite = RustSuiteExecution {
        executor: "fortress-local-rust-executor".into(),
        executor_version: "1.0.0".into(),
        toolchain: "1.97.1".into(),
        certification_source_digest: source.digest,
        test_inventory_digest: source.test_inventory_digest,
        canonical_unfiltered: true,
        passed: false,
        eligible_test_ids: source.eligible_test_ids,
        ignored_test_ids: source.ignored_test_ids,
    };
    let bundle = compile_repository_certification_bundle(repository.path(), suite).unwrap();
    let graph = bundle.products().evidence_graph.to_json_pretty().unwrap();
    assert!(graph.contains("governed_content_digest") && graph.contains("test_execution_digest"));
    assert!(graph.contains(publication));
    assert_ne!(
        bundle.products().certification.status(),
        CertificationStatus::Pass
    );
}

fn check_content_cache_binding(repository: &TestRepository) {
    let current =
        prepare_repository_projection_cache(repository.path(), ProjectionKind::Audit).unwrap();
    let key = current.key();
    let wire = serde_json::to_value(key).unwrap();
    let prior = ProjectionCacheKey::new(
        ProjectionKind::Audit,
        "fortress-core/audit",
        wire["generator_version"].as_str().unwrap(),
        key.dependencies()
            .iter()
            .filter(|d| d.id() != "producer:governed-content")
            .cloned()
            .collect(),
    )
    .unwrap();
    let storage = TestRepository::new("prior-content-audit");
    let cache = IncrementalProjectionCache::new(storage.path(), "prior-content-audit").unwrap();
    cache.store(&prior, b"{}\n", 0).unwrap();
    assert_eq!(
        cache.load(key).unwrap().state(),
        IncrementalCacheState::Stale
    );
}

fn check_publication_impact(repository: &TestRepository, publication: &str, valid: &str) {
    use fortress_core::affected_analysis::analyze_affected;
    use fortress_core::audit::compile_repository_affected_snapshot;
    let snapshot = || compile_repository_affected_snapshot(repository.path()).unwrap();
    let referenced = "_data/document/details.md";
    let unrelated = "_data/document/other.md";
    repository.write(
        referenced,
        "# Sources\n\nThe original edition was printed in April.",
    );
    repository.write(
        unrelated,
        "# Notes\n\nPrinting history is recorded separately.",
    );
    repository.write(
        publication,
        "# Origins\n\nSee [details](details.md) for sources.",
    );
    let before = snapshot();
    repository.write(
        referenced,
        "# Sources\n\nThe original edition was printed in May.",
    );

    let impact = analyze_affected(&before, &snapshot());
    assert_eq!(impact.affected_modules(), ["PF-BOOK"]);
    for id in [
        format!("evidence:content:{referenced}"),
        format!("evidence:content:{publication}"),
        "certification:full-snapshot".into(),
    ] {
        assert!(impact.affected().iter().any(|unit| unit.id() == id), "{id}");
    }
    assert!(
        impact
            .reusable()
            .contains(&format!("evidence:content:{unrelated}"))
    );
    fs::remove_file(repository.path().join(referenced)).unwrap();
    let removed = analyze_affected(&before, &snapshot());
    assert!(
        removed
            .affected()
            .iter()
            .any(|unit| unit.id() == format!("evidence:content:{publication}"))
    );
    fs::remove_file(repository.path().join(unrelated)).unwrap();
    repository.write(publication, valid);
}

fn check_disguised_programs(repository: &TestRepository, publication: &str) {
    for program in [
        "fn main() { println!(\"hidden code\"); }",
        "package main\n\nfunc main() { println(\"hidden code\") }",
        "# Chapter\n\nAn introduction.\n\nfn main() {\n    unexpected();\n}",
    ] {
        repository.write(publication, program);
        assert!(
            fortress_core::audit::prepare_repository_certification(repository.path(), None)
                .is_err()
        );
    }
    repository.write(
        publication,
        "# Chapter\n\nThe notation `fn main() {}` illustrates an empty entry point.",
    );
    check_book_certificate(repository);
}

fn check_book_certificate(repository: &TestRepository) -> String {
    use fortress_core::audit::{CertificationPreparation, prepare_repository_certification};
    let certify = || prepare_repository_certification(repository.path(), None);
    let CertificationPreparation::Content(book) = certify().unwrap() else {
        panic!("unexpected native execution")
    };
    let graph = book.products().evidence_graph.to_json_pretty().unwrap();
    assert!(graph.contains("governed_content_digest") && !graph.contains("test_execution_digest"));
    assert_eq!(
        book.products().certification.status(),
        fortress_core::certification::CertificationStatus::Pass,
        "{:?}",
        book.products().certification.obligations()
    );
    book.products()
        .certification
        .certification_digest()
        .to_owned()
}

fn check_content_only_rules(initial: &fortress_core::audit::AuditResult) {
    for rule in initial.rules() {
        match rule.rule_id() {
            "REPO-DOCS-001" | "REPO-REFERENCE-001" | "CONTRACT-COHERENCY-001" => {
                assert_eq!(rule.state(), RuleExecutionState::Passed);
            }
            "PROGRAM-DOMAIN-001"
            | "PROGRAM-STATE-001"
            | "PROGRAM-EFFECT-001"
            | "TEST-TRACEABILITY-001"
            | "TEST-BOUNDARY-001"
            | "SOURCE-ARTIFACT-001"
            | "SOURCE-PROFILE-001"
            | "ARCH-REALIZATION-001" => {
                assert_eq!(rule.state(), RuleExecutionState::NotApplicable, "{rule:?}");
                assert_eq!(
                    rule.applicability_reason(),
                    Some("NO_EXECUTABLE_RESPONSIBILITY")
                );
            }
            _ => {}
        }
    }
    assert_eq!(initial.summary().failed(), 0, "{:?}", initial.findings());
}
