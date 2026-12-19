//! Process-level evidence for the canonical Fortress CLI entrypoints.

#[path = "finding_cases.rs"]
mod finding_cases;

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use fortress_cli::command::{CommandDescriptor, CommandRegistry};
use fortress_cli::{EXIT_SUCCESS, EXIT_USAGE};
use fortress_core::contract_coherency::ModuleContract;
use fortress_core::finding_governance::FindingGovernanceDocument;

static NEXT_FIXTURE: AtomicU64 = AtomicU64::new(1);

/// `T-TF-CLI-0001-R27-001`
/// Fortress requirement: TF-CLI-0001-R27
#[test]
fn overlay_cli_preserves_source_and_shares_human_json_proposals() {
    let fixture = ObservationFixture::new();
    let root = fixture.argument();
    let before = fortress_core::migration_governance::MigrationEvaluator::observe(
        &fortress_core::migration_adapter::CanonicalMigrationEvaluator,
        &fixture.root,
    )
    .unwrap();
    check_overlay_selection(&root);
    let base = run(&["overlay", "base", "--root", &root, "--format", "json"]);
    assert!(
        base.status.success(),
        "{}",
        String::from_utf8_lossy(&base.stderr)
    );
    let base: serde_json::Value = serde_json::from_slice(&base.stdout).unwrap();
    let path = std::env::temp_dir().join(format!(
        "overlay-cli-request-{}-{}.json",
        std::process::id(),
        NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed)
    ));
    let request = serde_json::json!({"schema_version":1,"base_source_ref":base["base_source_ref"],"context_ref":base["context_ref"],"operations":[]});
    fs::write(&path, request.to_string()).unwrap();
    let request_path = path.to_string_lossy().into_owned();
    let json = run(&[
        "overlay",
        "evaluate",
        "--root",
        &root,
        "--request",
        &request_path,
        "--format",
        "json",
    ]);
    let human = run(&[
        "overlay",
        "evaluate",
        "--root",
        &root,
        "--request",
        &request_path,
        "--format",
        "human",
    ]);
    fs::remove_file(path).unwrap();
    assert!(
        json.status.success(),
        "{}",
        String::from_utf8_lossy(&json.stderr)
    );
    assert!(
        human.status.success(),
        "{}",
        String::from_utf8_lossy(&human.stderr)
    );
    let value: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(value["status"], "PROPOSED");
    assert_eq!(value["actual_state"], false);
    assert_eq!(
        String::from_utf8(human.stdout).unwrap(),
        fortress_core::query::render_inspection_value(&value)
    );
    assert_eq!(
        fortress_core::migration_governance::MigrationEvaluator::observe(
            &fortress_core::migration_adapter::CanonicalMigrationEvaluator,
            &fixture.root
        )
        .unwrap(),
        before
    );
    assert_eq!(
        run(&["overlay", "apply", "--root", &root]).status.code(),
        Some(i32::from(EXIT_USAGE))
    );
}

fn check_overlay_selection(root: &str) {
    for (args, reason) in [
        (
            &["--go-test-host", "registration"][..],
            "Incomplete Go test host selection",
        ),
        (
            &[
                "--go-test-host",
                "registration",
                "--go-tool",
                "go",
                "--go-tool-sha",
                "digest",
                "--go-scratch",
                "scratch",
            ][..],
            "Go test selection requires --go-host",
        ),
    ] {
        let mut command = vec!["overlay", "base", "--root", root, "--format", "json"];
        command.extend_from_slice(args);
        let result = run(&command);
        assert!(!result.status.success());
        assert!(
            String::from_utf8_lossy(&result.stderr).contains(reason),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
    }
}

/// `T-TF-CLI-0001-R23-003`
/// Fortress requirement: TF-CLI-0001-R23
#[test]
fn isolated_offline_verifier_reports_identical_human_and_json_errors_without_writes() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    assert_eq!(
        fs::read(root.join("testing/_code/verify_bundle.py")).unwrap(),
        fs::read(root.join("cli/_data/offline_verifier_v1.txt")).unwrap(),
        "regenerate the CLI resource from the independently maintained public consumer"
    );
    let fixture = ObservationFixture::new();
    let bundle = fixture.root.join("portable");
    fs::create_dir(&bundle).unwrap();
    let path = bundle.join("manifest.json");
    let bytes = br#"{"$schema":"urn:fortress:schema:v1:portable-bundle","schema_version":99}"#;
    fs::write(&path, bytes).unwrap();
    let mut records = Vec::new();
    for format in ["json", "human"] {
        let output = run(&[
            "bundle",
            "verify",
            bundle.to_str().unwrap(),
            "--predicate-type",
            "https://example.invalid/fortress/assurance/v1",
            "--format",
            format,
        ]);
        assert_eq!(output.status.code(), Some(2));
        let start = output.stdout.iter().position(|b| *b == b'{').unwrap();
        let record: serde_json::Value = serde_json::from_slice(&output.stdout[start..]).unwrap();
        assert_eq!(record["integrity"], "INVALID");
        assert_eq!(record["authenticity"], "UNVERIFIED");
        assert_eq!(record["errors"][0]["code"], "UNSUPPORTED_VERSION");
        records.push(record);
        assert_eq!(fs::read(&path).unwrap(), bytes);
        assert_eq!(fs::read_dir(&bundle).unwrap().count(), 1);
    }
    assert_eq!(records[0], records[1]);
}

/// `T-TF-CLI-0001-R19-001`
/// Fortress requirement: TF-CLI-0001-R19
#[test]
fn application_commands_render_neutral_ungoverned_endpoints_without_execution_claims() {
    let registry = CommandRegistry::builtin();
    for name in ["declare", "assess", "state-view"] {
        assert!(registry.find(name).is_some());
    }
    let fixture = ObservationFixture::new();
    let result = run(&["state-view", &fixture.argument(), "--format", "json"]);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let view: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(view["status"], "UNGOVERNED");
    assert!(view["application"].is_null());
    assert!(
        !fixture
            .root
            .join("__fortress/evidence/current.json")
            .exists()
    );
    let assessment = run(&["assess", &fixture.argument(), "--format", "json"]);
    assert!(!assessment.status.success());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&assessment.stdout).unwrap(),
        view
    );
}

fn native_publication_fixture(directory: &Path) -> PathBuf {
    let root = directory.join("application");
    for path in ["__fortress", "_data/logical_modules/native", "src"] {
        fs::create_dir_all(root.join(path)).unwrap();
    }
    fs::write(
        root.join("contract.json"),
        module_contract("PF-FIXTURE", "Fixture"),
    )
    .unwrap();
    fs::write(
        root.join("__fortress/.fsconfig"),
        serde_json::to_vec_pretty(&serde_json::json!({
        "$schema":"urn:fortress:schema:v3:project-configuration","schema_version":3,
        "observation_exclusions":[".git"],"logical_modules":[{"module":"AF-NATIVE-PUBLICATION-0001",
        "contract":"_data/logical_modules/native/contract.json","parent":"PF-FIXTURE",
        "bindings":[{"kind":"directory","path":"src"}]}]}))
        .unwrap(),
    )
    .unwrap();
    let contract: ModuleContract = serde_json::from_value(serde_json::json!({
        "$schema":"urn:fortress:schema:v3:module-contract","schema_version":3,
        "id":"AF-NATIVE-PUBLICATION-0001","display_name":"Native Publication",
        "provides":[],"requires":[],"relationships":[],"constraints":[],"guarantees":[],
        "features":[],"behavior":[],"semantic_policy":{"default":"UNDECLARED",
        "capabilities":{"allow":[],"deny":[]},"effects":{"allow":[],"deny":["filesystem.write"]}}
    }))
    .unwrap();
    fs::write(
        root.join("_data/logical_modules/native/contract.json"),
        contract.to_canonical_json().unwrap(),
    )
    .unwrap();
    fs::write(root.join("Cargo.toml"),
        "[package]\nname='native_publication'\nversion='0.1.0'\nedition='2024'\n[lib]\npath='src/évidence.rs'\n").unwrap();
    fs::write(root.join("src/évidence.rs"),
        "// λ remains original UTF-8 source.\npub fn denied() { let _ = std::fs::write(\"not_executed\", b\"x\"); }\n").unwrap();
    root
}

/// `T-TF-CLI-0001-R19-002`
/// Fortress requirement: TF-CLI-0001-R19
#[test]
fn native_negative_application_publishes_across_distinct_source_digest_domains() {
    let fixture = ObservationFixture::new();
    let root = native_publication_fixture(&fixture.root);
    let output = run(&["state-view", root.to_str().unwrap(), "--format", "json"]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(!report["application"].is_null(), "{report}");
    assert_ne!(report["application"]["assessment"]["decision"], "SATISFIED");
    let report_path = fixture.root.join("state-view.json");
    fs::write(&report_path, &output.stdout).unwrap();
    let storage = fixture.root.join("storage");
    fs::create_dir(&storage).unwrap();
    let product = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let script = r"
import json,sys
from pathlib import Path
product,root,report_path,storage=map(Path,sys.argv[1:])
sys.path.insert(0,str(product/'engine/snapshot_governance/_code'))
import application_assessment as app
from execution_storage import RunWorkspace,StoragePolicy
quality=app.quality
report=json.loads(report_path.read_text(encoding='utf-8'))
frozen,native=quality.repository_source_identities(root)
assert frozen[0]!=native and report['source_ref']==native
pointer=root/quality.CURRENT_INDEX_PATH
with RunWorkspace(root,storage,StoragePolicy(reserve_bytes=0,retention='cleanup-owned-compiler')) as workspace:
    forged=json.loads(json.dumps(report))
    forged['source_ref']=frozen[0]
    forged['application']['declaration']['binding']['subject_ref']=frozen[0]
    try:
        app.publish(root,forged,frozen,workspace)
        raise AssertionError('local digest accepted as native subject')
    except quality.CertificateError:
        pass
    assert not pointer.exists() and not (root/quality.GENERATIONS_PATH).exists()
    selected=app.publish(root,report,frozen,workspace)
assert app.verify(root,report,frozen[1])==selected
journal=json.loads(workspace.journal_path.read_text(encoding='utf-8'))
assert journal['lifecycle']=='CLEANUP_COMPLETE' and journal['retained_bytes']==0
assert journal['child_processes']==[]
";
    let result = Command::new(if cfg!(windows) { "python" } else { "python3" })
        .args(["-B", "-c", script])
        .arg(product)
        .arg(&root)
        .arg(report_path)
        .arg(storage)
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
}

fn run(arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_fortress"))
        .args(arguments)
        .output()
        .expect("Fortress CLI process must start")
}

/// `T-TF-CLI-0001-R14-001`
/// Fortress requirement: TF-CLI-0001-R14
#[test]
fn reference_resolution_command_is_registered_with_stable_alias() {
    let registry = CommandRegistry::builtin();
    let descriptor = registry.find("references").expect("references registered");
    assert_eq!(descriptor.id(), "CMD-REFERENCE-RESOLUTION");
    assert_eq!(
        registry.find("resolve").map(CommandDescriptor::id),
        Some("CMD-REFERENCE-RESOLUTION")
    );
}

/// `T-TF-CLI-0001-R14-003`
/// Fortress requirement: TF-CLI-0001-R14
#[test]
fn identity_migration_command_is_explicit_and_registered() {
    let registry = CommandRegistry::builtin();
    let descriptor = registry
        .find("migrate-identities")
        .expect("identity migration registered");
    assert_eq!(descriptor.id(), "CMD-IDENTITY-MIGRATION");
    assert!(descriptor.usage().contains("--apply"));
}

/// `T-MODULE-INSPECTION-CLI-001`
/// Fortress classification: infrastructure
#[test]
fn module_inspection_reports_analysis_only_ownership_without_inventing_modules() {
    let registry = CommandRegistry::builtin();
    assert_eq!(
        registry.find("modules").map(CommandDescriptor::id),
        Some("CMD-MODULE-INSPECTION")
    );
    let fixture = ObservationFixture::new();
    let result = run(&["modules", &fixture.argument(), "--format=json"]);
    assert!(result.status.success());
    let document: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(document["project_authority"], "ABSENT");
    assert_eq!(document["modules"].as_array().map(Vec::len), Some(0));
    assert!(
        document["analysis_territories"]
            .as_array()
            .is_some_and(|territories| !territories.is_empty())
    );
}

/// `T-MODULE-INSPECTION-CLI-002`
/// Fortress classification: infrastructure
#[test]
fn module_inspection_preserves_invalid_governance_as_non_success() {
    let fixture = ObservationFixture::new();
    fs::create_dir_all(fixture.root.join("__fortress")).expect("control root creates");
    fs::write(
        fixture.root.join("__fortress/.fsconfig"),
        r#"{
          "$schema":"urn:fortress:schema:v3:project-configuration",
          "schema_version":3,
          "observation_exclusions":[".git"],
          "logical_modules":[
            {"module":"AF-ZETA-0001","contract":"_data/logical_modules/zeta/contract.json","parent":"PF-FIXTURE","bindings":[{"kind":"directory","path":"src/zeta"}]},
            {"module":"AF-ALPHA-0001","contract":"_data/logical_modules/alpha/contract.json","parent":"PF-FIXTURE","bindings":[{"kind":"directory","path":"src/alpha"}]}
          ]
        }"#,
    )
    .expect("project ordering invalidates");
    let result = run(&["modules", &fixture.argument(), "--format=json"]);
    assert_eq!(result.status.code(), Some(1));
    let document: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(document["project_authority"], "INVALID");
    assert!(
        document["analysis_territories"]
            .as_array()
            .is_some_and(|territories| !territories.is_empty())
    );

    let human = run(&["modules", &fixture.argument()]);
    assert_eq!(human.status.code(), Some(1));
    let output = String::from_utf8_lossy(&human.stdout);
    assert!(output.contains("Project authority: INVALID"), "{output}");
    assert!(output.contains("Reason:"), "{output}");
    assert!(
        output.contains("logical Modules must be strictly sorted by stable identity"),
        "{output}"
    );
    assert!(
        output.contains("Governed Module conclusions are unavailable"),
        "{output}"
    );
    assert!(
        output.contains("Mechanical analysis territories (not authored Modules)"),
        "{output}"
    );
}

/// `T-TF-CLI-0001-R18-001`
/// Fortress requirement: TF-CLI-0001-R18
#[test]
fn affected_command_reports_exact_repository_relative_change() {
    let registry = CommandRegistry::builtin();
    assert_eq!(
        registry.find("affected").map(CommandDescriptor::id),
        Some("CMD-AFFECTED-ANALYSIS")
    );
    let previous = ObservationFixture::new();
    let current = ObservationFixture::new();
    fs::write(
        current.root.join("src/runtime/mod.rs"),
        "pub fn flip(value: bool) -> bool { value }\n",
    )
    .expect("source changes");
    let result = run(&[
        "affected",
        &current.argument(),
        "--from",
        &previous.argument(),
        "--format=json",
    ]);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let document: serde_json::Value = serde_json::from_slice(&result.stdout).expect("JSON");
    assert_eq!(document["schema_version"], 1);
    assert!(
        document["input_changes"]
            .as_array()
            .is_some_and(|changes| changes.iter().any(|change| {
                change["kind"] == "MODIFIED" && change["current_path"] == "src/runtime/mod.rs"
            }))
    );
    assert!(
        document["affected_projections"]
            .as_array()
            .is_some_and(|projections| projections.iter().any(|value| value == "psm"))
    );
}

/// `T-TF-CLI-0001-R18-002`
/// Fortress requirement: TF-CLI-0001-R18
#[test]
fn affected_command_requires_explicit_prior_snapshot() {
    let mut output = Vec::new();
    let mut error = Vec::new();
    let status =
        fortress_cli::run(["affected", "."], &mut output, &mut error).expect("dispatch writes");
    assert_eq!(status, EXIT_USAGE);
    assert!(String::from_utf8_lossy(&error).contains("--from snapshot-path"));
    for extra in [
        &["--go-test-host", "test"][..],
        &[
            "--go-test-host",
            "test",
            "--go-tool",
            "go",
            "--go-tool-sha",
            "digest",
            "--go-scratch",
            "scratch",
        ],
        &["--go-host", "host", "--go-host", "other"],
        &["--evidence-inputs", "evidence.json"],
        &["--provider-policy", "policy.json"],
    ] {
        let args = ["affected", ".", "--from", "prior"]
            .into_iter()
            .chain(extra.iter().copied());
        output.clear();
        error.clear();
        assert_eq!(
            fortress_cli::run(args, &mut output, &mut error).unwrap(),
            EXIT_USAGE,
            "{extra:?}"
        );
        assert!(output.is_empty());
    }
}

/// `T-TF-CLI-0001-R14-002`
/// Fortress requirement: TF-CLI-0001-R14
#[test]
fn reference_resolution_command_rejects_incomplete_move_preview() {
    let mut output = Vec::new();
    let mut error = Vec::new();
    let status = fortress_cli::run(
        ["references", ".", "--move", "AF-X-0001"],
        &mut output,
        &mut error,
    )
    .expect("dispatch writes");
    assert_eq!(status, fortress_cli::EXIT_USAGE);
    assert!(String::from_utf8_lossy(&error).contains("usage: fortress references"));
}

/// `T-TF-CLI-0001-R17-001`
/// Fortress requirement: TF-CLI-0001-R17
#[test]
fn semantic_conformance_command_is_registered() {
    let registry = CommandRegistry::builtin();
    assert_eq!(
        registry
            .find("semantic-conformance")
            .map(CommandDescriptor::id),
        Some("CMD-SEMANTIC-CONFORMANCE")
    );
}

/// `T-TF-CLI-0001-R17-002`
/// Fortress requirement: TF-CLI-0001-R17
#[test]
fn semantic_conformance_command_rejects_incomplete_module_filter() {
    let mut output = Vec::new();
    let mut error = Vec::new();
    let status = fortress_cli::run(
        ["semantic-conformance", ".", "--module"],
        &mut output,
        &mut error,
    )
    .expect("dispatch writes");
    assert_eq!(status, fortress_cli::EXIT_USAGE);
    assert!(String::from_utf8_lossy(&error).contains("usage: fortress semantic-conformance"));
}

/// `T-TF-CLI-0001-R17-003`
/// Fortress requirement: TF-CLI-0001-R17
#[test]
fn semantic_conformance_renders_zero_coverage_as_not_evaluable() {
    let fixture = SemanticCoverageFixture::new();
    let human = run(&["semantic-conformance", &fixture.argument()]);
    assert_eq!(human.status.code(), Some(1));
    let output = String::from_utf8_lossy(&human.stdout);
    assert!(
        output.contains("Raw semantic conformance: NOT_EVALUABLE"),
        "{output}"
    );
    assert!(
        output.contains("Semantic coverage: 0/1 governed source files (0/1)"),
        "{output}"
    );
    assert!(output.contains("NOT_EVALUABLE"), "{output}");
    assert!(output.contains("NO_SEMANTIC_COVERAGE"), "{output}");
    assert!(
        output.contains("Fortress analyzed none of this Module's 1 governed source file"),
        "{output}"
    );

    let json = run(&["semantic-conformance", &fixture.argument(), "--format=json"]);
    assert_eq!(json.status.code(), Some(1));
    let document: serde_json::Value = serde_json::from_slice(&json.stdout).expect("JSON");
    assert_eq!(
        document["$schema"],
        "urn:fortress:schema:v7:semantic-conformance"
    );
    let module = document["modules"]
        .as_array()
        .and_then(|modules| {
            modules
                .iter()
                .find(|module| module["module"] == "AF-COVERAGE-0001")
        })
        .expect("coverage Module");
    assert_eq!(module["coverage"]["governed_source_files"], 1);
    assert_eq!(module["coverage"]["analysed_source_files"], 0);
    let defeater_ref = module["conclusions"][0]["defeater_refs"][0]
        .as_str()
        .expect("defeater ref");
    let defeater = document["defeaters"]
        .as_array()
        .and_then(|defeaters| {
            defeaters
                .iter()
                .find(|defeater| defeater["id"] == defeater_ref)
        })
        .expect("zero-coverage defeater");
    assert_eq!(defeater["kind"], "NO_SEMANTIC_COVERAGE");
    assert_eq!(defeater["strength"], "DEFEATING");

    for command in ["audit", "check"] {
        let result = run(&[command, &fixture.argument(), "--format=json"]);
        let audit: serde_json::Value =
            serde_json::from_slice(&result.stdout).expect("audit/check JSON");
        let semantic_rule = audit["rules"]
            .as_array()
            .and_then(|rules| {
                rules
                    .iter()
                    .find(|rule| rule["rule_id"] == "ARCH-SEMANTIC-001")
            })
            .expect("semantic rule execution");
        assert_eq!(semantic_rule["state"], "UNSUPPORTED");
        assert!(
            semantic_rule["detail"]
                .as_str()
                .is_some_and(|detail| detail.contains("NO_SEMANTIC_COVERAGE"))
        );
    }
}

/// `T-TF-CLI-0001-R17-004`
/// Fortress requirement: TF-CLI-0001-R17
#[test]
fn semantic_conformance_renders_allow_as_authorization_not_pass() {
    let fixture = SemanticCoverageFixture::with_policy(
        &["filesystem"],
        &[],
        "pub fn read_file() { let _ = std::fs::read(\"input\"); }\n",
    );
    let human = run(&["semantic-conformance", &fixture.argument()]);
    assert!(human.status.success());
    let output = String::from_utf8_lossy(&human.stdout);
    assert!(output.contains("Authorizations:"), "{output}");
    assert!(output.contains("AUTHORISED"), "{output}");
    assert!(output.contains("observed supported uses:"), "{output}");
    assert!(!output.contains("ALLOW -> PASS"), "{output}");
    assert!(
        output.contains("Raw semantic conformance: NOT_APPLICABLE"),
        "{output}"
    );

    let json = run(&["semantic-conformance", &fixture.argument(), "--format=json"]);
    assert!(json.status.success());
    let document: serde_json::Value = serde_json::from_slice(&json.stdout).expect("JSON");
    let entry = document["modules"]
        .as_array()
        .and_then(|modules| {
            modules
                .iter()
                .find(|module| module["module"] == "AF-COVERAGE-0001")
        })
        .map(|module| &module["conclusions"][0])
        .expect("authorization entry");
    assert_eq!(entry["disposition"], "ALLOW");
    assert_eq!(entry["authorization"], "AUTHORISED");
    assert!(entry["verdict"].is_null());
}

/// `T-TF-CLI-0001-R17-005`
/// Fortress requirement: TF-CLI-0001-R17
#[test]
fn semantic_conformance_groups_causal_paths_by_operation_site_with_readable_symbols() {
    let fixture = SemanticCoverageFixture::with_policy(
        &[],
        &["filesystem"],
        "pub fn leaf() { let _ = std::fs::write(\"output\", b\"x\"); }\npub fn first() { leaf(); }\npub fn second() { leaf(); }\n",
    );
    let human = run(&["semantic-conformance", &fixture.argument()]);
    assert_eq!(human.status.code(), Some(1));
    let output = String::from_utf8_lossy(&human.stdout);
    assert!(
        output.contains("Block-supported findings (repository-wide): 1"),
        "{output}"
    );
    assert!(output.contains("Distinct offending sites: 1"), "{output}");
    assert!(output.contains("Evidence paths: 3"), "{output}");
    assert_eq!(output.matches("1. Operation:").count(), 1, "{output}");
    assert!(output.contains("coverage::leaf"), "{output}");
    assert!(output.contains("coverage::first"), "{output}");
    assert!(output.contains("coverage::second"), "{output}");
    assert!(!output.contains("rust_symbol:sha256:"), "{output}");
    let repeated = run(&["semantic-conformance", &fixture.argument()]);
    assert_eq!(human.stdout, repeated.stdout);
}

/// `T-TF-CLI-0001-R17-007`
/// Fortress requirement: TF-CLI-0001-R17
#[test]
fn test_only_semantic_violation_is_rendered_as_raw_advisory_evidence() {
    let fixture = SemanticCoverageFixture::with_policy(
        &[],
        &["filesystem"],
        "#[cfg(test)] mod tests { fn writes() { let _ = std::fs::write(\"output\", b\"x\"); } }\n",
    );
    let human = run(&["semantic-conformance", &fixture.argument()]);
    assert_eq!(human.status.code(), Some(1));
    let output = String::from_utf8_lossy(&human.stdout);
    assert!(
        output.contains("Raw semantic conformance: SUPPORTED_VIOLATION"),
        "{output}"
    );
    assert!(output.contains("ADVISORY_ONLY"), "{output}");
    assert!(output.contains("TEST_ONLY_EVIDENCE"), "{output}");
    assert!(output.contains("test-only 1"), "{output}");
    assert!(
        output.contains(
            "All currently supported violating evidence originates in Rust test-only execution"
        ),
        "{output}"
    );

    let check = run(&["check", &fixture.argument(), "--format=json"]);
    let audit: serde_json::Value = serde_json::from_slice(&check.stdout).expect("check JSON");
    let governed = audit["finding_governance"]["findings"]
        .as_array()
        .expect("governed findings");
    let semantic = governed
        .iter()
        .find(|finding| finding["rule_id"] == "ARCH-SEMANTIC-001")
        .expect("semantic finding remains visible");
    assert_eq!(semantic["raw_conformance"], "FAIL");
    assert_eq!(semantic["evidence_eligibility"], "ADVISORY_ONLY");
    assert_eq!(semantic["enforcement"], "NON_BLOCKING");
}

/// `T-TF-CLI-0001-R17-006`
/// Fortress requirement: TF-CLI-0001-R17
#[test]
fn semantic_conformance_groups_thousands_of_paths_without_multiplying_sites() {
    let mut source = "pub fn leaf() { let _ = std::fs::write(\"output\", b\"x\"); }\n".to_owned();
    for index in 0..2_000 {
        let _ = writeln!(source, "pub fn caller_{index}() {{ leaf(); }}");
    }
    let fixture = SemanticCoverageFixture::with_policy(&[], &["filesystem"], &source);
    let started = Instant::now();
    let human = run(&["semantic-conformance", &fixture.argument()]);
    let elapsed = started.elapsed();
    assert_eq!(human.status.code(), Some(1));
    let output = String::from_utf8_lossy(&human.stdout);
    assert!(output.contains("Distinct offending sites: 1"), "{output}");
    assert!(output.contains("Evidence paths: 2001"), "{output}");
    assert_eq!(output.matches("1. Operation:").count(), 1, "{output}");
    println!(
        "grouped 2,001 causal paths into one operation site in {} ms",
        elapsed.as_millis()
    );
    // Uncontrolled-host timing is diagnostic; semantic counts above are gates.
}

/// `T-TF-CLI-0001-R15-001`
/// Fortress requirement: TF-CLI-0001-R15
#[test]
fn finding_governance_commands_are_stably_registered() {
    let registry = CommandRegistry::builtin();
    assert_eq!(
        registry.find("check").map(CommandDescriptor::id),
        Some("CMD-FINDING-CHECK")
    );
    assert_eq!(
        registry.find("findings").map(CommandDescriptor::id),
        Some("CMD-FINDING-LIST")
    );
    assert_eq!(
        registry.find("baseline").map(CommandDescriptor::id),
        Some("CMD-FINDING-BASELINE")
    );
    assert_eq!(
        registry.find("exceptions").map(CommandDescriptor::id),
        Some("CMD-FINDING-EXCEPTION")
    );
}

/// `T-TF-CLI-0001-R16-001`
/// Fortress requirement: TF-CLI-0001-R16
#[test]
fn initialization_command_is_registered_and_discovery_is_read_only() {
    let registry = CommandRegistry::builtin();
    assert_eq!(
        registry.find("init").map(CommandDescriptor::id),
        Some("CMD-REPOSITORY-INIT")
    );
    let fixture = ObservationFixture::new();
    let before = fs::read(fixture.root.join("Cargo.toml")).unwrap();
    let output = run(&["init", &fixture.argument(), "--format=json"]);
    assert!(output.status.success());
    let proposal: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(proposal["state"], "PROPOSED");
    assert_eq!(proposal["schema_version"], 2);
    assert_eq!(proposal["mode"], "NATIVE");
    assert!(
        !proposal["unresolved_choices"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(fs::read(fixture.root.join("Cargo.toml")).unwrap(), before);
    assert!(!fixture.root.join("__fortress/.fsconfig").exists());
}

/// `T-TF-CLI-0001-R16-002`
/// Fortress requirement: TF-CLI-0001-R16
#[test]
fn initialization_apply_requires_reviewed_proposal_and_preserves_source() {
    let fixture = ObservationFixture::new();
    let proposal_path = fixture.root.with_extension(format!(
        "proposal-{}-{}.json",
        std::process::id(),
        NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed)
    ));
    let source_before = fs::read(fixture.root.join("src/lib.rs")).unwrap();
    let discovery = run_owned(&[
        "init".into(),
        fixture.argument(),
        "--project-id".into(),
        "PF-CLI-ADOPTION".into(),
        "--display-name".into(),
        "CLI Adoption".into(),
        "--output".into(),
        proposal_path.to_string_lossy().into_owned(),
    ]);
    assert!(discovery.status.success());
    let apply = run_owned(&[
        "init".into(),
        "apply".into(),
        fixture.argument(),
        "--proposal".into(),
        proposal_path.to_string_lossy().into_owned(),
    ]);
    assert!(
        apply.status.success(),
        "{}",
        String::from_utf8_lossy(&apply.stderr)
    );
    let result: serde_json::Value = serde_json::from_slice(&apply.stdout).unwrap();
    assert_eq!(result["certification"], "NOT_ESTABLISHED");
    assert_eq!(result["reconciliation"]["status"], "EXACT_MATCH_UNVERIFIED");
    assert!(
        result["migration_receipt_ref"]
            .as_str()
            .unwrap()
            .starts_with("sha256:")
    );
    assert_eq!(
        fs::read(fixture.root.join("src/lib.rs")).unwrap(),
        source_before
    );
    fs::remove_file(proposal_path).expect("external proposal removes");
}

/// `T-TF-CLI-0001-R16-003`
/// Fortress requirement: TF-CLI-0001-R16
#[test]
fn initialization_rejects_proposal_output_inside_subject() {
    let fixture = ObservationFixture::new();
    let output = run(&[
        "init",
        &fixture.argument(),
        "--output",
        &fixture.root.join("proposal.json").to_string_lossy(),
    ]);
    assert_eq!(output.status.code(), Some(i32::from(EXIT_USAGE)));
    assert!(!fixture.root.join("proposal.json").exists());
}

/// `T-TF-CLI-0001-R28-001`
/// Fortress requirement: TF-CLI-0001-R28
#[test]
fn native_onboarding_human_and_json_inspect_the_same_immutable_proposal() {
    let fixture = ObservationFixture::new();
    let json = run(&[
        "init",
        &fixture.argument(),
        "--project-id",
        "PF-CLI-REVIEW",
        "--display-name",
        "CLI Review",
    ]);
    assert!(
        json.status.success(),
        "{}",
        String::from_utf8_lossy(&json.stderr)
    );
    let record: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    let human = run(&[
        "init",
        &fixture.argument(),
        "--project-id",
        "PF-CLI-REVIEW",
        "--display-name",
        "CLI Review",
        "--format",
        "human",
    ]);
    assert!(human.status.success());
    assert!(
        String::from_utf8_lossy(&human.stdout)
            .contains(record["proposal_digest"].as_str().unwrap())
    );
    assert_eq!(record["mode"], "NATIVE");
    assert_eq!(record["actual_state"], false);
    assert!(!fixture.root.join("contract.json").exists());
}

/// `T-TF-CLI-0001-R28-002`
/// Fortress requirement: TF-CLI-0001-R28
#[test]
fn onboarding_rejects_implicit_baselines_and_external_approval_assertions() {
    let fixture = ObservationFixture::new();
    let result = run(&["init", "apply", &fixture.argument(), "--baseline-current"]);
    assert!(!result.status.success());
    let forged = run(&["init", &fixture.argument(), "--approved", "true"]);
    assert!(!forged.status.success());
    assert!(!fixture.root.join("contract.json").exists());
}

/// `T-TF-CLI-0001-R15-002`
/// Fortress requirement: TF-CLI-0001-R15
#[test]
fn finding_authority_mutation_requires_explicit_complete_arguments() {
    let mut output = Vec::new();
    let mut error = Vec::new();
    let baseline = fortress_cli::run(["baseline"], &mut output, &mut error).unwrap();
    assert_eq!(baseline, EXIT_USAGE);
    output.clear();
    error.clear();
    let exception = fortress_cli::run(
        [
            "exceptions",
            "create",
            "EX-FINDING-0001",
            "sha256:0000000000000000000000000000000000000000000000000000000000000000",
        ],
        &mut output,
        &mut error,
    )
    .unwrap();
    assert_eq!(exception, EXIT_USAGE);
}

/// `T-TF-CLI-0001-R15-003`
/// Fortress requirement: TF-CLI-0001-R15
#[test]
fn raw_audit_failure_remains_distinct_from_progressive_check_success() {
    let fixture = AuditFixture::new();
    fs::write(fixture.root.join("unexpected.txt"), "legacy residue").expect("legacy file writes");
    let initial =
        fortress_core::audit::audit_repository(&fixture.root).expect("governed fixture audits");
    assert!(!initial.is_success());
    let mut authority = FindingGovernanceDocument::empty();
    authority
        .create_baseline(
            initial.standard_id(),
            initial.standard_edition(),
            initial.findings(),
        )
        .expect("baseline creates explicitly");
    fs::create_dir_all(fixture.root.join("__fortress/governance"))
        .expect("governance directory creates");
    fs::write(
        fixture
            .root
            .join("__fortress/governance/finding_governance.json"),
        authority.to_canonical_json().expect("authority serializes"),
    )
    .expect("authority writes");
    let root = fixture.argument();
    let raw = run(&["audit", &root, "--format=json"]);
    assert_eq!(
        raw.status.code(),
        Some(i32::from(fortress_cli::EXIT_VIOLATION))
    );
    let raw_json: serde_json::Value = serde_json::from_slice(&raw.stdout).unwrap();
    assert_eq!(raw_json["outcome"], "FAIL");
    assert_eq!(
        raw_json["finding_governance"]["summary"]["baselined_non_blocking"],
        1
    );

    let progressive = run(&["check", &root, "--format=json"]);
    assert!(progressive.status.success());
    let progressive_json: serde_json::Value = serde_json::from_slice(&progressive.stdout).unwrap();
    assert_eq!(progressive_json["outcome"], "FAIL");

    let progressive_human = run(&["check", &root]);
    assert!(progressive_human.status.success());
    let output = String::from_utf8_lossy(&progressive_human.stdout);
    assert!(output.contains("Progressive enforcement: PASS"), "{output}");
    assert!(output.contains("Raw conformance: FAIL"), "{output}");
    assert!(output.contains("baselined/non-blocking: 1"), "{output}");

    let authority_path = fixture
        .root
        .join("__fortress/governance/finding_governance.json");
    let before = fs::read(&authority_path).expect("baseline authority reads");
    let prune = run(&["baseline", "prune", &root]);
    assert_eq!(
        prune.status.code(),
        Some(i32::from(fortress_cli::EXIT_VIOLATION))
    );
    assert!(String::from_utf8_lossy(&prune.stderr).contains("comparable subject"));
    assert_eq!(fs::read(&authority_path).unwrap(), before);
}

fn run_owned(arguments: &[String]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_fortress"))
        .args(arguments)
        .output()
        .expect("Fortress CLI process must start")
}

struct AuditFixture {
    root: PathBuf,
}

struct ObservationFixture {
    root: PathBuf,
}

struct SemanticCoverageFixture {
    root: PathBuf,
}

impl SemanticCoverageFixture {
    fn new() -> Self {
        Self::with_policy(&[], &["filesystem"], "pub struct Marker;\n")
    }

    fn with_policy(capability_allow: &[&str], capability_deny: &[&str], source: &str) -> Self {
        let identity = NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "fortress-cli-semantic-coverage-{}-{identity}",
            std::process::id()
        ));
        fs::create_dir_all(root.join("_data")).expect("project Data creates");
        fs::create_dir_all(root.join("__fortress")).expect("project control creates");
        fs::create_dir_all(root.join("sample/_data")).expect("Module Data creates");
        fs::create_dir_all(root.join("sample/_code")).expect("Module Code creates");
        fs::write(
            root.join("contract.json"),
            module_contract("PF-FIXTURE", "Fixture"),
        )
        .expect("root contract writes");
        fs::write(root.join("__fortress/.fsconfig"), project_json()).expect("project writes");
        let contract: ModuleContract = serde_json::from_value(serde_json::json!({
            "$schema": "urn:fortress:schema:v3:module-contract",
            "schema_version": 3,
            "id": "AF-COVERAGE-0001",
            "display_name": "Coverage",
            "provides": [],
            "requires": [],
            "relationships": [],
            "constraints": [],
            "guarantees": [],
            "features": [],
            "behavior": [],
            "semantic_policy": {
                "default": "UNDECLARED",
                "capabilities": { "allow": capability_allow, "deny": capability_deny },
                "effects": { "allow": [], "deny": [] }
            }
        }))
        .expect("semantic policy contract parses");
        fs::write(
            root.join("sample/contract.json"),
            contract.to_canonical_json().expect("contract serializes"),
        )
        .expect("Module contract writes");
        fs::write(
            root.join("sample/_data/Cargo.toml"),
            "[package]\nname='coverage'\nversion='0.1.0'\nedition='2021'\n[lib]\npath='../_code/lib.rs'\n",
        )
        .expect("manifest writes");
        fs::write(root.join("sample/_code/lib.rs"), source).expect("source writes");
        Self { root }
    }

    fn argument(&self) -> String {
        self.root.to_string_lossy().into_owned()
    }
}

impl Drop for SemanticCoverageFixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).expect("semantic coverage fixture removes");
    }
}

impl ObservationFixture {
    fn new() -> Self {
        let identity = NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "fortress-cli-observation-{}-{identity}",
            std::process::id()
        ));
        fs::create_dir(&root).expect("exclusive observation fixture claim");
        fs::create_dir_all(root.join("src/runtime")).expect("source directories create");
        fs::create_dir_all(root.join("tests")).expect("test directory creates");
        fs::write(
            root.join("Cargo.toml"),
            "[package]\nname='ordinary'\nversion='0.1.0'\nedition='2021'\n[lib]\npath='src/lib.rs'\n",
        )
        .expect("manifest writes");
        fs::write(
            root.join("src/lib.rs"),
            "pub mod runtime;\npub fn run(value: bool) -> bool { runtime::flip(value) }\n",
        )
        .expect("library writes");
        fs::write(
            root.join("src/runtime/mod.rs"),
            "pub fn flip(value: bool) -> bool { !value }\n",
        )
        .expect("nested module writes");
        fs::write(root.join("tests/plain.rs"), "#[test]\nfn ordinary() {}\n")
            .expect("ordinary test writes");
        Self { root }
    }

    fn argument(&self) -> String {
        self.root.to_string_lossy().into_owned()
    }
}

impl Drop for ObservationFixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).expect("observation fixture removes");
    }
}

impl AuditFixture {
    #[allow(clippy::too_many_lines)]
    fn new() -> Self {
        let identity = NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "fortress-cli-audit-{}-{identity}",
            std::process::id()
        ));
        fs::create_dir_all(&root).expect("fixture root creates");
        let repository = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        fs::write(root.join("README.md"), module_readme("Fixture")).expect("root README writes");
        fs::write(
            root.join("contract.json"),
            module_contract("PF-FIXTURE", "Fixture"),
        )
        .expect("root contract writes");
        fs::create_dir_all(root.join("__fortress")).expect("root control creates");
        fs::create_dir_all(root.join("_docs")).expect("root docs creates");
        fs::write(
            root.join("_docs/modules_docs.md"),
            modules_docs(&[("engine", "Fixture Engine")]),
        )
        .expect("root Module documentation writes");
        fs::create_dir_all(root.join("engine")).expect("engine Module creates");
        fs::write(
            root.join("engine/README.md"),
            module_readme("Fixture Engine"),
        )
        .expect("engine README writes");
        fs::write(
            root.join("engine/contract.json"),
            module_contract("AF-FIXTURE-ENGINE-0001", "Fixture Engine"),
        )
        .expect("engine contract writes");
        fs::create_dir_all(root.join("engine/_docs")).expect("engine docs creates");
        fs::write(
            root.join("engine/_docs/modules_docs.md"),
            modules_docs(&[
                ("architecture_evaluation", "Architecture Evaluation"),
                ("behavioral_realization", "Behavioral Realization"),
                ("behavioral_semantics", "Behavioral Semantics"),
                ("environmental_semantics", "Environmental Semantics"),
                ("information_flow", "Information Flow"),
                ("reference_resolution", "Reference Resolution"),
                ("semantic_analysis", "Semantic Analysis"),
                ("source_architecture", "Source Architecture"),
                ("state_effect_analysis", "State and Effect Analysis"),
                ("snapshot_governance", "Snapshot Governance"),
                ("standard_registry", "Standard Registry"),
            ]),
        )
        .expect("engine Module documentation writes");
        for (module, identity, display) in [
            (
                "standard_registry",
                "AF-FIXTURE-STANDARD-0001",
                "Standard Registry",
            ),
            (
                "architecture_evaluation",
                "AF-FIXTURE-ARCHITECTURE-0001",
                "Architecture Evaluation",
            ),
            (
                "behavioral_realization",
                "AF-FIXTURE-BEHAVIORAL-REALIZATION-0001",
                "Behavioral Realization",
            ),
            (
                "behavioral_semantics",
                "AF-FIXTURE-BEHAVIOR-0001",
                "Behavioral Semantics",
            ),
            (
                "information_flow",
                "AF-FIXTURE-INFORMATION-FLOW-0001",
                "Information Flow",
            ),
            (
                "reference_resolution",
                "AF-FIXTURE-REFERENCE-0001",
                "Reference Resolution",
            ),
            (
                "environmental_semantics",
                "AF-FIXTURE-ENVIRONMENTAL-0001",
                "Environmental Semantics",
            ),
            (
                "snapshot_governance",
                "AF-FIXTURE-SNAPSHOT-0001",
                "Snapshot Governance",
            ),
            (
                "semantic_analysis",
                "AF-FIXTURE-SEMANTIC-0001",
                "Semantic Analysis",
            ),
            (
                "source_architecture",
                "AF-FIXTURE-SOURCE-ARCHITECTURE-0001",
                "Source Architecture",
            ),
            (
                "state_effect_analysis",
                "AF-FIXTURE-STATE-EFFECT-0001",
                "State and Effect Analysis",
            ),
        ] {
            let module_root = root.join("engine").join(module);
            fs::create_dir_all(module_root.join("_code")).expect("Module code creates");
            fs::create_dir_all(module_root.join("_data")).expect("Module data creates");
            fs::create_dir_all(module_root.join("_docs")).expect("Module docs creates");
            fs::write(module_root.join("README.md"), module_readme(display))
                .expect("Module README writes");
            fs::write(
                module_root.join("contract.json"),
                module_contract(identity, display),
            )
            .expect("Module contract writes");
            fs::write(module_root.join("_code/marker.txt"), "fixture")
                .expect("Module code marker writes");
            fs::write(
                module_root.join("_docs/code_docs.md"),
                code_docs(&["marker.txt"]),
            )
            .expect("Module code documentation writes");
        }
        for relative in [
            "engine/standard_registry/_data/standard_manifest.json",
            "engine/standard_registry/_data/std_id_rule.json",
            "engine/architecture_evaluation/_data/dependency_rule.json",
            "engine/architecture_evaluation/_data/realization_rule.json",
            "engine/architecture_evaluation/_data/semantic_conformance_rule.json",
            "engine/behavioral_semantics/_data/behavior_flow_rule.json",
            "engine/behavioral_realization/_data/behavior_bypass_rule.json",
            "engine/behavioral_realization/_data/behavior_realization_rule.json",
            "engine/semantic_analysis/_data/program_domain_rule.json",
            "engine/source_architecture/_data/source_artifact_rule.json",
            "engine/source_architecture/_data/source_profile_rule.json",
            "engine/state_effect_analysis/_data/program_state_rule.json",
            "engine/state_effect_analysis/_data/program_effect_rule.json",
            "engine/information_flow/_data/program_infoflow_rule.json",
            "engine/reference_resolution/_data/reference_rule.json",
            "engine/environmental_semantics/_data/program_environment_rule.json",
            "engine/environmental_semantics/_data/program_retry_rule.json",
            "engine/environmental_semantics/_data/program_recovery_rule.json",
            "engine/snapshot_governance/_data/ownership_rule.json",
            "engine/snapshot_governance/_data/traceability_rule.json",
            "engine/snapshot_governance/_data/test_boundary_rule.json",
            "engine/snapshot_governance/_data/module_rule.json",
            "engine/snapshot_governance/_data/documentation_rule.json",
            "engine/snapshot_governance/_data/contract_rule.json",
        ] {
            fs::copy(repository.join(relative), root.join(relative)).expect("standard file copies");
        }
        fs::write(
            root.join("engine/standard_registry/_docs/data_docs.md"),
            data_docs(&["standard_manifest.json", "std_id_rule.json"]),
        )
        .expect("standard Data documentation writes");
        fs::write(
            root.join("engine/architecture_evaluation/_docs/data_docs.md"),
            data_docs(&[
                "dependency_rule.json",
                "realization_rule.json",
                "semantic_conformance_rule.json",
            ]),
        )
        .expect("architecture Data documentation writes");
        fs::write(
            root.join("engine/behavioral_realization/_docs/data_docs.md"),
            data_docs(&[
                "behavior_bypass_rule.json",
                "behavior_realization_rule.json",
            ]),
        )
        .expect("behavioral realization Data documentation writes");
        fs::write(
            root.join("engine/behavioral_semantics/_docs/data_docs.md"),
            data_docs(&["behavior_flow_rule.json"]),
        )
        .expect("behavior Data documentation writes");
        fs::write(
            root.join("engine/semantic_analysis/_docs/data_docs.md"),
            data_docs(&["program_domain_rule.json"]),
        )
        .expect("semantic Data documentation writes");
        fs::write(
            root.join("engine/source_architecture/_docs/data_docs.md"),
            data_docs(&["source_artifact_rule.json", "source_profile_rule.json"]),
        )
        .expect("source-architecture Data documentation writes");
        fs::write(
            root.join("engine/state_effect_analysis/_docs/data_docs.md"),
            data_docs(&["program_effect_rule.json", "program_state_rule.json"]),
        )
        .expect("state/effect Data documentation writes");
        fs::write(
            root.join("engine/information_flow/_docs/data_docs.md"),
            data_docs(&["program_infoflow_rule.json"]),
        )
        .expect("information-flow Data documentation writes");
        fs::write(
            root.join("engine/reference_resolution/_docs/data_docs.md"),
            data_docs(&["reference_rule.json"]),
        )
        .expect("reference-resolution Data documentation writes");
        fs::write(
            root.join("engine/environmental_semantics/_docs/data_docs.md"),
            data_docs(&[
                "program_environment_rule.json",
                "program_recovery_rule.json",
                "program_retry_rule.json",
            ]),
        )
        .expect("environmental Data documentation writes");
        fs::write(
            root.join("engine/snapshot_governance/_docs/data_docs.md"),
            data_docs(&[
                "documentation_rule.json",
                "contract_rule.json",
                "module_rule.json",
                "ownership_rule.json",
                "test_boundary_rule.json",
                "traceability_rule.json",
            ]),
        )
        .expect("snapshot Data documentation writes");
        fs::write(root.join("__fortress/.fsconfig"), project_json()).expect("project writes");
        Self { root }
    }

    fn argument(&self) -> String {
        self.root.to_string_lossy().into_owned()
    }
}

fn module_contract(identity: &str, display_name: &str) -> String {
    let ecosystem = (identity == "PF-FIXTURE").then(|| {
        serde_json::json!({
            "repository_grammar": 1,
            "standard": {
                "id": "STD-FORTRESS-ENGINEERING",
                "edition": "1.0.0-draft.2"
            }
        })
    });
    let mut value = serde_json::json!({
        "$schema": "urn:fortress:schema:v2:module-contract",
        "schema_version": 2,
        "id": identity,
        "display_name": display_name,
        "provides": [],
        "requires": [],
        "relationships": [],
        "constraints": [],
        "guarantees": [],
        "features": [],
        "behavior": []
    });
    if let Some(ecosystem) = ecosystem {
        value
            .as_object_mut()
            .expect("contract is object")
            .insert("ecosystem".into(), ecosystem);
    }
    let contract: ModuleContract =
        serde_json::from_value(value).expect("fixture contract deserializes");
    contract
        .to_canonical_json()
        .expect("fixture contract serializes")
}

fn module_readme(display_name: &str) -> String {
    format!(
        "# {display_name}\n\n## Purpose\n\nProvide a controlled repository audit fixture responsibility.\n\n## Responsibility\n\nSupply coherent declarations and Module surfaces for process-level CLI verification.\n\n## Scope\n\n### Includes\n\nOnly the direct fixture elements required by the audit scenario.\n\n### Excludes\n\nProduction repository meaning and persisted runtime evidence.\n\n## Relationships\n\nThis Module declares no outbound architectural relationships.\n\n## Guarantees\n\nFixture content is deterministic and isolated to one process-level test.\n"
    )
}

fn code_docs(files: &[&str]) -> String {
    let entries = files
        .iter()
        .map(|file| {
            format!(
                "### [`{file}`](../_code/{file})\n\nProvides directly owned executable fixture behavior.\n"
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    format!(
        "# Code\n\n## Role\n\nRealize the fixture Module responsibility.\n\n## Execution\n\nThe audit observes this direct Code element during one controlled invocation.\n\n## State\n\nThe fixture Code is immutable for the lifetime of the audit process.\n\n## Failure Semantics\n\nMissing or changed fixture Code causes explicit audit failure.\n\n## Files\n\n{entries}"
    )
}

fn data_docs(files: &[&str]) -> String {
    let entries = files
        .iter()
        .map(|file| {
            format!(
                "### [`{file}`](../_data/{file})\n\nProvides an authored declaration consumed by the fixture audit.\n"
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    format!(
        "# Data\n\n## Role\n\nPersist authored fixture inputs.\n\n## Origin\n\nThe process-level test authors these controlled declarations.\n\n## Semantics\n\nEach file supplies exact input meaning to one repository audit.\n\n## Validity\n\nInputs must remain valid JSON with canonical identities and paths.\n\n## Lifecycle\n\nThe disposable fixture creates the Data before audit and removes it after the test.\n\n## Files\n\n{entries}"
    )
}

fn modules_docs(children: &[(&str, &str)]) -> String {
    let entries = children
        .iter()
        .map(|(directory, display)| {
            format!(
                "### [{display}](../{directory}/README.md)\n\nContributes one governed responsibility to the fixture parent.\n"
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    format!(
        "# Modules\n\n## Composition\n\nThe fixture separates independently audited responsibilities into immediate child Modules.\n\n## Modules\n\n{entries}\n## Coordination\n\nThe child Modules collectively provide the declarations and governed files required by the fixture audit.\n"
    )
}

impl Drop for AuditFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn project_json() -> &'static str {
    r#"{
      "$schema":"urn:fortress:schema:v4:project-configuration","schema_version":4,
      "observation_exclusions":[".git"],
      "logical_modules":[],
      "governance":{
        "default_layout":"canonical-filing-v1",
        "selected_profiles":[{
          "id":"GOV-FORTRESS-CANONICAL",
          "version":"1.0.0",
          "digest":"sha256:7640a6e2c9a7fcf5f0a0d10bcd776914412b80c364162c24d013094de2ff883a"
        }],
        "module_overrides":[]
      },
      "assurance_profiles":[]
    }"#
}

/// `T-TF-CLI-0001-R03-001`
/// Fortress requirement: TF-CLI-0001-R03
#[test]
fn version_flag_reports_implementation_identity() {
    let output = run(&["--version"]);
    assert!(output.status.success());
    assert_eq!(String::from_utf8_lossy(&output.stdout), "fortress 0.1.0\n");
    assert!(output.stderr.is_empty());
}

/// `T-TF-CLI-0001-R03-002`
/// Fortress requirement: TF-CLI-0001-R03
#[test]
fn help_discovers_only_implemented_commands() {
    let output = run(&["help"]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success());
    assert!(stdout.contains("help"));
    assert!(stdout.contains("version"));
    assert!(
        stdout
            .lines()
            .any(|line| line.trim_start().starts_with("audit "))
    );
    assert!(
        stdout
            .lines()
            .any(|line| line.trim_start().starts_with("certify "))
    );
}

/// `T-TF-CLI-0001-R03-003`
/// Fortress requirement: TF-CLI-0001-R03
#[test]
fn malformed_certification_invocation_fails_before_execution() {
    let output = run(&["certify", "--format", "yaml"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("usage: fortress certify"));
}

/// `T-TF-CLI-0001-R03-004`
/// Fortress requirement: TF-CLI-0001-R03
#[test]
fn version_rejects_extra_arguments() {
    let output = run(&["--version", "unexpected"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("usage: fortress --version"));
}

/// `T-TF-CLI-0001-R04-001`
/// Fortress requirement: TF-CLI-0001-R04
#[test]
fn audit_success_renders_human_snapshot_report() {
    let fixture = AuditFixture::new();
    let output = run_owned(&["audit".into(), fixture.argument()]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "stderr={} stdout={}",
        String::from_utf8_lossy(&output.stderr),
        stdout
    );
    assert!(stdout.contains("Fortress Snapshot Audit"));
    assert!(stdout.contains("Raw conformance: PASS"), "{stdout}");
    assert!(stdout.contains("Project authority: DECLARED"), "{stdout}");
    assert!(stdout.contains("PASS: 15"), "{stdout}");
    assert!(stdout.contains("UNSUPPORTED: 0"), "{stdout}");
    assert!(stdout.contains("NOT_APPLICABLE: 8"), "{stdout}");
    assert!(
        stdout.contains("[PROGRAM-INFOFLOW-001] NOT_APPLICABLE:"),
        "{stdout}"
    );
    assert!(
        stdout.contains("[ARCH-SEMANTIC-001] NOT_APPLICABLE:"),
        "{stdout}"
    );
    assert!(!stdout.contains("[ARCH-SEMANTIC-001] PASS"), "{stdout}");
    assert!(stdout.contains("Architecture diagnostics:"));
    assert!(stdout.contains("Unsupported analysis:"));
    assert!(!stdout.contains("certification"));
}

/// `T-TF-CLI-0001-R04-002`
/// Fortress requirement: TF-CLI-0001-R04
#[test]
fn audit_rule_failure_returns_violation_status() {
    let fixture = AuditFixture::new();
    fs::create_dir_all(fixture.root.join("island")).expect("island creates");
    fs::write(fixture.root.join("island/file.txt"), "violation").expect("island writes");
    let output = run_owned(&["audit".into(), fixture.argument()]);
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stdout).contains("FAIL:"));
}

/// `T-TF-CLI-0001-R04-003`
/// Fortress requirement: TF-CLI-0001-R04
#[test]
fn audit_malformed_project_state_is_non_success() {
    let fixture = AuditFixture::new();
    fs::write(fixture.root.join("__fortress/.fsconfig"), "{").expect("project corrupts");
    let output = run_owned(&["audit".into(), fixture.argument()]);
    assert_eq!(output.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("Raw conformance: NOT_EVALUATED"),
        "{stdout}"
    );
    assert!(stdout.contains("Project authority: INVALID"), "{stdout}");
    assert!(stdout.contains("Reason:"), "{stdout}");
    assert!(stdout.contains("project configuration"), "{stdout}");
    assert!(
        stdout.contains("Unavailable — governed evaluation did not run"),
        "{stdout}"
    );
    assert!(!stdout.contains("Findings:\nNone"), "{stdout}");
    assert!(stdout.contains("Unsupported analysis:"));
}

/// `T-CONTROL-CLI-001`
/// Fortress classification: infrastructure
#[test]
fn audit_rejects_wrong_case_and_unregistered_control_entries() {
    let fixture = AuditFixture::new();
    let canonical = fixture.root.join("__fortress");
    let temporary = fixture.root.join("control-temporary");
    fs::rename(&canonical, &temporary).expect("control root moves through neutral name");
    fs::rename(&temporary, fixture.root.join("__Fortress"))
        .expect("wrong-case control root creates");
    let wrong_case = run_owned(&["audit".into(), fixture.argument()]);
    assert!(!wrong_case.status.success());
    let diagnostic = format!(
        "{}{}",
        String::from_utf8_lossy(&wrong_case.stdout),
        String::from_utf8_lossy(&wrong_case.stderr)
    );
    assert!(
        diagnostic.contains("must use exact spelling `__fortress`"),
        "{diagnostic}"
    );

    fs::rename(fixture.root.join("__Fortress"), &temporary)
        .expect("wrong-case control root moves through neutral name");
    fs::rename(&temporary, &canonical).expect("canonical control root restores");
    fs::write(canonical.join("rogue.json"), "{}\n").expect("unknown control file writes");
    let unknown = run_owned(&["audit".into(), fixture.argument()]);
    assert!(!unknown.status.success());
    let diagnostic = format!(
        "{}{}",
        String::from_utf8_lossy(&unknown.stdout),
        String::from_utf8_lossy(&unknown.stderr)
    );
    assert!(
        diagnostic.contains("unregistered control file"),
        "{diagnostic}"
    );
}

/// `T-TF-CLI-0001-R04-007`
/// Fortress requirement: TF-CLI-0001-R04
#[test]
fn invalid_module_contract_explains_unevaluated_audit_and_module_inventory() {
    let fixture = AuditFixture::new();
    fs::write(fixture.root.join("engine/contract.json"), "{").expect("Module contract corrupts");

    let audit = run_owned(&["audit".into(), fixture.argument()]);
    assert_eq!(audit.status.code(), Some(1));
    let audit_output = String::from_utf8_lossy(&audit.stdout);
    assert!(
        audit_output.contains("Raw conformance: NOT_EVALUATED"),
        "{audit_output}"
    );
    assert!(
        audit_output.contains("Governed conformance evaluation: NOT_EVALUABLE"),
        "{audit_output}"
    );
    assert!(audit_output.contains("Reason:"), "{audit_output}");
    assert!(
        audit_output.contains("engine/contract.json"),
        "{audit_output}"
    );
    assert!(
        audit_output.contains("Unavailable — governed evaluation did not run"),
        "{audit_output}"
    );

    let modules = run(&["modules", &fixture.argument()]);
    assert_eq!(modules.status.code(), Some(1));
    let module_output = String::from_utf8_lossy(&modules.stdout);
    assert!(
        module_output.contains("Project authority: INVALID"),
        "{module_output}"
    );
    assert!(
        module_output.contains("Module governance: INVALID"),
        "{module_output}"
    );
    assert!(
        module_output.contains("engine/contract.json"),
        "{module_output}"
    );
    let modules_json = run(&["modules", &fixture.argument(), "--format=json"]);
    assert_eq!(modules_json.status.code(), Some(1));
    let document: serde_json::Value =
        serde_json::from_slice(&modules_json.stdout).expect("Module inspection JSON");
    assert_eq!(document["project_authority"], "INVALID");
}

/// `T-TF-CLI-0001-R04-004`
/// Fortress requirement: TF-CLI-0001-R04
#[test]
fn audit_json_is_valid_and_repeatable() {
    let fixture = AuditFixture::new();
    let arguments = ["audit".into(), fixture.argument(), "--format=json".into()];
    let first = run_owned(&arguments);
    let second = run_owned(&arguments);
    assert!(
        first.status.success(),
        "stderr={} stdout={}",
        String::from_utf8_lossy(&first.stderr),
        String::from_utf8_lossy(&first.stdout)
    );
    assert_eq!(first.stdout, second.stdout);
    let value: serde_json::Value =
        serde_json::from_slice(&first.stdout).expect("audit output is JSON");
    assert_eq!(value["schema_version"], 7);
    assert_eq!(value["outcome"], "PASS");
    assert!(value["diagnostics"].is_array());
    assert!(value["unsupported_analysis"].is_array());
    let rules = value["rules"].as_array().expect("rule inventory");
    let not_applicable = rules
        .iter()
        .filter(|rule| rule["applicable"] == false)
        .collect::<Vec<_>>();
    assert_eq!(value["summary"]["not_applicable"], not_applicable.len());
    assert!(!not_applicable.is_empty());
    assert!(not_applicable.iter().all(|rule| {
        rule["state"] == "NOT_APPLICABLE" && rule["applicability_reason"].is_string()
    }));
}

/// `T-TF-CLI-0001-R04-005`
/// Fortress requirement: TF-CLI-0001-R04
#[test]
fn audit_rejects_unsupported_options() {
    let output = run(&["audit", "--format", "xml"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("human` or `json"));
}

/// `T-TF-CLI-0001-R04-006`
/// Fortress requirement: TF-CLI-0001-R04
#[test]
fn observation_commands_accept_ordinary_cargo_layout_without_governance_files() {
    let fixture = ObservationFixture::new();
    for command in ["psm", "state-effect", "source-artifacts"] {
        let output = run_owned(&[command.into(), fixture.argument(), "--format=json".into()]);
        assert!(
            output.status.success(),
            "{command} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let value: serde_json::Value =
            serde_json::from_slice(&output.stdout).expect("command output is JSON");
        assert!(value["project_id"].is_null());
    }
    let human = run_owned(&[
        "source-artifacts".into(),
        fixture.argument(),
        "--format=human".into(),
    ]);
    assert!(human.status.success());
    let human = String::from_utf8(human.stdout).expect("human source output");
    assert!(human.contains("FORTRESS-SOURCE-RUST"));
    assert!(human.contains("CARGO_ANALYSIS_TERRITORY"));
    let audit = run_owned(&["audit".into(), fixture.argument(), "--format=json".into()]);
    assert_eq!(audit.status.code(), Some(1));
    let value: serde_json::Value =
        serde_json::from_slice(&audit.stdout).expect("audit output is JSON");
    assert_eq!(value["outcome"], "MISSING");
    assert_eq!(value["governance"]["project_authority"], "ABSENT");
    assert!(
        value["observation"]["psm_symbols"]
            .as_u64()
            .is_some_and(|count| count >= 2)
    );
    let audit = run_owned(&["audit".into(), fixture.argument()]);
    assert_eq!(audit.status.code(), Some(1));
    let output = String::from_utf8_lossy(&audit.stdout);
    assert!(output.contains("Project authority: MISSING"), "{output}");
    assert!(
        output.contains("__fortress/.fsconfig is absent"),
        "{output}"
    );
    assert!(
        output.contains("Raw conformance: NOT_EVALUATED"),
        "{output}"
    );
    assert!(
        output.contains("Unavailable — governed evaluation did not run"),
        "{output}"
    );
}

/// `T-TF-CLI-0001-R05-001`
/// Fortress requirement: TF-CLI-0001-R05
#[test]
fn ccg_json_is_schema_versioned_and_repeatable() {
    let fixture = AuditFixture::new();
    let arguments = ["ccg".into(), fixture.argument(), "--format=json".into()];
    let first = run_owned(&arguments);
    let second = run_owned(&arguments);
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    assert_eq!(first.stdout, second.stdout);
    let value: serde_json::Value =
        serde_json::from_slice(&first.stdout).expect("CCG output is JSON");
    assert_eq!(
        value["$schema"],
        "urn:fortress:schema:v2:contract-coherency-graph"
    );
    assert_eq!(value["schema_version"], 2);
    assert_eq!(value["coherency"]["status"], "coherent");
}

/// `T-TF-CLI-0001-R05-002`
/// Fortress requirement: TF-CLI-0001-R05
#[test]
fn ccg_rejects_unsupported_formats() {
    let output = run(&["ccg", "--format", "dot"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("--format json"));
}

/// `T-TF-CLI-0001-R06-001`
/// Fortress requirement: TF-CLI-0001-R06
#[test]
fn bfg_json_is_intended_schema_versioned_and_repeatable() {
    let fixture = AuditFixture::new();
    let arguments = ["bfg".into(), fixture.argument(), "--format=json".into()];
    let first = run_owned(&arguments);
    let second = run_owned(&arguments);
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    assert_eq!(first.stdout, second.stdout);
    let value: serde_json::Value =
        serde_json::from_slice(&first.stdout).expect("BFG output is JSON");
    assert_eq!(
        value["$schema"],
        "urn:fortress:schema:v1:behavioral-flow-graph"
    );
    assert_eq!(value["schema_version"], 1);
    assert_eq!(value["view"], "intended");
    assert_eq!(value["summary"]["modeled_features"], 0);
}

/// `T-TF-CLI-0001-R06-002`
/// Fortress requirement: TF-CLI-0001-R06
#[test]
fn bfg_rejects_unsupported_formats() {
    let output = run(&["bfg", "--format", "svg"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("--format json"));
}

/// `T-TF-CLI-0001-R07-001`
/// Fortress requirement: TF-CLI-0001-R07
#[test]
fn psm_json_is_observed_schema_versioned_and_repeatable() {
    let fixture = AuditFixture::new();
    let arguments = ["psm".into(), fixture.argument(), "--format=json".into()];
    let first = run_owned(&arguments);
    let second = run_owned(&arguments);
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    assert_eq!(first.stdout, second.stdout);
    let value: serde_json::Value =
        serde_json::from_slice(&first.stdout).expect("PSM output is JSON");
    assert_eq!(
        value["$schema"],
        "urn:fortress:schema:v6:program-semantic-model"
    );
    assert_eq!(value["schema_version"], 6);
    assert_eq!(value["analyzer_coherency"]["status"], "coherent");
}

/// `T-TF-CLI-0001-R07-003`
/// Fortress requirement: TF-CLI-0001-R07
#[test]
fn native_program_rejects_untrusted_and_invalid_selections() {
    let project = AuditFixture::new();
    let host = AuditFixture::new();
    let external = host.root.join("native-program-registration.json");
    let inside = project.root.join("native-program-registration.json");
    let empty = br#"{"$schema":"urn:fortress:host:v1:native-program-selection","schema_version":1,"callables":[]}"#;
    let unsupported = br#"{"$schema":"urn:fortress:host:v1:native-program-selection","schema_version":2,"callables":[]}"#;
    let duplicated = br#"{"$schema":"urn:fortress:host:v1:native-program-selection","schema_version":1,"schema_version":1,"callables":[]}"#;
    let run_selection = |location: &Path, pin: String| {
        let result = run_owned(&[
            "psm".into(),
            "--observe-native-program".into(),
            project.argument(),
            location.to_string_lossy().into_owned(),
            pin,
        ]);
        assert_eq!(result.status.code(), Some(2));
        assert!(result.stdout.is_empty());
        String::from_utf8(result.stderr).unwrap()
    };

    for (contents, reason) in [
        (empty.as_slice(), "NATIVE_PROGRAM_SELECTION_LIMIT"),
        (
            unsupported.as_slice(),
            "UNSUPPORTED_NATIVE_PROGRAM_REGISTRATION",
        ),
        (duplicated.as_slice(), "duplicate"),
    ] {
        fs::write(&external, contents).unwrap();
        let diagnostic = run_selection(&external, fortress_core::portable::digest(contents));
        assert!(diagnostic.contains(reason), "{diagnostic}");
    }
    fs::write(&external, empty).unwrap();
    assert!(
        run_selection(&external, format!("sha256:{}", "0".repeat(64)))
            .contains("NATIVE_PROGRAM_REGISTRATION_DIGEST_MISMATCH")
    );
    fs::write(&inside, empty).unwrap();
    let diagnostic = run_selection(&inside, fortress_core::portable::digest(empty));
    assert!(!diagnostic.contains("NATIVE_PROGRAM_SELECTION_LIMIT"));
    assert_eq!(fs::read(&inside).unwrap(), empty);
}

/// `T-TF-CLI-0001-R07-002`
/// Fortress requirement: TF-CLI-0001-R07
#[test]
fn psm_rejects_unsupported_formats() {
    let output = run(&["psm", "--format", "dot"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("--format json"));
}

/// `T-TF-CLI-0001-R08-001`
/// Fortress requirement: TF-CLI-0001-R08
#[test]
fn semantic_json_is_schema_versioned_and_repeatable() {
    let fixture = AuditFixture::new();
    let arguments = [
        "semantic".into(),
        fixture.argument(),
        "--format=json".into(),
    ];
    let first = run_owned(&arguments);
    let second = run_owned(&arguments);
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    assert_eq!(first.stdout, second.stdout);
    let value: serde_json::Value =
        serde_json::from_slice(&first.stdout).expect("semantic output is JSON");
    assert_eq!(value["$schema"], "urn:fortress:schema:v2:semantic-analysis");
    assert_eq!(value["schema_version"], 2);
    assert_eq!(value["coverage"]["violations"], 0);
}

/// `T-TF-CLI-0001-R08-002`
/// Fortress requirement: TF-CLI-0001-R08
#[test]
fn semantic_rejects_unsupported_formats() {
    let output = run(&["semantic", "--format", "dot"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("--format json"));
}

/// `T-TF-CLI-0001-R09-001`
/// Fortress requirement: TF-CLI-0001-R09
#[test]
fn state_effect_json_is_schema_versioned_and_repeatable() {
    let fixture = AuditFixture::new();
    let arguments = [
        "state-effect".into(),
        fixture.argument(),
        "--format=json".into(),
    ];
    let first = run_owned(&arguments);
    let second = run_owned(&arguments);
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    assert_eq!(first.stdout, second.stdout);
    let value: serde_json::Value =
        serde_json::from_slice(&first.stdout).expect("state/effect output is JSON");
    assert_eq!(
        value["$schema"],
        "urn:fortress:schema:v5:state-effect-analysis"
    );
    assert_eq!(value["schema_version"], 5);
    assert_eq!(value["coverage"]["violations"], 0);
}

/// `T-TF-CLI-0001-R09-002`
/// Fortress requirement: TF-CLI-0001-R09
#[test]
fn state_effect_rejects_unsupported_formats() {
    let output = run(&["state-effect", "--format", "dot"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("--format json"));
}

/// `T-TF-CLI-0001-R10-001`
/// Fortress requirement: TF-CLI-0001-R10
#[test]
fn information_flow_json_is_schema_versioned_and_repeatable() {
    let fixture = AuditFixture::new();
    let arguments = [
        "information-flow".into(),
        fixture.argument(),
        "--format=json".into(),
    ];
    let first = run_owned(&arguments);
    let second = run_owned(&arguments);
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    assert_eq!(first.stdout, second.stdout);
    let value: serde_json::Value =
        serde_json::from_slice(&first.stdout).expect("information-flow output is JSON");
    assert_eq!(
        value["$schema"],
        "urn:fortress:schema:v2:information-flow-analysis"
    );
    assert_eq!(value["schema_version"], 2);
    assert_eq!(value["coverage"]["sink_violations"], 0);
    let human = run_owned(&[
        "information-flow".into(),
        fixture.argument(),
        "--format".into(),
        "human".into(),
    ]);
    assert!(human.status.success());
    assert_eq!(
        String::from_utf8(human.stdout).unwrap(),
        fortress_core::query::render_inspection_value(&value)
    );
}

/// `T-TF-CLI-0001-R10-002`
/// Fortress requirement: TF-CLI-0001-R10
#[test]
fn information_flow_rejects_unsupported_formats() {
    let output = run(&["information-flow", "--format", "dot"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("--format human|json"));
}

/// `T-TF-CLI-0001-R10-003`
/// Fortress requirement: TF-CLI-0001-R10
#[test]
fn readable_flow_authoring_and_stdio_do_not_execute_or_accept_project_authority() {
    use std::io::Write as _;
    use std::process::Stdio;
    let fixture = ObservationFixture::new();
    fs::write(
        fixture.root.join("src/lib.rs"),
        "pub fn credential()->u8{7} pub fn log(value:u8){}\n",
    )
    .unwrap();
    fs::write(
        fixture.root.join("build.rs"),
        "fn main(){panic!(\"project build must not execute\");}\n",
    )
    .unwrap();
    let governance = fixture.root.join("__fortress/governance");
    fs::create_dir_all(&governance).unwrap();
    let path = governance.join("information_flow_policy.json");
    let bytes=fortress_core::information_flow::canonicalize_information_flow_policy_json("fixture",&serde_json::json!({"$schema":"urn:fortress:schema:v1:information-flow-policy","schema_version":1,"facets":[{"id":"FLOW-CONFIDENTIALITY","direction":"higher_is_more_restricted","levels":["PUBLIC","SECRET"]}]}).to_string()).unwrap();
    fs::write(&path, &bytes).unwrap();
    let args = [
        "flow-author",
        fixture.root.to_str().unwrap(),
        "--source",
        "ordinary::credential",
        "--sink",
        "ordinary::log",
        "--facet",
        "FLOW-CONFIDENTIALITY",
        "--level",
        "SECRET",
        "--bound",
        "PUBLIC",
        "--format",
    ];
    let mut json_args = args.to_vec();
    json_args.push("json");
    let output = run(&json_args);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["protocol_version"], 3);
    assert_eq!(value["result"]["data"]["acceptance"], "UNAPPROVED");
    let mut human_args = args.to_vec();
    human_args.push("human");
    let human = run(&human_args);
    assert!(human.status.success());
    assert_eq!(
        String::from_utf8(human.stdout).unwrap(),
        fortress_core::query::render_inspection_value(&value)
    );
    let request = serde_json::json!({"protocol_version":3,"request_id":"source","method":"flow_author","state_ref":null,"context_ref":null,"parameters":{"source":"ordinary::credential","sink":"ordinary::log","facet":"FLOW-CONFIDENTIALITY","level":"SECRET","bound":"PUBLIC"}});
    let mut child = Command::new(env!("CARGO_BIN_EXE_fortress"))
        .args([
            "serve",
            "--stdio",
            "--flow-authoring",
            fixture.root.to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    writeln!(child.stdin.take().unwrap(), "{request}").unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let response: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(response["result"], value["result"]);
    assert_eq!(fs::read_to_string(path).unwrap(), bytes);
    assert!(!fixture.root.join("target").exists());
    assert!(!fixture.root.join("__fortress/.fsconfig").exists());
}

/// `T-TF-CLI-0001-R11-001`
/// Fortress requirement: TF-CLI-0001-R11
#[test]
fn environmental_json_is_schema_versioned_and_repeatable() {
    let fixture = AuditFixture::new();
    let arguments = [
        "environmental".into(),
        fixture.argument(),
        "--format=json".into(),
    ];
    let first = run_owned(&arguments);
    let second = run_owned(&arguments);
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    assert_eq!(first.stdout, second.stdout);
    let value: serde_json::Value =
        serde_json::from_slice(&first.stdout).expect("environmental output is JSON");
    assert_eq!(
        value["$schema"],
        "urn:fortress:schema:v1:environmental-analysis"
    );
    assert_eq!(value["schema_version"], 1);
    assert_eq!(value["coverage"]["violations"], 0);
}

/// `T-TF-CLI-0001-R11-002`
/// Fortress requirement: TF-CLI-0001-R11
#[test]
fn environmental_rejects_unsupported_formats() {
    let output = run(&["environmental", "--format", "dot"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("--format json"));
}

/// `T-TF-CLI-0001-R12-001`
/// Fortress requirement: TF-CLI-0001-R12
#[test]
fn realized_bfg_json_is_schema_versioned_and_repeatable() {
    let fixture = AuditFixture::new();
    let arguments = [
        "realized-bfg".into(),
        fixture.argument(),
        "--format=json".into(),
    ];
    let first = run_owned(&arguments);
    let second = run_owned(&arguments);
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    assert_eq!(first.stdout, second.stdout);
    let value: serde_json::Value =
        serde_json::from_slice(&first.stdout).expect("Realized BFG output is JSON");
    assert_eq!(
        value["$schema"],
        "urn:fortress:schema:v1:realized-behavioral-flow-graph"
    );
    assert_eq!(value["schema_version"], 1);
    assert_eq!(value["summary"]["proven_bypasses"], 0);
}

/// `T-TF-CLI-0001-R12-002`
/// Fortress requirement: TF-CLI-0001-R12
#[test]
fn realized_bfg_rejects_unsupported_formats() {
    let output = run(&["realized-bfg", "--format", "dot"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("--format json"));
}

/// `T-TF-CLI-0001-R01-001`
/// Fortress requirement: TF-CLI-0001-R01
#[test]
fn builtin_registry_is_valid() {
    assert!(CommandRegistry::builtin().validate().is_ok());
}

/// `T-TF-CLI-0001-R01-002`
/// Fortress requirement: TF-CLI-0001-R01
#[test]
fn aliases_resolve_to_registered_descriptors() {
    let registry = CommandRegistry::builtin();
    assert_eq!(
        registry.find("--version").map(CommandDescriptor::id),
        Some("CMD-CORE-VERSION")
    );
}

/// `T-TF-CLI-0001-R01-003`
/// Fortress requirement: TF-CLI-0001-R01
#[test]
fn unimplemented_operation_is_absent() {
    assert!(CommandRegistry::builtin().find("publish").is_none());
}

/// `T-TF-CLI-0001-R02-001`
/// Fortress requirement: TF-CLI-0001-R02
#[test]
fn no_arguments_render_help() {
    let mut output = Vec::new();
    let mut error = Vec::new();
    let status =
        fortress_cli::run(Vec::<String>::new(), &mut output, &mut error).expect("write succeeds");
    assert_eq!(status, EXIT_SUCCESS);
    assert!(String::from_utf8_lossy(&output).contains("IMPLEMENTED COMMANDS"));
    assert!(error.is_empty());
}

/// `T-TF-CLI-0001-R02-002`
/// Fortress requirement: TF-CLI-0001-R02
#[test]
fn unknown_command_is_non_success() {
    let mut output = Vec::new();
    let mut error = Vec::new();
    let status = fortress_cli::run(["publish"], &mut output, &mut error).expect("write succeeds");
    assert_eq!(status, EXIT_USAGE);
    assert!(output.is_empty());
    assert!(String::from_utf8_lossy(&error).contains("unsupported command `publish`"));
}

/// `T-TF-CLI-0001-R13-001`
/// Fortress requirement: TF-CLI-0001-R13
#[test]
fn certification_command_is_registered_with_exact_profile_surface() {
    let registry = CommandRegistry::builtin();
    let descriptor = registry.find("certify").expect("certify registered");
    assert_eq!(descriptor.id(), "CMD-CERTIFICATION-FULL-SNAPSHOT");
    assert!(descriptor.usage().contains("--evidence-output"));
    assert!(descriptor.usage().contains("--verified-bfg-output"));
    assert!(descriptor.usage().contains("--projection-output-dir"));
    assert!(descriptor.usage().contains("--audit-output"));
    assert!(descriptor.usage().contains("--with-rust-suite"));
    assert!(descriptor.usage().contains("--evidence-inputs"));
    assert!(descriptor.usage().contains("--provider-policy"));
    assert!(descriptor.usage().contains("--go-command-host"));
    for args in [
        vec!["certify", "--go-command-host"],
        vec!["certify", "--go-command-host", "--format"],
        vec![
            "certify",
            "--go-command-host",
            "a",
            "--go-command-host",
            "b",
        ],
        vec!["certify", "--go-command-host", "a", "--with-rust-suite"],
        vec![
            "certify",
            "--go-command-host",
            "a",
            "--go-host",
            "tests",
            "--go-tool",
            "go",
            "--go-tool-sha",
            "sha256",
            "--go-scratch",
            "tmp",
        ],
        vec!["certify", "--with-rust-suite"],
        vec!["certify", "--provider-policy", "policy"],
        vec![
            "certify",
            "--evidence-inputs",
            "a",
            "--evidence-inputs",
            "b",
        ],
        vec!["certify", "--evidence-inputs", "--provider-policy"],
        vec!["certify", "--bundle-output", "missing-predicate"],
        vec![
            "certify",
            "--predicate-type",
            "https://example.invalid/test/v1",
        ],
        vec![
            "certify",
            "--bundle-output",
            "invalid",
            "--predicate-type",
            "http://example.invalid/test/v1",
        ],
        vec![
            "certify",
            "--go-host",
            "tests",
            "--go-tool",
            "go",
            "--go-tool-sha",
            "sha256",
            "--go-scratch",
            "tmp",
            "--with-rust-suite",
        ],
        vec![
            "certify",
            "--go-host",
            "tests",
            "--go-tool",
            "go",
            "--go-tool-sha",
            "sha256",
            "--go-scratch",
            "tmp",
            "--go-analysis-host",
            "analysis",
            "--with-rust-suite",
            "--with-rust-suite",
        ],
    ] {
        let output = run(&args);
        assert_eq!(output.status.code(), Some(i32::from(EXIT_USAGE)));
        assert_eq!(
            String::from_utf8(output.stderr).unwrap().trim(),
            format!("usage: {}", descriptor.usage())
        );
    }
}

/// `T-TF-CLI-0001-R13-002`
/// Fortress requirement: TF-CLI-0001-R13
#[test]
fn certification_rejects_ambiguous_output_arguments_without_running_tests() {
    let mut output = Vec::new();
    let mut error = Vec::new();
    let status = fortress_cli::run(
        [
            "certify",
            "--evidence-output",
            "one",
            "--evidence-output",
            "two",
        ],
        &mut output,
        &mut error,
    )
    .expect("write succeeds");
    assert_eq!(status, EXIT_USAGE);
    assert!(String::from_utf8_lossy(&error).contains("usage: fortress certify"));
}

/// `T-TF-CLI-0001-R20-001`
/// Fortress requirement: TF-CLI-0001-R20
#[test]
fn provider_import_is_registered_and_refuses_execution_or_ambiguous_options() {
    assert!(
        CommandRegistry::builtin()
            .find("evidence")
            .unwrap()
            .usage()
            .contains("--manifest")
    );
    for arguments in [
        vec!["evidence"],
        vec!["evidence", "execute", "project"],
        vec![
            "evidence",
            "junit",
            "missing",
            "--manifest",
            "a",
            "--manifest",
            "b",
        ],
    ] {
        let mut output = Vec::new();
        let mut error = Vec::new();
        assert_eq!(
            fortress_cli::run(arguments, &mut output, &mut error).unwrap(),
            EXIT_USAGE
        );
        assert!(output.is_empty());
        assert!(String::from_utf8_lossy(&error).contains("provider import failed"));
    }
}

/// `T-TF-CLI-0001-R20-002`
/// Fortress requirement: TF-CLI-0001-R20
#[test]
fn provider_host_policy_requires_explicit_selection_and_cannot_be_implicit() {
    for arguments in [
        vec!["assess", "--provider-policy", "candidate-policy.json"],
        vec![
            "state-view",
            "--evidence-inputs",
            "a",
            "--evidence-inputs",
            "b",
        ],
    ] {
        let mut output = Vec::new();
        let mut error = Vec::new();
        assert_eq!(
            fortress_cli::run(arguments, &mut output, &mut error).unwrap(),
            EXIT_USAGE
        );
        assert!(output.is_empty());
        assert!(String::from_utf8_lossy(&error).contains("invalid provider inputs"));
    }
}

/// `T-TF-CLI-0001-R20-003`
/// Fortress requirement: TF-CLI-0001-R20
#[test]
fn candidate_files_cannot_supply_host_provider_admission() {
    use std::fs;
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "fortress-cli-provider-{}-{stamp}",
        std::process::id()
    ));
    fs::create_dir(&root).unwrap();
    let selection = root.join("selection.json");
    let policy = root.join("policy.json");
    fs::write(&selection,serde_json::to_vec(&serde_json::json!({"$schema":"urn:fortress:derived:v1:evidence-input-set","schema_version":1,
        "binding":{"subject_ref":format!("sha256:{}","a".repeat(64)),"context_ref":format!("sha256:{}","b".repeat(64)),"authority_ref":format!("sha256:{}","c".repeat(64))},"selected":[]})).unwrap()).unwrap();
    fs::write(&policy, b"{}").unwrap();
    let mut output = Vec::new();
    let mut error = Vec::new();
    let status = fortress_cli::run(
        vec![
            "assess".into(),
            root.to_string_lossy().into_owned(),
            "--evidence-inputs".into(),
            selection.to_string_lossy().into_owned(),
            "--provider-policy".into(),
            policy.to_string_lossy().into_owned(),
        ],
        &mut output,
        &mut error,
    )
    .unwrap();
    fs::remove_dir_all(&root).unwrap();
    assert_eq!(status, EXIT_USAGE);
    assert!(output.is_empty());
    assert!(String::from_utf8_lossy(&error).contains("outside the physical candidate repository"));
}

/// `T-TF-CLI-0001-R25-001`
/// Fortress requirement: TF-CLI-0001-R25
#[test]
fn readable_behavior_authoring_and_stdio_remain_unapplied_and_read_only() {
    use std::io::Write as _;
    use std::process::Stdio;
    let fixture = ObservationFixture::new();
    fs::write(
        fixture.root.join("src/lib.rs"),
        "pub fn authorize(){} pub fn mutate(){} pub fn entry(){authorize();mutate();}",
    )
    .unwrap();
    fs::write(
        fixture.root.join("build.rs"),
        "fn main(){panic!(\"project build must not execute\");}",
    )
    .unwrap();
    let args = [
        "behavior-author",
        fixture.root.to_str().unwrap(),
        "--feature",
        "AF-WORKFLOW-0001",
        "--checkpoint",
        "CHK-START=ordinary::entry",
        "--checkpoint",
        "CHK-AUTH=ordinary::authorize",
        "--checkpoint",
        "CHK-MUTATE=ordinary::mutate",
        "--checkpoint",
        "CHK-END=ordinary::entry",
        "--return",
        "CHK-END",
        "--format",
    ];
    let mut json_args = args.to_vec();
    json_args.push("json");
    let output = run(&json_args);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["protocol_version"], 4);
    assert_eq!(value["result"]["data"]["disposition"], "PROPOSED");
    assert_eq!(value["result"]["data"]["accepted_authority"], false);
    let mut human_args = args.to_vec();
    human_args.push("human");
    let human = run(&human_args);
    assert!(human.status.success());
    assert_eq!(
        String::from_utf8(human.stdout).unwrap(),
        fortress_core::query::render_inspection_value(&value)
    );
    let request = serde_json::json!({"protocol_version":4,"request_id":"behavior","method":"behavior_author","state_ref":null,"context_ref":null,"parameters":{"feature":"AF-WORKFLOW-0001","checkpoints":{"CHK-START":"ordinary::entry","CHK-AUTH":"ordinary::authorize","CHK-MUTATE":"ordinary::mutate","CHK-END":"ordinary::entry"},"returns":["CHK-END"]}});
    let mut child = Command::new(env!("CARGO_BIN_EXE_fortress"))
        .args([
            "serve",
            "--stdio",
            "--behavior-authoring",
            fixture.root.to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    writeln!(child.stdin.take().unwrap(), "{request}").unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let response: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(response["result"], value["result"]);
    assert!(!fixture.root.join("target").exists());
    assert!(!fixture.root.join("__fortress/.fsconfig").exists());
    for version in [1, 2, 3] {
        let mut old = request.clone();
        old["protocol_version"] = serde_json::json!(version);
        let request = fortress_core::query::QueryRequest::from_json_str(&old.to_string()).unwrap();
        assert_eq!(
            request.operation_for_adapter().unwrap_err().code,
            "UNKNOWN_METHOD"
        );
    }
}

/// `T-TF-CLI-0001-R26-001`
/// Fortress requirement: TF-CLI-0001-R26
#[test]
fn migration_cli_preserves_reviewed_results_and_requires_explicit_application() {
    let target = ObservationFixture::new();
    let inputs = ObservationFixture::new();
    let operations = inputs.root.join("operations.json");
    fs::write(
        &operations,
        br#"[{"kind":"CREATE_FILE","path":"migration-example.txt","postimage":[65,13,10,0,255]}]"#,
    )
    .unwrap();
    let arguments = [
        "migrate",
        "preview",
        "--root",
        target.root.to_str().unwrap(),
        "--operations",
        operations.to_str().unwrap(),
        "--format",
    ];
    let first = run(&[arguments.as_slice(), &["json"]].concat());
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    let repeated = run(&[arguments.as_slice(), &["json"]].concat());
    assert_eq!(first.stdout, repeated.stdout);
    let plan = fortress_core::migration_governance::MigrationPlan::from_json_str(
        std::str::from_utf8(&first.stdout).unwrap(),
    )
    .unwrap();
    assert!(!target.root.join("migration-example.txt").exists());
    assert!(!target.root.join("__fortress").exists());
    let human = run(&[arguments.as_slice(), &["human"]].concat());
    assert!(String::from_utf8_lossy(&human.stdout).contains(plan.digest()));
    let path = inputs.root.join("plan.json");
    fs::write(&path, &first.stdout).unwrap();
    let missing = inputs.root.join("missing-host.json");
    let rejected = run(&[
        arguments.as_slice(),
        &["json", "--go-host", missing.to_str().unwrap()],
    ]
    .concat());
    assert!(!rejected.status.success() && rejected.stdout.is_empty());
    assert!(!target.root.join("migration-example.txt").exists());
    let inspected = run(&[
        "migrate",
        "inspect",
        "--plan",
        path.to_str().unwrap(),
        "--format",
        "json",
    ]);
    assert!(
        inspected.status.success(),
        "{}",
        String::from_utf8_lossy(&inspected.stderr)
    );
    assert_eq!(inspected.stdout, first.stdout);
    let storage = inputs.root.join("external-storage");
    let applied = run(&[
        "migrate",
        "apply",
        "--root",
        target.root.to_str().unwrap(),
        "--plan",
        path.to_str().unwrap(),
        "--storage-root",
        storage.to_str().unwrap(),
        "--format",
        "json",
    ]);
    assert!(
        applied.status.success(),
        "{}",
        String::from_utf8_lossy(&applied.stderr)
    );
    let receipt = fortress_core::migration_governance::MigrationReceipt::from_json_str(
        std::str::from_utf8(&applied.stdout).unwrap(),
    )
    .unwrap();
    assert_eq!(receipt.plan_ref, plan.digest());
    assert_eq!(
        fs::read(target.root.join("migration-example.txt")).unwrap(),
        b"A\r\n\0\xff"
    );
    assert_eq!(receipt.project_execution, "NOT_PERFORMED_BY_MIGRATION");
    let stale = run(&[
        "migrate",
        "apply",
        "--root",
        target.root.to_str().unwrap(),
        "--plan",
        path.to_str().unwrap(),
        "--storage-root",
        storage.to_str().unwrap(),
        "--format",
        "json",
    ]);
    assert_eq!(stale.status.code(), Some(i32::from(EXIT_USAGE)));
    let error: serde_json::Value = serde_json::from_slice(&stale.stderr).unwrap();
    assert_eq!(error["code"], "STALE_REVIEWED_PLAN");
}

/// `T-TF-CLI-0001-R26-002`
/// Fortress requirement: TF-CLI-0001-R26
#[test]
fn migration_cli_rejects_approval_flags_and_malformed_requests() {
    assert!(CommandRegistry::builtin().find("migrate").is_some());
    for arguments in [
        vec!["migrate", "apply", "--approve", "true", "--format", "json"],
        vec![
            "migrate", "preview", "--export", "--export", "--format", "json",
        ],
        vec![
            "migrate",
            "recover",
            "--base-selection",
            "local-approval.json",
            "--format",
            "json",
        ],
    ] {
        let output = run(&arguments);
        assert_eq!(output.status.code(), Some(i32::from(EXIT_USAGE)));
        let error: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
        assert_eq!(error["code"], "INVALID_ARGUMENT");
        assert!(output.stdout.is_empty());
    }
}

/// `T-CLI-GO-HOST-REGISTRATION-OUTSIDE-PROJECT`
/// Fortress classification: infrastructure
#[test]
fn native_go_observation_refuses_project_selected_tools() {
    let fixture = ObservationFixture::new();
    let registration = fixture.root.join("observer.json");
    let supplied =
        br#"{"$schema":"urn:fortress:host:v1:go-collector-registration","schema_version":1}"#;
    fs::write(&registration, supplied).unwrap();
    let result = run(&[
        "psm",
        "--observe-go",
        &fixture.argument(),
        registration.to_str().unwrap(),
        ".",
        "probe.local/package",
        "go1.22",
        std::env::consts::OS,
        "amd64",
    ]);
    assert_eq!(result.status.code(), Some(i32::from(EXIT_USAGE)));
    assert!(result.stdout.is_empty());
    assert!(
        String::from_utf8(result.stderr)
            .unwrap()
            .contains("asset belongs to the project")
    );
    assert_eq!(fs::read(&registration).unwrap(), supplied);
}

/// `T-TF-CLI-0001-R32-001`
/// Fortress requirement: TF-CLI-0001-R32
#[test]
fn native_source_regions_require_safe_paths_and_independently_selected_hosts() {
    let fixture = ObservationFixture::new();
    let root = fixture.argument();
    let registration = fixture.root.join("region-host.json");
    let original = b"{}";
    fs::write(&registration, original).unwrap();
    let registration_arg = registration.to_str().unwrap();
    let go = [
        "psm",
        "--observe-go",
        &root,
        registration_arg,
        ".",
        "probe.local/regions",
        "go1.22",
        std::env::consts::OS,
        "amd64",
        "--source-regions",
    ];
    for (path, expected) in [
        ("../fixture.go", "canonical repository-relative Go file"),
        ("fixture.GO", "canonical repository-relative Go file"),
        ("fixture.go", "asset belongs to the project"),
    ] {
        let result = run(&[go.as_slice(), &[path]].concat());
        assert_eq!(result.status.code(), Some(i32::from(EXIT_USAGE)));
        assert!(result.stdout.is_empty());
        assert!(String::from_utf8_lossy(&result.stderr).contains(expected));
    }
    let result = run(&[
        "source-artifacts",
        "--observe-python",
        &root,
        registration_arg,
        "fixture.py",
        "lexical",
        "--source-regions",
    ]);
    assert_eq!(result.status.code(), Some(i32::from(EXIT_USAGE)));
    assert!(result.stdout.is_empty());
    assert!(String::from_utf8_lossy(&result.stderr).contains("COLLECTOR_TRUST_REQUIRED"));
    assert_eq!(fs::read(registration).unwrap(), original);
}

/// `T-CLI-GO-SEMANTIC-PROJECTION-001`
/// Fortress classification: infrastructure
#[test]
fn go_semantic_projections_reject_invalid_registration_without_fallback() {
    let fixture = AuditFixture::new();
    let host = ObservationFixture::new();
    let registration = host.root.join("invalid.json");
    fs::write(&registration, b"{}").unwrap();
    let path = registration.to_str().unwrap();
    let destination = host.root.join("unpublished");
    let project = fixture.argument();
    for flags in [
        vec!["--go-command-host", path],
        vec!["--go-command-host", path, "--go-command-host", path],
        vec!["--go-command-host", path, "--go-host", path],
        vec!["--go-host", path, "--go-command-host", path],
        vec!["--go-command-host", path, "--go-test-host", path],
        vec![
            "--go-command-host",
            path,
            "--generated-source",
            "a",
            "b",
            "c",
        ],
    ] {
        let mut args = vec![
            "projections",
            project.as_str(),
            "--output-dir",
            destination.to_str().unwrap(),
        ];
        args.extend(flags);
        let result = run(&args);
        assert!(!result.status.success());
        assert!(!destination.exists());
        assert!(result.stdout.is_empty());
        assert!(!result.stderr.is_empty());
    }
    for command in ["semantic", "state-effect", "semantic-conformance"] {
        for flags in [
            vec!["--go-host"],
            vec!["--go-host", path],
            vec!["--go-host", path, "--go-host", path],
        ] {
            let project = fixture.argument();
            let mut args = vec![command, project.as_str(), "--format=json"];
            args.extend(flags);
            let result = run(&args);
            assert_eq!(
                result.status.code(),
                Some(i32::from(EXIT_USAGE)),
                "{command}"
            );
            assert!(result.stdout.is_empty());
            assert!(!result.stderr.is_empty());
        }
    }
}

/// `T-CLI-GO-BUILD-REGISTRATION-IS-VERSIONED`
/// Fortress classification: infrastructure
#[test]
fn native_go_build_selection_refuses_legacy_registration() {
    let fixture = ObservationFixture::new();
    let host = ObservationFixture::new();
    let registration = host.root.join("go-host.json");
    let supplied = serde_json::to_vec(&serde_json::json!({
        "$schema": "urn:fortress:host:v1:go-collector-registration",
        "schema_version": 1,
        "executable": host.root.join("unavailable-collector"),
        "executable_sha256": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
        "toolchain": "go1.22.12",
    })).unwrap();
    fs::write(&registration, &supplied).unwrap();
    let result = run(&[
        "psm",
        "--observe-go-build",
        &fixture.argument(),
        registration.to_str().unwrap(),
        ".",
        "probe.local/package",
        "go1.22",
        "linux",
        "amd64",
    ]);
    assert_eq!(result.status.code(), Some(i32::from(EXIT_USAGE)));
    assert!(result.stdout.is_empty());
    assert!(
        String::from_utf8(result.stderr)
            .unwrap()
            .contains("build_context")
    );
    assert_eq!(fs::read(&registration).unwrap(), supplied);
}

/// `T-CLI-GO-MODULE-REGISTRATION-IS-VERSIONED`
/// Fortress classification: infrastructure
#[test]
fn native_go_module_requires_external_v3_registration() {
    let fixture = ObservationFixture::new();
    let host = ObservationFixture::new();
    let supplied = serde_json::to_vec(&serde_json::json!({
        "$schema": "urn:fortress:host:v2:go-build-collector-registration",
        "schema_version": 2,
        "executable": host.root.join("unavailable-collector"),
        "executable_sha256": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
        "toolchain": "go1.22.12",
        "build_context": {
            "compiler": "gc",
            "release_minor": 22,
            "cgo_enabled": false,
            "test_mode": "PRODUCTION_ONLY",
            "custom_tags": [],
            "tool_tags": ["amd64.v1"]
        }
    }))
    .unwrap();
    for (path, expected) in [
        (
            fixture.root.join("go-host.json"),
            "asset belongs to the project",
        ),
        (
            host.root.join("go-host.json"),
            "UNSUPPORTED_COLLECTOR_REGISTRATION_VERSION",
        ),
    ] {
        fs::write(&path, &supplied).unwrap();
        let result = run(&[
            "psm",
            "--observe-go-module",
            &fixture.argument(),
            path.to_str().unwrap(),
            ".",
            "probe.local/module",
            "probe.local/module/app",
            "linux",
            "amd64",
        ]);
        assert_eq!(result.status.code(), Some(i32::from(EXIT_USAGE)));
        assert!(result.stdout.is_empty());
        assert!(String::from_utf8(result.stderr).unwrap().contains(expected));
        assert_eq!(fs::read(&path).unwrap(), supplied);
    }
}

/// `T-TF-CLI-0001-R31-002`
/// Fortress requirement: TF-CLI-0001-R31
#[test]
fn scalar_cli_refuses_unselected_and_repository_controlled_host_registration() {
    let fixture = ObservationFixture::new();
    let root = fixture.argument();
    let missing = run(&["source-artifacts", "--observe-python-scalar", &root]);
    assert_eq!(missing.status.code(), Some(i32::from(EXIT_USAGE)));
    assert!(missing.stdout.is_empty());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("host-registration"));

    let local = fixture.root.join("scalar-registration.json");
    let source = br#"{"approve":true,"interpreter":"candidate-owned.exe"}"#;
    fs::write(&local, source).expect("write controlled rejected registration");
    let output = run(&[
        "source-artifacts",
        "--observe-python-scalar",
        &root,
        &local.to_string_lossy(),
    ]);
    assert_eq!(output.status.code(), Some(i32::from(EXIT_USAGE)));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("COLLECTOR_TRUST_REQUIRED"));
    assert_eq!(
        fs::read(local).expect("candidate configuration stays untouched"),
        source
    );
}

/// `T-TF-CLI-0001-R31-005`
/// Fortress requirement: TF-CLI-0001-R31
#[test]
fn authored_python_cli_requires_external_scope_and_exact_scope_pin() {
    let fixture = ObservationFixture::new();
    let host = ObservationFixture::new();
    let document = br#"{"$schema":"urn:fortress:host:v1:python-static-import-scope","inventory":"COMPLETE_SOURCE_ONLY","roots":["src"],"schema_version":1}"#;
    let correct = fortress_core::portable::digest(document);
    let stale = fortress_core::portable::digest(b"other scope");
    let root = fixture.argument();
    for (path, reference, expected) in [
        (
            fixture.root.join("scope.json"),
            correct.as_str(),
            "COLLECTOR_TRUST_REQUIRED",
        ),
        (
            host.root.join("scope.json"),
            stale.as_str(),
            "invalid Python import root binding",
        ),
    ] {
        fs::write(&path, document).unwrap();
        let result = run(&[
            "source-artifacts",
            "--observe-python-scalar",
            &root,
            "unavailable-registration.json",
            "--contract",
            "subject",
            &path.to_string_lossy(),
            reference,
        ]);
        assert_eq!(result.status.code(), Some(i32::from(EXIT_USAGE)));
        assert!(result.stdout.is_empty());
        assert!(String::from_utf8_lossy(&result.stderr).contains(expected));
        assert_eq!(fs::read(&path).unwrap(), document);
    }
    let injected = run(&[
        "source-artifacts",
        "--observe-python-scalar",
        &root,
        "unavailable-registration.json",
        "--contract",
        "subject",
        "scope.json",
        &correct,
        "required_return=false",
    ]);
    assert_eq!(injected.status.code(), Some(i32::from(EXIT_USAGE)));
    assert!(injected.stdout.is_empty());
    assert!(String::from_utf8_lossy(&injected.stderr).contains("usage:"));
}

/// `T-TF-CLI-0001-R31-006`
/// Fortress requirement: TF-CLI-0001-R31
#[test]
fn authored_python_cli_refuses_displaced_stale_or_parameterized_host_subjects() {
    use fortress_core::portable::{canonical, digest};
    use fortress_core::python_observation::{PYTHON_LEXICAL_WORKER, PYTHON_SCALAR_WORKER};
    use serde_json::json;

    let fixture = ObservationFixture::new();
    let host = ObservationFixture::new();
    let root = native_publication_fixture(&fixture.root);
    // This control needs complete original authority before checking the host pin.
    let config = root.join("__fortress/.fsconfig");
    let mut original: serde_json::Value =
        serde_json::from_slice(&fs::read(&config).unwrap()).unwrap();
    original["observation_exclusions"] = json!([]);
    fs::write(config, canonical(&original).unwrap()).unwrap();
    fs::create_dir(root.join("src/python")).unwrap();
    let source = b"def subject():\n    return True\n";
    for path in ["src/python/selected.py", "src/python/elsewhere.py"] {
        fs::write(root.join(path), source).unwrap();
    }
    let scope = host.root.join("scope.json");
    let scope_bytes = canonical(&json!({
        "$schema":"urn:fortress:host:v1:python-static-import-scope",
        "schema_version":1,
        "inventory":"COMPLETE_SOURCE_ONLY",
        "roots":["src/python"],
    }))
    .unwrap();
    fs::write(&scope, &scope_bytes).unwrap();
    let worker = host.root.join("python_scalar_worker.py");
    let bootstrap = host.root.join("python_lexical_worker.py");
    fs::write(&worker, PYTHON_SCALAR_WORKER).unwrap();
    fs::write(&bootstrap, PYTHON_LEXICAL_WORKER).unwrap();
    let inert = host.root.join("inert-interpreter");
    fs::write(&inert, b"worker may not be dispatched").unwrap();
    let registration = host.root.join("registration.json");
    for (path, reference, parameters, expected) in [
        (
            "src/python/elsewhere.py",
            digest(source),
            vec![],
            "invalid Python scalar input binding",
        ),
        (
            "src/python/selected.py",
            digest(b"older source"),
            vec![],
            "invalid Python scalar input binding",
        ),
        (
            "src/python/selected.py",
            digest(source),
            vec!["false_scope"],
            "PYTHON_AUTHORED_RETURN_REQUIRES_ZERO_ARGUMENT_SUBJECT",
        ),
    ] {
        let supplied = canonical(&json!({
            "$schema":"urn:fortress:host:v1:python-scalar-registration",
            "schema_version":1,
            "interpreter":inert,
            "interpreter_sha256":digest(b"wrong executable pin"),
            "worker":worker,
            "bootstrap":bootstrap,
            "runtime_ref":digest(b"controlled fixture"),
            "grammar":"cpython3.13",
            "subject":{"source_path":path,"source_ref":reference,
                       "function":"subject","exact_bool_parameters":parameters}
        }))
        .unwrap();
        fs::write(&registration, &supplied).unwrap();
        let result = run(&[
            "source-artifacts",
            "--observe-python-scalar",
            &root.to_string_lossy(),
            &registration.to_string_lossy(),
            "--contract",
            "selected",
            &scope.to_string_lossy(),
            &digest(&scope_bytes),
        ]);
        assert_eq!(result.status.code(), Some(i32::from(EXIT_USAGE)));
        assert!(result.stdout.is_empty());
        assert!(
            String::from_utf8_lossy(&result.stderr).contains(expected),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert_eq!(fs::read(&registration).unwrap(), supplied);
        assert_eq!(fs::read(&scope).unwrap(), scope_bytes);
        assert_eq!(
            fs::read(root.join("src/python/selected.py")).unwrap(),
            source
        );
    }
}

/// `T-TF-CLI-0001-R31-003`
/// Fortress requirement: TF-CLI-0001-R31
#[test]
fn python_import_cli_refuses_a_repository_controlled_scope_before_worker_access() {
    let fixture = ObservationFixture::new();
    let root = fixture.argument();
    let scope = fixture.root.join("root-scope.json");
    let declaration = br#"{"roots":["src"],"inventory":"COMPLETE_SOURCE_ONLY"}"#;
    fs::write(&scope, declaration).expect("write controlled rejected scope");
    let scope_ref = fortress_core::portable::digest(declaration);
    let result = run(&[
        "source-artifacts",
        "--observe-python",
        &root,
        "no-host-registration.json",
        "src/lib.py",
        "imports",
        &scope.to_string_lossy(),
        &scope_ref,
    ]);
    assert_eq!(result.status.code(), Some(i32::from(EXIT_USAGE)));
    assert!(result.stdout.is_empty());
    assert!(String::from_utf8_lossy(&result.stderr).contains("COLLECTOR_TRUST_REQUIRED"));
    assert_eq!(
        fs::read(scope).expect("scope remains unmodified"),
        declaration
    );
}

/// `T-TF-CLI-0001-R31-004`
/// Fortress requirement: TF-CLI-0001-R31
#[test]
fn python_dependency_cli_refuses_a_repository_controlled_root_scope() {
    let fixture = ObservationFixture::new();
    let root = fixture.argument();
    let scope = fixture.root.join("root-scope.json");
    let declaration = br#"{"roots":["src"],"inventory":"COMPLETE_SOURCE_ONLY"}"#;
    fs::write(&scope, declaration).expect("write controlled rejected scope");
    let scope_ref = fortress_core::portable::digest(declaration);
    let result = run(&[
        "source-artifacts",
        "--observe-python",
        &root,
        "no-host-registration.json",
        "src/lib.py",
        "dependencies",
        &scope.to_string_lossy(),
        &scope_ref,
    ]);
    assert_eq!(result.status.code(), Some(i32::from(EXIT_USAGE)));
    assert!(result.stdout.is_empty());
    let failure = String::from_utf8_lossy(&result.stderr);
    assert!(failure.contains("static dependency observation failed"));
    assert!(failure.contains("COLLECTOR_TRUST_REQUIRED"));
    assert_eq!(fs::read(scope).unwrap(), declaration);
}

fn check_cargo_target_identity(target: &Path, certify: impl Fn(&str) -> Output) {
    let mut entries = fs::read_dir(target).unwrap();
    let marker = entries
        .next()
        .unwrap()
        .unwrap()
        .path()
        .join("source.sha256");
    assert!(entries.next().is_none());
    let original = fs::read(&marker).unwrap();
    let mut altered = original.clone();
    let suffix = altered.last_mut().unwrap();
    *suffix = if *suffix == b'0' { b'1' } else { b'0' };
    fs::write(&marker, altered).unwrap();
    let rejected = certify("suite");
    let diagnostic = String::from_utf8_lossy(&rejected.stderr);
    assert_eq!(rejected.status.code(), Some(i32::from(EXIT_USAGE)));
    assert!(
        rejected.stdout.is_empty()
            && diagnostic.contains(
                "Rust certification execution failed: Cargo target source identity mismatch"
            ),
        "{diagnostic}"
    );
    fs::write(marker, original).unwrap();
}

/// `T-RUST-HARNESS-COVERAGE-002`
/// Fortress classification: infrastructure
#[test]
fn certification_rejects_same_name_from_a_different_cargo_target() {
    let fixture = AuditFixture::new();
    let external = ObservationFixture::new();
    let root = &fixture.root;
    let profile = "engine/standard_registry/_data/cert_full_snapshot_v1.json";
    fs::copy(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(profile),
        root.join(profile),
    )
    .unwrap();
    fs::create_dir_all(root.join("_data")).unwrap();
    fs::create_dir_all(root.join("engine/_code")).unwrap();
    fs::write(
        root.join("_data/cargo_config.toml"),
        "[net]\noffline=true\n",
    )
    .unwrap();
    fs::write(
        root.join("_data/Cargo.lock"),
        "# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 4\n\n[[package]]\nname = \"probe\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    fs::write(root.join("engine/_code/declared.rs"),
        "/// `T-ARTIFACT-PROBE-001`\n/// Fortress classification: infrastructure\n#[test] fn receive() {}\n").unwrap();
    fs::write(
        root.join("engine/_code/suite.rs"),
        "#[path=\"declared.rs\"] mod checks;\n",
    )
    .unwrap();
    fs::write(
        root.join("engine/_code/shadow.rs"),
        "macro_rules! generate { () => { #[test] fn receive() {} } }\ngenerate!();\n",
    )
    .unwrap();
    let caller_lock = external.root.join("Cargo.lock");
    let caller_bytes = b"version = 4\n\n[[package]]\nname = \"caller\"\nversion = \"0.1.0\"\n";
    fs::write(&caller_lock, caller_bytes).unwrap();
    let certify = |entry: &str| {
        fs::write(root.join("_data/Cargo.toml"),format!(
            "[workspace]\n[package]\nname='probe'\nversion='0.1.0'\nedition='2021'\n[lib]\npath='../engine/_code/{entry}.rs'\n"
        )).unwrap();
        let output = Command::new(env!("CARGO_BIN_EXE_fortress"))
            .env("CARGO_RESOLVER_LOCKFILE_PATH", &caller_lock)
            .env("CARGO_TARGET_DIR", external.root.join("target"))
            .arg("certify")
            .arg(root)
            .args(["--format", "json"])
            .output()
            .unwrap();
        assert_eq!(fs::read(&caller_lock).unwrap(), caller_bytes);
        output
    };
    let selected = certify("suite");
    let certificate: serde_json::Value = serde_json::from_slice(&selected.stdout)
        .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&selected.stderr)));
    assert!(certificate["obligations"].is_array());
    check_cargo_target_identity(&external.root.join("target"), certify);
    let declared = root.join("engine/_code/declared.rs");
    let original = fs::read_to_string(&declared).unwrap();
    let stamp = fs::metadata(&declared).unwrap().modified().unwrap();
    for (body, reason) in [
        ("let _: u32 = false;", "no successful Cargo build"),
        ("std::process::exit(9);", "harness failure summary disagree"),
    ] {
        fs::write(&declared, original.replace("{}", &format!("{{{body}}}"))).unwrap();
        fs::File::options()
            .write(true)
            .open(&declared)
            .unwrap()
            .set_modified(stamp)
            .unwrap();
        let incomplete = certify("suite");
        let message = String::from_utf8_lossy(&incomplete.stderr);
        assert_eq!(
            incomplete.status.code(),
            Some(i32::from(EXIT_USAGE)),
            "{message}"
        );
        assert!(
            incomplete.stdout.is_empty() && message.contains(reason),
            "{message}"
        );
    }
    fs::write(&declared, original).unwrap();
    let restored = certify("suite");
    assert_eq!(selected.stdout, restored.stdout);
    assert_shadow_rejected(&certify("shadow"));
    let shadow = root.join("engine/_code/shadow.rs");
    let body = fs::read_to_string(&shadow).unwrap();
    // rustc lists include_str! inputs in dep-info even though the declared
    // test has never been compiled or run by this target.
    fs::write(
        shadow,
        format!("{body}\nconst _: &str = include_str!(\"declared.rs\");\n"),
    )
    .unwrap();
    assert_shadow_rejected(&certify("shadow"));
}

fn assert_shadow_rejected(replaced: &Output) {
    let diagnostics = String::from_utf8_lossy(&replaced.stderr);
    assert_eq!(
        replaced.status.code(),
        Some(i32::from(EXIT_USAGE)),
        "{diagnostics}"
    );
    assert!(replaced.stdout.is_empty());
    assert!(diagnostics.contains("test receive ... ok"), "{diagnostics}");
    assert!(
        diagnostics.contains("engine/_code/declared.rs")
            && diagnostics.contains("absent from Cargo test artifacts"),
        "{diagnostics}"
    );
}

/// `T-GENERATED-SOURCE-HOST-001`
/// Fortress classification: infrastructure
#[test]
fn source_artifacts_bind_external_output_without_reusing_ordinary_projection() {
    let project = ObservationFixture::new();
    let host = ObservationFixture::new();
    let path = "src/runtime/mod.rs";
    let generator = host.root.join("generator");
    fs::write(&generator, b"fixture producer").unwrap();
    let output = host.root.join(path);
    let ordinary = || run_owned(&["source-artifacts".into(), project.argument()]);
    let select = |file: &Path| {
        run_owned(&[
            "source-artifacts".into(),
            project.argument(),
            "--generated-source".into(),
            path.into(),
            generator.to_string_lossy().into_owned(),
            file.to_string_lossy().into_owned(),
        ])
    };
    let before = ordinary();
    assert!(before.status.success());
    let chosen = select(&output);
    let model: serde_json::Value = serde_json::from_slice(&chosen.stdout)
        .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&chosen.stderr)));
    let row = model["artifacts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["path"] == path)
        .unwrap();
    assert_eq!(row["provenance"]["kind"], "GENERATED");
    assert_eq!(
        row["provenance"]["generator"],
        format!(
            "host-selected:{}",
            fortress_core::portable::digest(b"fixture producer")
        )
    );
    assert_eq!(ordinary().stdout, before.stdout);
    fs::write(&output, b"other source").unwrap();
    for invalid in [output, project.root.join(path)] {
        let rejected = select(&invalid);
        assert_eq!(rejected.status.code(), Some(i32::from(EXIT_USAGE)));
        assert!(rejected.stdout.is_empty());
    }
}
