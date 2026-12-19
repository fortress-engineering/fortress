//! Independent, live two-module Go workspace suite qualification.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fortress_core::audit::GoWorkspaceAuthoredSource;
use fortress_core::go_observation::{
    GoBuildContext, GoBuildTestMode, GoCollectorPin, GoObservationError, GoPackageSelection,
    GoWorkspaceMember, GoWorkspaceSelection, observe_go_native_tests,
    observe_go_native_workspace_v8,
};
use fortress_core::go_suite::GoTestOutcome;
use fortress_core::portable::{digest, digest_reader};

use super::{
    GoSuiteHost, execute_authored_governed_workspace_suite,
    execute_observed_governed_workspace_suite, observe_authored_go_workspace_packages,
    observe_authored_go_workspace_test_declarations, observe_native_go_workspace_packages,
};

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "fortress-go-governed-suite-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(root.join("project")).unwrap();
        fs::create_dir_all(root.join("host")).unwrap();
        Self::write_project(&root);
        let profile = "engine/standard_registry/_data/cert_full_snapshot_v1.json";
        let destination = root.join("project").join(profile);
        fs::create_dir_all(destination.parent().unwrap()).unwrap();
        fs::copy(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../..")
                .join(profile),
            destination,
        )
        .unwrap();
        Self(root)
    }

    fn write_project(root: &Path) {
        for (path, bytes) in [
            (
                "contract.json",
                &br#"{
  "$schema": "urn:fortress:schema:v2:module-contract",
  "schema_version": 2,
  "id": "PF-GO-WORKSPACE",
  "display_name": "PF-GO-WORKSPACE",
  "ecosystem": {
    "repository_grammar": 1,
    "standard": {
      "id": "STD-FORTRESS-ENGINEERING",
      "edition": "1.0.0-draft.2"
    }
  },
  "provides": [],
  "requires": [],
  "relationships": [],
  "constraints": [],
  "guarantees": [],
  "features": [],
  "behavior": []
}
"#[..],
            ),
            (
                "go.work",
                &br"go 1.22

use (
 ./alpha
 ./beta
)
"[..],
            ),
            (
                "alpha/alpha.go",
                &br"package alpha
func Twice(v int) int { return v * 2 }

type Record struct { Count int }
const Limit = 4
var current = Limit
"[..],
            ),
            (
                "alpha/alpha_test.go",
                &br#"package alpha
import "testing"
// `T-AF-CERTIFICATION-0001-R01-101`
// Fortress classification: infrastructure
func TestTwice(t *testing.T) { if Twice(3) != 6 { t.Fatal("wrong") } }
"#[..],
            ),
            (
                "alpha/go.mod",
                &br"module example.test/alpha

go 1.22
"[..],
            ),
            (
                "beta/beta.go",
                &br"package beta
func Use(v int) int { return v * 2 }
"[..],
            ),
            (
                "beta/beta_test.go",
                &br#"package beta_test
import (
    "testing"
    beta "example.test/beta"
    "example.test/alpha"
)
// `T-AF-CERTIFICATION-0001-R01-102`
// Fortress classification: infrastructure
func TestUse(t *testing.T) { if beta.Use(3) != alpha.Twice(3) { t.Fatal("wrong") } }
"#[..],
            ),
            (
                "beta/go.mod",
                &br"module example.test/beta

go 1.22
"[..],
            ),
        ]
        .into_iter()
        .chain(Self::contracts())
        {
            let destination = root.join("project").join(path);
            fs::create_dir_all(destination.parent().unwrap()).unwrap();
            fs::write(destination, bytes).unwrap();
        }
    }

    fn contracts() -> [(&'static str, &'static [u8]); 3] {
        [
            (
                "_data/logical_modules/alpha/contract.json",
                &br#"{
  "$schema": "urn:fortress:schema:v2:module-contract",
  "schema_version": 2,
  "id": "AF-GO-ALPHA-0001",
  "display_name": "AF-GO-ALPHA-0001",
  "provides": [],
  "requires": [],
  "relationships": [],
  "constraints": [],
  "guarantees": [],
  "features": [],
  "behavior": []
}
"#[..],
            ),
            (
                "_data/logical_modules/beta/contract.json",
                &br#"{
  "$schema": "urn:fortress:schema:v2:module-contract",
  "schema_version": 2,
  "id": "AF-GO-BETA-0001",
  "display_name": "AF-GO-BETA-0001",
  "provides": [],
  "requires": [],
  "relationships": [],
  "constraints": [],
  "guarantees": [],
  "features": [],
  "behavior": []
}
"#[..],
            ),
            (
                "__fortress/.fsconfig",
                &br#"{"$schema":"urn:fortress:schema:v3:project-configuration","logical_modules":[{"bindings":[{"kind":"directory","path":"alpha"}],"contract":"_data/logical_modules/alpha/contract.json","module":"AF-GO-ALPHA-0001","parent":"PF-GO-WORKSPACE"},{"bindings":[{"kind":"directory","path":"beta"}],"contract":"_data/logical_modules/beta/contract.json","module":"AF-GO-BETA-0001","parent":"PF-GO-WORKSPACE"}],"observation_exclusions":[],"schema_version":3}"#[..],
            ),
 ]
    }

    fn project(&self) -> PathBuf {
        self.0.join("project")
    }
    fn host(&self) -> PathBuf {
        self.0.join("host")
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn file_digest(path: &Path) -> String {
    let mut file = fs::File::open(path).unwrap();
    digest_reader(&mut Read::by_ref(&mut file)).unwrap().1
}

fn worker_command(path: &Path, host: &Path) -> Command {
    let mut command = Command::new(path);
    command
        .arg("--observe-go-workspace-v8")
        .env_clear()
        .current_dir(host)
        .env("GOMAXPROCS", "2")
        .env("GODEBUG", "gotypesalias=0")
        .env("GOMEMLIMIT", "128MiB");
    if let Some(root) = std::env::var_os("SystemRoot") {
        command.env("SystemRoot", root);
    }
    command
}

fn build_worker(go: &Path, host: &Path) -> PathBuf {
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../engine/program_semantics/_code");
    let worker = host.join("collector.exe");
    fs::create_dir_all(host.join("cache")).unwrap();
    fs::create_dir_all(host.join("temp")).unwrap();
    let mut command = Command::new(go);
    command
        .current_dir(&source)
        .env_clear()
        .env("GOENV", "off")
        .env("GOWORK", "off")
        .env("GO111MODULE", "off")
        .env("GOTOOLCHAIN", "local")
        .env("GOPROXY", "off")
        .env("CGO_ENABLED", "0")
        .env("GOCACHE", host.join("cache"))
        .env("GOTMPDIR", host.join("temp"))
        .env("GOMAXPROCS", "2")
        .arg("build")
        .arg("-trimpath")
        .arg("-o")
        .arg(&worker)
        .args([
            "collector.go",
            "collector_build_context.go",
            "collector_local_imports.go",
            "collector_workspace.go",
            "go_test_observer.go",
            "go_body.go",
            "go_fs_collector.go",
        ]);
    if let Some(root) = std::env::var_os("SystemRoot") {
        command.env("SystemRoot", root);
    }
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    worker
}

fn check_test_compiler_evidence(
    project: &Path,
    inventories: &[fortress_core::go_observation::GoSelectedTestInventory],
) {
    use fortress_core::go_observation::GoSelectedTestInventory;
    let selected = inventories
        .iter()
        .find(|i| i.package_path() == "example.test/alpha")
        .unwrap();
    let file = fs::read_to_string(project.join("alpha/alpha_test.go")).unwrap();
    let call = file.find("Twice(3)").unwrap() + 5;
    let report = serde_json::json!({
        "schema_version":1, "file":"alpha_test.go", "package":"example.test/alpha",
        "sha256":digest(file.as_bytes()),
        "bodies":[{"name":"TestTwice", "offset":file.find("TestTwice").unwrap(),
            "signature":"func(t *testing.T)", "calls":[
                {"offset":call,"activation":"ORDINARY","package":"example.test/alpha","name":"Twice"},
                {"offset":file.find("Fatal(").unwrap()+5,"activation":"ORDINARY","package":"testing","name":"Fatal","receiver":"*testing.common"}
            ]}]
    });
    let bind = |records: &[Vec<u8>]| {
        GoSelectedTestInventory::with_compiler_test_bodies(
            std::slice::from_ref(selected),
            records,
            &digest(b"worker"),
            &digest(b"driver"),
            |name| Ok(fs::read(project.join(name)).unwrap()),
        )
    };
    let wire = serde_json::to_vec(&report).unwrap();
    let admitted = bind(std::slice::from_ref(&wire)).unwrap();
    assert!(admitted[0].test_main_preserves_selection());
    let mut forged = report.clone();
    forged["schema_version"] = serde_json::json!(4);
    forged["bodies"][0]["main_run"] = serde_json::json!(call);
    assert!(bind(&[serde_json::to_vec(&forged).unwrap()]).is_err());
    assert!(bind(&[]).is_err());
    assert!(bind(&[wire.clone(), wire]).is_err());
    for (pointer, value) in [
        ("/file", serde_json::json!("other_test.go")),
        ("/package", serde_json::json!("example.test/alpha_test")),
        ("/sha256", serde_json::json!(digest(b"stale"))),
        ("/bodies/0/name", serde_json::json!("TestOther")),
        ("/bodies/0/calls/0/offset", serde_json::json!(call + 1)),
        (
            "/bodies/0/calls/0/offset",
            serde_json::json!(file.find('(').unwrap()),
        ),
        ("/bodies/0/calls/1/offset", serde_json::json!(call)),
        ("/bodies/0/calls/1/activation", serde_json::json!("INVALID")),
    ] {
        let mut bad = report.clone();
        *bad.pointer_mut(pointer).unwrap() = value;
        assert!(
            bind(&[serde_json::to_vec(&bad).unwrap()]).is_err(),
            "{pointer}"
        );
    }
}

/// `T-GO-CONTROLLED-SUITE-002`
/// Fortress classification: infrastructure
#[test]
fn workspace_test_observation_reaches_governed_native_outcomes() {
    let Some(go) = super::test_go_executable() else {
        return;
    };
    check_toolchain(&go);
    let fixture = Fixture::new();
    let worker = build_worker(&go, &fixture.host());
    let worker_sha = file_digest(&worker);
    let go_sha = file_digest(&go);
    let supervisor_sha = digest(b"fortress-go-governed-suite-test-worker-v1");
    let pin = GoCollectorPin {
        executable_sha256: &worker_sha,
        supervisor_context_sha256: &supervisor_sha,
        go_toolchain: "go1.22.12",
    };
    let (context, members) = workspace_inputs();
    let project = fixture.project();
    let scratch = fixture.host();
    let host = GoSuiteHost {
        project_root: &project,
        go_executable: &go,
        go_sha256: &go_sha,
        scratch_parent: &scratch,
    };
    let selection = || workspace_selection(&members, &context, &pin);
    let launch = |bytes: &[u8]| run_workspace_worker(&worker, &scratch, &worker_sha, bytes);
    let observe = || {
        let observed = observe_go_native_workspace_v8(
            &project,
            selection().selected,
            context.clone(),
            &pin,
            launch,
        )
        .unwrap();
        assert_eq!(
            observed.selected_library_package_paths().unwrap(),
            ["example.test/alpha", "example.test/beta"]
        );
        observed
    };
    let workspace = observe();
    let (registration, analysis_registration) =
        register_workers(&fixture, &worker, &worker_sha, &context);
    let run = || execute_observed_governed_workspace_suite(host, &workspace, &registration);
    check_initial_suite(&fixture, &workspace, run().unwrap());
    install_mixed_sources(&fixture);
    let with_test_only = observe();
    let authored_tests =
        observe_authored_go_workspace_test_declarations(host, &registration).unwrap();
    let (prepared, inventories) = check_inventory(&authored_tests, &project);
    let go_ccg = check_projection(&prepared, &project);

    let toolchain = authored_tests.closure().native().toolchain();
    let selected_static =
        fortress_core::audit::compile_repository_go_projection_bundle_with_workspace_version(
            &project,
            &go_ccg,
            toolchain,
            &inventories,
            selection(),
            launch,
            8,
        )
        .unwrap();
    assert_eq!(selected_static.source_ref, prepared.identity().digest);
    check_provider_binding(host, &go_ccg, toolchain, &inventories, selection, launch);
    let full = execute_authored_governed_workspace_suite(host, &registration).unwrap();
    let (execution, certified) = check_certification(&full, &prepared, &project, &go_ccg);
    reject_mismatched_build(&project, &go_ccg, &full, &execution, selection());
    let observed_certified =
        fortress_core::audit::compile_repository_go_certification_bundle_with_workspace_v8(
            &project,
            &go_ccg,
            execution,
            full.certification_test_import_inventories().unwrap(),
            selection(),
            launch,
        )
        .unwrap();
    compare_projections(&selected_static, &certified, &observed_certified);
    check_full_suite(&full, &authored_tests);
    reject_incomplete_closure(host, &with_test_only);
    authorize_beta_contract(&project, &go_ccg);
    let cli_args = check_go_only_cli(
        &fixture,
        &project,
        &registration,
        &analysis_registration,
        &go,
        &go_sha,
    );
    check_static_cli(&cli_args);
    verify_paired_execution(&project, cli_args, &fixture.host());
    reject_stale_inputs(&project, &authored_tests, &prepared, &go_ccg, &full);
    assert!(
        run().is_err(),
        "stale v8 workspace receipt must fail before execution"
    );
}

// Refuse at the executor boundary. This checks dispatch only and cannot
// manufacture an execution receipt or receive verification credit.
fn check_provider_binding<'a>(
    host: GoSuiteHost<'_>,
    graph: &fortress_core::audit::RepositoryGoCcgPreparation,
    toolchain: &str,
    inventories: &[fortress_core::go_observation::GoSelectedTestInventory],
    selection: impl Fn() -> fortress_core::audit::GoCertificationWorkspace<'a>,
    launch: impl Fn(&[u8]) -> Result<Vec<u8>, GoObservationError> + Copy,
) {
    use fortress_core::evidence_ingest::{
        ProjectExecutionTrust, ProviderExecutionOutput, RegisteredJUnitRun,
        RegisteredProviderCommand, TrustedProviderExecutor,
    };
    use fortress_core::provider::{ExecutionDescriptor, ExecutionDirectory, ProviderError};
    use fortress_core::runtime_storage::{RunWorkspace, StoragePolicy};

    struct Refuse(usize);
    impl TrustedProviderExecutor for Refuse {
        fn execute(
            &mut self,
            _: &Path,
            _: &RegisteredProviderCommand,
            _: &mut RunWorkspace,
        ) -> Result<ProviderExecutionOutput, ProviderError> {
            self.0 += 1;
            Err(ProviderError::Invalid("dispatch reached".into()))
        }
    }
    let project = host.project_root;
    let scratch = host.scratch_parent;
    let view = fortress_core::audit::compile_state_view_with_workspace_tests(
        project,
        graph,
        toolchain,
        inventories,
        selection(),
        launch,
        8,
        None,
    )
    .unwrap();
    let binding = view.application.unwrap().declaration.binding;
    let mut stale = binding.clone();
    stale.context_ref = digest(b"unselected context");
    let exe = std::env::current_exe().unwrap();
    let sha = file_digest(&exe);
    let command = RegisteredProviderCommand::new(
        "dispatch-control",
        &exe,
        ExecutionDescriptor {
            binary_digest: Some(sha.clone()),
            tool_digest: Some(sha),
            arguments: Some(Vec::new()),
            working_directory: Some(ExecutionDirectory::SubjectRoot),
            inputs: Vec::new(),
            environment_dependencies: Vec::new(),
            dependencies_complete: false,
        },
    )
    .unwrap();
    let trust = ProjectExecutionTrust::authorize(project, &command).unwrap();
    let storage = scratch.join("dispatch-control");
    fs::create_dir(&storage).unwrap();
    let mut executor = Refuse(0);
    for (expected, calls) in [(&stale, 0), (&binding, 1)] {
        let result = RegisteredJUnitRun {
            trust: Some(&trust),
            command: &command,
            expected,
            storage_root: &storage,
            policy: StoragePolicy {
                reserve_bytes: 0,
                retain_shared_compiler: false,
                ..StoragePolicy::default()
            },
        }
        .execute_with_workspace_tests(
            project,
            graph,
            toolchain,
            inventories,
            selection(),
            launch,
            8,
            &mut executor,
        );
        let error = result.err().expect("no execution evidence").to_string();
        assert_eq!(executor.0, calls, "{error}");
        assert!(
            error.contains(if calls == 0 {
                "not the current application binding"
            } else {
                "dispatch reached"
            }),
            "{error}"
        );
    }
}

fn check_toolchain(go: &Path) {
    let version = Command::new(go).arg("version").output().unwrap();
    assert!(version.status.success());
    assert_eq!(
        String::from_utf8_lossy(&version.stdout).trim(),
        "go version go1.22.12 windows/amd64"
    );
}

fn register_workers(
    fixture: &Fixture,
    worker: &Path,
    worker_sha: &str,
    context: &GoBuildContext,
) -> (PathBuf, PathBuf) {
    let mut test_context = context.clone();
    test_context.test_mode = GoBuildTestMode::RequireSeparateTestContext;
    let registration = fixture.host().join("test_registration.json");
    fs::write(
        &registration,
        serde_json::to_vec(&serde_json::json!({
            "$schema": "urn:fortress:host:v1:go-test-registration",
            "schema_version": 1,
            "executable": worker,
            "executable_sha256": worker_sha,
            "toolchain": "go1.22.12",
            "build_context": test_context,
        }))
        .unwrap(),
    )
    .unwrap();
    let analysis_registration = fixture.host().join("analysis_registration.json");
    fs::write(
        &analysis_registration,
        serde_json::to_vec(&serde_json::json!({
            "$schema": "urn:fortress:host:v8:go-workspace-collector-registration",
            "schema_version": 8,
            "executable": worker,
            "executable_sha256": worker_sha,
            "toolchain": "go1.22.12",
            "build_context": context,
        }))
        .unwrap(),
    )
    .unwrap();
    (registration, analysis_registration)
}

fn check_initial_suite(
    fixture: &Fixture,
    workspace: &fortress_core::go_observation::GoNativeWorkspaceObservation,
    mut result: super::GoGovernedSuiteRun,
) {
    let project = fixture.project();
    let selected =
        fortress_core::audit::GoWorkspaceExecutionSource::capture(&project, workspace).unwrap();
    let expected_subject =
        fortress_core::certification::certification_source_digest(selected.source_files());
    assert_eq!(
        result.controlled().selected_certification_source_digest(),
        Some(expected_subject.as_str())
    );
    let prepared = fortress_core::audit::prepare_repository_certification_source(fixture.project());
    assert_eq!(
        prepared
            .as_ref()
            .map(|source| source.digest.as_str())
            .map_err(ToString::to_string),
        Ok(expected_subject.as_str()),
        "ordinary Certification must select the identical source bytes"
    );
    assert_eq!(result.controlled().exit_code(), 0);
    assert_eq!(result.controlled().native_lists().len(), 2);
    assert_eq!(result.controlled().compiled_tests().len(), 2);
    assert!(result.mapped().complete() && result.mapped().fresh() && result.mapped().passed());
    assert_eq!(
        result
            .mapped()
            .tests()
            .iter()
            .map(fortress_core::go_suite::GoGovernedTestResult::id)
            .collect::<Vec<_>>(),
        [
            "T-AF-CERTIFICATION-0001-R01-101",
            "T-AF-CERTIFICATION-0001-R01-102"
        ]
    );
    assert!(
        result
            .mapped()
            .tests()
            .iter()
            .all(|test| test.outcome() == GoTestOutcome::Pass)
    );
    result.controlled.selected_certification_source_digest =
        Some("sha256:substituted-subject".into());
    assert!(
        super::reconcile_observed_go_workspace_suite(
            &project,
            workspace,
            result.controlled(),
            &[],
        )
        .err()
        .is_some_and(|error| error.contains("native Go run differs from selected Snapshot source")),
        "a substituted Certification subject must fail before Test reconciliation"
    );
}

fn install_mixed_sources(fixture: &Fixture) {
    for (path, source) in [
        (
            "beta/Cargo.toml",
            "[package]\nname = \"consumer\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        ),
        (
            "beta/src/lib.rs",
            "/// `T-AF-CERTIFICATION-0001-R01-105`\n/// Fortress classification: infrastructure\n#[test]\nfn rust_consumer() { assert!(accepts(6)); }\npub fn accepts(value: u32) -> bool { value == 6 }\n",
        ),
        (
            "alpha/only/only_test.go",
            "package only\nimport \"testing\"\n// `T-AF-CERTIFICATION-0001-R01-103`\n// Fortress classification: infrastructure\nfunc TestOnly(t *testing.T) {}\n",
        ),
        (
            "beta/external/external_test.go",
            "package external_test\nimport \"testing\"\n// `T-AF-CERTIFICATION-0001-R01-104`\n// Fortress classification: infrastructure\nfunc TestExternal(t *testing.T) {}\n",
        ),
    ] {
        let file = fixture.project().join(path);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, source).unwrap();
    }
}

fn check_inventory(
    authored_tests: &super::GoAuthoredWorkspaceTestObservations,
    project: &Path,
) -> (
    super::GoCertificationTestPreparation,
    Vec<fortress_core::go_observation::GoSelectedTestInventory>,
) {
    assert_eq!(authored_tests.observations().len(), 4);
    let complete_packages = [
        "example.test/alpha".into(),
        "example.test/alpha/only".into(),
        "example.test/beta".into(),
        "example.test/beta/external".into(),
    ];
    assert_eq!(
        authored_tests
            .closure()
            .native()
            .packages()
            .iter()
            .map(super::GoNativeWorkspacePackage::package)
            .collect::<Vec<_>>(),
        complete_packages
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
    );
    let (prepared, inventories) = authored_tests.selected_test_preparation(project).unwrap();
    check_test_compiler_evidence(project, &inventories);
    assert_eq!(prepared.facts().len(), 4);
    assert_eq!(
        prepared.identity().eligible_test_ids,
        [
            "T-AF-CERTIFICATION-0001-R01-101",
            "T-AF-CERTIFICATION-0001-R01-102",
            "T-AF-CERTIFICATION-0001-R01-103",
            "T-AF-CERTIFICATION-0001-R01-104",
        ]
    );
    assert_eq!(
        prepared.source_view_digest(),
        authored_tests.closure().source_view_digest()
    );
    assert_eq!(
        prepared.authority_digest(),
        authored_tests.closure().authority_digest()
    );
    (prepared, inventories)
}

fn check_projection(
    prepared: &super::GoCertificationTestPreparation,
    project: &Path,
) -> fortress_core::audit::RepositoryGoCcgPreparation {
    let go_ccg = fortress_core::audit::compile_repository_go_ccg(
        project,
        prepared.facts(),
        prepared.identity(),
        prepared.source_view_digest(),
        prepared.authority_digest(),
    )
    .unwrap();
    let tests = go_ccg.ccg().observed_tests().unwrap();
    assert_eq!(tests.len(), 5);
    let rust = tests
        .iter()
        .find(|fact| fact.path() == "beta/src/lib.rs")
        .unwrap();
    assert_eq!(rust.id(), "T-AF-CERTIFICATION-0001-R01-105");
    assert!(
        !go_ccg
            .source()
            .eligible_test_ids
            .iter()
            .any(|id| id == rust.id())
    );
    assert_eq!(go_ccg.source(), prepared.identity());
    assert_eq!(go_ccg.source_view_digest(), prepared.source_view_digest());
    assert_eq!(go_ccg.authority_digest(), prepared.authority_digest());
    let projection =
        fortress_core::audit::compile_repository_go_projection_bundle(project, &go_ccg).unwrap();
    assert_eq!(projection.source_ref, prepared.identity().digest);
    let projected_ccg: serde_json::Value = serde_json::from_str(
        projection
            .projections
            .get("_info/contract_coherency_graph.json")
            .unwrap(),
    )
    .unwrap();
    let projected = projected_ccg["verification"]["observed_tests"]
        .as_array()
        .unwrap();
    assert_eq!(projected.len(), 5);
    assert!(projected.iter().any(|row| row["id"] == rust.id()
        && row["path"] == rust.path()
        && row["symbol"] == rust.symbol()));
    let audit: serde_json::Value = serde_json::from_str(&projection.audit_json).unwrap();
    assert!(audit["summary"]["unsupported"].as_u64().unwrap() > 0);
    go_ccg
}

fn check_certification(
    full: &super::GoGovernedSuiteRun,
    prepared: &super::GoCertificationTestPreparation,
    project: &Path,
    go_ccg: &fortress_core::audit::RepositoryGoCcgPreparation,
) -> (
    fortress_core::certification::GoSuiteExecution,
    fortress_core::audit::RepositoryCertificationBundle,
) {
    let execution = full.certification_suite_execution().unwrap();
    assert_eq!(execution.tests.len(), 4);
    assert_eq!(
        execution.eligible_test_ids,
        prepared.identity().eligible_test_ids
    );
    assert_eq!(
        execution.test_inventory_digest,
        prepared.identity().test_inventory_digest
    );
    assert_eq!(
        execution.certification_source_digest,
        prepared.identity().digest
    );
    assert_eq!(execution.source_view_digest, prepared.source_view_digest());
    assert_eq!(execution.authority_digest, prepared.authority_digest());
    assert_eq!(
        execution.certification_source_digest,
        full.controlled()
            .selected_certification_source_digest()
            .unwrap()
    );
    assert!(execution.canonical_unfiltered && execution.outcome.passed);
    let certified = fortress_core::audit::compile_repository_go_certification_bundle(
        project,
        go_ccg,
        execution.clone(),
    )
    .unwrap();
    assert_eq!(
        certified.products().certification.status(),
        fortress_core::certification::CertificationStatus::Missing,
        "unsupported Go semantics must remain a missing certification obligation"
    );
    assert!(
        certified
            .products()
            .evidence_graph
            .to_json_pretty()
            .unwrap()
            .contains("go_workspace_suite_execution")
    );
    (execution, certified)
}

fn reject_mismatched_build(
    project: &Path,
    go_ccg: &fortress_core::audit::RepositoryGoCcgPreparation,
    full: &super::GoGovernedSuiteRun,
    execution: &fortress_core::certification::GoSuiteExecution,
    mut workspace: fortress_core::audit::GoCertificationWorkspace<'_>,
) {
    workspace.build_context.custom_tags = vec!["enterprise".into()];
    assert!(
        fortress_core::audit::compile_repository_go_certification_bundle_with_workspace_v8(
            project,
            go_ccg,
            execution.clone(),
            full.certification_test_import_inventories().unwrap(),
            workspace,
            |_| panic!("mismatched build context must fail before native observation"),
        )
        .is_err()
    );
}

fn compare_projections(
    selected_static: &fortress_core::audit::RepositoryProjectionBundle,
    certified: &fortress_core::audit::RepositoryCertificationBundle,
    observed_certified: &fortress_core::audit::RepositoryCertificationBundle,
) {
    for (name, bytes) in &selected_static.projections {
        assert_eq!(
            observed_certified.projections().get(name),
            Some(bytes),
            "{name}"
        );
    }
    assert_eq!(
        observed_certified.products().certification.status(),
        fortress_core::certification::CertificationStatus::Fail,
        "native Go dependency observation must expose the undeclared cross-Module import"
    );
    let observed_audit: serde_json::Value =
        serde_json::from_str(observed_certified.audit_json()).unwrap();
    assert_eq!(
        observed_audit["findings"][0]["rule_id"],
        "ARCH-REALIZATION-001"
    );
    assert_eq!(
        observed_audit["findings"][0]["enforcement_eligibility"],
        "BLOCK_SUPPORTED"
    );
    assert_eq!(
        observed_audit["findings"][0]["location"]["path"],
        "beta/beta_test.go"
    );
    assert!(
        observed_audit["findings"][0]["message"]
            .as_str()
            .unwrap()
            .contains("AF-GO-BETA-0001 -> AF-GO-ALPHA-0001")
    );
    let static_psm = certified
        .projections()
        .get("_info/program_semantic_model.json")
        .unwrap();
    let observed_psm = observed_certified
        .projections()
        .get("_info/program_semantic_model.json")
        .unwrap();
    assert_ne!(observed_psm, static_psm);
    assert!(observed_psm.contains("example.test/alpha"));
}

fn check_full_suite(
    full: &super::GoGovernedSuiteRun,
    authored_tests: &super::GoAuthoredWorkspaceTestObservations,
) {
    let only = &authored_tests.observations()[1];
    let external = &authored_tests.observations()[3];
    assert_eq!(full.controlled().exit_code(), 0);
    assert_eq!(full.controlled().compiled_tests().len(), 4);
    let only_inventory = only
        .reconcile_native_selected_files(full.controlled().native_lists()[1].raw_json(), 0)
        .unwrap();
    let external_inventory = external
        .reconcile_native_selected_files(full.controlled().native_lists()[3].raw_json(), 0)
        .unwrap();
    assert_eq!(
        only_inventory
            .tests()
            .iter()
            .map(fortress_core::go_observation::GoSelectedTest::name)
            .collect::<Vec<_>>(),
        ["TestOnly"]
    );
    assert_eq!(
        external_inventory
            .tests()
            .iter()
            .map(fortress_core::go_observation::GoSelectedTest::name)
            .collect::<Vec<_>>(),
        ["TestExternal"]
    );
    let report = String::from_utf8_lossy(full.controlled().report());
    assert!(report.contains("TestOnly") && report.contains("TestExternal"));
    assert!(full.mapped().complete() && full.mapped().fresh() && full.mapped().passed());
    assert_eq!(
        full.mapped()
            .tests()
            .iter()
            .map(fortress_core::go_suite::GoGovernedTestResult::id)
            .collect::<Vec<_>>(),
        [
            "T-AF-CERTIFICATION-0001-R01-101",
            "T-AF-CERTIFICATION-0001-R01-102",
            "T-AF-CERTIFICATION-0001-R01-103",
            "T-AF-CERTIFICATION-0001-R01-104",
        ]
    );
    assert!(
        full.mapped()
            .tests()
            .iter()
            .all(|test| test.outcome() == GoTestOutcome::Pass)
    );
}

fn authorize_beta_contract(
    project: &Path,
    go_ccg: &fortress_core::audit::RepositoryGoCcgPreparation,
) {
    write_beta_contract(project);
    assert!(
        fortress_core::audit::compile_repository_go_projection_bundle(project, go_ccg).is_err()
    );
}

fn write_beta_contract(project: &Path) {
    let alpha_contract = project.join("_data/logical_modules/alpha/contract.json");
    let alpha_bytes = fs::read_to_string(&alpha_contract).unwrap();
    let provides = concat!(
        "  \"provides\": [\n",
        "    {\n",
        "      \"id\": \"CAP-GO-ALPHA\",\n",
        "      \"version\": \"0.1.0\",\n",
        "      \"visibility\": \"project\"\n",
        "    }\n",
        "  ],"
    );
    assert!(alpha_bytes.contains("  \"provides\": [],"));
    fs::write(
        &alpha_contract,
        alpha_bytes.replace("  \"provides\": [],", provides),
    )
    .unwrap();
    let beta_contract = project.join("_data/logical_modules/beta/contract.json");
    let beta_bytes = fs::read_to_string(&beta_contract).unwrap();
    let requires = concat!(
        "  \"requires\": [\n",
        "    {\n",
        "      \"provider\": \"AF-GO-ALPHA-0001\",\n",
        "      \"capability\": \"CAP-GO-ALPHA\",\n",
        "      \"version\": \"^0.1.0\"\n",
        "    }\n",
        "  ],"
    );
    assert!(beta_bytes.contains("  \"requires\": [],"));
    // Exercise application claim binding alongside the separate Test inventory.
    // A Go graph must not change the canonical context digest seen by Certification.
    let mut beta: serde_json::Value =
        serde_json::from_str(&beta_bytes.replace("  \"requires\": [],", requires)).unwrap();
    beta["$schema"] = serde_json::json!("urn:fortress:schema:v3:module-contract");
    beta["schema_version"] = serde_json::json!(3);
    beta["provides"] = serde_json::json!([{
        "id":"CAP-GO-BETA", "version":"0.1.0", "visibility":"project"
    }]);
    bind_beta_testing_module(project);
    // Both declarations are required. Only the Go Test will actually execute.
    beta["features"] = serde_json::json!([{
        "id": "AF-CERTIFICATION-0001", "version": "0.1.0",
        "requirements": [{
            "id": "AF-CERTIFICATION-0001-R01",
            "statement": "Beta forwards Alpha's doubled value and accepts six for input three.",
            "tests": ["T-AF-CERTIFICATION-0001-R01-102", "T-AF-CERTIFICATION-0001-R01-105"]
        }]
    }]);
    for relative in ["beta/beta_test.go", "beta/tests/consumer.rs"] {
        let path = project.join(relative);
        let source = fs::read_to_string(&path).unwrap();
        fs::write(
            path,
            source.replace(
                "Fortress classification: infrastructure",
                "Fortress requirement: AF-CERTIFICATION-0001-R01",
            ),
        )
        .unwrap();
    }
    beta["semantic_policy"] = serde_json::json!({
        "default": "UNDECLARED",
        "capabilities": {"allow": [], "deny": []},
        "effects": {"allow": ["environment.read"], "deny": []}
    });
    let beta: fortress_core::contract_coherency::ModuleContract =
        serde_json::from_value(beta).unwrap();
    fs::write(&beta_contract, beta.to_canonical_json().unwrap()).unwrap();
}

fn check_go_only_cli(
    fixture: &Fixture,
    project: &Path,
    registration: &Path,
    analysis_registration: &Path,
    go: &Path,
    go_sha: &str,
) -> Vec<String> {
    let incomplete_host = vec![
        project.to_string_lossy().into_owned(),
        "--go-host".into(),
        registration.to_string_lossy().into_owned(),
    ];
    assert!(crate::parse_certification_arguments(&incomplete_host).is_err());
    let analysis_only = vec![
        project.to_string_lossy().into_owned(),
        "--go-analysis-host".into(),
        analysis_registration.to_string_lossy().into_owned(),
    ];
    assert!(crate::parse_certification_arguments(&analysis_only).is_err());
    let mut cli_output = Vec::new();
    let mut cli_error = Vec::new();
    let cli_audit_path = fixture.host().join("certification_audit.json");
    let cli_args = vec![
        "certify".into(),
        project.to_string_lossy().into_owned(),
        "--go-host".into(),
        registration.to_string_lossy().into_owned(),
        "--go-tool".into(),
        go.to_string_lossy().into_owned(),
        "--go-tool-sha".into(),
        go_sha.to_owned(),
        "--go-scratch".into(),
        fixture.host().to_string_lossy().into_owned(),
        "--go-analysis-host".into(),
        analysis_registration.to_string_lossy().into_owned(),
        "--audit-output".into(),
        cli_audit_path.to_string_lossy().into_owned(),
        "--format".into(),
        "json".into(),
    ];
    assert_eq!(
        crate::run(cli_args.clone(), &mut cli_output, &mut cli_error).unwrap(),
        crate::EXIT_VIOLATION,
        "{}",
        String::from_utf8_lossy(&cli_error),
    );
    let cli_certificate: serde_json::Value = serde_json::from_slice(&cli_output).unwrap();
    assert_eq!(cli_certificate["status"], "MISSING", "{cli_certificate}");
    assert!(
        cli_certificate["obligations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["subject"] == "CONTRACT-COHERENCY-001" && row["status"] == "PASS")
    );
    let requirement = cli_certificate["obligations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["subject"] == "AF-CERTIFICATION-0001-R01")
        .unwrap();
    assert_eq!(requirement["status"], "MISSING");
    let reason = requirement["reason"].as_str().unwrap();
    assert!(reason.contains("T-AF-CERTIFICATION-0001-R01-105"));
    assert!(!reason.contains("T-AF-CERTIFICATION-0001-R01-102"));
    let certificate = serde_json::from_slice(&cli_output).unwrap();
    let mut review = Vec::new();
    crate::write_certification_summary(&mut review, &certificate, true, false, &[]).unwrap();
    let review = String::from_utf8(review).unwrap();
    assert!(review.contains("Executed the Go workspace suite"));
    assert!(review.contains("cross-language behavior require separate evidence"));
    assert!(review.contains(certificate.certification_digest()));
    assert!(certificate.obligations().iter().any(|item| {
        item.status == fortress_core::certification::CertificationStatus::Missing
            && review.contains(&format!("MISSING {} ", item.subject))
    }));
    let cli_audit: serde_json::Value =
        serde_json::from_slice(&fs::read(cli_audit_path).unwrap()).unwrap();
    for id in ["ARCH-REALIZATION-001", "SOURCE-PROFILE-001"] {
        assert!(
            cli_audit["rules"]
                .as_array()
                .unwrap()
                .iter()
                .any(|rule| { rule["rule_id"] == id && rule["state"] == "PASSED" }),
            "{id} must cover selected production and Test files"
        );
    }
    assert!(
        cli_audit["findings"]
            .as_array()
            .unwrap()
            .iter()
            .all(|finding| { finding["rule_id"] != "ARCH-REALIZATION-001" })
    );
    let phases = String::from_utf8_lossy(&cli_error);
    assert!(phases.contains("canonical_unfiltered_go_suite"));
    assert!(!phases.contains("canonical_unfiltered_rust_suite"));
    cli_args
}

fn check_mixed_impact(mut args: Vec<String>) {
    let previous = Fixture::new();
    install_mixed_sources(&previous);
    write_beta_contract(&previous.project());
    let path = previous.project().join("beta/beta_test.go");
    let bytes = fs::read_to_string(&path).unwrap();
    assert!(bytes.contains("beta.Use(3)"));
    // The previous assertion is wrong but type-correct. A static review
    // must report the Test change without running either suite.
    fs::write(&path, bytes.replace("beta.Use(3)", "beta.Use(4)")).unwrap();
    args[0] = "affected".into();
    args.extend([
        "--from".into(),
        previous.project().to_string_lossy().into_owned(),
    ]);
    let mut output = Vec::new();
    let mut diagnostics = Vec::new();
    let status = crate::run(args, &mut output, &mut diagnostics).unwrap();
    assert_eq!(
        status,
        crate::EXIT_SUCCESS,
        "{}",
        String::from_utf8_lossy(&diagnostics)
    );
    assert!(!String::from_utf8_lossy(&diagnostics).contains("canonical_unfiltered"));
    let report: serde_json::Value = serde_json::from_slice(&output).unwrap();
    let changes = report["input_changes"].as_array().unwrap();
    assert_eq!(changes.len(), 1, "{changes:?}");
    assert_eq!(changes[0]["current_path"], "beta/beta_test.go");
    let affected = report["affected"].as_array().unwrap();
    for id in [
        "source:beta/beta_test.go",
        "module:TEST-GO-BETA-0001",
        "verification:test:AF-CERTIFICATION-0001-R01:T-AF-CERTIFICATION-0001-R01-102",
        "verification:test:AF-CERTIFICATION-0001-R01:T-AF-CERTIFICATION-0001-R01-105",
        "verification:requirement:AF-CERTIFICATION-0001-R01",
        "evidence:repository",
        "projection:ccg",
        "certification:full-snapshot",
    ] {
        assert!(affected.iter().any(|row| row["id"] == id), "{id}");
    }
    for id in ["source:beta/tests/consumer.rs", "source:alpha/alpha.go"] {
        assert!(
            report["reusable"]
                .as_array()
                .unwrap()
                .iter()
                .any(|item| item == id),
            "{id}"
        );
    }
}

fn check_static_projection(mut args: Vec<String>, source: &serde_json::Value) {
    let scratch = args.iter().position(|arg| arg == "--go-scratch").unwrap();
    let dir = std::path::Path::new(&args[scratch + 1]).join("static-projections");
    args[0] = "projections".into();
    args.extend(["--output-dir".into(), dir.to_string_lossy().into_owned()]);
    let mut output = Vec::new();
    let mut diagnostics = Vec::new();
    let status = crate::run(args, &mut output, &mut diagnostics).unwrap();
    assert_eq!(
        status,
        crate::EXIT_SUCCESS,
        "{}",
        String::from_utf8_lossy(&diagnostics)
    );
    let report: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(&report["source_ref"], source);
    assert_eq!(report["execution"], "NOT_RUN");
    assert_eq!(report["certification"], "NOT_ISSUED");
    assert!(dir.join("source_artifact_model.json").is_file());
    assert!(!String::from_utf8_lossy(&diagnostics).contains("canonical_unfiltered"));
}

fn check_static_cli(cli_args: &[String]) {
    let mut state_args = cli_args.to_vec();
    state_args[0] = "state-view".into();
    for flag in &mut state_args {
        match flag.as_str() {
            "--go-host" => *flag = "--go-test-host".into(),
            "--go-analysis-host" => *flag = "--go-host".into(),
            _ => {}
        }
    }
    let audit = state_args
        .iter()
        .position(|arg| arg == "--audit-output")
        .unwrap();
    state_args.drain(audit..audit + 2);
    let mut state = Vec::new();
    let mut diagnostics = Vec::new();
    let status = crate::run(state_args.clone(), &mut state, &mut diagnostics).unwrap();
    assert_eq!(
        status,
        crate::EXIT_SUCCESS,
        "{}",
        String::from_utf8_lossy(&diagnostics)
    );
    let view: serde_json::Value = serde_json::from_slice(&state).unwrap();
    assert!(view["application"]["assessment"].is_object());
    assert!(!String::from_utf8_lossy(&diagnostics).contains("canonical_unfiltered"));
    check_static_projection(state_args.clone(), &view["source_ref"]);
    check_mixed_impact(state_args.clone());
    state_args[0] = "transition".into();
    state_args.insert(1, "capture".into());
    let mut captured = Vec::new();
    let status = crate::run(state_args, &mut captured, &mut diagnostics).unwrap();
    assert_eq!(
        status,
        crate::EXIT_SUCCESS,
        "{}",
        String::from_utf8_lossy(&diagnostics)
    );
    let endpoint: serde_json::Value = serde_json::from_slice(&captured).unwrap();
    assert_eq!(endpoint["view"], view);
    let inputs = endpoint["assets"]["inputs"].as_array().unwrap();
    let input = |path: &str| inputs.iter().find(|i| i["path"] == path).unwrap();
    for path in ["beta/beta_test.go", "beta/tests/consumer.rs"] {
        assert_eq!(
            input(path)["scope_refs"],
            serde_json::json!(["TEST-GO-BETA-0001"])
        );
    }
    for path in ["go.work", "alpha/go.mod", "beta/go.mod"] {
        assert_eq!(
            input(path)["roles"]["AUTHORITY"],
            input(path)["content_ref"]
        );
    }
}

fn reject_stale_inputs(
    project: &Path,
    authored_tests: &super::GoAuthoredWorkspaceTestObservations,
    prepared: &super::GoCertificationTestPreparation,
    go_ccg: &fortress_core::audit::RepositoryGoCcgPreparation,
    full: &super::GoGovernedSuiteRun,
) {
    fs::write(project.join("alpha/alpha.go"), b"package alpha\n").unwrap();
    assert!(
        authored_tests
            .certification_test_preparation(project)
            .is_err(),
        "changed source must invalidate prepared Go Test inventory"
    );
    assert!(
        fortress_core::audit::compile_repository_go_ccg(
            project,
            prepared.facts(),
            prepared.identity(),
            prepared.source_view_digest(),
            prepared.authority_digest(),
        )
        .is_err(),
        "changed source must invalidate Go CCG preparation"
    );
    assert!(
        fortress_core::audit::compile_repository_go_projection_bundle(project, go_ccg).is_err(),
        "changed source must invalidate Go Snapshot projections"
    );
    assert!(
        super::reconcile_authored_go_workspace_suite(project, authored_tests, full.controlled(),)
            .is_err(),
        "changed source must invalidate complete governed Go outcomes"
    );
}

fn workspace_inputs() -> (GoBuildContext, [GoWorkspaceMember<'static>; 2]) {
    let context = GoBuildContext {
        compiler: "gc".into(),
        release_minor: 22,
        cgo_enabled: false,
        test_mode: GoBuildTestMode::ProductionOnly,
        custom_tags: Vec::new(),
        tool_tags: vec!["amd64.v1".into()],
    };
    let members = [
        GoWorkspaceMember {
            directory: "alpha",
            module_path: "example.test/alpha",
        },
        GoWorkspaceMember {
            directory: "beta",
            module_path: "example.test/beta",
        },
    ];
    (context, members)
}

fn workspace_selection<'a>(
    members: &'a [GoWorkspaceMember<'a>],
    context: &GoBuildContext,
    pin: &'a GoCollectorPin<'a>,
) -> fortress_core::audit::GoCertificationWorkspace<'a> {
    fortress_core::audit::GoCertificationWorkspace {
        selected: GoWorkspaceSelection {
            workspace_path: "go.work",
            members,
            entry_path: "example.test/alpha",
            target_os: "windows",
            target_arch: "amd64",
            comparison: None,
        },
        build_context: context.clone(),
        collector: pin,
    }
}

fn run_workspace_worker(
    worker: &Path,
    scratch: &Path,
    worker_sha: &str,
    bytes: &[u8],
) -> Result<Vec<u8>, GoObservationError> {
    let (answer, status) = crate::verifier_process::run_pinned_input(
        worker_command(worker, scratch),
        bytes.to_vec(),
        Duration::from_secs(10),
        worker_sha,
    )
    .map_err(|error| GoObservationError::Execution(error.code))?;
    if status != 0 {
        return Err(GoObservationError::Execution("worker failed".into()));
    }
    Ok(answer)
}

fn reject_incomplete_closure(
    host: GoSuiteHost<'_>,
    with_test_only: &fortress_core::go_observation::GoNativeWorkspaceObservation,
) {
    assert!(
        super::execute_observed_go_workspace_suite(host, with_test_only)
            .err()
            .is_some_and(|error| error
                .contains("v8 workspace selection does not cover native Go package closure"))
    );
}

/// `T-GO-CONTROLLED-SUITE-003`
/// Fortress classification: infrastructure
#[test]
fn test_only_internal_and_external_packages_match_native_selection() {
    let go = PathBuf::from(r"C:\Program Files\Go\bin\go.exe");
    if !go.is_file() {
        return;
    }
    let version = Command::new(&go).arg("version").output().unwrap();
    assert_eq!(
        String::from_utf8_lossy(&version.stdout).trim(),
        "go version go1.22.12 windows/amd64"
    );
    let fixture = Fixture::new();
    let project = fixture.project();
    let host = fixture.host();
    let native_project = prepare_test_only_packages(&project, &host);
    let worker = build_worker(&go, &host);
    let worker_sha = file_digest(&worker);
    let go_sha = file_digest(&go);
    let supervisor_sha = digest(b"fortress-go-test-only-selection-v1");
    let pin = GoCollectorPin {
        executable_sha256: &worker_sha,
        supervisor_context_sha256: &supervisor_sha,
        go_toolchain: "go1.22.12",
    };
    let context = GoBuildContext {
        compiler: "gc".into(),
        release_minor: 22,
        cgo_enabled: false,
        test_mode: GoBuildTestMode::RequireSeparateTestContext,
        custom_tags: Vec::new(),
        tool_tags: vec!["amd64.v1".into()],
    };
    for (directory, package, test) in [
        ("alpha/only", "example.test/alpha/only", "TestOnly"),
        (
            "beta/external",
            "example.test/beta/external",
            "TestExternal",
        ),
    ] {
        let observation = observe_go_native_tests(
            &project,
            GoPackageSelection {
                directory,
                package_path: package,
                go_version: "go1.22",
                target_os: "windows",
                target_arch: "amd64",
            },
            context.clone(),
            &pin,
            |request| run_test_worker(&worker, &host, &worker_sha, request),
        )
        .unwrap();
        verify_test_only_profile(&observation, test);
        let mut command = super::go_command(&go, &native_project, &host);
        command.args(["list", "-json", package]);
        let (native, status) = super::run_go(command, &go_sha, 4 * 1024 * 1024, false).unwrap();
        let inventory = observation
            .reconcile_native_selected_files(&native, i32::from(status))
            .unwrap();
        assert_eq!(inventory.package_path(), package);
        assert_eq!(inventory.tests().len(), 1);
        assert_eq!(inventory.tests()[0].name(), test);
        let mut substituted: serde_json::Value = serde_json::from_slice(&native).unwrap();
        substituted["Name"] = serde_json::json!("substituted");
        assert!(
            observation
                .reconcile_native_selected_files(&serde_json::to_vec(&substituted).unwrap(), 0)
                .is_err()
        );
    }
    fs::write(
        project.join("alpha/only/conflict_test.go"),
        b"package conflict\nimport \"testing\"\nfunc TestConflict(t *testing.T) {}\n",
    )
    .unwrap();
    let refused = observe_go_native_tests(
        &project,
        GoPackageSelection {
            directory: "alpha/only",
            package_path: "example.test/alpha/only",
            go_version: "go1.22",
            target_os: "windows",
            target_arch: "amd64",
        },
        context,
        &pin,
        |request| run_test_worker(&worker, &host, &worker_sha, request),
    )
    .unwrap();
    let refusal = serde_json::to_value(&refused).unwrap();
    assert_eq!(
        refusal["observation"]["diagnostic"],
        "CONFLICTING_TEST_ONLY_PACKAGES"
    );
}

fn prepare_test_only_packages(project: &Path, host: &Path) -> PathBuf {
    let native_project = host.join("native");
    for marker in ["go.work", "alpha/go.mod", "beta/go.mod"] {
        fs::remove_file(project.join(marker)).unwrap();
    }
    fs::create_dir_all(native_project.join("alpha")).unwrap();
    fs::create_dir_all(native_project.join("beta")).unwrap();
    fs::write(
        native_project.join("go.work"),
        b"go 1.22\n\nuse (\n ./alpha\n ./beta\n)\n",
    )
    .unwrap();
    fs::write(
        native_project.join("alpha/go.mod"),
        b"module example.test/alpha\n\ngo 1.22\n",
    )
    .unwrap();
    fs::write(
        native_project.join("beta/go.mod"),
        b"module example.test/beta\n\ngo 1.22\n",
    )
    .unwrap();
    for (path, source) in [
        (
            "alpha/only/only_test.go",
            "package only\nimport \"testing\"\ntype helper struct{}\ntype alias = helper\ntype contract interface{ value() int }\nconst first, second = 1, 2\nvar instance helper\nfunc (helper) value() int { return first }\nfunc answer() int { return instance.value() }\nfunc TestOnly(t *testing.T) { if 1+1 != 2 { t.Fatal(\"wrong\") } }\n",
        ),
        (
            "beta/external/external_test.go",
            "package external_test\nimport \"testing\"\nfunc TestExternal(t *testing.T) { if 2+2 != 4 { t.Fatal(\"wrong\") } }\n",
        ),
    ] {
        let file = project.join(path);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, source).unwrap();
        let native_file = native_project.join(path);
        fs::create_dir_all(native_file.parent().unwrap()).unwrap();
        fs::write(native_file, source).unwrap();
    }
    for directory in ["cache", "temp", "modules", "gopath", "telemetry"] {
        fs::create_dir_all(host.join(directory)).unwrap();
    }
    native_project
}

fn verify_test_only_profile(
    observation: &fortress_core::go_observation::GoNativeTestObservation,
    test: &str,
) {
    let receipt = serde_json::to_value(observation).unwrap();
    let declarations = receipt["observation"]["selection"][0]["source_declarations"]
        .as_array()
        .unwrap();
    let kinds = declarations
        .iter()
        .map(|row| row["kind"].as_str().unwrap())
        .collect::<Vec<_>>();
    if test == "TestOnly" {
        assert_eq!(
            kinds,
            [
                "TYPE_STRUCT",
                "TYPE_ALIAS",
                "TYPE_INTERFACE",
                "CONSTANT_DECLARATION",
                "CONSTANT_DECLARATION",
                "VARIABLE_DECLARATION",
                "METHOD_DECLARATION",
                "FUNCTION_DECLARATION",
                "FUNCTION_DECLARATION"
            ]
        );
        assert_eq!(
            declarations
                .iter()
                .filter(|row| row.get("body").is_some())
                .count(),
            3
        );
    } else {
        assert_eq!(kinds, ["FUNCTION_DECLARATION"]);
    }
}

fn run_test_worker(
    worker: &Path,
    host: &Path,
    worker_sha: &str,
    request: &[u8],
) -> Result<Vec<u8>, GoObservationError> {
    let mut command = Command::new(worker);
    command
        .arg("--observe-go-tests")
        .env_clear()
        .current_dir(host)
        .env("GOMAXPROCS", "2")
        .env("GODEBUG", "gotypesalias=0")
        .env("GOMEMLIMIT", "128MiB");
    if let Some(root) = std::env::var_os("SystemRoot") {
        command.env("SystemRoot", root);
    }
    let (answer, status) = crate::verifier_process::run_pinned_input(
        command,
        request.to_vec(),
        Duration::from_secs(10),
        worker_sha,
    )
    .map_err(|error| GoObservationError::Execution(error.code))?;
    if status != 0 {
        return Err(GoObservationError::Execution("worker failed".into()));
    }
    Ok(answer)
}

/// `T-GO-CONTROLLED-SUITE-005`
/// Fortress classification: infrastructure
#[test]
fn static_test_compilation_checks_bodies_without_running_initializers() {
    let Some(go) = super::test_go_executable() else {
        return;
    };
    let fixture = Fixture::new();
    let project = fixture.project();
    let scratch = fixture.host();
    let pin = file_digest(&go);
    let host = GoSuiteHost {
        project_root: &project,
        go_executable: &go,
        go_sha256: &pin,
        scratch_parent: &scratch,
    };
    let path = project.join("beta/beta_test.go");
    let source = r#"package beta_test
import ("testing"; "example.test/beta")
func init() { panic("static analysis executed test code") }
func TestUse(t *testing.T) { if beta.Use(2) != 4 { t.Fatal("wrong") } }
"#;
    fs::write(&path, source).unwrap();
    let selected = observe_authored_go_workspace_packages(host).unwrap();
    selected.native().check_test_bodies(host).unwrap();
    fs::write(&path, source.replace("beta.Use(2)", "beta.Use(true)")).unwrap();
    assert!(
        selected
            .native()
            .check_test_bodies(host)
            .unwrap_err()
            .contains("differs from selected source")
    );
    let changed = observe_authored_go_workspace_packages(host).unwrap();
    assert!(
        changed
            .native()
            .check_test_bodies(host)
            .unwrap_err()
            .contains("native test compilation failed for example.test/beta")
    );
    assert!(fs::read_dir(&scratch).unwrap().next().is_none());
}

/// `T-GO-CONTROLLED-SUITE-004`
/// Fortress classification: infrastructure
#[test]
fn pinned_module_patterns_discover_complete_native_package_set() {
    let go = PathBuf::from(r"C:\Program Files\Go\bin\go.exe");
    if !go.is_file() {
        return;
    }
    let version = Command::new(&go).arg("version").output().unwrap();
    assert_eq!(
        String::from_utf8_lossy(&version.stdout).trim(),
        "go version go1.22.12 windows/amd64"
    );
    let fixture = Fixture::new();
    let project = fixture.project();
    let host = fixture.host();
    add_test_only_packages(&project);
    let authored = GoWorkspaceAuthoredSource::capture(&project).unwrap();
    assert_eq!(
        authored
            .modules()
            .iter()
            .map(|m| (m.directory(), m.module_path()))
            .collect::<Vec<_>>(),
        [
            ("alpha", "example.test/alpha"),
            ("beta", "example.test/beta")
        ]
    );
    assert!(
        authored
            .source_files()
            .contains_key("alpha/only/only_test.go")
    );
    assert!(
        authored
            .source_files()
            .contains_key("beta/external/external_test.go")
    );
    authored.revalidate().unwrap();
    let go_sha = file_digest(&go);
    let run = |modules: &[String]| {
        observe_native_go_workspace_packages(
            GoSuiteHost {
                project_root: &project,
                go_executable: &go,
                go_sha256: &go_sha,
                scratch_parent: &host,
            },
            modules,
        )
    };
    let modules = ["example.test/alpha".into(), "example.test/beta".into()];
    let closure = run(&modules).unwrap();
    assert_eq!(closure.toolchain(), "go version go1.22.12 windows/amd64");
    assert_eq!(closure.tool_digest(), go_sha);
    assert_eq!(closure.modules().len(), 2);
    for module in closure.modules() {
        assert_eq!(module.digest(), digest(module.raw_json()));
    }
    assert_eq!(
        closure
            .packages()
            .iter()
            .map(|package| (package.package(), package.test_only()))
            .collect::<Vec<_>>(),
        [
            ("example.test/alpha", false),
            ("example.test/alpha/only", true),
            ("example.test/beta", false),
            ("example.test/beta/external", true),
        ]
    );
    assert_eq!(
        closure.packages()[1].internal_test_files(),
        ["only_test.go"]
    );
    assert_eq!(
        closure.packages()[3].external_test_files(),
        ["external_test.go"]
    );
    assert!(run(&["example.test/alpha/../beta".into()]).is_err());
    let joined = observe_authored_go_workspace_packages(GoSuiteHost {
        project_root: &project,
        go_executable: &go,
        go_sha256: &go_sha,
        scratch_parent: &host,
    })
    .unwrap();
    assert_eq!(joined.source_view_digest(), authored.source_view_digest());
    assert_eq!(joined.authority_digest(), authored.authority_digest());
    assert_eq!(joined.native().packages().len(), 4);
    assert_eq!(joined.native().packages()[1].module_directory(), "alpha");
    assert_eq!(joined.native().packages()[1].directory(), "alpha/only");
    assert!(joined.native().packages()[1].test_only());
    fs::write(project.join("go.work"), "go 1.22\n\nuse (\n ./alpha\n)\n").unwrap();
    assert!(authored.revalidate().is_err());
    let reduced = GoWorkspaceAuthoredSource::capture(&project).unwrap();
    assert_eq!(reduced.modules().len(), 1);
}

fn add_test_only_packages(project: &Path) {
    for (path, source) in [
        (
            "alpha/only/only_test.go",
            "package only\nimport \"testing\"\nfunc TestOnly(t *testing.T) {}\n",
        ),
        (
            "beta/external/external_test.go",
            "package external_test\nimport \"testing\"\nfunc TestExternal(t *testing.T) {}\n",
        ),
    ] {
        let file = project.join(path);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, source).unwrap();
    }
}

fn bind_beta_testing_module(project: &std::path::Path) {
    let path = project.join("beta/src/lib.rs");
    let source = fs::read_to_string(&path).unwrap();
    let (checks, body) = source.split_once("pub fn accepts").unwrap();
    fs::write(path, format!("pub fn accepts{body}")).unwrap();
    fs::create_dir_all(project.join("beta/tests")).unwrap();
    fs::write(
        project.join("beta/tests/consumer.rs"),
        format!("use consumer::accepts;\n{checks}"),
    )
    .unwrap();
    let contract = "_data/logical_modules/beta/testing/contract.json";
    let testing: fortress_core::contract_coherency::ModuleContract = serde_json::from_value(serde_json::json!({
        "$schema":"urn:fortress:schema:v2:module-contract", "schema_version":2,
        "id":"TEST-GO-BETA-0001","display_name":"Beta Testing",
        "provides":[], "requires":[
            {"provider":"AF-GO-ALPHA-0001","capability":"CAP-GO-ALPHA","version":"^0.1.0"},
            {"provider":"AF-GO-BETA-0001","capability":"CAP-GO-BETA","version":"^0.1.0"}
        ],
        "relationships":[{"type":"verifies","target":"AF-GO-BETA-0001","subjects":["AF-CERTIFICATION-0001"]}],
        "constraints":[],"guarantees":[],"features":[],"behavior":[]
    })).unwrap();
    fs::create_dir_all(project.join(contract).parent().unwrap()).unwrap();
    fs::write(project.join(contract), testing.to_canonical_json().unwrap()).unwrap();
    let config = project.join("__fortress/.fsconfig");
    let mut doc: serde_json::Value = serde_json::from_slice(&fs::read(&config).unwrap()).unwrap();
    doc["logical_modules"].as_array_mut().unwrap().push(serde_json::json!({
        "bindings":[{"kind":"file","path":"beta/beta_test.go"},{"kind":"file","path":"beta/tests/consumer.rs"}],
        "contract":contract,"module":"TEST-GO-BETA-0001","parent":"AF-GO-BETA-0001"
    }));
    fs::write(config, serde_json::to_vec(&doc).unwrap()).unwrap();
}

fn verify_paired_execution(project: &Path, mut args: Vec<String>, host: &Path) {
    let consumer = project.join("beta/tests/consumer.rs");
    let body = fs::read_to_string(&consumer).unwrap();
    fs::write(
        &consumer,
        body.replace(
            "assert!(accepts(6));",
            r#"
        assert_eq!(std::env::var("GOFLAGS").as_deref(), Ok(""));
        assert_eq!(std::env::var("GOENV").as_deref(), Ok("off"));
        assert_eq!(std::env::var("GOTOOLCHAIN").as_deref(), Ok("local"));
        assert!(std::path::Path::new(&std::env::var_os("GOWORK").unwrap()).is_file());
        assert!(accepts(6));"#,
        ),
    )
    .unwrap();
    fs::write(project.join("_data/Cargo.toml"), concat!(
        "[workspace]\n[package]\nname='consumer'\nversion='0.1.0'\nedition='2021'\n",
        "[lib]\npath='../beta/src/lib.rs'\n[[test]]\nname='consumer_check'\npath='../beta/tests/consumer.rs'\n"
    )).unwrap();
    fs::write(
        project.join("_data/cargo_config.toml"),
        "[net]\noffline=true\n",
    )
    .unwrap();
    fs::write(project.join("_data/Cargo.lock"), concat!(
        "# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\n",
        "version = 4\n\n[[package]]\nname = \"consumer\"\nversion = \"0.1.0\"\n"
    )).unwrap();
    let bundle = host.join("paired-bundle");
    args.extend([
        "--with-rust-suite".into(),
        "--bundle-output".into(),
        bundle.to_string_lossy().into_owned(),
        "--predicate-type".into(),
        "https://example.invalid/test/v1".into(),
    ]);
    let mut output = Vec::new();
    let mut diagnostics = Vec::new();
    let status = crate::run(args, &mut output, &mut diagnostics).unwrap();
    let phases = String::from_utf8_lossy(&diagnostics);
    assert_ne!(status, crate::EXIT_USAGE, "{phases}");
    assert!(
        phases.contains("canonical_unfiltered_rust_suite")
            && phases.contains("canonical_unfiltered_go_suite")
    );
    let cert: serde_json::Value = serde_json::from_slice(&output).unwrap();
    let requirement = cert["obligations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["subject"] == "AF-CERTIFICATION-0001-R01")
        .unwrap();
    assert_eq!(requirement["status"], "PASS", "{requirement} {phases}");
    assert_eq!(requirement["evidence_refs"].as_array().unwrap().len(), 2);
    let manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(bundle.join("manifest.json")).unwrap()).unwrap();
    let members = manifest["artifacts"].as_array().unwrap();
    for role in [
        "ccg",
        "assessment-replay",
        "evidence-graph",
        "certification",
    ] {
        let artifact = members.iter().find(|m| m["id"] == role).unwrap();
        let bytes = fs::read(bundle.join(artifact["member"].as_str().unwrap())).unwrap();
        if role == "certification" {
            assert_eq!(bytes, output);
        }
    }
}
