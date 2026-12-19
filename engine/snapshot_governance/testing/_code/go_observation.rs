//! Exact native Go admission and refusal controls.

use std::fs;
use std::path::{Path, PathBuf};

use fortress_core::go_observation::{
    GoBuildContext, GoBuildTestMode, GoCollectorPin, GoObservationError, GoPackageSelection,
    observe_go_native, observe_go_native_build,
};
use fortress_core::native_regions::{
    NativeRegionAvailability, NativeRegionError, NativeRegionInput, project_native_source_regions,
};
use fortress_core::source_architecture::{RegionCoverage, SemanticRegion};
use serde_json::{Value, json};

mod test_declarations {
    use super::*;
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use fortress_core::go_observation::observe_go_native_tests;

    const SOURCE: &[u8] = include_bytes!("../_data/go_test_request_v1.json");
    const NATIVE: &[u8] = include_bytes!("../_data/go_test_fixture_v1.json");
    const TEST_PIN: GoCollectorPin<'static> = GoCollectorPin {
        executable_sha256: "sha256:f2e010b50ea3f4c433f455be592a3b8cad34c8bb3027b6237c27ab2e748760a3",
        supervisor_context_sha256: "sha256:0000000000000000000000000000000000000000000000000000000000000001",
        go_toolchain: "go1.22.12",
    };

    fn test_fixture(name: &str) -> (Fixture, GoPackageSelection<'static>, GoBuildContext) {
        let fixture = Fixture::new(name);
        let request: Value = serde_json::from_slice(SOURCE).unwrap();
        for file in request["files"].as_array().unwrap() {
            let name = file["path"].as_str().unwrap();
            assert!(
                Path::new(name).extension() == Some(std::ffi::OsStr::new("go"))
                    && name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_'))
            );
            let bytes = STANDARD
                .decode(file["source_base64"].as_str().unwrap())
                .unwrap();
            let digest = fortress_core::portable::digest(&bytes);
            assert_eq!(file["sha256"], digest);
            fs::write(fixture.root.join(name), bytes).unwrap();
        }
        let selection = GoPackageSelection {
            directory: "",
            package_path: "fixture.local/native",
            go_version: "go1.22",
            target_os: "windows",
            target_arch: "amd64",
        };
        let context = serde_json::from_value(request["build_context"].clone()).unwrap();
        (fixture, selection, context)
    }

    fn mixed_test_directory() -> Fixture {
        let fixture = Fixture::new("mixed-test-directory");
        let src = fixture.root.join("src");
        fs::write(
            fixture.root.join("go.work"),
            b"go 1.22\n\nuse (\n ./src\n)\n",
        )
        .unwrap();
        fs::write(
            src.join("go.mod"),
            b"module example.test/sample\n\ngo 1.22\n",
        )
        .unwrap();
        fs::write(src.join("lib.rs"), b"pub fn rust() {}").unwrap();
        fs::write(src.join("Cargo.toml"), b"[package]\nname = \"sample\"\n").unwrap();
        fs::write(src.join("sample_test.go"), b"package api\n").unwrap();
        fixture
    }

    fn check_member_selection(fixture: &Fixture, workspace: &Path) {
        let other = fixture.root.join("other");
        fs::create_dir(&other).unwrap();
        fs::write(other.join("go.mod"), "module example.test/other\ngo 1.22\n").unwrap();
        for definition in [
            "go 1.22\nuse ./src\nuse\t\"./other\" // second\n",
            "go 1.22\nuse (\n \"./other\"\n ./src\n)\n",
        ] {
            fs::write(workspace, definition).unwrap();
            let source =
                fortress_core::audit::GoWorkspaceAuthoredSource::capture(&fixture.root).unwrap();
            let members: Vec<_> = source
                .modules()
                .iter()
                .map(|m| (m.directory(), m.module_path()))
                .collect();
            assert_eq!(
                members,
                [
                    ("other", "example.test/other"),
                    ("src", "example.test/sample")
                ]
            );
            fs::write(workspace, definition.replace("\"./other\"", "./other")).unwrap();
            assert!(source.revalidate().is_err());
        }
        check_member_constraints(fixture, workspace);
        fs::remove_file(other.join("go.mod")).unwrap();
        fs::remove_dir(other).unwrap();
    }

    fn check_member_constraints(fixture: &Fixture, workspace: &Path) {
        let module = fixture.root.join("other/go.mod");
        let capture = || fortress_core::audit::GoWorkspaceAuthoredSource::capture(&fixture.root);
        let base = "go 1.22\nuse ./src\nuse ./other\n";
        let header = "module example.test/other\ngo 1.22\n";
        fs::write(
            &module,
            format!("{header}require (\n example.test/sample v0.0.0 // indirect\n)\n"),
        )
        .unwrap();
        let selected = capture().unwrap();
        assert!(selected.modules()[0].has_requirements());
        assert!(!selected.modules()[1].has_requirements());
        fs::write(
            workspace,
            "go 1.22\nuse ./other\nreplace example.test/sample => ./src\n",
        )
        .unwrap();
        let consumer = capture().unwrap();
        assert_eq!(consumer.modules().len(), 1);
        assert_eq!(consumer.modules()[0].module_path(), "example.test/other");
        for redirect in [
            "example.test/sample v0.1.0 => ./src",
            "example.test/sample => ./other",
            "example.test/sample => ../src",
            "example.test/sample => ./src\nreplace example.test/sample => ./src",
        ] {
            fs::write(
                workspace,
                format!("go 1.22\nuse ./other\nreplace {redirect}\n"),
            )
            .unwrap();
            assert!(capture().is_err());
        }
        fs::write(
            workspace,
            format!("{base}replace example.test/sample v0.0.0 => ./src\n"),
        )
        .unwrap();
        assert!(selected.revalidate().is_err());
        assert!(capture().is_ok());
        for replacement in [
            "example.test/sample => ./src",
            "example.test/sample v0.0.0 => ./other",
            "example.test/sample v0.0.0 => ../src",
        ] {
            fs::write(workspace, format!("{base}replace {replacement}\n")).unwrap();
            assert!(capture().is_err());
        }
        fs::write(workspace, base).unwrap();
        fs::write(
            &module,
            format!("{header}require example.test/unknown v0.0.0\n"),
        )
        .unwrap();
        assert!(capture().is_err());
    }

    fn check_nested_test_boundary(fixture: &Fixture) {
        let child = fixture.root.join("src/child");
        let deep = child.join("deep");
        fs::create_dir_all(&deep).unwrap();
        fs::write(deep.join("deep_test.go"), "package deep\n").unwrap();
        let observe = || {
            let request: Value = serde_json::from_slice(SOURCE).unwrap();
            fortress_core::go_observation::observe_go_authored_workspace_native_tests(
                &fixture.root,
                "example.test/sample",
                "example.test/sample/child/deep",
                ("windows", "amd64"),
                serde_json::from_value(request["build_context"].clone()).unwrap(),
                &TEST_PIN,
                |_| Err(GoObservationError::Execution("reached collector".into())),
            )
        };
        assert!(matches!(observe(), Err(GoObservationError::Execution(_))));
        fs::write(child.join("go.mod"), "module example.test/child\ngo 1.22\n").unwrap();
        assert!(matches!(
            observe(),
            Err(GoObservationError::UnsupportedContext)
        ));
    }

    /// `T-AF-SNAPSHOT-GOVERNANCE-0001-R28-035`
    /// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R28
    #[test]
    fn workspace_tests_share_rust_directories_but_refuse_build_inputs() {
        use fortress_core::go_observation::observe_go_authored_workspace_native_tests;
        let fixture = mixed_test_directory();
        let src = fixture.root.join("src");
        let observe = || {
            let request: Value = serde_json::from_slice(SOURCE).unwrap();
            observe_go_authored_workspace_native_tests(
                &fixture.root,
                "example.test/sample",
                "example.test/sample",
                ("windows", "amd64"),
                serde_json::from_value(request["build_context"].clone()).unwrap(),
                &TEST_PIN,
                |bytes| {
                    let body: Value = serde_json::from_slice(bytes).unwrap();
                    let paths = body["files"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|row| row["path"].as_str().unwrap())
                        .collect::<Vec<_>>();
                    assert_eq!(paths, ["src/api.go", "src/sample_test.go", "src/target.go"]);
                    Err(GoObservationError::Execution("reached collector".into()))
                },
            )
        };
        assert!(matches!(observe(), Err(GoObservationError::Execution(_))));
        let workspace = fixture.root.join("go.work");
        fs::write(
            &workspace,
            "// members\r\ngo 1.22 // pinned\r\nuse ./src // app\r\n",
        )
        .unwrap();
        let module = src.join("go.mod");
        let original = fs::read(&module).unwrap();
        fs::write(
            &module,
            "// source\nmodule example.test/sample // owner\ngo 1.22\n",
        )
        .unwrap();
        let selected =
            fortress_core::audit::GoWorkspaceAuthoredSource::capture(&fixture.root).unwrap();
        assert_eq!(selected.modules()[0].module_path(), "example.test/sample");
        fs::write(&module, &original).unwrap();
        assert!(selected.revalidate().is_err());
        check_member_selection(&fixture, &workspace);
        for invalid in [
            "go 1.22\nuse ./src\nuse \"./src\"\n",
            "go 1.22\nuse\"./src\"\n",
            "go 1.22\nuse \"./src\n",
            "go 1.22\nuse \"./s\\x72c\"\n",
            "go 1.22\nuse \"./../src\"\n",
            "go 1.22 // version\nuse ./src\nreplace example.test/x => ./src // unsupported\n",
            "go 1.22\nuse ./src//ambiguous\n",
            "go 1.22\nuse ../src\n",
            "go 1.22\nuse ./src\nreplace example.org/a => ./src\n",
            "go 1.22\ruse ./src\n",
            "go 1.22\nuse (\n./src\n./src\n)\n",
        ] {
            fs::write(&workspace, invalid).unwrap();
            assert!(
                fortress_core::audit::GoWorkspaceAuthoredSource::capture(&fixture.root).is_err(),
                "{invalid}"
            );
        }
        fs::write(&workspace, b"go 1.22\r\n\r\nuse ./src\r\n").unwrap();
        let source =
            fortress_core::audit::GoWorkspaceAuthoredSource::capture(&fixture.root).unwrap();
        assert_eq!(source.modules().len(), 1);
        assert_eq!(source.modules()[0].module_path(), "example.test/sample");
        assert!(matches!(observe(), Err(GoObservationError::Execution(_))));
        let sum = src.join("go.sum");
        fs::write(&sum, b"").unwrap();
        assert!(source.revalidate().is_err());
        let captured = fortress_core::audit::GoWorkspaceAuthoredSource::capture_for_test_discovery(
            &fixture.root,
        )
        .unwrap();
        assert!(matches!(observe(), Err(GoObservationError::Execution(_))));
        fs::write(&sum, b"\n").unwrap();
        assert!(captured.revalidate().is_err());
        assert!(matches!(observe(), Err(GoObservationError::Execution(_))));
        for (name, data) in [
            ("go.sum.extra", ""),
            ("foreign.c", ""),
            ("foreign.s", ""),
            (
                "hidden_test.go",
                "package api\n//go:embed lib.rs\nvar data string\n",
            ),
        ] {
            fs::write(src.join(name), data).unwrap();
            assert!(matches!(
                observe(),
                Err(GoObservationError::UnsupportedContext)
            ));
            fs::remove_file(src.join(name)).unwrap();
        }
        check_nested_test_boundary(&fixture);
    }

    /// `T-AF-SNAPSHOT-GOVERNANCE-0001-R28-018`
    /// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R28
    #[test]
    fn exact_closed_test_declarations_preserve_scope_and_native_coordinates() {
        let (fixture, selection, context) = test_fixture("native-tests");
        let result =
            observe_go_native_tests(&fixture.root, selection, context, &TEST_PIN, |request| {
                assert_eq!(request, SOURCE);
                Ok(NATIVE.to_vec())
            })
            .unwrap();
        let source_files = serde_json::from_slice::<Value>(SOURCE).unwrap()["files"]
            .as_array()
            .unwrap()
            .iter()
            .map(|file| {
                (
                    file["path"].as_str().unwrap().to_owned(),
                    STANDARD
                        .decode(file["source_base64"].as_str().unwrap())
                        .unwrap(),
                )
            })
            .collect::<std::collections::BTreeMap<_, _>>();
        assert!(result.matches_native_toolchain("go version go1.22.12 windows/amd64"));
        assert!(!result.matches_native_toolchain("go version go1.22.12 linux/amd64"));
        assert!(result.matches_source_files(&source_files));
        let mut stale_files = source_files.clone();
        stale_files.get_mut("internal_test.go").unwrap().push(b' ');
        assert!(!result.matches_source_files(&stale_files));
        let mut incomplete_files = source_files;
        incomplete_files.remove("internal_test.go");
        assert!(!result.matches_source_files(&incomplete_files));
        let native_list = include_bytes!("../_data/go_test_list_v1.json");
        let inventory = result
            .reconcile_native_selected_files(native_list, 0)
            .unwrap();
        assert_eq!(inventory.package_path(), "fixture.local/native");
        assert_eq!(inventory.tests().len(), 7);
        assert_eq!(inventory.tests()[0].name(), "Test");
        assert_eq!(inventory.tests()[0].path(), "internal_test.go");
        let declaration = &inventory.tests()[0];
        let selected_source = fs::read(fixture.root.join(declaration.path())).unwrap();
        assert!(selected_source[declaration.signature_start_byte()..].starts_with(b"func Test("));
        assert!(inventory.test_main_hook().is_none());
        assert_eq!(inventory.imports().len(), 3);
        assert!(
            inventory
                .imports()
                .iter()
                .all(|import| import.path() == "testing")
        );
        assert_eq!(
            inventory.native_list_digest(),
            fortress_core::portable::digest(native_list)
        );
        reject_incomplete_package_selection(&result, native_list);
        let mut events = Vec::new();
        let package = inventory.package_path();
        events.push(
            json!({"Time":"2026-12-15T00:00:00Z","Action":"start","Package":package}).to_string(),
        );
        for declaration in inventory.tests().iter().take(6) {
            for action in ["run", "pass"] {
                events.push(json!({"Time":"2026-12-15T00:00:01Z","Action":action,"Package":package,"Test":declaration.name()}).to_string());
            }
        }
        events.push(
            json!({"Time":"2026-12-15T00:00:02Z","Action":"pass","Package":package}).to_string(),
        );
        let report = events.join("\n") + "\n";
        let paired = fortress_core::go_suite::observe_go_test_json_from_selected_sources(
            report.as_bytes(),
            &[inventory],
            0,
        )
        .unwrap();
        assert!(paired.selection_digest().starts_with("sha256:"));
        assert!(!paired.report().complete() && !paired.report().passed());
        let doc = serde_json::to_value(result).unwrap();
        verify_declaration_coordinates(&doc);
    }

    fn reject_incomplete_package_selection(
        result: &fortress_core::go_observation::GoNativeTestObservation,
        native_list: &[u8],
    ) {
        let mut omitted: Value = serde_json::from_slice(native_list).unwrap();
        omitted["XTestGoFiles"] = json!([]);
        assert!(
            result
                .reconcile_native_selected_files(&serde_json::to_vec(&omitted).unwrap(), 0)
                .is_err()
        );
        let mut missing_import: Value = serde_json::from_slice(native_list).unwrap();
        missing_import["XTestImports"] = json!([]);
        assert!(
            result
                .reconcile_native_selected_files(&serde_json::to_vec(&missing_import).unwrap(), 0)
                .is_err()
        );
        let mut foreign: Value = serde_json::from_slice(native_list).unwrap();
        foreign["ImportPath"] = json!("foreign.test/package");
        assert!(
            result
                .reconcile_native_selected_files(&serde_json::to_vec(&foreign).unwrap(), 0)
                .is_err()
        );
        assert!(
            result
                .reconcile_native_selected_files(native_list, 1)
                .is_err()
        );
    }

    fn verify_declaration_coordinates(doc: &Value) {
        jsonschema::draft202012::validate(&super::registered_schema("go_test_schema_v1.json"), doc)
            .expect("canonical test declaration schema");
        assert_eq!(
            doc["response_sha256"],
            fortress_core::portable::digest(NATIVE)
        );
        let observation = &doc["observation"];
        assert_eq!(observation["status"], "DECLARATIONS_OBSERVED");
        let declarations = observation["test_declarations"].as_array().unwrap();
        assert_eq!(declarations.len(), 7);
        let renamed = declarations
            .iter()
            .find(|row| row["name"] == "TestRenamed")
            .unwrap();
        assert_eq!(renamed["parameter"]["qualifier"], "trial");
        assert_eq!(renamed["span"]["path"], "external_test.go");
        let unicode = declarations
            .iter()
            .find(|row| row["name"] == "TestÉ")
            .unwrap();
        assert_eq!(unicode["span"]["start_line"], 11);
        assert_eq!(unicode["span"]["start_byte_column"], 6);
        assert_eq!(
            unicode["span"]["end_byte"].as_u64().unwrap()
                - unicode["span"]["start_byte"].as_u64().unwrap(),
            6
        );
        assert!(
            declarations
                .iter()
                .any(|row| row["name"] == "TestMain" && row["kind"] == "TEST")
        );
        let files = observation["selection"].as_array().unwrap();
        let external = files
            .iter()
            .find(|row| row["path"] == "external_test.go")
            .unwrap();
        assert_eq!(external["package_role"], "EXTERNAL_TEST");
        let hidden = files
            .iter()
            .find(|row| row["path"] == "excluded_test.go")
            .unwrap();
        assert_eq!(hidden["disposition"], "EXCLUDED_BY_NAME_OR_CONSTRAINT");
        assert!(observation.get("execution").is_none() && observation.get("coverage").is_none());
    }

    /// `T-AF-SNAPSHOT-GOVERNANCE-0001-R28-019`
    /// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R28
    #[test]
    fn forged_test_evidence_and_mismatched_occurrences_are_refused() {
        let (fixture, selection, context) = test_fixture("native-tests-wire");
        let schema: Value = super::registered_schema("go_test_schema_v1.json");
        let raw: Value = serde_json::from_slice(NATIVE).unwrap();
        reject_altered_declarations(&fixture, selection, &context, &raw);
        let mut profiled = raw.clone();
        profiled["selection"][1]["source_declarations"] = json!([{
            "name": "TestRenamed", "kind": "FUNCTION_DECLARATION", "exported": true,
            "span": raw["test_declarations"][0]["span"],
            "body": {"path": "external_test.go", "start_byte": 72, "end_byte": 74,
                     "start_line": 3, "start_byte_column": 30}
        }]);
        let admit = |answer: &Value| {
            observe_go_native_tests(&fixture.root, selection, context.clone(), &TEST_PIN, |_| {
                let mut wire = serde_json::to_vec(answer).unwrap();
                wire.push(b'\n');
                Ok(wire)
            })
        };
        let accepted = admit(&profiled).unwrap();
        jsonschema::draft202012::validate(&schema, &serde_json::to_value(accepted).unwrap())
            .unwrap();
        for (path, replacement) in [
            ("/selection/1/source_declarations", json!([])),
            ("/selection/1/source_declarations/0/name", json!("TestFake")),
            (
                "/selection/1/source_declarations/0/kind",
                json!("METHOD_DECLARATION"),
            ),
            (
                "/selection/1/source_declarations/0/body/path",
                json!("prod.go"),
            ),
            (
                "/selection/1/source_declarations/0/body/end_byte",
                json!(73),
            ),
        ] {
            let mut altered = profiled.clone();
            *altered.pointer_mut(path).unwrap() = replacement;
            assert!(
                matches!(admit(&altered), Err(GoObservationError::InvalidResponse)),
                "{path}"
            );
        }
        for index in [0, 5] {
            let mut altered = profiled.clone();
            altered["selection"][index]["source_declarations"] = json!([]);
            assert!(matches!(
                admit(&altered),
                Err(GoObservationError::InvalidResponse)
            ));
        }
        let injection =
            observe_go_native_tests(&fixture.root, selection, context.clone(), &TEST_PIN, |_| {
                let mut altered = raw.clone();
                altered["execution"] = json!({"status":"PASS"});
                let mut wire = serde_json::to_vec(&altered).unwrap();
                wire.push(b'\n');
                Ok(wire)
            });
        assert!(matches!(
            injection,
            Err(GoObservationError::InvalidResponse)
        ));
        let original =
            observe_go_native_tests(&fixture.root, selection, context, &TEST_PIN, |_| {
                Ok(NATIVE.to_vec())
            })
            .unwrap();
        let mut doc = serde_json::to_value(original).unwrap();
        doc["observation"]["test_declarations"][0]["parameter"] = Value::Null;
        assert!(jsonschema::draft202012::validate(&schema, &doc).is_err());
    }

    fn reject_altered_declarations(
        fixture: &Fixture,
        selection: GoPackageSelection<'_>,
        context: &GoBuildContext,
        raw: &Value,
    ) {
        for (path, replacement) in [
            ("/context_sha256", json!("wrong-build-context")),
            ("/selection/1/sha256", json!("altered-file")),
            ("/selection/1/package_role", json!("INTERNAL_TEST")),
            ("/test_declarations/0/parameter/qualifier", json!("spoofed")),
            (
                "/test_declarations/0/parameter/import_path_span/path",
                json!("prod.go"),
            ),
            ("/test_declarations/0/span/start_byte_column", json!(1)),
            ("/test_declarations/0/parameter", Value::Null),
            ("/test_declarations/0/kind", json!("TEST_MAIN_HOOK")),
            ("/status", json!("PASS")),
        ] {
            let result = observe_go_native_tests(
                &fixture.root,
                selection,
                context.clone(),
                &TEST_PIN,
                |_| {
                    let mut altered = raw.clone();
                    *altered.pointer_mut(path).unwrap() = replacement;
                    let mut wire = serde_json::to_vec(&altered).unwrap();
                    wire.push(b'\n');
                    Ok(wire)
                },
            );
            assert!(
                matches!(result, Err(GoObservationError::InvalidResponse)),
                "{path}"
            );
        }
    }

    /// `T-AF-SNAPSHOT-GOVERNANCE-0001-R28-020`
    /// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R28
    #[test]
    fn test_declaration_observation_refuses_production_scope_and_stale_source() {
        let (fixture, selection, context) = test_fixture("native-tests-stale");
        let mut production = context.clone();
        production.test_mode = GoBuildTestMode::ProductionOnly;
        let missing_scope =
            observe_go_native_tests(&fixture.root, selection, production, &TEST_PIN, |_| {
                panic!("missing explicit test declaration scope must prevent dispatch");
            });
        assert!(matches!(
            missing_scope,
            Err(GoObservationError::UnsupportedContext)
        ));
        let changed =
            observe_go_native_tests(&fixture.root, selection, context, &TEST_PIN, |request| {
                assert_eq!(request, SOURCE);
                fs::write(fixture.root.join("tagged_test.go"), "package sample\n").unwrap();
                Ok(NATIVE.to_vec())
            });
        assert!(matches!(changed, Err(GoObservationError::SourceChanged)));
    }
}

const NATIVE: &[u8] = include_bytes!("../_data/go_native_fixture_v1.json");
const API: &str =
    "// café\r\npackage bounded\r\nfunc Run(input int) int { return target(input) }\r\n";
const TARGET: &str = "package bounded\nfunc target(input int) int { return input + 1 }\n";
const PIN: GoCollectorPin<'static> = GoCollectorPin {
    executable_sha256: "sha256:a8fa98c0d583a610b230c245357a50151fb8b5e5133fb62ca1b41c49b1e71419",
    supervisor_context_sha256: "sha256:0000000000000000000000000000000000000000000000000000000000000001",
    go_toolchain: "go1.22.12",
};

mod bound_call_bodies {
    use super::{Fixture, GoCollectorPin, GoObservationError, GoPackageSelection, Value, fs, json};
    use fortress_core::candidate::{
        CandidateRequest, CandidateWorkspace, NativeCandidateSelection, NativeCandidateSubject,
    };
    use fortress_core::development_governance::{NoGrantValidator, UnmediatedHost};
    use fortress_core::go_observation::observe_go_candidate_call_return;
    use fortress_core::go_observation::{
        observe_go_native_body, observe_go_native_bound_calls, observe_go_native_call_return,
    };
    use fortress_core::migration_adapter::CanonicalMigrationAuthority;
    use fortress_core::migration_governance::MigrationOperation;
    use fortress_core::portable::digest;
    use fortress_core::state_governance::ComparisonContext;
    use std::sync::atomic::AtomicBool;

    const PIN: GoCollectorPin<'static> = GoCollectorPin {
        executable_sha256: "sha256:0080cc402d1ec788f1222d45d9ba7352d9ebd6551908c6caabe722286533ef63",
        supervisor_context_sha256: "sha256:0000000000000000000000000000000000000000000000000000000000000001",
        go_toolchain: "go1.22.12",
    };

    const SELECTION: GoPackageSelection<'static> = GoPackageSelection {
        directory: "",
        package_path: "reference.test/bound",
        go_version: "go1.22",
        target_os: "windows",
        target_arch: "amd64",
    };

    fn fixture(name: &str, label: &str) -> (Fixture, Value) {
        let all: Value =
            serde_json::from_slice(include_bytes!("../_data/go_call_fixture_v1.json")).unwrap();
        let row = &all[name];
        let fixture = Fixture::new(label);
        fs::write(
            fixture.root.join("fixture.go"),
            row["source"].as_str().unwrap(),
        )
        .unwrap();
        (fixture, row.clone())
    }

    fn receipt(request: &[u8], record: &Value, field: &str) -> Vec<u8> {
        let raw = record[field].as_str().unwrap();
        let wire: Value = serde_json::from_str(raw).unwrap();
        assert_eq!(wire["request_sha256"], digest(request));
        raw.as_bytes().to_vec()
    }

    /// `T-AF-SNAPSHOT-GOVERNANCE-0001-R33-001`
    /// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R33
    #[test]
    fn go_bound_call_declarations_retain_typed_sites_and_recursion() {
        for (case, target) in [
            ("fixed_free_function", "inner"),
            ("recursive_target", "outer"),
            ("valid_commented_call", "inner"),
        ] {
            let (project, records) = fixture(case, case);
            let inspect = || {
                observe_go_native_bound_calls(&project.root, SELECTION, &PIN, |request| {
                    Ok(receipt(request, &records, "bound"))
                })
                .unwrap()
            };
            let result = inspect();
            assert_eq!(result, inspect());
            assert_eq!(result["scope"], "STATIC_CALL_DECLARATIONS_ONLY");
            assert_eq!(result["call_evaluation"], "UNESTABLISHED");
            let call = &result["calls"][0];
            assert_eq!(result["calls"].as_array().unwrap().len(), 1);
            assert_eq!(call["call"]["target"]["name"], target);
            assert_eq!(call["call"]["argument_count"], 1);
            assert!(call["target_body"].is_string());
            assert_eq!(
                call["target_body"] == call["caller"],
                case == "recursive_target"
            );
            assert!(
                call["call"]["reference"]
                    .as_str()
                    .unwrap()
                    .starts_with("native_call_site:v1:sha256:")
            );
            assert_eq!(
                result["observation"]["response_sha256"],
                digest(records["bound"].as_str().unwrap().as_bytes())
            );
        }
    }

    fn unmediated_candidate_authority()
    -> CanonicalMigrationAuthority<'static, UnmediatedHost, NoGrantValidator> {
        CanonicalMigrationAuthority {
            policy: None,
            host: &UnmediatedHost,
            validator: &NoGrantValidator,
            evaluation_time: None,
            reviewed_initial_intent_ref: None,
            finding_proposal: None,
            identity_plan: None,
        }
    }

    fn owned_call_settings(record: &Value) -> (GoCollectorPin<'_>, GoPackageSelection<'static>) {
        (
            GoCollectorPin {
                executable_sha256: record["worker_sha256"].as_str().unwrap(),
                ..PIN
            },
            GoPackageSelection {
                directory: "_code",
                package_path: "reference.test/owned",
                ..SELECTION
            },
        )
    }

    fn owned_call_fixture(label: &str) -> (Fixture, Value) {
        let fixture = Fixture::new(label);
        let record: Value =
            serde_json::from_slice(include_bytes!("../_data/go_owned_call_v1.json")).unwrap();
        for (name, source) in record["files"].as_object().unwrap() {
            let path = fixture.root.join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, source.as_str().unwrap()).unwrap();
        }
        (fixture, record)
    }

    /// `T-AF-SNAPSHOT-GOVERNANCE-0001-R40-001`
    /// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R40
    #[test]
    fn exact_go_call_compares_distinct_original_module_owners() {
        use fortress_core::go_observation::observe_go_native_call_module_boundaries;

        let (fixture, record) = owned_call_fixture("native-owned-call");
        let (pin, selection) = owned_call_settings(&record);
        let respond = |request: &[u8]| Ok(receipt(request, &record, "bound"));
        let bound = observe_go_native_bound_calls(&fixture.root, selection, &pin, respond).unwrap();
        let edge = &bound["calls"][0];
        assert_eq!(edge["call"]["target"]["name"], "helper");
        let caller = edge["caller"].as_str().unwrap();
        let inspect = |occurrence| {
            observe_go_native_call_module_boundaries(
                &fixture.root,
                selection,
                occurrence,
                &pin,
                respond,
            )
            .unwrap()
        };
        let report = inspect(caller);
        assert_eq!(report, inspect(caller));
        assert_eq!(report["target_execution"], "NOT_RUN");
        assert_eq!(report["canonical_finding_or_certificate"], "NOT_ISSUED");
        assert_eq!(report["ownership_sites"].as_array().unwrap().len(), 1);
        let site = &report["ownership_sites"][0];
        assert_eq!(site["call_site"], edge["call"]["reference"]);
        assert_eq!(site["relationship"], "CROSS_MODULE");
        assert_eq!(site["caller"]["source_path"], "_code/caller.go");
        assert_eq!(site["callee"]["source_path"], "_code/callee.go");
        assert_eq!(site["caller"]["owner"], "AF-NATIVE-CALLER-0001");
        assert_eq!(site["callee"]["owner"], "AF-NATIVE-CALLEE-0001");
        let compared = &report["original_intent"];
        assert_eq!(compared["status"], "COMPARED");
        let records = compared["records"].as_array().unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0]["state"], "OBSERVED_UNDECLARED");
        assert_eq!(records[0]["source_module"], "AF-NATIVE-CALLER-0001");
        assert_eq!(records[0]["target_module"], "AF-NATIVE-CALLEE-0001");
        assert_eq!(records[0]["evidence"][0]["source_path"], "_code/caller.go");

        let unknown = format!("native_body_occurrence:v1:sha256:{}", "0".repeat(64));
        let missing = inspect(&unknown);
        assert_eq!(missing["topology"]["reason"], "MISSING_EXACT_OCCURRENCE");
        assert_eq!(missing["ownership_sites"], json!([]));
        assert_eq!(
            missing["original_intent"],
            json!({"status":"NATIVE_OBSERVATION_UNAVAILABLE"})
        );
    }

    /// `T-AF-SNAPSHOT-GOVERNANCE-0001-R41-001`
    /// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R41
    #[test]
    fn retained_go_call_ownership_uses_original_governing_graph() {
        use fortress_core::go_observation::observe_go_candidate_call_module_boundaries;

        let (fixture, record) = owned_call_fixture("native-owned-candidate");
        let path = "_code/caller.go";
        let initial = b"package app\n\nfunc Entry(v bool) bool { return v }\n";
        let target = record["files"][path].as_str().unwrap().as_bytes();
        let (pin, package) = owned_call_settings(&record);
        fs::write(fixture.root.join(path), initial).unwrap();
        let mut workspace = CandidateWorkspace::open_cold(&fixture.root).unwrap();
        let base_src = workspace.base_source_ref().to_owned();
        let context = workspace.context_ref().to_owned();
        let no_cancel = AtomicBool::new(false);
        let authority = unmediated_candidate_authority();
        let key = digest(target);
        let subject = NativeCandidateSubject {
            source_path: path,
            source_ref: &key,
            function: "Entry",
        };
        let actual = MigrationOperation::ReplaceFile {
            path: path.into(),
            preimage: initial.to_vec(),
            postimage: target.to_vec(),
        };
        let make_request = |operations| CandidateRequest {
            schema_version: 1,
            base_source_ref: base_src.clone(),
            context_ref: context.clone(),
            comparison_context: ComparisonContext::default(),
            operations,
        };
        let selection = |candidate| NativeCandidateSelection {
            client: "owner",
            candidate,
            cancelled: &no_cancel,
        };

        let exact = workspace
            .evaluate(
                "owner",
                "code",
                make_request(vec![actual.clone()]),
                &authority,
                &no_cancel,
            )
            .unwrap();
        let result = observe_go_candidate_call_module_boundaries(
            &workspace,
            selection("code"),
            package,
            subject,
            &pin,
            |request| Ok(receipt(request, &record, "bound")),
        )
        .unwrap();
        let report = serde_json::to_value(result).unwrap();
        assert_go_candidate_dependency(&report, exact.evaluation_ref(), &base_src);

        for (label, authority_path, current, condition) in [
            (
                "module-graph",
                "_data/logical_modules/caller/contract.json",
                Some("AF-NATIVE-CALLER-0001"),
                "GOVERNING_GRAPH_CHANGED",
            ),
            (
                "original-authority",
                "__fortress/.fsconfig",
                None,
                "ORIGINAL_AUTHORITY_CHANGED",
            ),
        ] {
            let bytes = record["files"][authority_path].as_str().unwrap();
            let edited = change_candidate_authority(authority_path, current, bytes);
            let request = make_request(vec![actual.clone(), edited]);
            workspace
                .evaluate("owner", label, request, &authority, &no_cancel)
                .unwrap();
            let compared = observe_go_candidate_call_module_boundaries(
                &workspace,
                selection(label),
                package,
                subject,
                &pin,
                |_| panic!("changed original authority or graph must prevent native dispatch"),
            )
            .unwrap();
            let result = serde_json::to_value(compared).unwrap();
            assert_eq!(result["comparison"], "NOT_COMPARED");
            assert_eq!(
                result["native"],
                json!({"status":"UNAVAILABLE","reason":condition})
            );
            assert_eq!(
                fs::read(fixture.root.join(authority_path)).unwrap(),
                bytes.as_bytes()
            );
        }
        assert_eq!(fs::read(fixture.root.join(path)).unwrap(), initial);
    }

    fn change_candidate_authority(
        path: &str,
        name: Option<&str>,
        bytes: &str,
    ) -> MigrationOperation {
        let changed = if let Some(name) = name {
            let current = format!("\"display_name\": \"{name}\"");
            bytes.replace(&current, "\"display_name\": \"Changed original name\"")
        } else {
            // The original authority preserves the exact bytes of the project configuration.
            format!("{bytes}\n")
        };
        assert_ne!(changed, bytes);
        MigrationOperation::ReplaceFile {
            path: path.into(),
            preimage: bytes.as_bytes().to_vec(),
            postimage: changed.into_bytes(),
        }
    }

    fn assert_go_candidate_dependency(report: &Value, proposal_ref: &str, base_src: &str) {
        assert_eq!(report["status"], "PROPOSED");
        assert_eq!(report["actual_state"], false);
        assert_eq!(report["actual_certificate"], "NOT_ISSUED");
        assert_eq!(report["proposal_ref"], proposal_ref);
        assert_eq!(report["original_source_view_ref"], base_src);
        assert_ne!(report["candidate_source_view_ref"], base_src);
        assert_eq!(
            report["original_authority_ref"],
            report["candidate_authority_ref"]
        );
        let facts = &report["native"]["report"];
        assert_eq!(
            facts["$schema"],
            "urn:fortress:derived:v1:hypothetical-native-call-module-boundaries"
        );
        assert_eq!(facts["observation"]["provenance"]["actual"], false);
        assert_eq!(facts["ownership_sites"][0]["relationship"], "CROSS_MODULE");
        assert_eq!(
            facts["original_intent"]["records"][0]["state"],
            "OBSERVED_UNDECLARED"
        );
        assert_eq!(
            facts["source_view_sha256"],
            report["candidate_source_view_ref"]
        );
    }

    /// `T-AF-SNAPSHOT-GOVERNANCE-0001-R42-001`
    /// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R42
    #[test]
    fn exact_go_boolean_returns_keep_short_circuit_control_and_limits() {
        let doc: Value =
            serde_json::from_slice(include_bytes!("../_data/go_short_circuit_v1.json")).unwrap();
        let pin = GoCollectorPin {
            executable_sha256: doc["worker_sha256"].as_str().unwrap(),
            ..PIN
        };
        let selection = GoPackageSelection {
            package_path: "reference.test/short",
            ..SELECTION
        };
        for (name, row) in doc["cases"].as_object().unwrap() {
            let fixture = Fixture::new(name);
            let source = row["source"].as_str().unwrap().as_bytes();
            let file = fixture.root.join("fixture.go");
            fs::write(&file, source).unwrap();
            let exchange = |request: &[u8]| Ok(receipt(request, row, "bound"));
            let bound =
                observe_go_native_bound_calls(&fixture.root, selection, &pin, exchange).unwrap();
            let subject = bound["observation"]["functions"]
                .as_array()
                .unwrap()
                .iter()
                .find(|item| item["symbol"]["name"] == "Entry")
                .unwrap();
            if let Some(reason) = row["expected_limitation"].as_str() {
                assert_eq!(subject["status"], "UNAVAILABLE", "{name}");
                assert_eq!(subject["diagnostic"]["code"], reason, "{name}");
            } else {
                assert_eq!(subject["status"], "LOWERED", "{name}");
                let result = observe_go_native_call_return(
                    &fixture.root,
                    selection,
                    subject["binding"].as_str().unwrap(),
                    &pin,
                    exchange,
                )
                .unwrap();
                assert_eq!(result["evaluation"]["status"], "COMPLETE", "{name}");
                assert_eq!(
                    result["evaluation"]["parameters"], row["parameters"],
                    "{name}"
                );
                assert_eq!(
                    result["evaluation"]["returns"], row["expected_returns"],
                    "{name}"
                );
                assert_eq!(result["scope"], "BOUNDED_CLOSED_BOOLEAN_CALL_RETURN");
            }
            assert_eq!(fs::read(file).unwrap(), source);
        }
    }

    /// `T-AF-SNAPSHOT-GOVERNANCE-0001-R39-001`
    /// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R39
    #[test]
    fn go_native_call_sensitivity_retains_witnesses_and_refuses_recursive_scope() {
        use fortress_core::go_observation::observe_go_native_call_sensitivity;

        for (case, unavailable) in [
            ("fixed_free_function", None),
            ("recursive_target", Some("RECURSIVE_DEPENDENCY")),
        ] {
            let (project, record) = fixture(case, &format!("sensitivity-go-{case}"));
            let respond = |request: &[u8]| Ok(receipt(request, &record, "bound"));
            let bound =
                observe_go_native_bound_calls(&project.root, SELECTION, &PIN, respond).unwrap();
            let edge = &bound["calls"][0];
            let occurrence = edge["caller"].as_str().unwrap();
            let inspect = |occurrence| {
                observe_go_native_call_sensitivity(
                    &project.root,
                    SELECTION,
                    occurrence,
                    &PIN,
                    respond,
                )
                .unwrap()
            };
            let report = inspect(occurrence);
            assert_eq!(report, inspect(occurrence));
            assert_eq!(report["target_execution"], "NOT_RUN");
            assert_eq!(report["canonical_finding_or_certificate"], "NOT_ISSUED");
            assert_eq!(
                report["observation"]["response_sha256"],
                bound["observation"]["response_sha256"]
            );
            assert_eq!(
                report["sensitivity"],
                if let Some(reason) = unavailable {
                    json!({"status":"UNAVAILABLE","occurrence":occurrence,"reason":reason})
                } else {
                    // Independently, the fixture's callee negates v before returning.
                    json!({
                        "status":"COMPLETE","occurrence":occurrence,"valuation_count":2,
                        "dependency_occurrences":[edge["target_body"]],
                        "parameters":[{"parameter":"v","disposition":{
                            "status":"RETURN_CHANGES",
                            "inputs_with_parameter_false":[false],
                            "inputs_with_parameter_true":[true],
                            "return_with_parameter_false":true,
                            "return_with_parameter_true":false
                        }}]
                    })
                }
            );
            let missing = format!("native_body_occurrence:v1:sha256:{}", "0".repeat(64));
            assert_eq!(
                inspect(&missing)["sensitivity"],
                json!({
                    "status":"UNAVAILABLE","occurrence":missing,"reason":"MISSING_EXACT_OCCURRENCE"
                })
            );
        }
    }

    /// `T-AF-SNAPSHOT-GOVERNANCE-0001-R38-001`
    /// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R38
    #[test]
    fn go_static_call_topology_distinguishes_reachability_recursion_and_missing_bodies() {
        use fortress_core::go_observation::observe_go_native_call_topology;

        for case in [
            "fixed_free_function",
            "recursive_target",
            "unsupported_target",
        ] {
            let (project, record) = if case == "unsupported_target" {
                let fixture: Value =
                    serde_json::from_slice(include_bytes!("../_data/go_topology_limits_v1.json"))
                        .unwrap();
                let row = fixture[case].clone();
                let project = Fixture::new("topology-go-unavailable-body");
                fs::write(
                    project.root.join("fixture.go"),
                    row["source"].as_str().unwrap(),
                )
                .unwrap();
                (project, row)
            } else {
                fixture(case, &format!("topology-go-{case}"))
            };
            let bound = observe_go_native_bound_calls(&project.root, SELECTION, &PIN, |request| {
                Ok(receipt(request, &record, "bound"))
            })
            .unwrap();
            let edge = &bound["calls"][0];
            let root = edge["caller"].as_str().unwrap();
            let report =
                observe_go_native_call_topology(&project.root, SELECTION, root, &PIN, |request| {
                    Ok(receipt(request, &record, "bound"))
                })
                .unwrap();
            assert_eq!(report["runtime_execution"], "NOT_RUN");
            assert_eq!(
                report["observation"]["response_sha256"],
                bound["observation"]["response_sha256"]
            );
            let graph = &report["graph"];
            assert_eq!(graph["root"], root);
            assert_eq!(graph["status"], "AVAILABLE");
            assert_eq!(graph["sites"], json!([edge]));
            let map = &graph["topology"];
            let target = &edge["target_body"];
            if case == "unsupported_target" {
                assert!(target.is_null());
                assert_eq!(
                    graph["unavailable_targets"],
                    json!([edge["call"]["reference"]])
                );
                assert_eq!(map["direct_callees"][root], json!([]));
                assert_eq!(map["leaf_symbols"], json!([]));
            } else {
                let target = target.as_str().unwrap();
                assert_eq!(map["direct_callees"][root], json!([target]));
                assert_eq!(map["direct_callers"][target], json!([root]));
                assert_eq!(map["transitive_reachability"][root], json!([target]));
                assert_eq!(graph["unavailable_targets"], json!([]));
                if case == "recursive_target" {
                    assert_eq!(target, root);
                    assert_eq!(map["recursive_symbols"], json!([root]));
                    assert_eq!(map["leaf_symbols"], json!([]));
                } else {
                    assert_ne!(target, root);
                    assert_eq!(map["recursive_symbols"], json!([]));
                    assert_eq!(map["leaf_symbols"], json!([target]));
                }
            }
        }
    }

    /// `T-AF-SNAPSHOT-GOVERNANCE-0001-R34-001`
    /// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R34
    #[test]
    fn go_native_call_returns_cover_exact_composition_and_unknowns() {
        for case in [
            "fixed_free_function",
            "recursive_target",
            "valid_commented_call",
        ] {
            let (project, records) = fixture(case, &format!("return_{case}"));
            let observation =
                observe_go_native_bound_calls(&project.root, SELECTION, &PIN, |request| {
                    Ok(receipt(request, &records, "bound"))
                })
                .unwrap();
            let occurrence = observation["calls"][0]["caller"].as_str().unwrap();
            let target = &observation["calls"][0]["target_body"];
            let inspect = |occurrence| {
                observe_go_native_call_return(
                    &project.root,
                    SELECTION,
                    occurrence,
                    &PIN,
                    |request| Ok(receipt(request, &records, "bound")),
                )
                .unwrap()
            };
            let result = inspect(occurrence);
            assert_eq!(result, inspect(occurrence));
            for field in [
                "evaluation_key",
                "exchange_sha256",
                "response_sha256",
                "producer_sha256",
                "source_inventory",
                "provenance",
            ] {
                assert_eq!(
                    result["observation"][field], observation["observation"][field],
                    "{field}"
                );
            }
            assert_eq!(result["evaluation"]["occurrence"], occurrence);
            if case == "recursive_target" {
                assert_eq!(
                    result["evaluation"],
                    json!({
                        "status":"UNAVAILABLE", "occurrence":occurrence, "reason":"RECURSIVE_DEPENDENCY",
                    })
                );
            } else {
                assert_eq!(result["evaluation"]["status"], "COMPLETE");
                assert_eq!(result["evaluation"]["parameters"], json!(["v"]));
                assert_eq!(result["evaluation"]["returns"], json!([true, false]));
                assert_eq!(
                    result["evaluation"]["dependency_occurrences"],
                    json!([target])
                );
            }
            let missing = "native_body_occurrence:v1:sha256:0000000000000000000000000000000000000000000000000000000000000000";
            assert_eq!(
                inspect(missing)["evaluation"]["reason"],
                "MISSING_EXACT_OCCURRENCE"
            );
        }
    }

    /// `T-AF-SNAPSHOT-GOVERNANCE-0001-R36-001`
    /// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R36
    #[test]
    fn go_native_call_candidate_preserves_the_actual_and_retained_sources() {
        let (project, records) = fixture("fixed_free_function", "retained_go_call");
        let original = b"package main\nfunc outer(v bool) bool { return v }\n";
        let target = records["source"].as_str().unwrap().as_bytes();
        fs::write(project.root.join("fixture.go"), original).unwrap();
        let mut workspace = CandidateWorkspace::open_cold(&project.root).unwrap();
        let original_view = workspace.base_source_ref().to_owned();
        let request = CandidateRequest {
            schema_version: 1,
            base_source_ref: original_view.clone(),
            context_ref: workspace.context_ref().into(),
            operations: vec![MigrationOperation::ReplaceFile {
                path: "fixture.go".into(),
                preimage: original.to_vec(),
                postimage: target.to_vec(),
            }],
            comparison_context: ComparisonContext::default(),
        };
        let authority = unmediated_candidate_authority();
        let cancelled = AtomicBool::new(false);
        let proposal = workspace
            .evaluate("owner", "edit", request, &authority, &cancelled)
            .unwrap();
        let retained = NativeCandidateSelection {
            client: "owner",
            candidate: "edit",
            cancelled: &cancelled,
        };
        let target_ref = digest(target);
        let subject = NativeCandidateSubject {
            source_path: "fixture.go",
            source_ref: &target_ref,
            function: "outer",
        };
        let inspect = || {
            observe_go_candidate_call_return(
                &workspace,
                retained,
                SELECTION,
                subject,
                &PIN,
                |request| Ok(receipt(request, &records, "bound")),
            )
            .unwrap()
        };
        let report = serde_json::to_value(inspect()).unwrap();
        assert_eq!(report, serde_json::to_value(inspect()).unwrap());
        assert_eq!(
            report["$schema"],
            "urn:fortress:derived:v2:hypothetical-native-body-inspection"
        );
        assert_eq!(report["proposal_ref"], proposal.evaluation_ref());
        assert_eq!(report["original_source_view_ref"], original_view);
        assert_ne!(report["candidate_source_view_ref"], original_view);
        assert_eq!(report["actual_state"], false);
        assert_eq!(report["status"], "PROPOSED");
        assert_eq!(report["actual_certificate"], "NOT_ISSUED");
        assert_eq!(report["native"]["result"]["returns"], json!([true, false]));
        assert!(report["native"]["limitation"].is_null());
        assert_eq!(fs::read(project.root.join("fixture.go")).unwrap(), original);
        workspace.release("owner", "edit");
        let error = observe_go_candidate_call_return(
            &workspace,
            retained,
            SELECTION,
            subject,
            &PIN,
            |_| {
                panic!("released native candidate must not dispatch");
            },
        )
        .err()
        .unwrap();
        assert_eq!(error.code, "NOT_FOUND");
    }

    /// `T-AF-SNAPSHOT-GOVERNANCE-0001-R33-002`
    /// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R33
    #[test]
    fn go_bound_call_declarations_preserve_dynamic_and_legacy_modes() {
        let (project, data) = fixture("function_value_can_change", "function_value_can_change");
        let result = observe_go_native_bound_calls(&project.root, SELECTION, &PIN, |request| {
            Ok(receipt(request, &data, "bound"))
        })
        .unwrap();
        assert_eq!(result["calls"], json!([]));
        let caller = result["observation"]["functions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["symbol"]["name"] == "outer")
            .unwrap();
        assert_eq!(caller["diagnostic"]["code"], "CALL_TARGET_UNESTABLISHED");
        assert!(matches!(
            observe_go_native_body(&project.root, SELECTION, &PIN, |request| {
                Ok(receipt(request, &data, "bound"))
            }),
            Err(GoObservationError::InvalidResponse)
        ));
        assert!(
            observe_go_native_body(&project.root, SELECTION, &PIN, |request| {
                Ok(receipt(request, &data, "legacy"))
            })
            .is_ok()
        );
    }

    /// `T-AF-SNAPSHOT-GOVERNANCE-0001-R33-003`
    /// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R33
    #[test]
    fn go_bound_call_declarations_refuse_forged_locations_and_stale_source() {
        let (project, data) = fixture("fixed_free_function", "forged_bound_call");
        for (pointer, value) in [
            (
                "/functions/1/body/0/value/call/target/span/path",
                json!("different.go"),
            ),
            (
                "/functions/1/body/0/value/call/target/declaration_span/start_byte",
                json!(0),
            ),
            ("/functions/1/body/0/value/call/arguments", json!([])),
        ] {
            let result = observe_go_native_bound_calls(&project.root, SELECTION, &PIN, |request| {
                let mut doc: Value =
                    serde_json::from_slice(&receipt(request, &data, "bound")).unwrap();
                *doc.pointer_mut(pointer).unwrap() = value;
                let mut wire = serde_json::to_vec(&doc).unwrap();
                wire.push(b'\n');
                Ok(wire)
            });
            assert!(
                matches!(result, Err(GoObservationError::InvalidResponse)),
                "{pointer}"
            );
        }
        assert!(matches!(
            observe_go_native_bound_calls(&project.root, SELECTION, &PIN, |request| {
                let result = receipt(request, &data, "bound");
                fs::write(project.root.join("fixture.go"), b"package main\n").unwrap();
                Ok(result)
            }),
            Err(GoObservationError::SourceChanged)
        ));
    }
}

mod workspace_declarations {
    use super::{Fixture, Value, fs, json, registered_schema_path};
    use fortress_core::go_workspace_observation::{
        GoWorkspaceObservationError, GoWorkspaceReaderReply, observe_go_workspace,
    };
    use fortress_core::portable::{canonical, digest};

    const WORKSPACE: &str = "work/go.work";
    const SOURCE: &[u8] = b"go 1.22\r\ntoolchain go1.23.0 // expected declaration\r\nuse (\r\n\t./app\r\n\t\"./a go.mod folder\"\r\n\t../outside\r\n)\r\nreplace example.test/dependency => ../elsewhere\r\n";
    const MODULE: &[u8] = b"module example.test/app\n\ngo 1.22\n";
    const READER: &str = "sha256:08cfbe81f1bf519874ce8e6670ea98768d18cc0d16b9ff9d67eb785ec9a15cf9";

    fn write(fixture: &Fixture, name: &str, bytes: &[u8]) {
        let path = fixture.root.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, bytes).unwrap();
    }

    fn observed(input: &[u8], members: &[&str]) -> GoWorkspaceReaderReply {
        assert_eq!(input, SOURCE);
        GoWorkspaceReaderReply::Parsed {
            json: serde_json::to_vec(
                &json!({"Go": "1.22","Use":members.iter().map(|item| json!({"DiskPath":item})).collect::<Vec<_>>(),
                "Replace":[{"Old":{"Path":"example.test/dependency"},"New":{"Path":"../elsewhere"}}]}),
            ).unwrap(),
            formatted: SOURCE.to_vec(),
            executable_ref: READER.to_owned(),
            version: "go1.22.12".to_owned(),
        }
    }

    /// `T-AF-SNAPSHOT-GOVERNANCE-0001-R32-001`
    /// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R32
    #[test]
    fn go_workspace_declarations_bind_exact_members_and_unresolved_paths() {
        let fixture = Fixture::new("workspace-declarations");
        write(&fixture, WORKSPACE, SOURCE);
        write(&fixture, "work/app/go.mod", MODULE);
        write(&fixture, "work/go.work.sum", b"workspace checksum metadata");
        write(&fixture, "work/a go.mod folder/go.mod", MODULE);
        write(
            &fixture,
            "work/a go.mod folder/go.sum",
            b"module checksum file",
        );
        write(&fixture, "work/vendor/modules.txt", b"## workspace\n");
        let inspect = || {
            serde_json::to_value(
                observe_go_workspace(&fixture.root, WORKSPACE, |input| {
                    observed(input, &["./app", "./a go.mod folder", "../outside"])
                })
                .unwrap(),
            )
            .unwrap()
        };
        let report = inspect();
        assert_eq!(report["effective_workspace"], "UNESTABLISHED");
        assert_eq!(report["manifest_sha256"], digest(SOURCE));
        assert_eq!(
            report["workspace_sum"],
            json!({"path":"work/go.work.sum","sha256":digest(b"workspace checksum metadata")})
        );
        assert_eq!(
            report["vendor_index"],
            json!({"path":"work/vendor/modules.txt","sha256":digest(b"## workspace\n")})
        );
        let metadata = &report["metadata"];
        assert_eq!(metadata["reader_version"], "go1.22.12");
        assert_eq!(metadata["toolchain_directive"], "go1.23.0");
        assert_eq!(metadata["replacement_count"], 1);
        let members = metadata["workspace_membership"].as_array().unwrap();
        assert_eq!(
            members,
            &[
                json!({"status":"OBSERVED","module":{"path":"work/a go.mod folder/go.mod","sha256":digest(MODULE)},
                "sum":{"path":"work/a go.mod folder/go.sum","sha256":digest(b"module checksum file")}}),
                json!({"status":"OBSERVED","module":{"path":"work/app/go.mod","sha256":digest(MODULE)},"sum":null}),
                json!({"status":"UNRESOLVED_PATH","declared_path_ref":digest(b"../outside")}),
            ]
        );
        let canonical_bytes = canonical(&report).unwrap();
        assert_eq!(canonical_bytes, canonical(&inspect()).unwrap());
        assert!(
            !String::from_utf8(canonical_bytes)
                .unwrap()
                .contains("../outside")
        );
        assert!(jsonschema::is_valid(
            &registered_schema_path("engine/snapshot_governance/_data/go_workspace_schema_v1.json"),
            &report
        ));
    }

    /// `T-AF-SNAPSHOT-GOVERNANCE-0001-R32-002`
    /// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R32
    #[test]
    fn go_workspace_declarations_distinguish_missing_ambiguous_and_invalid() {
        let fixture = Fixture::new("workspace-unavailable");
        let observe = |reply| {
            serde_json::to_value(
                observe_go_workspace(&fixture.root, WORKSPACE, |_: &[u8]| reply).unwrap(),
            )
            .unwrap()
        };
        let missing: Value = serde_json::to_value(
            observe_go_workspace(&fixture.root, WORKSPACE, |_| {
                panic!("missing source must not dispatch")
            })
            .unwrap(),
        )
        .unwrap();
        assert_eq!(missing["metadata"], json!({"status":"MISSING"}));
        assert!(missing["manifest_sha256"].is_null());
        write(&fixture, WORKSPACE, SOURCE);
        assert_eq!(
            observe(GoWorkspaceReaderReply::Invalid)["metadata"],
            json!({"status":"INVALID"})
        );
        assert_eq!(
            observe(GoWorkspaceReaderReply::Unavailable)["metadata"]["reason"],
            "PINNED_READER_UNAVAILABLE"
        );
        let conflicting = observe(observed(SOURCE, &["app", "./app", "./other"]));
        assert_eq!(
            conflicting["metadata"]["workspace_membership"],
            json!([
                {"status":"AMBIGUOUS","path":"work/app/go.mod"},
                {"status":"MISSING_MODULE","path":"work/other/go.mod"},
            ])
        );
        let mut response = observed(SOURCE, &[]);
        if let GoWorkspaceReaderReply::Parsed { ref mut json, .. } = response {
            *json = br#"{"Go":"1.22","Go":"1.23","Use":null,"Replace":null}"#.to_vec();
        }
        assert_eq!(
            observe(response)["metadata"]["reason"],
            "INVALID_READER_OBSERVATION"
        );
        write(&fixture, WORKSPACE, &vec![b' '; (128 << 10) + 1]);
        let oversized = observe_go_workspace(&fixture.root, WORKSPACE, |_| {
            panic!("oversized input must not dispatch")
        })
        .unwrap();
        assert_eq!(
            serde_json::to_value(oversized).unwrap()["metadata"]["reason"],
            "RESOURCE_LIMIT"
        );
    }

    /// `T-AF-SNAPSHOT-GOVERNANCE-0001-R32-003`
    /// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R32
    #[test]
    fn go_workspace_declarations_refuse_stale_source_and_unsafe_selection() {
        let fixture = Fixture::new("workspace-drift");
        write(&fixture, WORKSPACE, SOURCE);
        let outcome = observe_go_workspace(&fixture.root, WORKSPACE, |input| {
            write(
                &fixture,
                "work/go.work.sum",
                b"changed during reader callback",
            );
            observed(input, &["./app"])
        });
        assert!(matches!(
            outcome,
            Err(GoWorkspaceObservationError::SourceChanged)
        ));
        for path in [
            "../go.work",
            "/go.work",
            "work\\go.work",
            "work/fakego.work",
        ] {
            assert!(matches!(
                observe_go_workspace(&fixture.root, path, |_| panic!(
                    "unsafe input must not dispatch"
                )),
                Err(GoWorkspaceObservationError::InvalidManifestPath)
            ));
        }
    }
}

struct Fixture {
    parent: PathBuf,
    root: PathBuf,
}

impl Fixture {
    fn new(name: &str) -> Self {
        let parent = std::env::temp_dir().canonicalize().expect("temporary root");
        let root = parent.join(format!("fortress-go-{}-{name}", std::process::id()));
        fs::create_dir(&root).expect("owned fixture");
        fs::create_dir(root.join("src")).unwrap();
        fs::write(root.join("src/api.go"), API).unwrap();
        fs::write(root.join("src/target.go"), TARGET).unwrap();
        Self { parent, root }
    }

    fn select() -> GoPackageSelection<'static> {
        GoPackageSelection {
            directory: "src",
            package_path: "fixture.local/bounded",
            go_version: "go1.22",
            target_os: "windows",
            target_arch: "amd64",
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let path = self.root.canonicalize().expect("owned fixture resolves");
        assert_eq!(path.parent(), Some(self.parent.as_path()));
        assert_eq!(path.file_name(), self.root.file_name());
        fs::remove_dir_all(path).expect("remove owned fixture");
    }
}

fn registered_schema(name: &str) -> Value {
    registered_schema_path(&format!("engine/program_semantics/_data/{name}"))
}

fn registered_schema_path(relative: &str) -> Value {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let manifest: Value = serde_json::from_slice(
        &fs::read(root.join("engine/standard_registry/_data/schema_manifest.json"))
            .expect("registered schemas are available in the test repository"),
    )
    .expect("registered schema manifest");
    assert!(
        manifest["schemas"]
            .as_array()
            .expect("registered paths")
            .iter()
            .any(|path| path == relative)
    );
    serde_json::from_slice(&fs::read(root.join(relative)).expect("registered Go schema"))
        .expect("Go schema JSON")
}

fn run_frozen(request: &[u8]) -> Vec<u8> {
    assert_eq!(
        fortress_core::portable::digest(request),
        "sha256:325bdc8d9cc501476361187d24e11808ddfb8811acf45a3b5b88ed0c63dc912b"
    );
    NATIVE.to_vec()
}

mod bodies {
    use super::*;
    use fortress_core::candidate::{
        CandidateRequest, CandidateWorkspace, NativeCandidateSelection, NativeCandidateSubject,
    };
    use fortress_core::development_governance::{NoGrantValidator, UnmediatedHost};
    use fortress_core::go_observation::observe_go_native_body;
    use fortress_core::go_observation::{
        observe_go_candidate_integer_domain, observe_go_candidate_sensitivity,
    };
    use fortress_core::migration_adapter::CanonicalMigrationAuthority;
    use fortress_core::migration_governance::MigrationOperation;
    use fortress_core::state_governance::ComparisonContext;
    use std::sync::atomic::AtomicBool;

    const SOURCE: &str = concat!(
        "// café\r\npackage fixture\r\n",
        "func Keep(b bool) bool { if b {} ; return !b }\r\n",
        "func Étude(b bool) bool { return b }\r\n",
        "func _(b bool) bool { return b }\r\n",
        "func Named(café bool) bool { return café }\r\n",
        "func Local(b bool) bool { côté := b; return côté }\r\n",
        "func Blank(_ bool) bool { return true }\r\n",
        "func Unnamed(bool) bool { return true }\r\n",
        "func Deep(b bool) bool { if b { if b { if b { if b { if b { if b { if b { if b { if b { if b { if b {} } } } } } } } } } } ; return b }\r\n",
        "func init() {}\r\nfunc init() {}\r\n",
    );
    const RAW: &[u8] = include_bytes!("../_data/go_body_fixture_v1.json");
    const DOMAIN_RAW: &[u8] = include_bytes!("../_data/go_domain_fixture_v1.json");
    const DOMAIN_SOURCE: &str = concat!(
        "package main\r\n\r\n",
        "func MinLiteral() int64 { return -9223372036854775808 }\r\n",
        "func MaxLiteral() int64 { return 9223372036854775807 }\r\n",
        "func Copy(value int64) int64 { return value }\r\n",
        "func Endpoints(flag bool) int64 { if flag { return -9223372036854775808 }; return 9223372036854775807 }\r\n",
        "func Constant() bool { return true }\r\n",
        "func Add(value int64) int64 { return value + 1 }\r\n",
    );
    const MIN_I64: &str = "-9223372036854775808";
    const MAX_I64: &str = "9223372036854775807";

    fn setup(case: &str) -> (Fixture, GoPackageSelection<'static>) {
        let fixture = Fixture::new(case);
        fs::write(fixture.root.join("fixture.go"), SOURCE).unwrap();
        (
            fixture,
            GoPackageSelection {
                directory: "",
                package_path: "fixture.local/firstorder",
                go_version: "go1.22",
                target_os: "linux",
                target_arch: "amd64",
            },
        )
    }

    fn replay(request: &[u8]) -> Vec<u8> {
        assert_eq!(
            fortress_core::portable::digest(request),
            "sha256:00e8f3be63df46a4161881be6704d07f8035a602e651b0f08890adbd56972cb8"
        );
        RAW.to_vec()
    }

    /// `T-AF-SNAPSHOT-GOVERNANCE-0001-R28-009`
    /// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R28
    #[test]
    fn exact_scalar_body_retains_location_scope_and_limitations() {
        let (fixture, selection) = setup("body-exact");
        let evaluate = || {
            serde_json::to_value(
                observe_go_native_body(&fixture.root, selection, &PIN, |request| {
                    Ok(replay(request))
                })
                .expect("valid native receipt"),
            )
            .unwrap()
        };
        let result = evaluate();
        assert_eq!(result, evaluate());
        assert_eq!(result["status"], "OBSERVED_BODIES");
        assert_eq!(
            result["provenance"]["authority_sha256"],
            result["evaluation_key"]["authority_binding_digest"]
        );
        assert_eq!(
            result["response_sha256"],
            "sha256:cd4df8aab85fa3b12b63cd2fe861053b81adeb6558fa47b56baaa10b36a306bc"
        );
        let rows = result["functions"].as_array().unwrap();
        assert_eq!(rows.len(), 10);
        let first = &rows[0];
        assert_eq!(first["status"], "LOWERED");
        assert_eq!(first["symbol"]["name"], "Keep");
        assert_eq!(first["body"]["provenance"]["location"]["line"], 3);
        assert_eq!(first["body"]["provenance"]["location"]["column"], 6);
        assert_eq!(first["parameters"], json!([["b", "BOOL"]]));
        assert_eq!(first["body"]["statements"][0]["then_branch"], json!([]));
        assert_eq!(first["body"]["statements"][1]["value"]["operator"], "!");
        assert_eq!(rows[1]["status"], "UNAVAILABLE");
        assert_eq!(rows[1]["code"], "IDENTIFIER_OUTSIDE_ASCII_SCOPE");
        assert!(rows[1]["symbol"].is_null());
        assert!(rows[1].get("body").is_none());
        assert_eq!(rows[7]["code"], "GO_SCALAR_BODY_LIMIT");
        assert_eq!(rows[8]["symbol"]["name"], rows[9]["symbol"]["name"]);
        assert_ne!(rows[8]["span"], rows[9]["span"]);
    }

    /// `T-AF-SNAPSHOT-GOVERNANCE-0001-R28-021`
    /// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R28
    #[test]
    fn flow_for_exact_go_occurrence_keeps_return_and_condition_separate() {
        use fortress_core::go_observation::observe_go_native_body_flow;
        let (fixture, selection) = setup("body-flow");
        let original = observe_go_native_body(&fixture.root, selection, &PIN, |request| {
            Ok(replay(request))
        })
        .unwrap();
        let original = serde_json::to_value(original).unwrap();
        let binding = original["functions"][0]["binding"].as_str().unwrap();
        let inspect = |binding| {
            observe_go_native_body_flow(&fixture.root, selection, &PIN, binding, |request| {
                Ok(replay(request))
            })
        };
        let (retained, observed) = inspect(binding).unwrap();
        assert_eq!(serde_json::to_value(retained).unwrap(), original);
        let observed = observed.unwrap();
        assert_eq!(observed.explicit_edge_count(), Some(1));
        let body = serde_json::to_value(&observed).unwrap();
        assert_eq!(body["occurrence_ref"], binding);
        assert_eq!(
            body["facts"]["explicit_data_edges"][0]["producer"]["name"],
            "b"
        );
        assert_eq!(
            body["facts"]["explicit_data_edges"][0]["consumer"]["role"],
            "return"
        );
        assert_eq!(
            body["facts"]["condition_inputs"][0]["sources"][0]["name"],
            "b"
        );
        assert_eq!(body["control_influence_coverage"], "UNSUPPORTED");
        assert_eq!(body["classification_authority"], "UNKNOWN");
        let stale = format!("native_body_occurrence:v1:sha256:{}", "0".repeat(64));
        assert!(inspect(&stale).unwrap().1.is_none());
        let malformed =
            observe_go_native_body_flow(&fixture.root, selection, &PIN, "invalid", |_| {
                panic!("invalid selection refuses before dispatch")
            });
        assert!(matches!(
            malformed,
            Err(GoObservationError::InvalidTrustedBinding)
        ));
    }

    /// `T-AF-SNAPSHOT-GOVERNANCE-0001-R28-027`
    /// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R28
    #[test]
    fn go_boolean_sensitivity_binds_exact_original_occurrence() {
        use fortress_core::go_observation::observe_go_native_body_sensitivity;
        let (fixture, selection) = setup("body-return-sensitivity");
        let original = observe_go_native_body(&fixture.root, selection, &PIN, |request| {
            Ok(replay(request))
        })
        .unwrap();
        let original = serde_json::to_value(original).unwrap();
        let occurrence = original["functions"][0]["binding"].as_str().unwrap();
        let inspect = |reference| {
            observe_go_native_body_sensitivity(
                &fixture.root,
                selection,
                &PIN,
                reference,
                |request| Ok(replay(request)),
            )
        };
        let (retained, result) = inspect(occurrence).unwrap();
        assert_eq!(serde_json::to_value(retained).unwrap(), original);
        let report = serde_json::to_value(result).unwrap();
        assert_eq!(report["occurrence_ref"], occurrence);
        assert_eq!(report["status"], "COMPLETE");
        assert_eq!(report["valuation_count"], 2);
        assert_eq!(report["parameters"][0]["parameter"], "b");
        assert_eq!(
            report["parameters"][0]["disposition"],
            json!({
                "status":"RETURN_CHANGES","inputs_with_parameter_false":[false],
                "inputs_with_parameter_true":[true],
                "return_with_parameter_false":true,"return_with_parameter_true":false
            })
        );
        let stale = format!("native_body_occurrence:v1:sha256:{}", "0".repeat(64));
        assert!(inspect(&stale).unwrap().1.is_none());
        let malformed =
            observe_go_native_body_sensitivity(&fixture.root, selection, &PIN, "invalid", |_| {
                panic!("invalid occurrence before dispatch")
            });
        assert!(matches!(
            malformed,
            Err(GoObservationError::InvalidTrustedBinding)
        ));
        let changed = observe_go_native_body_sensitivity(
            &fixture.root,
            selection,
            &PIN,
            occurrence,
            |request| {
                fs::write(
                    fixture.root.join("fixture.go"),
                    b"package changed
",
                )
                .unwrap();
                Ok(replay(request))
            },
        );
        assert!(matches!(changed, Err(GoObservationError::SourceChanged)));
    }

    /// `T-AF-SNAPSHOT-GOVERNANCE-0001-R28-028`
    /// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R28
    #[test]
    fn exact_go_candidate_sensitivity_uses_postimage_and_releases_access() {
        let (fixture, package) = setup("candidate-go-boolean");
        let actual = SOURCE.replacen("return !b", "return b", 1);
        fs::write(fixture.root.join("fixture.go"), &actual).unwrap();
        let mut workspace = CandidateWorkspace::open_cold(&fixture.root).unwrap();
        let original = workspace.base_source_ref().to_owned();
        let request = CandidateRequest {
            schema_version: 1,
            base_source_ref: original.clone(),
            context_ref: workspace.context_ref().into(),
            operations: vec![MigrationOperation::ReplaceFile {
                path: "fixture.go".into(),
                preimage: actual.as_bytes().to_vec(),
                postimage: SOURCE.as_bytes().to_vec(),
            }],
            comparison_context: ComparisonContext::default(),
        };
        let authority = CanonicalMigrationAuthority {
            policy: None,
            host: &UnmediatedHost,
            validator: &NoGrantValidator,
            evaluation_time: None,
            reviewed_initial_intent_ref: None,
            finding_proposal: None,
            identity_plan: None,
        };
        let cancelled = AtomicBool::new(false);
        let proposal = workspace
            .evaluate("owner", "edit", request, &authority, &cancelled)
            .unwrap();
        let target_ref = fortress_core::portable::digest(SOURCE.as_bytes());
        let selected = NativeCandidateSelection {
            client: "owner",
            candidate: "edit",
            cancelled: &cancelled,
        };
        let subject = NativeCandidateSubject {
            source_path: "fixture.go",
            source_ref: &target_ref,
            function: "Keep",
        };
        let report = observe_go_candidate_sensitivity(
            &workspace,
            selected,
            package,
            subject,
            &PIN,
            |bytes| Ok(replay(bytes)),
        )
        .unwrap();
        let report = serde_json::to_value(report).unwrap();
        assert_eq!(report["status"], "PROPOSED");
        assert_eq!(report["actual_state"], false);
        assert_eq!(report["comparison"], "NOT_COMPARED");
        assert_eq!(report["proposal_ref"], proposal.evaluation_ref());
        assert_eq!(report["original_source_view_ref"], original);
        assert_ne!(report["candidate_source_view_ref"], original);
        assert_eq!(report["source_ref"], target_ref);
        let sensitivity = &report["native"]["sensitivity"];
        assert_eq!(
            sensitivity["parameters"][0]["disposition"]["return_with_parameter_false"],
            true
        );
        assert_eq!(
            sensitivity["parameters"][0]["disposition"]["return_with_parameter_true"],
            false
        );
        assert_eq!(
            fs::read_to_string(fixture.root.join("fixture.go")).unwrap(),
            actual
        );
        assert_go_candidate_integer_domain(&workspace, selected, package, subject);
        let foreign = NativeCandidateSelection {
            client: "foreign",
            ..selected
        };
        let refusal =
            observe_go_candidate_sensitivity(&workspace, foreign, package, subject, &PIN, |_| {
                panic!("foreign client must be stopped before dispatch")
            })
            .err()
            .unwrap();
        assert_eq!(refusal.code, "NOT_FOUND");

        workspace.release("owner", "edit");
        let refused = observe_go_candidate_integer_domain(
            &workspace,
            selected,
            package,
            subject,
            &PIN,
            |_| panic!("released candidate must be stopped before dispatch"),
        )
        .err()
        .unwrap();
        assert_eq!(refused.code, "NOT_FOUND");
        assert_eq!(
            fs::read_to_string(fixture.root.join("fixture.go")).unwrap(),
            actual
        );
    }

    fn assert_go_candidate_integer_domain(
        workspace: &CandidateWorkspace,
        selected: NativeCandidateSelection<'_>,
        package: GoPackageSelection<'_>,
        subject: NativeCandidateSubject<'_>,
    ) {
        let integer = observe_go_candidate_integer_domain(
            workspace,
            selected,
            package,
            subject,
            &PIN,
            |request| {
                let mut response: serde_json::Value =
                    serde_json::from_slice(&replay(request)).unwrap();
                response["schema_version"] = json!(3);
                response["producer"] = json!("fortress.go-integer-bodies@0.1.0");
                let mut bytes = serde_json::to_vec(&response).unwrap();
                bytes.push(b'\n');
                Ok(bytes)
            },
        )
        .unwrap();
        let integer = serde_json::to_value(integer).unwrap();
        assert_eq!(integer["schema_version"], 4);
        assert_eq!(integer["actual_state"], false);
        assert_eq!(integer["source_ref"], subject.source_ref);
        assert_eq!(integer["native"]["status"], "INFERRED");
        assert_eq!(
            integer["native"]["output_bound"]["values"],
            json!([false, true])
        );
    }

    /// `T-AF-SNAPSHOT-GOVERNANCE-0001-R28-010`
    /// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R28
    #[test]
    fn malformed_or_unbound_scalar_body_receipts_are_refused() {
        let (fixture, selection) = setup("body-wire");
        for (path, replacement) in [
            ("/source_inventory/0/path", json!("other.go")),
            ("/request_sha256", json!("wrong-exchange")),
            ("/schema_version", json!(2)),
            ("/producer", json!("fortress.go-observations@0.1.1")),
            ("/status", json!("UNSUPPORTED")),
            ("/functions/0/symbol/span/start_byte_column", json!(7)),
            ("/functions/1/diagnostic/code", json!("PASS")),
        ] {
            let outcome = observe_go_native_body(&fixture.root, selection, &PIN, |request| {
                let mut receipt: Value = serde_json::from_slice(&replay(request)).unwrap();
                *receipt.pointer_mut(path).unwrap() = replacement;
                let mut output = serde_json::to_vec(&receipt).unwrap();
                output.push(b'\n');
                Ok(output)
            });
            assert!(matches!(outcome, Err(GoObservationError::InvalidResponse)));
        }
        let duplicate = observe_go_native_body(&fixture.root, selection, &PIN, |request| {
            let mut receipt: Value = serde_json::from_slice(&replay(request)).unwrap();
            let first = receipt["functions"][0].clone();
            receipt["functions"].as_array_mut().unwrap().push(first);
            let mut output = serde_json::to_vec(&receipt).unwrap();
            output.push(b'\n');
            Ok(output)
        });
        assert!(matches!(
            duplicate,
            Err(GoObservationError::InvalidResponse)
        ));
    }

    /// `T-AF-SNAPSHOT-GOVERNANCE-0001-R28-011`
    /// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R28
    #[test]
    fn changed_original_source_prevents_scalar_body_publication() {
        let (fixture, selection) = setup("body-drift");
        let changed = observe_go_native_body(&fixture.root, selection, &PIN, |request| {
            let output = replay(request);
            fs::write(fixture.root.join("fixture.go"), SOURCE.replace("!b", "b")).unwrap();
            Ok(output)
        });
        assert!(matches!(changed, Err(GoObservationError::SourceChanged)));
    }

    fn domain_source(name: &str) -> (Fixture, GoPackageSelection<'static>) {
        let (fixture, selection) = setup(name);
        fs::write(fixture.root.join("fixture.go"), DOMAIN_SOURCE).unwrap();
        (fixture, selection)
    }

    fn derived_domains(fixture: &Fixture, selection: GoPackageSelection<'_>) -> Value {
        let result = observe_go_native_body(&fixture.root, selection, &PIN, |request| {
            assert_eq!(
                fortress_core::portable::digest(request),
                "sha256:3b9aed28fff9c31cbbff0175861c4b945f0627d5b0e1de97974e42d33741fa08"
            );
            Ok(DOMAIN_RAW.to_vec())
        })
        .expect("exact native domain fixture");
        serde_json::to_value(result).unwrap()
    }

    /// `T-AF-SNAPSHOT-GOVERNANCE-0001-R28-014`
    /// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R28
    #[test]
    fn exact_go_domain_endpoints_survive_canonical_json() {
        let (fixture, selection) = domain_source("body-domains");
        let document = derived_domains(&fixture, selection);
        let schema: Value = super::registered_schema("go_body_schema_v1.json");
        jsonschema::draft202012::validate(&schema, &document).expect("fully registered result");
        let canonical = serde_json_canonicalizer::to_vec(&document).unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&canonical).unwrap(),
            document
        );
        let functions = document["functions"].as_array().unwrap();
        let domains = document["value_domains"].as_array().unwrap();
        assert_eq!(functions.len(), 6);
        assert_eq!(domains.len(), functions.len());
        for (index, intervals) in [
            (0, json!([{"min": MIN_I64, "max": MIN_I64}])),
            (1, json!([{"min": MAX_I64, "max": MAX_I64}])),
            (2, json!([{"min": MIN_I64, "max": MAX_I64}])),
            (
                3,
                json!([{"min": MIN_I64, "max": MIN_I64}, {"min": MAX_I64, "max": MAX_I64}]),
            ),
        ] {
            assert_eq!(domains[index]["status"], "INFERRED");
            assert_eq!(domains[index]["function_index"], index);
            assert_eq!(domains[index]["binding"], functions[index]["binding"]);
            assert_eq!(domains[index]["domain"]["kind"], "integer");
            assert_eq!(
                domains[index]["domain"]["type_id"],
                "native_scalar:go:int64"
            );
            assert_eq!(domains[index]["domain"]["intervals"], intervals);
            assert_eq!(domains[index]["domain"]["excluded"], json!([]));
        }
        assert_eq!(domains[4]["binding"], functions[4]["binding"]);
        assert_eq!(
            domains[4]["domain"],
            json!({
                "kind": "boolean", "type_id": "native_scalar:bool", "values": [true]
            })
        );
        assert_eq!(
            functions[5]["code"],
            "RUNTIME_INTEGER_ARITHMETIC_UNAVAILABLE"
        );
        assert_eq!(
            domains[5],
            json!({
                "status": "UNAVAILABLE", "binding": null, "function_index": 5, "reason": "BODY_UNAVAILABLE"
            })
        );
    }

    /// `T-AF-SNAPSHOT-GOVERNANCE-0001-R28-015`
    /// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R28
    #[test]
    fn scalar_result_schema_and_wire_fail_closed() {
        let (fixture, selection) = domain_source("body-domain-wire");
        let original = derived_domains(&fixture, selection);
        let schema: Value = super::registered_schema("go_body_schema_v1.json");
        for (path, replacement) in [
            ("/value_domains/2/domain/intervals/0/min", json!(-1)),
            (
                "/value_domains/2/domain/intervals/0/min",
                json!("-9223372036854775809"),
            ),
            (
                "/value_domains/2/domain/intervals/0/max",
                json!("9223372036854775808"),
            ),
            ("/value_domains/2/domain/intervals/0/max", json!("01")),
            ("/value_domains/2/domain/intervals/0/max", json!("-0")),
            ("/value_domains/2/domain/intervals/0/max", json!("5\n")),
            ("/value_domains/2/domain/excluded", json!([2])),
            ("/value_domains/5/status", json!("INFERRED")),
            (
                "/functions/0/body/statements/0/value",
                json!({"kind":"call"}),
            ),
            ("/status", json!("UNSUPPORTED")),
        ] {
            let mut invalid = original.clone();
            *invalid.pointer_mut(path).unwrap() = replacement;
            assert!(
                jsonschema::draft202012::validate(&schema, &invalid).is_err(),
                "{path}"
            );
        }
        let injected = observe_go_native_body(&fixture.root, selection, &PIN, |_| {
            let mut forged: Value = serde_json::from_slice(DOMAIN_RAW).unwrap();
            forged["value_domains"] = original["value_domains"].clone();
            let mut output = serde_json::to_vec(&forged).unwrap();
            output.push(b'\n');
            Ok(output)
        });
        assert!(matches!(injected, Err(GoObservationError::InvalidResponse)));
    }
}

/// `T-AF-SNAPSHOT-GOVERNANCE-0001-R28-012`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R28
#[test]
fn go_native_regions_reuse_exact_declarations_without_ownership_or_absence() {
    let fixture = Fixture::new("go-regions");
    let receipt = observe_go_native(&fixture.root, Fixture::select(), &PIN, |request| {
        Ok(run_frozen(request))
    })
    .unwrap();
    let report = project_native_source_regions(
        &fixture.root,
        "src/api.go",
        NativeRegionInput::Go(&receipt),
        &[],
    )
    .unwrap();
    assert_eq!(report.availability(), NativeRegionAvailability::Observed);
    for region in report.regions() {
        let expected = match region.region() {
            SemanticRegion::Declarations | SemanticRegion::Implementation => {
                RegionCoverage::Observed
            }
            _ => RegionCoverage::Unsupported,
        };
        assert_eq!(region.coverage(), expected, "{:?}", region.region());
    }
    let document = serde_json::to_value(&report).unwrap();
    let schema = fortress_core::source_architecture::native_regions::native_source_region_schema();
    jsonschema::draft202012::validate(&serde_json::from_str(schema).unwrap(), &document)
        .expect("source-bound Go region view satisfies the registered schema");
    let original = serde_json_canonicalizer::to_vec(&receipt).unwrap();
    assert_eq!(
        document["native_receipt_ref"],
        fortress_core::portable::digest(&original)
    );
    assert_eq!(
        document["source_ref"],
        fortress_core::portable::digest(API.as_bytes())
    );
    assert_eq!(document["regions"][2]["evidence"][0]["start_line"], 3);
    assert_eq!(
        document["regions"][2]["evidence"][0]["source_reference"],
        format!(
            "{}#/observation/declarations/0",
            document["native_receipt_ref"].as_str().unwrap(),
        )
    );
    assert!(document["layout"].is_null());
    assert!(document.get("ownership").is_none());
    assert!(matches!(
        fortress_core::audit::compile_repository_source_artifact_model_with_native(
            &fixture.root,
            &[fortress_core::audit::NativeSourceArtifactInput {
                path: "src/api.go",
                receipt: NativeRegionInput::Go(&receipt),
            }],
        ),
        Err(NativeRegionError::ArtifactMembershipUnavailable)
    ));
    assert_go_regions_compose_into_source_model();
    let repeated = project_native_source_regions(
        &fixture.root,
        "src/api.go",
        NativeRegionInput::Go(&receipt),
        &[],
    )
    .unwrap();
    assert_eq!(
        serde_json_canonicalizer::to_vec(&report).unwrap(),
        serde_json_canonicalizer::to_vec(&repeated).unwrap()
    );
}

fn go_owned_source_model_fixture() -> Fixture {
    use fortress_core::contract_coherency::ModuleContract;
    use serde_json::json;

    let fixture = Fixture::new("go-owned-source-model");
    let write = |relative: &str, id: &str, declares_standard: bool| {
        let mut contract = json!({
            "$schema":"urn:fortress:schema:v2:module-contract","schema_version":2,
            "id":id,"display_name":id,"provides":[],"requires":[],"relationships":[],"constraints":[],
            "guarantees":[],"features":[],"behavior":[]
        });
        if declares_standard {
            contract["ecosystem"] = json!({
                "repository_grammar":1,
                "standard":{"id":"STD-FORTRESS-ENGINEERING","edition":"1.0.0-draft.2"}
            });
        }
        let contract: ModuleContract = serde_json::from_value(contract).unwrap();
        let path = fixture.root.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, contract.to_canonical_json().unwrap()).unwrap();
    };
    write("contract.json", "PF-GO-FIXTURE", true);
    let module = "_data/logical_modules/app/contract.json";
    write(module, "AF-GO-FIXTURE-0001", false);
    fs::create_dir_all(fixture.root.join("__fortress")).unwrap();
    fs::write(
        fixture.root.join("__fortress/.fsconfig"),
        serde_json::to_vec(&json!({
            "$schema":"urn:fortress:schema:v3:project-configuration","schema_version":3,
            "observation_exclusions":[],"logical_modules":[{"module":"AF-GO-FIXTURE-0001",
                "parent":"PF-GO-FIXTURE","contract":module,
                "bindings":[{"kind":"file","path":"src/api.go"}]}]
        }))
        .unwrap(),
    )
    .unwrap();
    fixture
}

fn assert_go_regions_compose_into_source_model() {
    use fortress_core::audit::{
        NativeSourceArtifactInput, compile_repository_source_artifact_model,
        compile_repository_source_artifact_model_with_native,
    };

    let fixture = go_owned_source_model_fixture();
    let receipt = observe_go_native(&fixture.root, Fixture::select(), &PIN, |request| {
        Ok(run_frozen(request))
    })
    .unwrap();
    let input = NativeSourceArtifactInput {
        path: "src/api.go",
        receipt: NativeRegionInput::Go(&receipt),
    };
    let scoped = serde_json::to_value(
        project_native_source_regions(&fixture.root, input.path, input.receipt, &[]).unwrap(),
    )
    .unwrap();
    let ordinary = compile_repository_source_artifact_model(&fixture.root).unwrap();
    let selected =
        compile_repository_source_artifact_model_with_native(&fixture.root, &[input]).unwrap();
    assert_eq!(selected.source_identity(), ordinary.source_identity());
    let selected = serde_json::to_value(selected).unwrap();
    let ordinary = serde_json::to_value(ordinary).unwrap();
    let find_source = |doc: &serde_json::Value| {
        doc["artifacts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|artifact| artifact["path"] == "src/api.go")
            .unwrap()
            .clone()
    };
    let new_artifact = find_source(&selected);
    let original = find_source(&ordinary);
    let generated = fortress_core::audit::GeneratedArtifactInput::from_output(
        input.path,
        b"fixture generator",
        API.as_bytes(),
    )
    .unwrap();
    let combined = fortress_core::audit::compile_repository_source_artifact_model_with_inputs(
        &fixture.root,
        &[input],
        &[generated],
    )
    .unwrap();
    let mut attributed = find_source(&serde_json::to_value(combined).unwrap());
    assert_eq!(attributed["provenance"]["kind"], "GENERATED");
    assert_eq!(
        attributed["provenance"]["generator"],
        format!(
            "host-selected:{}",
            fortress_core::portable::digest(b"fixture generator")
        )
    );
    attributed["provenance"] = new_artifact["provenance"].clone();
    assert_eq!(attributed, new_artifact);
    assert_eq!(new_artifact["content_digest"], scoped["source_ref"]);
    let expected = scoped["regions"]
        .as_array()
        .unwrap()
        .iter()
        .zip(original["semantic_regions"].as_array().unwrap())
        .map(|(native, authored)| {
            if matches!(
                native["region"].as_str(),
                Some("DECLARATIONS" | "IMPLEMENTATION")
            ) {
                native.clone()
            } else {
                authored.clone()
            }
        })
        .collect::<Vec<_>>();
    assert_eq!(
        new_artifact["semantic_regions"],
        serde_json::Value::Array(expected)
    );
    assert_eq!(new_artifact["module_id"], "AF-GO-FIXTURE-0001");
    assert_eq!(new_artifact["module_id"], original["module_id"]);
    assert_eq!(
        new_artifact["ownership_authority"],
        original["ownership_authority"]
    );
    assert_eq!(new_artifact["profile"], original["profile"]);
    assert_eq!(new_artifact["conclusions"], original["conclusions"]);
    assert_ne!(
        new_artifact["semantic_regions"],
        original["semantic_regions"]
    );
    assert!(matches!(
        compile_repository_source_artifact_model_with_native(&fixture.root, &[input, input]),
        Err(NativeRegionError::DuplicateSubject)
    ));
}

/// `T-AF-SNAPSHOT-GOVERNANCE-0001-R28-013`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R28
#[test]
fn go_native_regions_refuse_stale_ancillary_source_and_missing_subject() {
    let fixture = Fixture::new("go-region-stale");
    fs::write(fixture.root.join("notes.txt"), "original").unwrap();
    let receipt = observe_go_native(&fixture.root, Fixture::select(), &PIN, |request| {
        Ok(run_frozen(request))
    })
    .unwrap();
    let project = |path| {
        project_native_source_regions(&fixture.root, path, NativeRegionInput::Go(&receipt), &[])
    };
    assert!(matches!(
        project("notes.txt"),
        Err(NativeRegionError::SubjectMismatch)
    ));
    assert!(matches!(
        project("../api.go"),
        Err(NativeRegionError::InvalidPath)
    ));
    fs::write(
        fixture.root.join("notes.txt"),
        "changed outside the closed package",
    )
    .unwrap();
    assert!(matches!(
        project("src/api.go"),
        Err(NativeRegionError::StaleReceipt)
    ));
    let selected = fortress_core::audit::NativeSourceArtifactInput {
        path: "src/api.go",
        receipt: NativeRegionInput::Go(&receipt),
    };
    assert!(matches!(
        fortress_core::audit::compile_repository_source_artifact_model_with_native(
            &fixture.root,
            &[selected],
        ),
        Err(NativeRegionError::StaleReceipt)
    ));
    fs::remove_file(fixture.root.join("src/api.go")).unwrap();
    assert!(matches!(
        project("src/api.go"),
        Err(NativeRegionError::MissingSource)
    ));
}

/// `T-AF-SNAPSHOT-GOVERNANCE-0001-R28-001`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R28
#[test]
fn exact_native_observation_retains_authority_and_source_occurrence() {
    let fixture = Fixture::new("exact");
    let result = observe_go_native(&fixture.root, Fixture::select(), &PIN, |request| {
        Ok(run_frozen(request))
    })
    .expect("exact native response");
    let json = serde_json::to_value(result).unwrap();
    jsonschema::draft202012::validate(&registered_schema("go_observation_schema_v1.json"), &json)
        .expect("go projection matches registered wire");
    assert_eq!(json["observation"]["status"], "OBSERVED");
    assert_eq!(json["provenance"]["actual"], true);
    assert!(
        json["provenance"]["authority_sha256"]
            .as_str()
            .unwrap()
            .starts_with("sha256:")
    );
    let call = &json["observation"]["calls"][0];
    assert_eq!(call["resolution"], "DIRECT_FUNCTION");
    assert_eq!(call["span"]["start_byte"], 60);
    assert_eq!(call["span"]["start_byte_column"], 34);
    assert_eq!(call["declaration"]["path"], "src/target.go");
    assert_eq!(call["declaration"]["start_byte"], 21);
}

/// `T-AF-SNAPSHOT-GOVERNANCE-0001-R28-002`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R28
#[test]
fn stale_source_and_unselected_go_context_fail_closed() {
    let fixture = Fixture::new("drift");
    let stale = observe_go_native(&fixture.root, Fixture::select(), &PIN, |request| {
        let original = run_frozen(request);
        fs::write(
            fixture.root.join("src/target.go"),
            TARGET.replace("+ 1", "+ 2"),
        )
        .unwrap();
        Ok(original)
    });
    assert!(matches!(stale, Err(GoObservationError::SourceChanged)));
    let uppercase = fixture.root.join("src/mixed.GO");
    fs::write(&uppercase, "package bounded\n").unwrap();
    let unsupported = observe_go_native(&fixture.root, Fixture::select(), &PIN, |_| {
        panic!("uppercase source extension must prevent closed source dispatch")
    });
    assert!(matches!(
        unsupported,
        Err(GoObservationError::UnsupportedContext)
    ));
    fs::remove_file(uppercase).unwrap();
    fs::write(
        fixture.root.join("go.mod"),
        "module fixture.local\n\ngo 1.22\n",
    )
    .unwrap();
    let unsupported = observe_go_native(&fixture.root, Fixture::select(), &PIN, |_| {
        panic!("ancestor Go module authority must prevent closed source dispatch")
    });
    assert!(matches!(
        unsupported,
        Err(GoObservationError::UnsupportedContext)
    ));
}

/// `T-AF-SNAPSHOT-GOVERNANCE-0001-R28-003`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R28
#[test]
fn mismatched_native_spans_and_observation_status_are_rejected() {
    let fixture = Fixture::new("wire");
    for (pointer, value) in [
        ("/calls/0/span/start_byte_column", json!(35)),
        ("/calls/0/declaration/start_byte", json!(22)),
        ("/status", json!("PASS")),
        ("/status", json!("UNSUPPORTED")),
    ] {
        let rejected = observe_go_native(&fixture.root, Fixture::select(), &PIN, |request| {
            let mut native: Value = serde_json::from_slice(&run_frozen(request)).unwrap();
            *native.pointer_mut(pointer).unwrap() = value;
            let mut bytes = serde_json::to_vec(&native).unwrap();
            bytes.push(b'\n');
            Ok(bytes)
        });
        assert!(matches!(rejected, Err(GoObservationError::InvalidResponse)));
    }
}

const BUILD_RESPONSE: &[u8] = include_bytes!("../_data/go_build_fixture_v2.json");
const BUILD_PIN: GoCollectorPin<'static> = GoCollectorPin {
    executable_sha256: "sha256:a9e2ead7baa899dea5fa399c168d6cd17fd9e431bc765462f056509a91788cec",
    supervisor_context_sha256: "sha256:0000000000000000000000000000000000000000000000000000000000000002",
    go_toolchain: "go1.22.12",
};

fn build_fixture(name: &str) -> Fixture {
    let fixture = Fixture::new(name);
    fs::remove_file(fixture.root.join("src/target.go")).unwrap();
    for (file, source) in [
        (
            "api.go",
            "package fixture\nfunc Run(n int) int { return target(n) }\n",
        ),
        ("api_linux_test.go", "package fixture\nfunc Tested() {}\n"),
        (
            "core_linux.go",
            "package fixture\nfunc target(n int) int { return n + 1 }\n",
        ),
        ("core_windows.go", "package fixture\nfunc WINDOWS(\n"),
    ] {
        fs::write(fixture.root.join("src").join(file), source).unwrap();
    }
    fixture
}

fn select_build() -> (GoPackageSelection<'static>, GoBuildContext) {
    (
        GoPackageSelection {
            directory: "src",
            package_path: "fixture.local/selected",
            go_version: "go1.22",
            target_os: "linux",
            target_arch: "amd64",
        },
        GoBuildContext {
            compiler: "gc".into(),
            release_minor: 22,
            cgo_enabled: false,
            test_mode: GoBuildTestMode::ProductionOnly,
            custom_tags: Vec::new(),
            tool_tags: vec!["amd64.v1".into()],
        },
    )
}

fn replay_build(request: &[u8]) -> Vec<u8> {
    assert_eq!(
        fortress_core::portable::digest(request),
        "sha256:843a1488e427d47ec0664703d1cf749a62758ac7749b1d960b7e58e14c6eb0e5"
    );
    BUILD_RESPONSE.to_vec()
}

/// `T-AF-SNAPSHOT-GOVERNANCE-0001-R28-004`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R28
#[test]
fn build_selection_binds_exact_selected_and_excluded_go_source() {
    let fixture = build_fixture("build-selection");
    let (selection, context) = select_build();
    let observation =
        observe_go_native_build(&fixture.root, selection, context, &BUILD_PIN, |request| {
            Ok(replay_build(request))
        })
        .expect("native build selection with exact frozen result");
    let observed = serde_json::to_value(observation).unwrap();
    jsonschema::draft202012::validate(
        &registered_schema("go_observation_schema_v2.json"),
        &observed,
    )
    .expect("Go build selection matches its registered output schema");
    assert_eq!(observed["schema_version"], 2);
    assert_eq!(observed["provenance"]["actual"], true);
    assert_eq!(observed["observation"]["status"], "OBSERVED");
    assert_eq!(
        observed["selection"][1]["disposition"],
        "PRODUCTION_TEST_EXCLUDED"
    );
    assert_eq!(
        observed["selection"][3]["disposition"],
        "EXCLUDED_BY_NAME_OR_CONSTRAINT"
    );
    assert_eq!(
        observed["observation"]["calls"][0]["declaration"]["path"],
        "src/core_linux.go"
    );
    let frozen: Value = serde_json::from_slice(BUILD_RESPONSE).unwrap();
    assert_eq!(observed["selection"], frozen["selection"]);
    assert_eq!(observed["build_context"], frozen["build_context"]);
}

/// `T-AF-SNAPSHOT-GOVERNANCE-0001-R28-005`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R28
#[test]
fn go_build_rejects_context_and_inventory_overclaims_and_excluded_source_drift() {
    let fixture = build_fixture("build-refusals");
    for (member, replacement) in [
        ("/build_context/release_minor", json!(21)),
        (
            "/selection/0/sha256",
            json!("sha256:0000000000000000000000000000000000000000000000000000000000000000"),
        ),
        ("/selection/1/native_match", json!(false)),
        (
            "/selection/2/disposition",
            json!("EXCLUDED_BY_NAME_OR_CONSTRAINT"),
        ),
        ("/calls/0/span/path", json!("src/core_windows.go")),
        ("/selection/3/path", json!("src/unavailable.go")),
    ] {
        let (selection, context) = select_build();
        let result =
            observe_go_native_build(&fixture.root, selection, context, &BUILD_PIN, |request| {
                let mut value: Value = serde_json::from_slice(&replay_build(request)).unwrap();
                *value.pointer_mut(member).unwrap() = replacement;
                let mut forged = serde_json::to_vec(&value).unwrap();
                forged.push(b'\n');
                Ok(forged)
            });
        assert!(matches!(result, Err(GoObservationError::InvalidResponse)));
    }

    let (selection, mut context) = select_build();
    context.cgo_enabled = true;
    let blocked = observe_go_native_build(&fixture.root, selection, context, &BUILD_PIN, |_| {
        panic!("unsupported cgo must not dispatch a native request")
    });
    assert!(matches!(
        blocked,
        Err(GoObservationError::UnsupportedContext)
    ));

    let (selection, context) = select_build();
    let changed =
        observe_go_native_build(&fixture.root, selection, context, &BUILD_PIN, |request| {
            let output = replay_build(request);
            fs::write(
                fixture.root.join("src/core_windows.go"),
                "package fixture\n",
            )
            .unwrap();
            Ok(output)
        });
    assert!(matches!(changed, Err(GoObservationError::SourceChanged)));
}

// Frozen native module controls reuse the independent Go reference source and replies.
mod module_controls {
    use super::*;
    use fortress_core::go_observation::{
        GoModuleSelection, observe_go_module_dependencies, observe_go_native_module,
    };

    const MOD: &[u8] = b"module example.test/fortresslocal\n\ngo 1.22\n";
    const APP: &[u8] = b"package app\nimport q \"example.test/fortresslocal/base\"\nfunc Use() int { return q.Number() }\n";
    const LIBRARY: &[u8] = b"package shared\n\ntype Token int\nfunc Number() int { return 1 }\n";
    const MISSING: &[u8] = b"package app\nimport _ \"example.test/fortresslocal/wrong\"\n";
    const OBSERVED: &[u8] = include_bytes!("../_data/go_observed_fixture_v3.json");
    const UNAVAILABLE: &[u8] = include_bytes!("../_data/go_missing_fixture_v3.json");

    fn selection() -> GoModuleSelection<'static> {
        GoModuleSelection {
            directory: "",
            module_path: "example.test/fortresslocal",
            entry_path: "example.test/fortresslocal/app",
            target_os: "linux",
            target_arch: "amd64",
            comparison: None,
        }
    }

    fn context() -> GoBuildContext {
        GoBuildContext {
            compiler: "gc".into(),
            release_minor: 22,
            cgo_enabled: false,
            test_mode: GoBuildTestMode::RequireSeparateTestContext,
            custom_tags: vec![],
            tool_tags: vec!["amd64.v1".into()],
        }
    }

    fn project(name: &str) -> Fixture {
        let fixture = Fixture::new(name);
        fs::remove_file(fixture.root.join("src/api.go")).unwrap();
        fs::remove_file(fixture.root.join("src/target.go")).unwrap();
        for (directory, filename, bytes) in [("app", "app.go", APP), ("base", "base.go", LIBRARY)] {
            fs::create_dir(fixture.root.join(directory)).unwrap();
            fs::write(fixture.root.join(directory).join(filename), bytes).unwrap();
        }
        fs::write(fixture.root.join("go.mod"), MOD).unwrap();
        fixture
    }

    fn frozen(req: &[u8], response: &[u8]) -> Vec<u8> {
        assert_eq!(
            fortress_core::portable::digest(req),
            serde_json::from_slice::<Value>(response).unwrap()["request_sha256"]
                .as_str()
                .unwrap(),
        );
        response.to_vec()
    }

    fn authored_module(id: &str, project: bool) -> String {
        let ecosystem = if project {
            r#"  "ecosystem": {
    "repository_grammar": 1,
    "standard": {
      "id": "STD-FORTRESS-ENGINEERING",
      "edition": "1.0.0-draft.2"
    }
  },
"#
        } else {
            ""
        };
        r#"{
  "$schema": "urn:fortress:schema:v2:module-contract",
  "schema_version": 2,
  "id": "MODULE_ID",
  "display_name": "MODULE_ID",
ROOT_ECOSYSTEM  "provides": [],
  "requires": [],
  "relationships": [],
  "constraints": [],
  "guarantees": [],
  "features": [],
  "behavior": []
}
"#
        .replace("MODULE_ID", id)
        .replace("ROOT_ECOSYSTEM", ecosystem)
    }

    fn declare_owners(fixture: &Fixture) {
        let owner = "PF-GO-INSPECTION";
        fs::write(
            fixture.root.join("contract.json"),
            authored_module(owner, true),
        )
        .unwrap();
        fs::create_dir(fixture.root.join("__fortress")).unwrap();
        let mut modules = Vec::new();
        for (directory, id) in [("app", "AF-GO-APP-0001"), ("base", "AF-GO-BASE-0001")] {
            let path = format!("_data/logical_modules/{directory}/contract.json");
            let file = fixture.root.join(&path);
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            fs::write(file, authored_module(id, false)).unwrap();
            modules.push(json!({
                "module": id,
                "contract": path,
                "parent": owner,
                "bindings": [{"path":directory,"kind":"directory"}],
            }));
        }
        fs::write(
            fixture.root.join("__fortress/.fsconfig"),
            serde_json::to_vec(&json!({
                "$schema":"urn:fortress:schema:v3:project-configuration",
                "schema_version":3,
                "observation_exclusions":[],
                "logical_modules":modules,
            }))
            .unwrap(),
        )
        .unwrap();
    }

    fn dependency_validator() -> jsonschema::Validator {
        let schema = super::registered_schema_path(
            "engine/snapshot_governance/_data/go_dependency_schema_v1.json",
        );
        let resources = [
            super::registered_schema_path(
                "engine/implementation_observation/_data/native_dependency_schema_v1.json",
            ),
            registered_schema("go_observation_schema_v3.json"),
        ]
        .into_iter()
        .map(|value| {
            (
                value["$id"].as_str().unwrap().to_owned(),
                jsonschema::Resource::from_contents(value).unwrap(),
            )
        });
        jsonschema::draft202012::options()
            .with_resources(resources)
            .build(&schema)
            .unwrap()
    }

    fn inspect(fixture: &Fixture, raw: &[u8]) -> Vec<u8> {
        observe_go_module_dependencies(
            &fixture.root,
            selection(),
            context(),
            &BUILD_PIN,
            |request| Ok(frozen(request, raw)),
        )
        .unwrap()
    }

    /// `T-AF-SNAPSHOT-GOVERNANCE-0001-R28-031`
    /// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R28
    #[test]
    fn go_regions_reuse_exact_selected_module_declarations_and_refuse_drift() {
        let fixture = project("go-module-regions");
        let native = observe_go_native_module(
            &fixture.root,
            selection(),
            context(),
            &BUILD_PIN,
            |request| Ok(frozen(request, OBSERVED)),
        )
        .unwrap();
        let report = |path| {
            project_native_source_regions(
                &fixture.root,
                path,
                NativeRegionInput::GoModule(&native),
                &[],
            )
        };
        let observed = serde_json::to_value(report("base/base.go").unwrap()).unwrap();
        assert_eq!(
            observed,
            serde_json::to_value(report("base/base.go").unwrap()).unwrap()
        );
        assert_eq!(observed["availability"], "OBSERVED");
        assert_eq!(
            observed["source_ref"],
            fortress_core::portable::digest(LIBRARY)
        );
        let regions = observed["regions"].as_array().unwrap();
        assert_eq!(regions.len(), 11);
        assert_eq!(regions[2]["coverage"], "OBSERVED");
        // The v3 receipt enumerates native callable declarations. The
        // nominal Token type on line three has no declaration occurrence in it.
        let declarations = regions[2]["evidence"].as_array().unwrap();
        assert_eq!(declarations.len(), 1);
        assert_eq!(declarations[0]["start_line"], 4);
        assert_eq!(regions[6]["coverage"], "OBSERVED");
        assert_eq!(regions[6]["evidence"][0]["start_line"], 4);
        assert!(
            regions[6]["evidence"][0]["source_reference"]
                .as_str()
                .unwrap()
                .contains("#/observation/observed_packages/1/declarations/")
        );
        assert_eq!(regions[8]["coverage"], "UNSUPPORTED");
        let app = serde_json::to_value(report("app/app.go").unwrap()).unwrap();
        let imports = app["regions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|region| region["region"] == "DEPENDENCIES")
            .unwrap();
        assert_eq!(imports["coverage"], "OBSERVED");
        let sites = imports["evidence"].as_array().unwrap();
        assert_eq!(sites.len(), 1);
        assert_eq!(sites[0]["start_line"], 2);
        assert!(
            sites[0]["source_reference"]
                .as_str()
                .unwrap()
                .ends_with("#/observation/observed_packages/0/imports/0")
        );
        assert!(matches!(
            report("go.mod"),
            Err(NativeRegionError::SubjectMismatch)
        ));
        fs::write(fixture.root.join("app/app.go"), [APP, b"\n"].concat()).unwrap();
        assert!(matches!(
            report("base/base.go"),
            Err(NativeRegionError::StaleReceipt)
        ));
    }

    /// `T-AF-SNAPSHOT-GOVERNANCE-0001-R28-034`
    /// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R28
    #[test]
    fn selected_go_module_source_profile_does_not_cover_an_unselected_sibling() {
        use fortress_core::audit::{
            NativeSourceArtifactInput, compile_repository_source_artifact_model_with_native,
        };
        use fortress_core::source_architecture::ArchetypeResolution;

        let fixture = project("go-module-source-profile");
        declare_owners(&fixture);
        let native = observe_go_native_module(
            &fixture.root,
            selection(),
            context(),
            &BUILD_PIN,
            |request| Ok(frozen(request, OBSERVED)),
        )
        .unwrap();
        let model = compile_repository_source_artifact_model_with_native(
            &fixture.root,
            &[NativeSourceArtifactInput {
                path: "app/app.go",
                receipt: NativeRegionInput::GoModule(&native),
            }],
        )
        .expect("selected source model");
        let app = model
            .artifacts()
            .iter()
            .find(|artifact| artifact.path() == "app/app.go")
            .unwrap();
        assert_eq!(app.profile().status(), ArchetypeResolution::Resolved);
        let app_json = serde_json::to_value(app).unwrap();
        assert_eq!(app_json["profile"]["profile_id"], "FORTRESS-SOURCE-GO");
        assert_eq!(app_json["profile"]["archetype_id"], "GO_PACKAGE_SOURCE");
        let facts = app_json["profile"]["structural_facts"].as_array().unwrap();
        assert!(facts.iter().any(|fact| fact["kind"] == "PACKAGE_CLAUSE"));
        assert!(facts.iter().any(|fact| {
            fact["kind"] == "IMPORT_DECLARATION"
                && fact["name"] == "example.test/fortresslocal/base"
        }));
        assert!(
            facts
                .iter()
                .any(|fact| { fact["kind"] == "FUNCTION_DECLARATION" && fact["name"] == "Use" })
        );
        let sibling = model
            .artifacts()
            .iter()
            .find(|artifact| artifact.path() == "base/base.go")
            .unwrap();
        assert_eq!(
            sibling.profile().status(),
            ArchetypeResolution::ProfileUnsupported
        );
        assert!(
            serde_json::to_value(sibling).unwrap()["profile"]["structural_facts"]
                .as_array()
                .unwrap()
                .is_empty()
        );

        fs::write(fixture.root.join("app/app.go"), MISSING).unwrap();
        let unavailable = observe_go_native_module(
            &fixture.root,
            selection(),
            context(),
            &BUILD_PIN,
            |request| Ok(frozen(request, UNAVAILABLE)),
        )
        .unwrap();
        let unavailable_model = compile_repository_source_artifact_model_with_native(
            &fixture.root,
            &[NativeSourceArtifactInput {
                path: "app/app.go",
                receipt: NativeRegionInput::GoModule(&unavailable),
            }],
        )
        .expect("unavailable source remains inspectable");
        let app = unavailable_model
            .artifacts()
            .iter()
            .find(|artifact| artifact.path() == "app/app.go")
            .unwrap();
        assert_eq!(
            app.profile().status(),
            ArchetypeResolution::ProfileUnsupported
        );
    }

    /// `T-AF-SNAPSHOT-GOVERNANCE-0001-R28-016`
    /// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R28
    #[test]
    fn go_dependencies_attach_exact_authored_direction_without_changed_worker_input() {
        let fixture = project("go-dependency-authority");
        declare_owners(&fixture);
        let bytes = inspect(&fixture, OBSERVED);
        assert_eq!(inspect(&fixture, OBSERVED), bytes);
        let report: Value = serde_json::from_slice(&bytes).unwrap();
        let validator = dependency_validator();
        validator.validate(&report).unwrap();
        let mut falsely_decisive = report.clone();
        falsely_decisive["scope"] = json!("CERTIFIED");
        assert!(!validator.is_valid(&falsely_decisive));
        assert_eq!(report["scope"], "SCOPED_SOURCE_OBSERVATION");
        assert_eq!(report["ownership_diagnostics"], json!([]));
        let dependencies = &report["dependencies"];
        assert_eq!(dependencies["language"], "go");
        let sites = dependencies["sites"].as_array().unwrap();
        assert_eq!(sites.len(), 1);
        let site = &sites[0];
        assert_eq!(site["occurrence"]["file"]["path"], "app/app.go");
        assert_eq!(
            site["occurrence"]["file"]["sha256"],
            fortress_core::portable::digest(APP)
        );
        assert_eq!(site["occurrence"]["start_byte"], 21);
        assert_eq!(site["occurrence"]["end_byte"], 54);
        assert_eq!(site["target"]["files"][0]["path"], "base/base.go");
        assert_eq!(site["source_ownership"]["module"], "AF-GO-APP-0001");
        assert_eq!(site["target"]["ownership"]["module"], "AF-GO-BASE-0001");
        let edges = &dependencies["observation"]["module_dependencies"];
        assert_eq!(
            edges,
            &json!([{
                "source_module":"AF-GO-APP-0001",
                "target_module":"AF-GO-BASE-0001",
                "evidence":[{
                    "source_path":"app/app.go",
                    "source_module":"AF-GO-APP-0001",
                    "reference":"example.test/fortresslocal/base",
                    "location":{"line":2,"column":10},
                    "resolved_target":"AF-GO-BASE-0001"
                }]
            }])
        );
        assert_eq!(fs::read(fixture.root.join("app/app.go")).unwrap(), APP);
        assert_eq!(
            fs::read(fixture.root.join("base/base.go")).unwrap(),
            LIBRARY
        );
        let native = observe_go_native_module(
            &fixture.root,
            selection(),
            context(),
            &BUILD_PIN,
            |request| Ok(frozen(request, OBSERVED)),
        )
        .unwrap();
        assert_eq!(
            report["native_receipt"],
            serde_json::to_value(native).unwrap()
        );
        fs::write(
            fixture.root.join("_data/logical_modules/app/other.txt"),
            b"an unrelated data input",
        )
        .unwrap();
        let unsupported = observe_go_module_dependencies(
            &fixture.root,
            selection(),
            context(),
            &BUILD_PIN,
            |_| panic!("unrecognized input cannot start the worker"),
        );
        assert!(matches!(
            unsupported,
            Err(GoObservationError::UnsupportedContext)
        ));
    }

    /// `T-AF-SNAPSHOT-GOVERNANCE-0001-R28-030`
    /// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R28
    #[test]
    fn native_go_intent_compares_exact_direct_edges_without_inferred_absence() {
        use fortress_core::contract_coherency::ModuleContract;
        use fortress_core::go_observation::observe_go_module_dependency_intent;

        let fixture = project("go-native-intent");
        let inspect_intent = |fixture: &Fixture| {
            observe_go_module_dependency_intent(
                &fixture.root,
                selection(),
                context(),
                &BUILD_PIN,
                |request| Ok(frozen(request, OBSERVED)),
            )
            .unwrap()
        };
        let unavailable: Value = serde_json::from_slice(&inspect_intent(&fixture)).unwrap();
        assert_eq!(
            unavailable["comparison"],
            json!({"status":"ORIGINAL_INTENT_UNAVAILABLE"})
        );
        declare_owners(&fixture);
        let undocumented = inspect_intent(&fixture);
        let original: Value = serde_json::from_slice(&undocumented).unwrap();
        assert_eq!(undocumented, inspect_intent(&fixture));
        assert_eq!(original["scope"], "OBSERVED_EDGES_ONLY");
        assert_eq!(
            original["evidence"],
            serde_json::from_slice::<Value>(&inspect(&fixture, OBSERVED)).unwrap()
        );
        assert_eq!(original["comparison"]["status"], "COMPARED");
        let record = &original["comparison"]["records"][0];
        assert_eq!(record["state"], "OBSERVED_UNDECLARED");
        assert_eq!(record["source_module"], "AF-GO-APP-0001");
        assert_eq!(record["target_module"], "AF-GO-BASE-0001");
        assert_eq!(record["evidence"][0]["source_path"], "app/app.go");

        let rewrite = |name: &str, key: &str, value: Value| {
            let file = fixture
                .root
                .join(format!("_data/logical_modules/{name}/contract.json"));
            let mut contract: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
            contract[key] = value;
            let contract: ModuleContract = serde_json::from_value(contract).unwrap();
            fs::write(file, contract.to_canonical_json().unwrap()).unwrap();
        };
        rewrite(
            "base",
            "provides",
            json!([{"id":"CAP-GO-BASE","version":"0.1.0","visibility":"project"}]),
        );
        rewrite(
            "app",
            "requires",
            json!([{"provider":"AF-GO-BASE-0001","capability":"CAP-GO-BASE","version":"^0.1.0"}]),
        );
        let direct: Value = serde_json::from_slice(&inspect_intent(&fixture)).unwrap();
        assert_eq!(direct["comparison"]["status"], "COMPARED");
        let records = direct["comparison"]["records"].as_array().unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0]["state"], "DECLARED_AND_OBSERVED");
        assert_eq!(records[0]["declared_capabilities"], json!(["CAP-GO-BASE"]));
        assert_ne!(
            original["comparison"]["ccg_digest"],
            direct["comparison"]["ccg_digest"]
        );
        assert_eq!(fs::read(fixture.root.join("app/app.go")).unwrap(), APP);
    }

    /// `T-AF-SNAPSHOT-GOVERNANCE-0001-R28-029`
    /// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R28
    #[test]
    fn admits_explicit_go_code_containment_and_refuses_other_hidden_directories() {
        let fixture = project("go-explicit-code-containment");
        for (directory, file, source) in [("app", "app.go", APP), ("base", "base.go", LIBRARY)] {
            let member = fixture.root.join(directory);
            fs::remove_file(member.join(file)).unwrap();
            let physical = member.join("_code");
            fs::create_dir(&physical).unwrap();
            let source = std::str::from_utf8(source).unwrap().replace(
                "example.test/fortresslocal/base",
                "example.test/fortresslocal/base/_code",
            );
            fs::write(physical.join(file), source).unwrap();
        }
        let selection = GoModuleSelection {
            entry_path: "example.test/fortresslocal/app/_code",
            ..selection()
        };
        let result = observe_go_module_dependencies(
            &fixture.root,
            selection,
            context(),
            &BUILD_PIN,
            |request| {
                let request: Value = serde_json::from_slice(request).unwrap();
                assert_eq!(
                    request["module"]["packages"],
                    json!([
                        {"directory":"app/_code","import_path":"example.test/fortresslocal/app/_code"},
                        {"directory":"base/_code","import_path":"example.test/fortresslocal/base/_code"}
                    ])
                );
                Err(GoObservationError::Execution(
                    "dispatch boundary reached".into(),
                ))
            },
        );
        assert!(
            matches!(result, Err(GoObservationError::Execution(detail)) if detail == "dispatch boundary reached")
        );
        fs::create_dir(fixture.root.join("hidden")).unwrap();
        fs::create_dir(fixture.root.join("hidden/_alternative")).unwrap();
        fs::write(
            fixture.root.join("hidden/_alternative/other.go"),
            b"package other\n",
        )
        .unwrap();
        let refused =
            observe_go_module_dependencies(&fixture.root, selection, context(), &BUILD_PIN, |_| {
                panic!("unadmitted directory must prevent worker dispatch")
            });
        assert!(matches!(
            refused,
            Err(GoObservationError::UnsupportedContext)
        ));
    }

    /// `T-AF-SNAPSHOT-GOVERNANCE-0001-R28-017`
    /// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R28
    #[test]
    fn go_dependencies_retain_unowned_source_refusal_and_original_source_drift() {
        let fixture = project("go-dependency-limits");
        let report: Value = serde_json::from_slice(&inspect(&fixture, OBSERVED)).unwrap();
        assert_eq!(report["dependencies"]["sites"].as_array().unwrap().len(), 1);
        assert_eq!(
            report["dependencies"]["observation"]["module_dependencies"],
            json!([])
        );

        let failure = observe_go_module_dependencies(
            &fixture.root,
            selection(),
            context(),
            &BUILD_PIN,
            |request| {
                fs::write(fixture.root.join("README.md"), "changed during observation").unwrap();
                Ok(frozen(request, OBSERVED))
            },
        );
        assert!(matches!(failure, Err(GoObservationError::SourceChanged)));

        fs::write(fixture.root.join("app/app.go"), MISSING).unwrap();
        let refused: Value = serde_json::from_slice(&inspect(&fixture, UNAVAILABLE)).unwrap();
        let validator = dependency_validator();
        validator.validate(&refused).unwrap();
        assert!(refused["dependencies"].is_null());
        let mut missing_worker_output = refused.clone();
        missing_worker_output["dependencies"] = report["dependencies"].clone();
        assert!(!validator.is_valid(&missing_worker_output));
        assert_eq!(
            refused["native_receipt"]["observation"]["diagnostic"]["code"],
            "MISSING_LOCAL_PACKAGE"
        );
    }
    /// `T-AF-SNAPSHOT-GOVERNANCE-0001-R28-006`
    /// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R28
    #[test]
    fn native_module_exact_import_and_unavailable_package() {
        let fixture = project("module-source");
        for (source, response, expected) in [
            (APP, OBSERVED, "OBSERVED"),
            (MISSING, UNAVAILABLE, "UNSUPPORTED"),
        ] {
            fs::write(fixture.root.join("app/app.go"), source).unwrap();
            let result = observe_go_native_module(
                &fixture.root,
                selection(),
                context(),
                &BUILD_PIN,
                |request| Ok(frozen(request, response)),
            )
            .unwrap();
            let rendered = serde_json::to_value(result).unwrap();
            jsonschema::draft202012::validate(
                &super::registered_schema("go_observation_schema_v3.json"),
                &rendered,
            )
            .unwrap();
            assert_eq!(rendered["provenance"]["actual"], true);
            let observation = &rendered["observation"];
            assert_eq!(observation["status"], expected);
            if expected == "OBSERVED" {
                let app = &observation["observed_packages"][0];
                assert_eq!(
                    app["imports"][0]["target_package"],
                    "example.test/fortresslocal/base"
                );
                assert_eq!(app["imports"][0]["alias"], "q");
                assert_eq!(app["calls"][0]["declaration"]["path"], "base/base.go");
                assert_eq!(
                    app["calls"][0]["declaration_package"],
                    "example.test/fortresslocal/base"
                );
                assert_eq!(
                    observation["observed_packages"][1]["package_name"],
                    "shared"
                );
            } else {
                assert_eq!(observation["diagnostic"]["code"], "MISSING_LOCAL_PACKAGE");
                assert_eq!(observation["observed_packages"], json!([]));
            }
        }
    }

    /// `T-AF-SNAPSHOT-GOVERNANCE-0001-R28-007`
    /// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R28
    #[test]
    fn native_module_refuses_wrong_scope_and_changed_source() {
        let fixture = project("module-drift");
        let drift = observe_go_native_module(
            &fixture.root,
            selection(),
            context(),
            &BUILD_PIN,
            |request| {
                fs::write(fixture.root.join("base/base.go"), b"package shared\n").unwrap();
                Ok(frozen(request, OBSERVED))
            },
        );
        assert!(matches!(drift, Err(GoObservationError::SourceChanged)));
        fs::write(fixture.root.join("base/base.go"), LIBRARY).unwrap();

        for (path, content) in [
            ("go.work", b"go 1.22\n".as_slice()),
            ("base/go.mod", MOD),
            (
                "base/native.syso",
                b"not an ordinaryGo build input".as_slice(),
            ),
        ] {
            let path = fixture.root.join(path);
            fs::write(&path, content).unwrap();
            let refusal =
                observe_go_native_module(&fixture.root, selection(), context(), &BUILD_PIN, |_| {
                    panic!("incomplete ordinary module cannot start the worker")
                });
            assert!(matches!(
                refusal,
                Err(GoObservationError::UnsupportedContext)
            ));
            fs::remove_file(path).unwrap();
        }
    }

    /// `T-AF-SNAPSHOT-GOVERNANCE-0001-R28-008`
    /// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R28
    #[test]
    fn native_module_refuses_malformed_stale_and_partial_replies() {
        let fixture = project("module-wire");
        for (pointer, replacement) in [
            ("/status", json!("UNKNOWN")),
            ("/context_sha256", json!("bogus")),
            ("/module/definition/sha256", json!("bogus")),
            (
                "/observed_packages/0/imports/0/target_package",
                json!("example.test/fortresslocal/app"),
            ),
            ("/observed_packages/0/imports/0/span/start_line", json!(1)),
            (
                "/observed_packages/0/calls/0/declaration_package",
                json!("example.test/fortresslocal/app"),
            ),
            ("/observed_packages/0/imports", json!([])),
            ("/selection", json!([])),
        ] {
            let result = observe_go_native_module(
                &fixture.root,
                selection(),
                context(),
                &BUILD_PIN,
                |request| {
                    let mut body: Value =
                        serde_json::from_slice(&frozen(request, OBSERVED)).unwrap();
                    *body.pointer_mut(pointer).unwrap() = replacement;
                    let mut bytes = serde_json::to_vec(&body).unwrap();
                    bytes.push(b'\n');
                    Ok(bytes)
                },
            );
            assert!(
                matches!(result, Err(GoObservationError::InvalidResponse)),
                "{pointer}"
            );
        }
    }
}

mod callable_links {
    use super::*;
    use fortress_core::go_observation::{
        GoCallableHost, GoCallableSelection, GoModuleSelection, observe_go_linked_callable,
    };
    use fortress_core::program_semantics::native_callable::{
        NativeCallableLimitation, NativeCallableOutcome,
    };

    const FROZEN: &[u8] = include_bytes!("../_data/go_callable_fixture_v1.json");

    fn selection(function: &str) -> GoCallableSelection<'_> {
        GoCallableSelection {
            module: GoModuleSelection {
                directory: "subject",
                module_path: "example.test/fortresscallable",
                entry_path: "example.test/fortresscallable/app",
                target_os: "linux",
                target_arch: "amd64",
                comparison: None,
            },
            function,
        }
    }

    fn context() -> GoBuildContext {
        GoBuildContext {
            compiler: "gc".into(),
            release_minor: 22,
            cgo_enabled: false,
            test_mode: GoBuildTestMode::RequireSeparateTestContext,
            custom_tags: vec![],
            tool_tags: vec!["amd64.v1".into()],
        }
    }

    fn pin<'a>(receipt: &'a Value, name: &str) -> GoCollectorPin<'a> {
        GoCollectorPin {
            executable_sha256: receipt["worker_refs"][name].as_str().unwrap(),
            supervisor_context_sha256: "sha256:0000000000000000000000000000000000000000000000000000000000000001",
            go_toolchain: "go1.22.12",
        }
    }

    fn stage(fixture: &Fixture, record: &Value, row: &Value) {
        let path = fixture.root.join(row["path"].as_str().unwrap());
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, row["source"].as_str().unwrap()).unwrap();
        fs::write(
            fixture.root.join("subject/go.mod"),
            record["definition"].as_str().unwrap(),
        )
        .unwrap();
    }

    fn reply(row: &Value, request: &[u8], role: &str) -> Vec<u8> {
        assert_eq!(
            row[format!("{role}_request_ref")],
            fortress_core::portable::digest(request),
            "exact v3 and scalar worker requests",
        );
        row[format!("{role}_reply")]
            .as_str()
            .unwrap()
            .as_bytes()
            .to_vec()
    }

    fn assert_composed_original_model<'a>(
        root: &'a std::path::Path,
        linked: &fortress_core::program_semantics::native_callable::LinkedNativeCallable,
    ) -> fortress_core::audit::NativeProgramCapture<'a> {
        let original =
            fortress_core::audit::NativeProgramCapture::capture_for_composition(root).unwrap();
        let result = original.compose(&[linked]).unwrap();
        let standalone_rust = fortress_core::audit::compile_repository_psm(root).unwrap();
        assert_eq!(
            result.rust_program().to_canonical_json().unwrap(),
            standalone_rust.to_canonical_json().unwrap()
        );
        assert!(std::ptr::eq(
            result.native_program().body(linked.slot_ref()).unwrap(),
            linked.body().body()
        ));
        let analyzed = original.analyze_composed_domains(&[linked]).unwrap();
        assert_eq!(
            analyzed.rust().model().psm_digest(),
            analyzed.program().rust_program().digest().unwrap()
        );
        assert_eq!(analyzed.native().len(), 1);
        let native = serde_json::to_value(&analyzed.native()[0]).unwrap();
        assert_eq!(native["body_occurrence"], linked.body().binding());
        assert_eq!(native["outcome"]["status"], "STATIC_UPPER_BOUND");
        assert_eq!(native["outcome"]["bound"]["values"], json!([false, true]));
        original
    }

    /// `T-AF-SNAPSHOT-GOVERNANCE-0001-R28-022`
    /// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R28
    #[test]
    fn go_callable_links_retained_native_module_and_body_from_the_same_selected_input() {
        let record: Value = serde_json::from_slice(FROZEN).unwrap();
        let fixture = Fixture::new("callable-link");
        let module = pin(&record, "module");
        let body = pin(&record, "body");
        let host = GoCallableHost {
            module: &module,
            body: &body,
        };
        let mut links = Vec::new();
        for row in record["cases"].as_array().unwrap() {
            stage(&fixture, &record, row);
            let result = observe_go_linked_callable(
                &fixture.root,
                selection("Keep"),
                context(),
                host,
                |request| Ok(reply(row, request, "module")),
                |request| Ok(reply(row, request, "body")),
            )
            .unwrap();
            let NativeCallableOutcome::Linked(linked) = result else {
                panic!("correlated proven compiler occurrence did not link");
            };
            assert_eq!(linked.function(), "Keep");
            assert_eq!(linked.namespace(), record["package"].as_str().unwrap());
            assert_eq!(linked.source_path(), row["path"].as_str().unwrap());
            assert_eq!(
                linked.source_ref(),
                fortress_core::portable::digest(row["source"].as_str().unwrap().as_bytes())
            );
            assert_eq!(linked.body().parameters().len(), 1);
            assert!(linked.declared_source_owner().is_none());
            assert!(linked.slot_ref().starts_with("go_callable_slot:v1:sha256:"));
            let select = fortress_core::audit::select_repository_native_program;
            let admitted = select(&fixture.root, &[&linked]).unwrap();
            assert_eq!(admitted.callables().len(), 1);
            assert_eq!(
                admitted.original_source_view_ref(),
                linked.original_source_view_ref().unwrap()
            );
            assert_eq!(
                admitted.source_manifest_digest(),
                linked.evaluation().source_manifest_digest()
            );
            assert_eq!(
                admitted.authority_binding_digest(),
                linked.evaluation().authority_binding_digest()
            );
            assert!(std::ptr::eq(
                admitted.body(linked.slot_ref()).unwrap(),
                linked.body().body()
            ));
            assert!(admitted.body("other-slot").is_none());
            assert!(select(&fixture.root, &[]).is_err());
            assert!(select(&fixture.root, &[&linked, &linked]).is_err());
            let capture =
                fortress_core::audit::NativeProgramCapture::capture(&fixture.root).unwrap();
            let same = capture.select(&[&linked]).unwrap();
            assert_eq!(
                same.original_source_view_ref(),
                admitted.original_source_view_ref()
            );
            assert!(std::ptr::eq(
                same.body(linked.slot_ref()).unwrap(),
                linked.body().body()
            ));
            assert!(capture.compose(&[&linked]).is_err());
            let original = assert_composed_original_model(&fixture.root, &linked);
            assert!(matches!(
                original.compose_information_flow(&[&linked]),
                Err(fortress_core::audit::AuditError::ProjectAuthority(_))
            ));
            let bystander = fixture.root.join("unrelated-native-selection.txt");
            fs::write(&bystander, b"changed original source\n").unwrap();
            assert!(capture.select(&[&linked]).is_err());
            assert!(original.compose(&[&linked]).is_err());
            assert!(original.analyze_composed_domains(&[&linked]).is_err());
            fs::remove_file(&bystander).unwrap();
            assert!(capture.select(&[&linked]).is_ok());
            assert_ne!(linked.link_ref(), linked.body().binding());
            links.push(linked);
            fs::remove_file(fixture.root.join(row["path"].as_str().unwrap())).unwrap();
        }
        assert!(
            fortress_core::audit::select_repository_native_program(&fixture.root, &[&links[0]])
                .is_err()
        );
        assert_eq!(links[0].slot_ref(), links[1].slot_ref());
        assert!(
            links
                .iter()
                .all(|link| link.original_source_view_ref().is_some())
        );
        assert_ne!(
            links[0].original_source_view_ref(),
            links[1].original_source_view_ref()
        );
        assert_ne!(links[0].link_ref(), links[1].link_ref());
        assert_ne!(links[0].body().binding(), links[1].body().binding());
    }

    /// `T-AF-SNAPSHOT-GOVERNANCE-0001-R28-023`
    /// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R28
    #[test]
    fn go_callable_rejects_other_exchanges_and_reobserves_original_source() {
        let record: Value = serde_json::from_slice(FROZEN).unwrap();
        let fixture = Fixture::new("callable-stale");
        let module = pin(&record, "module");
        let body = pin(&record, "body");
        let host = GoCallableHost {
            module: &module,
            body: &body,
        };
        let first = &record["cases"][0];
        stage(&fixture, &record, first);

        let missing = observe_go_linked_callable(
            &fixture.root,
            selection("Other"),
            context(),
            host,
            |request| Ok(reply(first, request, "module")),
            |_| panic!("an unavailable subject must not start the body worker"),
        )
        .unwrap();
        assert!(matches!(
            missing,
            NativeCallableOutcome::Unavailable(NativeCallableLimitation::MissingSubject)
        ));

        let stale = observe_go_linked_callable(
            &fixture.root,
            selection("Keep"),
            context(),
            host,
            |request| Ok(reply(first, request, "module")),
            |_| {
                Ok(record["cases"][1]["body_reply"]
                    .as_str()
                    .unwrap()
                    .as_bytes()
                    .to_vec())
            },
        );
        assert!(matches!(stale, Err(GoObservationError::InvalidResponse)));

        let drift = observe_go_linked_callable(
            &fixture.root,
            selection("Keep"),
            context(),
            host,
            |request| Ok(reply(first, request, "module")),
            |request| {
                fs::write(
                    fixture.root.join(first["path"].as_str().unwrap()),
                    b"package app\n",
                )
                .unwrap();
                Ok(reply(first, request, "body"))
            },
        );
        assert!(matches!(drift, Err(GoObservationError::SourceChanged)));
    }

    fn configure_authored_go_owner(fixture: &Fixture, source_path: &str) {
        use fortress_core::contract_coherency::ModuleContract;

        let write_contract = |path: &str, id: &str, root: bool| {
            let mut document = json!({
                "$schema":"urn:fortress:schema:v2:module-contract",
                "schema_version":2,"id":id,"display_name":id,
                "provides":[],"requires":[],"relationships":[],"constraints":[],
                "guarantees":[],"features":[],"behavior":[],
            });
            if root {
                document["ecosystem"] = json!({
                    "repository_grammar":1,
                    "standard":{"id":"STD-FORTRESS-ENGINEERING","edition":"1.0.0-draft.2"},
                });
            }
            let typed: ModuleContract = serde_json::from_value(document).unwrap();
            let absolute = fixture.root.join(path);
            fs::create_dir_all(absolute.parent().unwrap()).unwrap();
            fs::write(absolute, typed.to_canonical_json().unwrap()).unwrap();
        };
        write_contract("contract.json", "PF-GO-CALLABLE", true);
        write_contract(
            "_data/logical_modules/app/contract.json",
            "AF-GO-CALLABLE-0001",
            false,
        );
        fs::create_dir_all(fixture.root.join("__fortress")).unwrap();
        fs::create_dir_all(fixture.root.join("authoring/app/data")).unwrap();
        fs::write(
            fixture.root.join("__fortress/.fsconfig"),
            serde_json::to_vec(&json!({
                "$schema":"urn:fortress:schema:v3:project-configuration",
                "schema_version":3,"observation_exclusions":[],
                "logical_modules":[{"module":"AF-GO-CALLABLE-0001","parent":"PF-GO-CALLABLE",
                    "contract":"_data/logical_modules/app/contract.json",
                    "bindings":[{"kind":"directory","path":"authoring/app"},
                                {"kind":"file","path":source_path}]}],
            }))
            .unwrap(),
        )
        .unwrap();
    }

    /// `T-AF-SNAPSHOT-GOVERNANCE-0001-R28-024`
    /// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R28
    #[test]
    fn go_authored_native_return_compares_exact_original_bool_requirement() {
        use fortress_core::go_observation::observe_go_authored_native_return;
        use fortress_core::native_return_observation::AuthoredNativeReturnComparison;
        use fortress_core::portable::digest;
        use fortress_core::semantic_analysis::NativeBooleanReturn;

        const CONTRACT_PATH: &str = "authoring/app/data/native_function_contracts.json";
        const SLOT: &str = "go_callable_slot:v1:sha256:f13fd3e3d4a7a753633dd369bd15b7338bc48823fbba46c47718015230fc5540";

        let fixture = Fixture::new("go-authored-native-bool");
        let record: Value =
            serde_json::from_slice(include_bytes!("../_data/go_authored_return_v1.json")).unwrap();
        let case = &record["cases"][0];
        let source_path = case["path"].as_str().unwrap();
        stage(&fixture, &record, case);
        configure_authored_go_owner(&fixture, source_path);
        let module = pin(&record, "module");
        let body = pin(&record, "body");
        let host = GoCallableHost {
            module: &module,
            body: &body,
        };
        let mut manifests = Vec::new();
        for (required, expected) in [
            (true, NativeBooleanReturn::MatchesRequiredValue),
            (false, NativeBooleanReturn::ExcludesRequiredValue),
        ] {
            let mut authored = serde_json_canonicalizer::to_vec(&json!({
                "$schema":"urn:fortress:schema:v1:native-function-contracts",
                "schema_version":1,"functions":[{"subject":SLOT,"required_return":required}],
            }))
            .unwrap();
            authored.push(b'\n');
            let contract = fixture.root.join(CONTRACT_PATH);
            fs::write(&contract, &authored).unwrap();

            let result = observe_go_authored_native_return(
                &fixture.root,
                selection("Keep"),
                context(),
                host,
                |request| Ok(reply(case, request, "module")),
                |request| Ok(reply(case, request, "body")),
            )
            .unwrap();
            let NativeCallableOutcome::Linked(subject) = result.subject else {
                panic!("the compiler-proven Boolean declaration must link");
            };
            assert_eq!(subject.slot_ref(), SLOT);
            assert_eq!(subject.source_path(), source_path);
            assert!(subject.body().parameters().is_empty());
            assert_eq!(
                subject.source_ref(),
                digest(case["source"].as_str().unwrap().as_bytes())
            );
            let AuthoredNativeReturnComparison::Observed(compared) = result.comparison else {
                panic!("one original Module owns the declaration and exact authored requirement");
            };
            assert_eq!(compared.author, "AF-GO-CALLABLE-0001");
            assert_eq!(compared.contract_path, CONTRACT_PATH);
            assert_eq!(compared.contract_ref, digest(&authored));
            assert_eq!(compared.required_return, required);
            assert_eq!(compared.observed_return, expected);
            let capture = fortress_core::audit::NativeProgramCapture::capture_for_authored_returns(
                &fixture.root,
            )
            .unwrap();
            let assessment = capture.assess_authored_returns(&[&subject]).unwrap();
            assert_eq!(
                assessment.program().source_manifest_digest(),
                subject.evaluation().source_manifest_digest()
            );
            assert_eq!(assessment.comparisons().len(), 1);
            let (selected, comparison) = assessment.comparisons().next().unwrap();
            assert!(std::ptr::eq(selected, subject.as_ref()));
            let AuthoredNativeReturnComparison::Observed(checked) = comparison else {
                panic!("the batch must use the exact original authored requirement");
            };
            assert_eq!(checked.observed_return, expected);
            assert_eq!(checked.required_return, required);
            assert_eq!(checked.contract_ref, compared.contract_ref);
            let ordinary =
                fortress_core::audit::NativeProgramCapture::capture(&fixture.root).unwrap();
            assert!(ordinary.assess_authored_returns(&[&subject]).is_err());
            let bystander = fixture.root.join("authored-native-bystander.txt");
            fs::write(&bystander, b"source drift").unwrap();
            assert!(capture.assess_authored_returns(&[&subject]).is_err());
            fs::remove_file(bystander).unwrap();
            assert!(capture.assess_authored_returns(&[&subject]).is_ok());
            assert_eq!(fs::read(contract).unwrap(), authored);
            assert_eq!(
                fs::read(fixture.root.join(source_path)).unwrap(),
                case["source"].as_str().unwrap().as_bytes()
            );
            manifests.push(subject.evaluation().source_manifest_digest().to_owned());
        }
        assert_ne!(manifests[0], manifests[1]);
    }

    /// `T-AF-SNAPSHOT-GOVERNANCE-0001-R48-001`
    /// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R48
    #[test]
    fn native_return_coverage_preserves_original_slots_omitted_from_host_selection() {
        use fortress_core::audit::NativeProgramCapture;
        use fortress_core::portable::digest;

        const CONTRACT: &str = "authoring/app/data/native_function_contracts.json";
        const GO_SLOT: &str = "go_callable_slot:v1:sha256:f13fd3e3d4a7a753633dd369bd15b7338bc48823fbba46c47718015230fc5540";
        const PYTHON_SLOT: &str = "python_lexical_callable_slot:v1:sha256:14b23faa20cacf2547dee241035bf6957f7fa2eb449c3e0c9b6539999657210b";
        let fixture = Fixture::new("go-native-return-coverage");
        let record: Value =
            serde_json::from_slice(include_bytes!("../_data/go_authored_return_v1.json")).unwrap();
        let case = &record["cases"][0];
        stage(&fixture, &record, case);
        configure_authored_go_owner(&fixture, case["path"].as_str().unwrap());
        let mut authored = serde_json_canonicalizer::to_vec(&json!({
            "$schema":"urn:fortress:schema:v1:native-function-contracts",
            "schema_version":1,"functions":[{"subject":GO_SLOT,"required_return":false},
                                             {"subject":PYTHON_SLOT,"required_return":true}],
        }))
        .unwrap();
        authored.push(b'\n');
        let contract = fixture.root.join(CONTRACT);
        fs::write(&contract, &authored).unwrap();

        let capture = NativeProgramCapture::capture_for_authored_returns(&fixture.root).unwrap();
        let module = pin(&record, "module");
        let body = pin(&record, "body");
        let subject = capture
            .observe_go(
                selection("Keep"),
                context(),
                GoCallableHost {
                    module: &module,
                    body: &body,
                },
                |request| Ok(reply(case, request, "module")),
                |request| Ok(reply(case, request, "body")),
            )
            .unwrap();
        let NativeCallableOutcome::Linked(subject) = subject else {
            panic!("fixture independently pins Keep");
        };
        let old = capture.assess_authored_returns(&[&subject]).unwrap();
        assert!(old.requirement_coverage().is_none());
        let covered = capture
            .assess_authored_returns_with_coverage(&[&subject])
            .unwrap();
        let expected = json!({"status":"AVAILABLE","requirements":[
            {"subject":GO_SLOT,"disposition":"COMPARISON_RETAINED",
             "original_declarations":[{"author":"AF-GO-CALLABLE-0001","contract_path":CONTRACT,
                                       "contract_ref":digest(&authored),"required_return":false}]},
            {"subject":PYTHON_SLOT,"disposition":"NOT_SELECTED",
             "original_declarations":[{"author":"AF-GO-CALLABLE-0001","contract_path":CONTRACT,
                                       "contract_ref":digest(&authored),"required_return":true}]}
        ]});
        assert_eq!(
            serde_json::to_value(covered.requirement_coverage()).unwrap(),
            expected
        );
        assert_eq!(covered.comparisons().len(), 1);
        assert_eq!(
            covered.program().source_manifest_digest(),
            subject.evaluation().source_manifest_digest()
        );
        assert_eq!(
            serde_json::to_value(
                capture
                    .assess_authored_returns_with_coverage(&[&subject])
                    .unwrap()
                    .requirement_coverage()
            )
            .unwrap(),
            expected
        );
        fs::write(&contract, b"{}").unwrap();
        assert!(
            capture
                .assess_authored_returns_with_coverage(&[&subject])
                .is_err()
        );
        fs::write(&contract, &authored).unwrap();
        assert!(
            capture
                .assess_authored_returns_with_coverage(&[&subject])
                .is_ok()
        );
    }

    /// `T-AF-SNAPSHOT-GOVERNANCE-0001-R45-001`
    /// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R45
    #[test]
    fn selected_go_call_composition_preserves_exact_completed_and_recursive_evidence() {
        let frozen: Value =
            serde_json::from_slice(include_bytes!("../_data/authored_call_fixture_v1.json"))
                .unwrap();
        let record = &frozen["go"];
        let module_pin = pin(record, "module");
        let body_pin = pin(record, "body");
        let host = GoCallableHost {
            module: &module_pin,
            body: &body_pin,
        };
        let mut selected = selection("Keep");
        selected.module.target_os = "windows";
        for (index, constant) in [(0, Some(true)), (1, None)] {
            let fixture = Fixture::new(&format!("go-composed-calls-{index}"));
            let row = &record["cases"][index];
            stage(&fixture, record, row);
            configure_authored_go_owner(&fixture, row["path"].as_str().unwrap());
            let capture =
                fortress_core::audit::NativeProgramCapture::capture_for_composition(&fixture.root)
                    .unwrap();
            let observed = capture
                .observe_go_calls(
                    selected,
                    context(),
                    host,
                    |request| Ok(reply(row, request, "module")),
                    |request| Ok(reply(row, request, "body")),
                )
                .unwrap();
            let NativeCallableOutcome::Linked(link) = observed.subject() else {
                panic!("the exact root should be admitted")
            };
            assert_eq!(observed.constant_return(), constant);
            let composed = capture.compose_native_calls(&[&observed]).unwrap();
            let exact = composed.observation(link.slot_ref()).unwrap();
            assert!(std::ptr::eq(exact, std::ptr::from_ref(&observed)));
            let evaluation = serde_json::to_value(exact.evaluation()).unwrap();
            assert_eq!(evaluation["occurrence"], link.body().binding());
            if let Some(value) = constant {
                assert_eq!(evaluation["returns"], json!([value]));
                assert_eq!(
                    evaluation["dependency_occurrences"]
                        .as_array()
                        .unwrap()
                        .len(),
                    1
                );
            } else {
                assert_eq!(evaluation["status"], "UNAVAILABLE");
                assert_eq!(evaluation["reason"], "RECURSIVE_DEPENDENCY");
            }
            assert!(
                capture
                    .compose_native_calls(&[&observed, &observed])
                    .is_err()
            );
            fs::write(fixture.root.join("bystander.txt"), b"changed original").unwrap();
            assert!(capture.compose_native_calls(&[&observed]).is_err());
        }
    }

    /// `T-AF-SNAPSHOT-GOVERNANCE-0001-R37-001`
    /// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R37
    #[test]
    fn go_authored_call_return_binds_original_requirement_and_exact_dependency() {
        use fortress_core::go_observation::observe_go_authored_call_return;
        use fortress_core::native_return_observation::AuthoredNativeReturnComparison;
        use fortress_core::semantic_analysis::NativeBooleanReturn;

        const CONTRACT_PATH: &str = "authoring/app/data/native_function_contracts.json";
        const SLOT: &str = "go_callable_slot:v1:sha256:f13fd3e3d4a7a753633dd369bd15b7338bc48823fbba46c47718015230fc5540";
        let frozen: Value =
            serde_json::from_slice(include_bytes!("../_data/authored_call_fixture_v1.json"))
                .unwrap();
        let record = &frozen["go"];
        let module_pin = pin(record, "module");
        let body_pin = pin(record, "body");
        let host = GoCallableHost {
            module: &module_pin,
            body: &body_pin,
        };
        let mut selected = selection("Keep");
        selected.module.target_os = "windows";
        let pairs = [
            (0, true, NativeBooleanReturn::MatchesRequiredValue),
            (0, false, NativeBooleanReturn::ExcludesRequiredValue),
            (1, true, NativeBooleanReturn::Unresolved),
        ];
        for (index, required_return, expected) in pairs {
            let fixture = Fixture::new(&format!("go-authored-calls-{index}-{required_return}"));
            let row = &record["cases"][index];
            let source_path = row["path"].as_str().unwrap();
            stage(&fixture, record, row);
            configure_authored_go_owner(&fixture, source_path);
            let mut authority = serde_json_canonicalizer::to_vec(&json!({
                "$schema":"urn:fortress:schema:v1:native-function-contracts",
                "schema_version":1,"functions":[{"subject":SLOT,"required_return":required_return}],
            }))
            .unwrap();
            authority.push(b'\n');
            let contract = fixture.root.join(CONTRACT_PATH);
            fs::write(&contract, &authority).unwrap();
            let result = observe_go_authored_call_return(
                &fixture.root,
                selected,
                context(),
                host,
                |request| Ok(reply(row, request, "module")),
                |request| Ok(reply(row, request, "body")),
            )
            .unwrap();
            let evaluation = serde_json::to_value(result.call_evaluation()).unwrap();
            let NativeCallableOutcome::Linked(subject) = result.observation.subject else {
                panic!("the original compiler-identified declaration must remain linked");
            };
            let AuthoredNativeReturnComparison::Observed(observed) = result.observation.comparison
            else {
                panic!("the original authored requirement must remain visible");
            };
            // The result retains the selected body occurrence and distinct callees.
            assert_eq!(subject.slot_ref(), SLOT);
            assert_eq!(evaluation["occurrence"], subject.body().binding());
            if index == 0 {
                assert_eq!(evaluation["returns"], json!([true]));
                assert_eq!(
                    evaluation["dependency_occurrences"]
                        .as_array()
                        .unwrap()
                        .len(),
                    1
                );
                assert_ne!(
                    evaluation["dependency_occurrences"][0],
                    subject.body().binding()
                );
            } else {
                assert_eq!(evaluation["reason"], "RECURSIVE_DEPENDENCY");
            }
            assert_eq!(observed.observed_return, expected);
            assert_eq!(observed.required_return, required_return);
            assert_eq!(
                observed.contract_ref,
                fortress_core::portable::digest(&authority)
            );
            assert_eq!(fs::read(&contract).unwrap(), authority);
            assert_eq!(
                fs::read(fixture.root.join(source_path)).unwrap(),
                row["source"].as_str().unwrap().as_bytes()
            );
        }
    }
}

mod filesystem {
    use super::*;
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use fortress_core::go_observation::{
        GoFilesystemHost, GoFilesystemLibraryPin, observe_go_filesystem_effects,
    };

    const WORKER: GoCollectorPin<'static> = GoCollectorPin {
        executable_sha256: "sha256:16afcaf7f5791425b2eeeff8c3c86b297e71b50156cf83ab86953a475e1f8bf5",
        supervisor_context_sha256: "sha256:0000000000000000000000000000000000000000000000000000000000000001",
        go_toolchain: "go1.22.12",
    };
    const LIBRARY: GoFilesystemLibraryPin<'static> = GoFilesystemLibraryPin {
        package_source_ref: "sha256:8f61ebb242bc4c60ebcaf6a96015ff67d0ac84d3441da63bd6c185eda13fc226",
        export_set_ref: "sha256:4ff2871ac521be941d7da0eaef51d1a90a6e30a504774a8b043a03943e1798bc",
    };
    const SELECTED: GoPackageSelection<'static> = GoPackageSelection {
        directory: "",
        package_path: "fixture.local/effects",
        go_version: "go1.22",
        target_os: "windows",
        target_arch: "amd64",
    };
    /// `T-AF-SNAPSHOT-GOVERNANCE-0001-R28-032`
    /// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R28
    #[test]
    fn exact_go_environment_reads_preserve_conditional_scope_and_reject_legacy_receipts() {
        use fortress_core::go_observation::observe_go_environment_reads;

        let fixture = Fixture::new("go-exact-environment-read");
        let source = ENVIRONMENT_SOURCE;
        let path = fixture.root.join("fixture.go");
        fs::write(&path, source).unwrap();
        let host = GoFilesystemHost {
            collector: &WORKER,
            library: LIBRARY,
        };
        let reference = environment_ref();
        let result = observe_go_environment_reads(&fixture.root, SELECTED, host, |request| {
            Ok(environment_reply(
                request,
                "fixture.go",
                "fortress.go-environment-read@0.1.0",
            ))
        })
        .unwrap();
        let data = serde_json::to_value(result).unwrap();
        assert_eq!(
            data["$schema"],
            "urn:fortress:derived:v1:go-environment-read-effects"
        );
        assert_eq!(data["native"]["declaration_ref"], reference);
        assert_eq!(data["runtime_execution"], "NOT_RUN");
        assert_eq!(data["canonical_finding_or_certificate"], "NOT_ISSUED");
        assert_eq!(data["effects"]["upper_bound"], json!({"state":"UNKNOWN"}));
        let operation = &data["effects"]["sites"][0]["disposition"];
        assert_eq!(operation["status"], "modeled_operation");
        assert_eq!(operation["effects"], json!(["environment.read"]));
        assert_eq!(operation["operation"], "go_os_lookup_env");
        check_environment_receipt_schema(&data);
        assert_eq!(fs::read(&path).unwrap(), source);
        let forged = observe_go_environment_reads(&fixture.root, SELECTED, host, |request| {
            Ok(environment_reply(
                request,
                "fixture.go",
                "fortress.go-filesystem@0.1.0",
            ))
        });
        assert!(matches!(forged, Err(GoObservationError::InvalidResponse)));
        let stale = observe_go_environment_reads(&fixture.root, SELECTED, host, |request| {
            let record =
                environment_reply(request, "fixture.go", "fortress.go-environment-read@0.1.0");
            fs::write(&path, b"package effects\n").unwrap();
            Ok(record)
        });
        assert!(matches!(stale, Err(GoObservationError::SourceChanged)));
    }

    fn check_environment_receipt_schema(report: &Value) {
        let schema =
            registered_schema_path("engine/snapshot_governance/_data/go_env_schema_v1.json");
        let filesystem =
            registered_schema_path("engine/snapshot_governance/_data/go_fs_schema_v1.json");
        let validator = jsonschema::draft202012::options()
            .with_resource(
                "urn:fortress:derived:v1:go-filesystem-effects",
                jsonschema::Resource::from_contents(filesystem).unwrap(),
            )
            .build(&schema)
            .unwrap();
        validator
            .validate(report)
            .expect("qualified LookupEnv summary");
        let mut forged = report.clone();
        forged["effects"]["sites"][0]["disposition"]["summary_id"] =
            json!("operation:go_stdlib::os::WriteFile:windows-amd64");
        assert!(!validator.is_valid(&forged));
    }

    const ENVIRONMENT_SOURCE: &[u8] = b"package effects\nimport \"os\"\nfunc selected() (string, bool) { return os.LookupEnv(\"FORTRESS_NATIVE_REFERENCE_KEY\") }\n";

    fn environment_ref() -> String {
        fortress_core::portable::digest(
            &serde_json::to_vec(&[
                "os",
                "LookupEnv",
                LIBRARY.package_source_ref,
                LIBRARY.export_set_ref,
                WORKER.go_toolchain,
                SELECTED.target_os,
                SELECTED.target_arch,
            ])
            .unwrap(),
        )
    }

    fn environment_reply(request: &[u8], path: &str, producer: &str) -> Vec<u8> {
        let reference = environment_ref();
        let input: Value = serde_json::from_slice(request).unwrap();
        let selected = &input["files"][0];
        assert_eq!(selected["path"], path);
        assert_eq!(
            selected["sha256"],
            fortress_core::portable::digest(ENVIRONMENT_SOURCE)
        );
        assert_eq!(
            STANDARD
                .decode(selected["source_base64"].as_str().unwrap())
                .unwrap(),
            ENVIRONMENT_SOURCE
        );
        let text = std::str::from_utf8(ENVIRONMENT_SOURCE).unwrap();
        let prefix = "os.LookupEnv(\"FORTRESS_NATIVE_REFERENCE_KEY\")";
        let start = text.find(prefix).unwrap();
        let line_start = text[..start].rfind('\n').unwrap() + 1;
        let data = json!({
            "schema_version":1,"producer":producer,
            "request_ref":fortress_core::portable::digest(request),
            "status":"OBSERVED","package_source_ref":LIBRARY.package_source_ref,
            "export_set_ref":LIBRARY.export_set_ref,"declaration_ref":reference,
            "source":{"path":path,"sha256":fortress_core::portable::digest(ENVIRONMENT_SOURCE)},
            "calls":[{"span":{"path":path,"start_byte":start,"end_byte":start+prefix.len(),
                        "start_line":3,"start_byte_column":start-line_start+1},
                      "resolution":"RESOLVED_STANDARD_LIBRARY"}],
        });
        let mut encoded = serde_json::to_vec(&data).unwrap();
        encoded.push(b'\n');
        encoded
    }

    fn check_environment_composition(
        fixture: &Fixture,
        source: &str,
        selection: GoPackageSelection<'_>,
        host: GoFilesystemHost<'_>,
        original: &Value,
    ) {
        let capture = fortress_core::audit::NativeProgramCapture::capture_for_environment_effects(
            &fixture.root,
        )
        .unwrap();
        let observation = capture
            .observe_go_environment(source, selection, host, |request| {
                Ok(environment_reply(
                    request,
                    source,
                    "fortress.go-environment-read@0.1.0",
                ))
            })
            .unwrap();
        let composed = capture
            .compose_environment_effects(&[&observation])
            .unwrap();
        let actual = serde_json::to_value(&composed).unwrap();
        assert_eq!(actual["observations"][0]["source_path"], source);
        assert_eq!(actual["observations"][0]["observation"], *original);
        assert_eq!(
            actual["source_manifest_digest"],
            original["native_receipt"]["evaluation_key"]["source_manifest_digest"]
        );
        let ordinary =
            fortress_core::audit::compile_repository_state_effect_analysis(&fixture.root).unwrap();
        assert_eq!(
            ordinary.model().digest().unwrap(),
            composed.rust().model().digest().unwrap()
        );
        assert!(
            capture
                .compose_environment_effects(&[&observation, &observation])
                .is_err()
        );
        let bystander = fixture.root.join("environment-source-drift.txt");
        fs::write(&bystander, b"changed original").unwrap();
        assert!(
            capture
                .compose_environment_effects(&[&observation])
                .is_err()
        );
        fs::remove_file(bystander).unwrap();
    }

    /// `T-AF-SNAPSHOT-GOVERNANCE-0001-R28-033`
    /// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R28
    #[test]
    fn go_environment_policy_preserves_original_ownership_and_separate_effect_truth() {
        use fortress_core::go_observation::observe_go_environment_policy;

        let fixture = Fixture::new("go-exact-environment-policy");
        let source = "src/fixture.go";
        for existing in ["src/api.go", "src/target.go"] {
            fs::remove_file(fixture.root.join(existing)).unwrap();
        }
        let path = fixture.root.join(source);
        fs::write(&path, ENVIRONMENT_SOURCE).unwrap();
        let host = GoFilesystemHost {
            collector: &WORKER,
            library: LIBRARY,
        };
        let selection = GoPackageSelection {
            directory: "src",
            ..SELECTED
        };
        let inspect = || {
            let result =
                observe_go_environment_policy(&fixture.root, source, selection, host, |request| {
                    Ok(environment_reply(
                        request,
                        source,
                        "fortress.go-environment-read@0.1.0",
                    ))
                })
                .unwrap();
            serde_json::to_value(result).unwrap()
        };

        let unowned = inspect();
        assert_eq!(unowned["ownership"], Value::Null);
        assert_eq!(unowned["authored_policy"], Value::Null);
        super::filesystem_policy::select_owner(&fixture.root, source);
        let set_policy = |allow| {
            super::filesystem_policy::countervailing_policy(
                &fixture.root,
                "environment.read",
                "environment",
                allow,
            );
        };
        let mut prior_authority = None;
        for (allow, expected) in [(false, "DENY"), (true, "ALLOW")] {
            set_policy(allow);
            let report = inspect();
            assert_eq!(report, inspect());
            check_environment_composition(&fixture, source, selection, host, &report);
            assert_eq!(
                report["$schema"],
                "urn:fortress:derived:v1:go-environment-read-policy"
            );
            assert_eq!(report["ownership"]["authority"], "DECLARED_MODULE");
            assert_eq!(report["ownership"]["basis"], "LOGICAL_PATH_BINDING");
            assert_eq!(report["ownership"]["owner"], "AF-GO-EFFECTS-0001");
            assert_eq!(report["canonical_conformance"], "NOT_EVALUATED");
            assert_eq!(report["runtime_reachability"], "UNKNOWN");
            let site = &report["authored_policy"]["sites"][0];
            assert_eq!(site["operation"], "go_os_lookup_env");
            let decision = &site["effects"][0]["disposition"]["decision"];
            assert_eq!(decision["effect"], "environment.read");
            assert_eq!(decision["governing_target_kind"], "EFFECT");
            assert_eq!(decision["governing_target"], "environment.read");
            assert_eq!(decision["disposition"], expected);
            let receipt = &report["native_receipt"];
            assert_eq!(receipt["runtime_execution"], "NOT_RUN");
            assert_eq!(receipt["canonical_finding_or_certificate"], "NOT_ISSUED");
            assert_eq!(
                receipt["effects"]["upper_bound"],
                json!({"state":"UNKNOWN"})
            );
            let authority = report["original_contract_digest"].as_str().unwrap();
            assert_ne!(prior_authority.as_deref(), Some(authority));
            prior_authority = Some(authority.to_owned());
            assert_eq!(fs::read(&path).unwrap(), ENVIRONMENT_SOURCE);
        }
        let mismatch =
            observe_go_environment_policy(&fixture.root, "src/other.go", selection, host, |_| {
                panic!("a different policy source may not reach the selected worker")
            });
        assert!(matches!(
            mismatch,
            Err(GoObservationError::UnsupportedContext)
        ));
        let drift =
            observe_go_environment_policy(&fixture.root, source, selection, host, |request| {
                set_policy(false);
                Ok(environment_reply(
                    request,
                    source,
                    "fortress.go-environment-read@0.1.0",
                ))
            });
        assert!(matches!(drift, Err(GoObservationError::SourceChanged)));
    }

    const DIRECT_INPUT: &[u8] = include_bytes!("../_data/go_direct_request_v1.json");
    const DIRECT_REPLY: &[u8] = include_bytes!("../_data/go_fs_direct_v1.json");

    fn filesystem_fixture(name: &str, request: &[u8]) -> (Fixture, Vec<u8>) {
        let fixture = Fixture::new(name);
        let request: Value = serde_json::from_slice(request).unwrap();
        let file = &request["files"][0];
        assert_eq!(file["path"], "fixture.go");
        let bytes = STANDARD
            .decode(file["source_base64"].as_str().unwrap())
            .unwrap();
        assert_eq!(file["sha256"], fortress_core::portable::digest(&bytes));
        fs::write(fixture.root.join("fixture.go"), &bytes).unwrap();
        (fixture, bytes)
    }

    fn replay(name: &str, request: &[u8], reply: &[u8]) -> Value {
        let (fixture, original) = filesystem_fixture(name, request);
        let result = observe_go_filesystem_effects(
            &fixture.root,
            SELECTED,
            GoFilesystemHost {
                collector: &WORKER,
                library: LIBRARY,
            },
            |sent| {
                assert_eq!(sent, request);
                Ok(reply.to_vec())
            },
        )
        .unwrap();
        assert_eq!(fs::read(fixture.root.join("fixture.go")).unwrap(), original);
        let document = serde_json::to_value(result).unwrap();
        jsonschema::draft202012::validate(
            &registered_schema_path("engine/snapshot_governance/_data/go_fs_schema_v1.json"),
            &document,
        )
        .expect("public Go filesystem inspection schema");
        assert_eq!(document["runtime_execution"], "NOT_RUN");
        assert_eq!(document["canonical_finding_or_certificate"], "NOT_ISSUED");
        assert_eq!(
            document["native"]["response_ref"],
            fortress_core::portable::digest(reply)
        );
        // The effect context binds the native exchange plus the installed catalog.
        assert_ne!(
            document["native"]["binding_ref"],
            document["evaluation_key"]["program_context_digest"]
        );
        document
    }

    /// `T-AF-SNAPSHOT-GOVERNANCE-0001-R28-025`
    /// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R28
    #[test]
    fn exact_go_filesystem_effects_bind_scoped_facts_and_refuse_stale_source() {
        let observed = replay("filesystem-direct", DIRECT_INPUT, DIRECT_REPLY);
        let effects = &observed["effects"];
        assert_eq!(effects["upper_bound"], json!({"state":"UNKNOWN"}));
        assert_eq!(
            effects["binding"]["authority_sha256"],
            observed["evaluation_key"]["authority_binding_digest"]
        );
        assert_eq!(effects["sites"].as_array().unwrap().len(), 1);
        assert_eq!(effects["sites"][0]["start_byte"], 58);
        assert_eq!(effects["sites"][0]["end_byte"], 89);
        let operation = &effects["sites"][0]["disposition"];
        assert_eq!(operation["status"], "modeled_operation");
        assert_eq!(operation["effects"], json!(["filesystem.write"]));

        let shadowed = replay(
            "filesystem-shadowed",
            include_bytes!("../_data/go_shadow_request_v1.json"),
            include_bytes!("../_data/go_fs_shadow_v1.json"),
        );
        assert_eq!(
            shadowed["effects"]["sites"][0]["disposition"],
            json!({"status":"local_or_shadowed"})
        );
        assert_eq!(
            shadowed["effects"]["upper_bound"],
            json!({"state":"UNKNOWN"})
        );

        let unavailable = replay(
            "filesystem-conditional",
            include_bytes!("../_data/go_closed_request_v1.json"),
            include_bytes!("../_data/go_fs_closed_v1.json"),
        );
        assert_eq!(
            unavailable["native"]["disposition"]["reason"],
            "BUILD_CONTEXT_REQUIRED"
        );
        assert_eq!(unavailable["native"]["calls"], json!([]));
        assert_eq!(unavailable["effects"], Value::Null);

        let (fixture, _) = filesystem_fixture("filesystem-export-mismatch", DIRECT_INPUT);
        let unknown_sdk = observe_go_filesystem_effects(
            &fixture.root,
            SELECTED,
            GoFilesystemHost {
                collector: &WORKER,
                library: GoFilesystemLibraryPin {
                    export_set_ref: WORKER.supervisor_context_sha256,
                    ..LIBRARY
                },
            },
            |_| panic!("unqualified SDK must never be dispatched"),
        );
        assert!(matches!(
            unknown_sdk,
            Err(GoObservationError::UnsupportedContext)
        ));

        let (fixture, _) = filesystem_fixture("filesystem-drift", DIRECT_INPUT);
        let stale = observe_go_filesystem_effects(
            &fixture.root,
            SELECTED,
            GoFilesystemHost {
                collector: &WORKER,
                library: LIBRARY,
            },
            |sent| {
                assert_eq!(sent, DIRECT_INPUT);
                fs::write(fixture.root.join("fixture.go"), b"package effects\n").unwrap();
                Ok(DIRECT_REPLY.to_vec())
            },
        );
        assert!(matches!(stale, Err(GoObservationError::SourceChanged)));
    }
}

mod filesystem_policy {
    use super::*;
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use fortress_core::contract_coherency::ModuleContract;
    use fortress_core::go_observation::{
        GoFilesystemHost, GoFilesystemLibraryPin, observe_go_filesystem_policy,
    };

    const PATH: &str = "src/fixture.go";
    const CONTRACT: &str = "_data/logical_modules/effects/contract.json";
    const OWNER: &str = "AF-GO-EFFECTS-0001";
    const REQUEST: &[u8] = include_bytes!("../_data/go_policy_request_v1.json");
    const REPLY: &[u8] = include_bytes!("../_data/go_policy_reply_v1.json");
    const PIN: GoCollectorPin<'static> = GoCollectorPin {
        executable_sha256: "sha256:f03b9fa0ef5e0d2870ae9a8663e7a5c0bc54a4af476a1d920103dcdbdada9f87",
        supervisor_context_sha256: "sha256:0000000000000000000000000000000000000000000000000000000000000001",
        go_toolchain: "go1.22.12",
    };
    const HOST: GoFilesystemHost<'static> = GoFilesystemHost {
        collector: &PIN,
        library: GoFilesystemLibraryPin {
            package_source_ref: "sha256:8f61ebb242bc4c60ebcaf6a96015ff67d0ac84d3441da63bd6c185eda13fc226",
            export_set_ref: "sha256:4ff2871ac521be941d7da0eaef51d1a90a6e30a504774a8b043a03943e1798bc",
        },
    };
    const SELECTED: GoPackageSelection<'static> = GoPackageSelection {
        directory: "src",
        package_path: "fixture.local/effects",
        go_version: "go1.22",
        target_os: "windows",
        target_arch: "amd64",
    };

    fn make_fixture() -> Fixture {
        let fixture = Fixture::new("native-filesystem-policy");
        // Fixture::new owns both unrelated Go inputs. Keep one ordinary source
        // file in the selected package so no unobserved context is omitted.
        for path in ["src/api.go", "src/target.go"] {
            fs::remove_file(fixture.root.join(path)).unwrap();
        }
        let input: Value = serde_json::from_slice(REQUEST).unwrap();
        let file = &input["files"][0];
        assert_eq!(file["path"], PATH);
        let bytes = STANDARD
            .decode(file["source_base64"].as_str().unwrap())
            .unwrap();
        assert_eq!(file["sha256"], fortress_core::portable::digest(&bytes));
        fs::write(fixture.root.join(PATH), bytes).unwrap();
        fixture
    }

    fn write_contract(root: &Path, path: &str, id: &str, member: Option<Value>) {
        let schema = if member.is_some() { 3 } else { 2 };
        let mut doc = json!({
            "$schema": format!("urn:fortress:schema:v{schema}:module-contract"),
            "schema_version": schema,
            "id": id,
            "display_name": id,
            "provides": [], "requires": [], "relationships": [], "constraints": [],
            "guarantees": [], "features": [], "behavior": []
        });
        if let Some(policy) = member {
            doc["semantic_policy"] = policy;
        } else {
            doc["ecosystem"] = json!({
                "repository_grammar": 1,
                "standard": {"id": "STD-FORTRESS-ENGINEERING", "edition": "1.0.0-draft.2"}
            });
        }
        let contract: ModuleContract = serde_json::from_value(doc).unwrap();
        let output = root.join(path);
        fs::create_dir_all(output.parent().unwrap()).unwrap();
        fs::write(output, contract.to_canonical_json().unwrap()).unwrap();
    }

    pub(super) fn select_owner(root: &Path, path: &str) {
        write_contract(root, "contract.json", "PF-GO-EFFECTS", None);
        fs::create_dir(root.join("__fortress")).unwrap();
        fs::write(
            root.join("__fortress/.fsconfig"),
            serde_json::to_vec(&json!({
                "$schema": "urn:fortress:schema:v3:project-configuration",
                "schema_version": 3,
                "observation_exclusions": [],
                "logical_modules": [{
                    "module": OWNER,
                    "parent": "PF-GO-EFFECTS",
                    "contract": CONTRACT,
                    "bindings": [{"path": path, "kind": "file"}],
                }],
            }))
            .unwrap(),
        )
        .unwrap();
    }

    pub(super) fn countervailing_policy(
        root: &Path,
        effect: &str,
        capability: &str,
        allow_effect: bool,
    ) {
        let (effect_allow, effect_deny, capability_allow, capability_deny) = if allow_effect {
            (json!([effect]), json!([]), json!([]), json!([capability]))
        } else {
            (json!([]), json!([effect]), json!([capability]), json!([]))
        };
        write_contract(
            root,
            CONTRACT,
            OWNER,
            Some(json!({
                "default": "UNDECLARED",
                "capabilities": {"allow": capability_allow, "deny": capability_deny},
                "effects": {"allow": effect_allow, "deny": effect_deny},
            })),
        );
    }

    fn reply(request: &[u8]) -> Vec<u8> {
        assert_eq!(request, REQUEST);
        REPLY.to_vec()
    }

    fn selected_report(fixture: &Fixture) -> Value {
        let report = observe_go_filesystem_policy(&fixture.root, PATH, SELECTED, HOST, |bytes| {
            Ok(reply(bytes))
        })
        .unwrap();
        let document = serde_json::to_value(report).unwrap();
        let schema =
            registered_schema_path("engine/snapshot_governance/_data/go_fs_policy_v1.json");
        let underlying =
            registered_schema_path("engine/snapshot_governance/_data/go_fs_schema_v1.json");
        jsonschema::draft202012::options()
            .with_resource(
                "urn:fortress:derived:v1:go-filesystem-effects",
                jsonschema::Resource::from_contents(underlying).unwrap(),
            )
            .build(&schema)
            .unwrap()
            .validate(&document)
            .expect("registered authored-policy projection");
        document
    }

    /// `T-AF-SNAPSHOT-GOVERNANCE-0001-R28-026`
    /// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R28
    #[test]
    fn go_filesystem_policy_binds_original_module_without_claiming_reachability() {
        let fixture = make_fixture();
        let report = selected_report(&fixture);
        assert_eq!(report["ownership"], Value::Null);
        assert_eq!(report["authored_policy"], Value::Null);
        assert_eq!(report["runtime_reachability"], "UNKNOWN");

        select_owner(&fixture.root, PATH);
        countervailing_policy(&fixture.root, "filesystem.write", "filesystem", false);
        let denied = selected_report(&fixture);
        assert_eq!(denied["ownership"]["owner"], OWNER);
        assert_eq!(denied["original_contract_path"], CONTRACT);
        assert_eq!(
            denied["original_contract_digest"],
            fortress_core::portable::digest(&fs::read(fixture.root.join(CONTRACT)).unwrap())
        );
        assert_eq!(denied["runtime_reachability"], "UNKNOWN");
        assert_eq!(denied["canonical_conformance"], "NOT_EVALUATED");
        let decision =
            &denied["authored_policy"]["sites"][0]["effects"][0]["disposition"]["decision"];
        assert_eq!(decision["governing_target_kind"], "EFFECT");
        assert_eq!(decision["governing_target"], "filesystem.write");
        assert_eq!(decision["disposition"], "DENY");
        assert_eq!(
            denied["native_receipt"]["canonical_finding_or_certificate"],
            "NOT_ISSUED"
        );

        countervailing_policy(&fixture.root, "filesystem.write", "filesystem", true);
        let allowed = selected_report(&fixture);
        let allowed_decision =
            &allowed["authored_policy"]["sites"][0]["effects"][0]["disposition"]["decision"];
        assert_eq!(allowed_decision["governing_target_kind"], "EFFECT");
        assert_eq!(allowed_decision["disposition"], "ALLOW");
        assert_ne!(
            allowed["original_contract_digest"],
            denied["original_contract_digest"]
        );
        assert_ne!(
            allowed["native_receipt"]["evaluation_key"],
            denied["native_receipt"]["evaluation_key"]
        );
        assert_eq!(
            allowed["native_receipt"]["native"]["response_ref"],
            denied["native_receipt"]["native"]["response_ref"]
        );
        assert_eq!(allowed["runtime_reachability"], "UNKNOWN");
        assert_eq!(allowed["canonical_conformance"], "NOT_EVALUATED");
        assert_eq!(allowed, selected_report(&fixture));

        let wrong =
            observe_go_filesystem_policy(&fixture.root, "src/wrong.go", SELECTED, HOST, |_| {
                panic!("wrong source selection must be refused before dispatch")
            });
        assert!(matches!(wrong, Err(GoObservationError::UnsupportedContext)));
        let stale = observe_go_filesystem_policy(&fixture.root, PATH, SELECTED, HOST, |bytes| {
            countervailing_policy(&fixture.root, "filesystem.write", "filesystem", false);
            Ok(reply(bytes))
        });
        assert!(matches!(stale, Err(GoObservationError::SourceChanged)));
        assert!(!fixture.root.join("file").exists());
    }
}

mod workspace_v4 {
    use super::*;
    use fortress_core::audit::{
        NativeSourceArtifactInput, audit_repository, audit_repository_with_go_workspace,
        audit_repository_with_go_workspace_v5, audit_repository_with_go_workspace_v6,
        audit_repository_with_go_workspace_v7, compile_repository_affected_snapshot,
        compile_repository_affected_snapshot_with_go_workspace_v7,
        compile_repository_psm_with_go_workspace_v5, compile_repository_psm_with_go_workspace_v6,
        compile_repository_psm_with_go_workspace_v7,
        compile_repository_source_artifact_model_with_native,
    };
    use fortress_core::go_observation::{
        GoWorkspaceMember, GoWorkspaceSelection, observe_go_native_workspace,
        observe_go_native_workspace_v5, observe_go_native_workspace_v6,
        observe_go_native_workspace_v7, observe_go_native_workspace_v8,
        observe_go_native_workspace_v9, observe_go_workspace_dependencies,
    };

    const WORKER: &[u8] = include_bytes!("../_data/go_workspace_observed_v4.json");
    const CALLER_V5: &[u8] = include_bytes!("../_data/go_workspace_caller_v5.json");
    const INVALID: &[u8] = include_bytes!("../_data/go_workspace_invalid_v4.json");
    const MEMBERS: [GoWorkspaceMember<'static>; 2] = [
        GoWorkspaceMember {
            directory: "alpha",
            module_path: "example.test/alpha",
        },
        GoWorkspaceMember {
            directory: "beta",
            module_path: "example.test/beta",
        },
    ];
    const PIN: GoCollectorPin<'static> = GoCollectorPin {
        executable_sha256: "sha256:5ff159da598bcd73af567325206000537b00899902c60fb3566f477dab946a62",
        supervisor_context_sha256: "sha256:0000000000000000000000000000000000000000000000000000000000000004",
        go_toolchain: "go1.22.12",
    };
    const PIN_V5: GoCollectorPin<'static> = GoCollectorPin {
        executable_sha256: "sha256:db93345024072d18fffeafe72ad1443bb43abc147ce9ee2cfa4062365e22b591",
        supervisor_context_sha256: "sha256:0000000000000000000000000000000000000000000000000000000000000005",
        go_toolchain: "go1.22.12",
    };

    const CALLER_CASES_V5: &[u8] = include_bytes!("../_data/go_callers_v5.json");
    const RECEIVERS_V6: &[u8] = include_bytes!("../_data/go_receivers_v6.json");
    const PIN_V6: GoCollectorPin<'static> = GoCollectorPin {
        executable_sha256: "sha256:55c98e6b5894a0b740f2877989e216e64c770d2fa7e2d2e7b7d2331aad50695f",
        supervisor_context_sha256: "sha256:0000000000000000000000000000000000000000000000000000000000000006",
        go_toolchain: "go1.22.12",
    };

    const ALL_PACKAGES_V7: &[u8] = include_bytes!("../_data/go_all_packages_v7.json");
    const AFFECTED_AFTER_V7: &[u8] = include_bytes!("../_data/go_affected_after_v7.json");
    const MEMBERS_V7: [GoWorkspaceMember<'static>; 3] = [
        MEMBERS[0],
        MEMBERS[1],
        GoWorkspaceMember {
            directory: "gamma",
            module_path: "example.test/gamma",
        },
    ];
    const PIN_V7: GoCollectorPin<'static> = GoCollectorPin {
        executable_sha256: "sha256:83b4b6addb4b23521d065075d2a44b4bf09348095bc3e39ed7025c26b9f841ff",
        supervisor_context_sha256: "sha256:0000000000000000000000000000000000000000000000000000000000000007",
        go_toolchain: "go1.22.12",
    };

    /// `T-GO-WORKSPACE-V8-001`
    /// Fortress classification: infrastructure
    #[test]
    fn receiver_qualified_v6_method_reaches_psm_and_snapshot() {
        let fixture = project_named("workspace-v8-receivers");
        declare_owners(&fixture);
        fs::write(
            fixture.root.join("alpha/alpha.go"),
            b"package alpha\ntype Counter struct { Base int }\nfunc (c Counter) Twice(v int) int { return c.Base + v*2 }\ntype Twicer interface { Twice(int) int }\nfunc ViaInterface(t Twicer, v int) int { return t.Twice(v) }\n",
        )
        .unwrap();
        fs::write(
            fixture.root.join("beta/beta.go"),
            b"package beta\nimport \"example.test/alpha\"\nfunc Use(v int) int { c := alpha.Counter{Base: 1}; return c.Twice(v) + alpha.ViaInterface(c, v) }\n",
        )
        .unwrap();
        let receipt = observe_go_native_workspace_v6(
            &fixture.root,
            selection(),
            context(),
            &PIN_V6,
            |request| {
                let mut value: Value = serde_json::from_slice(RECEIVERS_V6).unwrap();
                value["request_sha256"] = json!(fortress_core::portable::digest(request));
                let mut bytes = serde_json::to_vec(&value).unwrap();
                bytes.push(b'\n');
                Ok(bytes)
            },
        )
        .expect("v6 receiver observation");
        let receipt = serde_json::to_value(receipt).unwrap();
        assert!(jsonschema::is_valid(
            &registered_schema_path("engine/program_semantics/_data/go_observation_schema_v6.json"),
            &receipt
        ));
        let psm = compile_repository_psm_with_go_workspace_v6(
            &fixture.root,
            selection(),
            context(),
            &PIN_V6,
            |request| {
                let mut value: Value = serde_json::from_slice(RECEIVERS_V6).unwrap();
                value["request_sha256"] = json!(fortress_core::portable::digest(request));
                let mut bytes = serde_json::to_vec(&value).unwrap();
                bytes.push(b'\n');
                Ok(bytes)
            },
        )
        .expect("compiler receiver identity enters the shared PSM");
        let value = serde_json::to_value(&psm).unwrap();
        verify_receiver_graph(&value);

        let audit = audit_repository_with_go_workspace_v6(
            &fixture.root,
            selection(),
            context(),
            &PIN_V6,
            |request| {
                let mut value: Value = serde_json::from_slice(RECEIVERS_V6).unwrap();
                value["request_sha256"] = json!(fortress_core::portable::digest(request));
                let mut bytes = serde_json::to_vec(&value).unwrap();
                bytes.push(b'\n');
                Ok(bytes)
            },
        )
        .expect("receiver-qualified PSM enters selected Snapshot");
        let audit = serde_json::to_value(audit).unwrap();
        assert!(audit["findings"].as_array().unwrap().iter().any(|finding| {
            finding["rule_id"] == "ARCH-REALIZATION-001"
                && finding["location"]["path"] == "beta/beta.go"
        }));
        let forged = observe_go_native_workspace_v6(
            &fixture.root,
            selection(),
            context(),
            &PIN_V6,
            |request| {
                let mut value: Value = serde_json::from_slice(RECEIVERS_V6).unwrap();
                value["request_sha256"] = json!(fortress_core::portable::digest(request));
                let method = value["observed_packages"][0]["declarations"]
                    .as_array_mut()
                    .unwrap()
                    .iter_mut()
                    .find(|declaration| declaration["kind"] == "METHOD")
                    .unwrap();
                method["receiver_type"] = json!("example.test/beta.Counter");
                let mut bytes = serde_json::to_vec(&value).unwrap();
                bytes.push(b'\n');
                Ok(bytes)
            },
        );
        assert!(matches!(forged, Err(GoObservationError::InvalidResponse)));
    }

    fn verify_receiver_graph(value: &Value) {
        assert_eq!(value["schema_version"], 8);
        let graph = &value["native_graphs"][0];
        let symbols = graph["symbols"].as_array().unwrap();
        let method = symbols
            .iter()
            .find(|symbol| symbol["name"] == "Twice")
            .unwrap();
        assert_eq!(method["kind"], "METHOD");
        assert_eq!(method["receiver_type"], "example.test/alpha.Counter");
        assert_eq!(method["signature"], "func(v int) int");
        assert_eq!(
            graph["call_topology"]["cross_package_calls"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        assert!(graph["calls"].as_array().unwrap().iter().any(|call| {
            call["resolution"] == "DIRECT_METHOD" && call["callee"] == method["id"]
        }));
        assert!(graph["calls"].as_array().unwrap().iter().any(|call| {
            call["resolution"] == "UNRESOLVED_INTERFACE_DISPATCH" && call["callee"].is_null()
        }));
        assert!(jsonschema::is_valid(
            &registered_schema_path("engine/program_semantics/_data/program_model_schema_v8.json"),
            value
        ));
    }
    const METHODS_V5: &[u8] = include_bytes!("../_data/go_methods_v5.json");

    /// `T-GO-WORKSPACE-V7-004`
    /// Fortress classification: infrastructure
    #[test]
    fn selected_v5_method_call_resolves_while_interface_dispatch_stays_open() {
        let fixture = project_named("workspace-v7-methods");
        declare_owners(&fixture);
        fs::write(
            fixture.root.join("alpha/alpha.go"),
            b"package alpha\ntype Counter struct { Base int }\nfunc (c Counter) Twice(v int) int { return c.Base + v*2 }\ntype Twicer interface { Twice(int) int }\nfunc ViaInterface(t Twicer, v int) int { return t.Twice(v) }\n",
        )
        .unwrap();
        fs::write(
            fixture.root.join("beta/beta.go"),
            b"package beta\nimport \"example.test/alpha\"\nfunc Use(v int) int { c := alpha.Counter{Base: 1}; return c.Twice(v) + alpha.ViaInterface(c, v) }\n",
        )
        .unwrap();
        let psm = compile_repository_psm_with_go_workspace_v5(
            &fixture.root,
            selection(),
            context(),
            &PIN_V5,
            |request| {
                let mut value: Value = serde_json::from_slice(METHODS_V5).unwrap();
                value["request_sha256"] = json!(fortress_core::portable::digest(request));
                let mut bytes = serde_json::to_vec(&value).unwrap();
                bytes.push(b'\n');
                Ok(bytes)
            },
        )
        .expect("verified methods enter the shared PSM");
        let value = serde_json::to_value(&psm).unwrap();
        let graph = &value["native_graphs"][0];
        assert_eq!(graph["symbols"].as_array().unwrap().len(), 3);
        assert_eq!(graph["calls"].as_array().unwrap().len(), 3);
        let symbols = graph["symbols"].as_array().unwrap();
        let method = symbols
            .iter()
            .find(|symbol| symbol["name"] == "Twice")
            .unwrap();
        assert_eq!(method["kind"], "METHOD");
        assert_eq!(method["fortress_module"], "AF-GO-ALPHA-0001");
        let use_symbol = symbols
            .iter()
            .find(|symbol| symbol["name"] == "Use")
            .unwrap();
        let interface_symbol = symbols
            .iter()
            .find(|symbol| symbol["name"] == "ViaInterface")
            .unwrap();
        let calls = graph["calls"].as_array().unwrap();
        assert!(calls.iter().any(|call| {
            call["resolution"] == "DIRECT_METHOD"
                && call["caller"] == use_symbol["id"]
                && call["callee"] == method["id"]
                && call["site"]["path"] == "beta/beta.go"
        }));
        assert!(calls.iter().any(|call| {
            call["resolution"] == "UNRESOLVED_INTERFACE_DISPATCH"
                && call["caller"] == interface_symbol["id"]
                && call["callee"].is_null()
        }));
        assert_eq!(
            graph["call_topology"]["cross_package_calls"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        assert_eq!(value["analyzer_coherency"]["checked_cross_module_calls"], 2);
        assert!(jsonschema::is_valid(
            &registered_schema_path("engine/program_semantics/_data/program_model_schema_v7.json"),
            &value
        ));

        let audit = audit_repository_with_go_workspace_v5(
            &fixture.root,
            selection(),
            context(),
            &PIN_V5,
            |request| {
                let mut value: Value = serde_json::from_slice(METHODS_V5).unwrap();
                value["request_sha256"] = json!(fortress_core::portable::digest(request));
                let mut bytes = serde_json::to_vec(&value).unwrap();
                bytes.push(b'\n');
                Ok(bytes)
            },
        )
        .expect("method evidence reaches selected Snapshot");
        let audit = serde_json::to_value(audit).unwrap();
        assert!(audit["findings"].as_array().unwrap().iter().any(|finding| {
            finding["rule_id"] == "ARCH-REALIZATION-001"
                && finding["location"]["path"] == "beta/beta.go"
        }));
        assert!(audit["rules"].as_array().unwrap().iter().any(|rule| {
            rule["rule_id"] == "PROGRAM-DOMAIN-001" && rule["state"] == "UNSUPPORTED"
        }));
    }

    fn check_workspace_replay(
        fixture: &Fixture,
        psm: fortress_core::program_semantics::ProgramSemanticModel,
        reply: fn(&[u8]) -> Result<Vec<u8>, GoObservationError>,
    ) {
        let receipt =
            observe_go_native_workspace_v5(&fixture.root, selection(), context(), &PIN_V5, reply)
                .unwrap();
        let config = fortress_core::project::ProjectConfiguration::from_json_str(
            &fs::read_to_string(fixture.root.join("__fortress/.fsconfig")).unwrap(),
        )
        .unwrap();
        let alpha = "AF-GO-ALPHA-0001".to_owned();
        let beta = "AF-GO-BETA-0001".to_owned();
        let owners = fortress_core::implementation_observation::resolve_inventory_ownership_with_logical_modules(
            ["alpha/alpha.go", "beta/beta.go"],
            &[],
            config.logical_modules(),
            &[alpha.clone(), beta.clone()].into(),
        );
        let swapped = fortress_core::project::ProjectConfiguration::from_json_str(
            &json!({
                "$schema": "urn:fortress:schema:v3:project-configuration",
                "schema_version": 3, "observation_exclusions": [],
                "logical_modules": [{
                    "module": alpha, "contract": "_data/logical_modules/alpha/contract.json",
                    "parent": "PF-GO-WORKSPACE",
                    "bindings": [{"path": "beta/beta.go", "kind": "file"}]
                }]
            })
            .to_string(),
        )
        .unwrap();
        let other = fortress_core::implementation_observation::resolve_inventory_ownership_with_logical_modules(
            ["beta/beta.go"], &[], swapped.logical_modules(), &[alpha.clone(), beta.clone()].into(),
        );
        let edges = [(beta, alpha)].into();
        let partial = owners
            .ownerships()
            .iter()
            .filter(|o| o.source_path() != "beta/beta.go")
            .cloned()
            .collect::<Vec<_>>();
        for input in [
            partial,
            [owners.ownerships(), other.ownerships()].concat(),
            [other.ownerships(), owners.ownerships()].concat(),
        ] {
            let error = psm
                .clone()
                .with_go_workspace_graph(&receipt, &input, &edges)
                .unwrap_err();
            assert!(
                matches!(error, fortress_core::program_semantics::ProgramSemanticError::NativeGraph(ref detail) if detail.contains("beta/beta.go") && detail.contains("declared Fortress Module owner")),
                "{error}"
            );
        }

        let digest = psm.digest().unwrap();
        let repeated = psm
            .clone()
            .with_go_workspace_graph(&receipt, owners.ownerships(), &edges)
            .unwrap();
        assert_eq!(repeated, psm);
        assert_eq!(repeated.digest().unwrap(), digest);
        assert!(matches!(
            repeated.with_go_workspace_graph(
                &receipt,
                owners.ownerships(),
                &std::collections::BTreeSet::new()
            ),
            Err(fortress_core::program_semantics::ProgramSemanticError::AnalyzerDisagreement(_))
        ));
        // Same symbols and ownership, distinct supervisor evidence.
        let alternate = GoCollectorPin {
            supervisor_context_sha256: PIN_V6.supervisor_context_sha256,
            ..PIN_V5
        };
        let changed = observe_go_native_workspace_v5(
            &fixture.root,
            selection(),
            context(),
            &alternate,
            reply,
        )
        .unwrap();
        assert!(matches!(
            psm.with_go_workspace_graph(&changed, owners.ownerships(), &edges),
            Err(fortress_core::program_semantics::ProgramSemanticError::NativeGraph(reason))
                if reason.contains("conflicting Go contribution")
        ));
    }

    /// `T-GO-WORKSPACE-V7-003`
    /// Fortress classification: infrastructure
    #[test]
    fn selected_v5_workspace_coexists_with_owned_rust_package() {
        let fixture = project_named("workspace-v7-polyglot");
        declare_owners(&fixture);
        fs::create_dir(fixture.root.join("alpha/src")).unwrap();
        fs::write(
            fixture.root.join("alpha/Cargo.toml"),
            b"[package]\nname = \"polyglot_alpha\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(
            fixture.root.join("alpha/src/lib.rs"),
            b"pub fn rust_twice(value: i64) -> i64 { value * 2 }\n",
        )
        .unwrap();
        let reply = |request: &[u8]| {
            let mut value: Value = serde_json::from_slice(CALLER_V5).unwrap();
            value["request_sha256"] = json!(fortress_core::portable::digest(request));
            let mut bytes = serde_json::to_vec(&value).unwrap();
            bytes.push(b'\n');
            Ok(bytes)
        };
        let psm = compile_repository_psm_with_go_workspace_v5(
            &fixture.root,
            selection(),
            context(),
            &PIN_V5,
            reply,
        )
        .expect("Go workspace and Rust package share one declared snapshot");
        let value = serde_json::to_value(&psm).unwrap();
        assert_eq!(value["languages"], json!(["go", "rust"]));
        assert!(psm.symbols().iter().any(|symbol| {
            symbol.qualified_name().ends_with("::rust_twice")
                && symbol.fortress_module() == "AF-GO-ALPHA-0001"
        }));
        assert!(
            value["native_graphs"][0]["symbols"]
                .as_array()
                .unwrap()
                .iter()
                .any(|symbol| symbol["name"] == "Twice"
                    && symbol["fortress_module"] == "AF-GO-ALPHA-0001")
        );
        assert_eq!(
            value["native_graphs"][0]["call_topology"]["cross_package_calls"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        let schema =
            registered_schema_path("engine/program_semantics/_data/program_model_schema_v7.json");
        let validator = jsonschema::draft202012::options().build(&schema).unwrap();
        let errors = validator
            .iter_errors(&value)
            .map(|error| error.to_string())
            .collect::<Vec<_>>();
        assert!(errors.is_empty(), "{errors:?}");

        let audit = audit_repository_with_go_workspace_v5(
            &fixture.root,
            selection(),
            context(),
            &PIN_V5,
            reply,
        )
        .expect("polyglot Snapshot shares Rust and Go implementation facts");
        let audit = serde_json::to_value(audit).unwrap();
        assert!(audit["findings"].as_array().unwrap().iter().any(|finding| {
            finding["rule_id"] == "ARCH-REALIZATION-001"
                && finding["location"]["path"] == "beta/beta.go"
        }));

        check_workspace_replay(&fixture, psm, reply);

        fs::write(
            fixture.root.join("alpha/native.c"),
            b"int native(void) { return 1; }\n",
        )
        .unwrap();
        let refused =
            observe_go_native_workspace_v5(&fixture.root, selection(), context(), &PIN_V5, |_| {
                panic!("Go-affecting native input must be refused before worker dispatch")
            });
        assert!(matches!(
            refused,
            Err(GoObservationError::UnsupportedContext)
        ));
        fs::remove_file(fixture.root.join("alpha/native.c")).unwrap();
        fs::write(
            fixture.root.join("alpha/alpha.go"),
            b"package alpha\nimport _ \"embed\"\n//go:embed src/lib.rs\nvar Embedded string\nfunc Twice(v int) int { return v * 2 }\n",
        )
        .unwrap();
        let refused_embed =
            observe_go_native_workspace_v5(&fixture.root, selection(), context(), &PIN_V5, |_| {
                panic!("embedded Rust source must be refused before worker dispatch")
            });
        assert!(matches!(
            refused_embed,
            Err(GoObservationError::UnsupportedContext)
        ));
    }

    /// `T-GO-WORKSPACE-V7-002`
    /// Fortress classification: infrastructure
    #[test]
    fn selected_v5_snapshot_keeps_call_graph_finding_and_semantic_uncertainty() {
        let fixture = project_named("workspace-v7-audit");
        declare_owners(&fixture);
        let audit = audit_repository_with_go_workspace_v5(
            &fixture.root,
            selection(),
            context(),
            &PIN_V5,
            |request| {
                let mut value: Value = serde_json::from_slice(CALLER_V5).unwrap();
                value["request_sha256"] = json!(fortress_core::portable::digest(request));
                let mut bytes = serde_json::to_vec(&value).unwrap();
                bytes.push(b'\n');
                Ok(bytes)
            },
        )
        .expect("verified v5 graph enters selected Snapshot");
        let value = serde_json::to_value(audit).unwrap();
        assert!(value["findings"].as_array().unwrap().iter().any(|finding| {
            finding["rule_id"] == "ARCH-REALIZATION-001"
                && finding["location"]["path"] == "beta/beta.go"
        }));
        assert!(value["rules"].as_array().unwrap().iter().any(|rule| {
            rule["rule_id"] == "PROGRAM-DOMAIN-001" && rule["state"] == "UNSUPPORTED"
        }));
    }

    /// `T-GO-WORKSPACE-V7-001`
    /// Fortress classification: infrastructure
    #[test]
    fn verified_go_call_enters_multilingual_psm_and_shared_topology() {
        let fixture = project_named("workspace-v7-psm");
        declare_owners(&fixture);
        let psm = compile_repository_psm_with_go_workspace_v5(
            &fixture.root,
            selection(),
            context(),
            &PIN_V5,
            |request| {
                let mut value: Value = serde_json::from_slice(CALLER_V5).unwrap();
                value["request_sha256"] = json!(fortress_core::portable::digest(request));
                let mut bytes = serde_json::to_vec(&value).unwrap();
                bytes.push(b'\n');
                Ok(bytes)
            },
        )
        .expect("verified Go graph in ordinary PSM");
        let value = serde_json::to_value(&psm).unwrap();
        assert_eq!(value["schema_version"], 7);
        assert!(
            value["languages"]
                .as_array()
                .unwrap()
                .iter()
                .any(|entry| entry == "go")
        );
        let graph = &value["native_graphs"][0];
        assert_eq!(graph["language"], "go");
        assert_eq!(graph["packages"].as_array().unwrap().len(), 2);
        assert_eq!(graph["symbols"].as_array().unwrap().len(), 2);
        assert_eq!(graph["calls"].as_array().unwrap().len(), 1);
        let call = &graph["calls"][0];
        assert_eq!(call["resolution"], "DIRECT_FUNCTION");
        assert_eq!(call["site"]["path"], "beta/beta.go");
        assert_eq!(graph["call_topology"]["cross_package_calls"][0], call["id"]);
        assert_eq!(value["analyzer_coherency"]["checked_cross_module_calls"], 1);
        assert!(jsonschema::is_valid(
            &registered_schema_path("engine/program_semantics/_data/program_model_schema_v7.json"),
            &value
        ));
    }

    /// `T-GO-WORKSPACE-V5-002`
    /// Fortress classification: infrastructure
    #[test]
    fn verified_v5_distinguishes_initializer_literal_and_function_value() {
        let fixture = project_named("workspace-v5-caller-cases");
        declare_owners(&fixture);
        fs::write(
            fixture.root.join("beta/beta.go"),
            b"package beta\nimport \"example.test/alpha\"\nvar Init = alpha.Twice(1)\nfunc Use(v int) int {\n apply := func(x int) int { return alpha.Twice(x) }\n return apply(v)\n}\n",
        )
        .unwrap();
        let result = observe_go_native_workspace_v5(
            &fixture.root,
            selection(),
            context(),
            &PIN_V5,
            |request| {
                let mut value: Value = serde_json::from_slice(CALLER_CASES_V5).unwrap();
                value["request_sha256"] = json!(fortress_core::portable::digest(request));
                let mut bytes = serde_json::to_vec(&value).unwrap();
                bytes.push(b'\n');
                Ok(bytes)
            },
        )
        .expect("native caller categories remain distinct");
        let result = serde_json::to_value(result).unwrap();
        let calls = result["observation"]["observed_packages"][1]["calls"]
            .as_array()
            .unwrap();
        assert_eq!(calls.len(), 3);
        assert_eq!(calls[0]["caller_kind"], "PACKAGE_INITIALIZER");
        assert!(calls[0]["caller_declaration"].is_null());
        assert_eq!(calls[0]["resolution"], "DIRECT_FUNCTION");
        assert_eq!(calls[1]["caller_kind"], "FUNCTION_LITERAL");
        assert_eq!(calls[1]["resolution"], "DIRECT_FUNCTION");
        assert_eq!(calls[2]["caller_kind"], "FUNCTION");
        assert_eq!(calls[2]["resolution"], "UNRESOLVED_FUNCTION_VALUE");
    }

    /// `T-GO-WORKSPACE-V5-001`
    /// Fortress classification: infrastructure
    #[test]
    fn verified_v5_calls_bind_source_caller_and_refuse_forgery() {
        let fixture = project_named("workspace-v5-caller");
        declare_owners(&fixture);
        let response = |request: &[u8]| {
            let mut value: Value = serde_json::from_slice(CALLER_V5).unwrap();
            value["request_sha256"] = json!(fortress_core::portable::digest(request));
            let mut bytes = serde_json::to_vec(&value).unwrap();
            bytes.push(b'\n');
            bytes
        };
        let observed = observe_go_native_workspace_v5(
            &fixture.root,
            selection(),
            context(),
            &PIN_V5,
            |request| Ok(response(request)),
        )
        .expect("verified native v5 caller association");
        let observed = serde_json::to_value(observed).unwrap();
        let call = &observed["observation"]["observed_packages"][1]["calls"][0];
        assert_eq!(observed["schema_version"], 5);
        assert_eq!(call["caller_kind"], "FUNCTION");
        assert_eq!(call["caller_declaration"]["path"], "beta/beta.go");
        assert_eq!(call["caller_declaration"]["start_byte"], 46);
        assert_eq!(call["declaration_package"], "example.test/alpha");
        let forged = observe_go_native_workspace_v5(
            &fixture.root,
            selection(),
            context(),
            &PIN_V5,
            |request| {
                let mut value: Value = serde_json::from_slice(&response(request)).unwrap();
                value["observed_packages"][1]["calls"][0]["caller_declaration"] =
                    value["observed_packages"][0]["declarations"][0]["span"].clone();
                let mut bytes = serde_json::to_vec(&value).unwrap();
                bytes.push(b'\n');
                Ok(bytes)
            },
        );
        assert!(matches!(forged, Err(GoObservationError::InvalidResponse)));
    }

    /// `T-GO-WORKSPACE-V9-001`
    /// Fortress classification: infrastructure
    #[test]
    fn v7_workspace_includes_disconnected_package_and_refuses_omission() {
        let fixture = disconnected_workspace();
        let selected = || GoWorkspaceSelection {
            workspace_path: "go.work",
            members: &MEMBERS_V7,
            entry_path: "example.test/alpha",
            target_os: "windows",
            target_arch: "amd64",
            comparison: None,
        };
        let answer = |request: &[u8]| {
            let mut value: Value = serde_json::from_slice(ALL_PACKAGES_V7).unwrap();
            value["request_sha256"] = json!(fortress_core::portable::digest(request));
            let mut bytes = serde_json::to_vec(&value).unwrap();
            bytes.push(b'\n');
            Ok(bytes)
        };
        let psm = check_disconnected_graph(&fixture, selected, answer);
        let graph = &psm["native_graphs"][0];
        let affected = compile_repository_affected_snapshot_with_go_workspace_v7(
            &fixture.root,
            selected(),
            context(),
            &PIN_V7,
            answer,
        )
        .expect("selected Go graph participates in affected analysis");
        let rust_only_affected = compile_repository_affected_snapshot(&fixture.root).unwrap();
        let native_symbols = affected
            .units()
            .iter()
            .filter(|unit| unit.id().starts_with("symbol:native:"))
            .collect::<Vec<_>>();
        let native_calls = affected
            .units()
            .iter()
            .filter(|unit| unit.id().starts_with("call:native:"))
            .collect::<Vec<_>>();
        assert_eq!(
            native_symbols.len(),
            graph["symbols"].as_array().unwrap().len()
        );
        assert_eq!(native_calls.len(), graph["calls"].as_array().unwrap().len());
        assert!(
            rust_only_affected
                .units()
                .iter()
                .all(|unit| !unit.id().starts_with("symbol:native:"))
        );
        assert_eq!(
            native_symbols
                .iter()
                .filter(|unit| unit
                    .dependencies()
                    .iter()
                    .any(|dependency| dependency == "source:gamma/gamma.go"))
                .count(),
            1
        );
        verify_omitted_package_rejected(&fixture, selected, answer);
        let changed = changed_gamma_snapshot(&fixture, selected);
        let delta = fortress_core::affected_analysis::analyze_affected(&affected, &changed);
        let delta = serde_json::to_value(delta).unwrap();
        assert_eq!(delta["input_changes"].as_array().unwrap().len(), 1);
        assert_eq!(delta["input_changes"][0]["current_path"], "gamma/gamma.go");
        let gamma_symbol = native_symbols
            .iter()
            .find(|unit| {
                unit.dependencies()
                    .iter()
                    .any(|dependency| dependency == "source:gamma/gamma.go")
            })
            .unwrap()
            .id();
        assert!(
            delta["affected"]
                .as_array()
                .unwrap()
                .iter()
                .any(|unit| { unit["id"] == gamma_symbol && unit["state"] == "RECOMPUTE" })
        );
        let reusable = delta["reusable"].as_array().unwrap();
        for unit in native_symbols
            .iter()
            .filter(|unit| unit.id() != gamma_symbol)
        {
            assert!(reusable.iter().any(|id| id == unit.id()));
        }
        for unit in &native_calls {
            assert!(reusable.iter().any(|id| id == unit.id()));
        }
        assert_eq!(delta["summary"]["removed_units"], 0);
    }

    fn changed_gamma_snapshot(
        fixture: &Fixture,
        selection: impl Fn() -> GoWorkspaceSelection<'static> + Copy,
    ) -> fortress_core::affected_analysis::AffectedSnapshot {
        fs::write(
            fixture.root.join("gamma/gamma.go"),
            b"package gamma\nfunc Isolated(v int) int { return v + 8 }\n",
        )
        .unwrap();
        compile_repository_affected_snapshot_with_go_workspace_v7(
            &fixture.root,
            selection(),
            context(),
            &PIN_V7,
            |request| {
                let mut value: Value = serde_json::from_slice(AFFECTED_AFTER_V7).unwrap();
                value["request_sha256"] = json!(fortress_core::portable::digest(request));
                let mut bytes = serde_json::to_vec(&value).unwrap();
                bytes.push(b'\n');
                Ok(bytes)
            },
        )
        .expect("changed native-tested gamma body enters affected analysis")
    }

    fn disconnected_workspace() -> Fixture {
        let fixture = project_named("workspace-v9-all-packages");
        declare_owners(&fixture);
        fs::write(
            fixture.root.join("alpha/alpha.go"),
            b"package alpha\ntype Counter struct { Base int }\nfunc (c Counter) Twice(v int) int { return c.Base + v*2 }\ntype Twicer interface { Twice(int) int }\nfunc ViaInterface(t Twicer, v int) int { return t.Twice(v) }\n",
        )
        .unwrap();
        fs::write(
            fixture.root.join("beta/beta.go"),
            b"package beta\nimport \"example.test/alpha\"\nfunc Use(v int) int { c := alpha.Counter{Base: 1}; return c.Twice(v) + alpha.ViaInterface(c, v) }\n",
        )
        .unwrap();
        fs::create_dir(fixture.root.join("gamma")).unwrap();
        fs::write(
            fixture.root.join("gamma/go.mod"),
            b"module example.test/gamma\n\ngo 1.22\n",
        )
        .unwrap();
        fs::write(
            fixture.root.join("gamma/gamma.go"),
            b"package gamma\nfunc Isolated(v int) int { return v + 7 }\n",
        )
        .unwrap();
        fs::write(
            fixture.root.join("go.work"),
            b"go 1.22\n\nuse (\n ./alpha\n ./beta\n ./gamma\n)\n",
        )
        .unwrap();
        let contract = fs::read_to_string(
            fixture
                .root
                .join("_data/logical_modules/beta/contract.json"),
        )
        .unwrap()
        .replace("AF-GO-BETA-0001", "AF-GO-GAMMA-0001");
        let gamma_contract = fixture
            .root
            .join("_data/logical_modules/gamma/contract.json");
        fs::create_dir_all(gamma_contract.parent().unwrap()).unwrap();
        fs::write(gamma_contract, contract).unwrap();
        let config = fixture.root.join("__fortress/.fsconfig");
        let mut declaration: Value = serde_json::from_slice(&fs::read(&config).unwrap()).unwrap();
        declaration["logical_modules"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "module": "AF-GO-GAMMA-0001",
                "contract": "_data/logical_modules/gamma/contract.json",
                "parent": "PF-GO-WORKSPACE",
                "bindings": [{"path": "gamma", "kind": "directory"}],
            }));
        fs::write(config, serde_json::to_vec(&declaration).unwrap()).unwrap();
        fixture
    }

    fn verify_omitted_package_rejected(
        fixture: &Fixture,
        selection: impl Fn() -> GoWorkspaceSelection<'static> + Copy,
        answer: impl Fn(&[u8]) -> Result<Vec<u8>, GoObservationError> + Copy,
    ) {
        let audit = audit_repository_with_go_workspace_v7(
            &fixture.root,
            selection(),
            context(),
            &PIN_V7,
            answer,
        )
        .expect("complete selected Snapshot");
        let audit = serde_json::to_value(audit).unwrap();
        assert!(audit["findings"].as_array().unwrap().iter().any(|finding| {
            finding["rule_id"] == "ARCH-REALIZATION-001"
                && finding["location"]["path"] == "beta/beta.go"
        }));
        let omitted = observe_go_native_workspace_v7(
            &fixture.root,
            selection(),
            context(),
            &PIN_V7,
            |request| {
                let mut value: Value = serde_json::from_slice(ALL_PACKAGES_V7).unwrap();
                value["request_sha256"] = json!(fortress_core::portable::digest(request));
                value["observed_packages"].as_array_mut().unwrap().pop();
                value["selection"][2]["disposition"] = json!("UNVISITED_MODULE_PACKAGE");
                let mut bytes = serde_json::to_vec(&value).unwrap();
                bytes.push(b'\n');
                Ok(bytes)
            },
        );
        assert!(matches!(omitted, Err(GoObservationError::InvalidResponse)));
    }

    fn check_disconnected_graph(
        fixture: &Fixture,
        selection: impl Fn() -> GoWorkspaceSelection<'static> + Copy,
        answer: impl Fn(&[u8]) -> Result<Vec<u8>, GoObservationError> + Copy,
    ) -> Value {
        let receipt =
            observe_go_native_workspace_v7(&fixture.root, selection(), context(), &PIN_V7, answer)
                .expect("all selected packages admitted");
        let receipt = serde_json::to_value(receipt).unwrap();
        assert!(jsonschema::is_valid(
            &registered_schema_path("engine/program_semantics/_data/go_observation_schema_v7.json"),
            &receipt
        ));
        let psm = compile_repository_psm_with_go_workspace_v7(
            &fixture.root,
            selection(),
            context(),
            &PIN_V7,
            answer,
        )
        .expect("disconnected package enters shared PSM");
        let psm = serde_json::to_value(psm).unwrap();
        assert_eq!(psm["schema_version"], 9);
        let graph = &psm["native_graphs"][0];
        assert_eq!(graph["packages"].as_array().unwrap().len(), 3);
        assert!(graph["symbols"].as_array().unwrap().iter().any(|symbol| {
            symbol["package"] == "example.test/gamma" && symbol["name"] == "Isolated"
        }));
        assert!(jsonschema::is_valid(
            &registered_schema_path("engine/program_semantics/_data/program_model_schema_v9.json"),
            &psm
        ));
        psm
    }

    fn project() -> Fixture {
        project_named("workspace-v4")
    }

    fn project_named(name: &str) -> Fixture {
        let fixture = Fixture::new(name);
        fs::remove_file(fixture.root.join("src/api.go")).unwrap();
        fs::remove_file(fixture.root.join("src/target.go")).unwrap();
        for directory in ["alpha", "beta"] {
            fs::create_dir(fixture.root.join(directory)).unwrap();
        }
        fs::write(
            fixture.root.join("go.work"),
            b"go 1.22\n\nuse (\n ./alpha\n ./beta\n)\n",
        )
        .unwrap();
        fs::write(
            fixture.root.join("alpha/go.mod"),
            b"module example.test/alpha\n\ngo 1.22\n",
        )
        .unwrap();
        fs::write(
            fixture.root.join("beta/go.mod"),
            b"module example.test/beta\n\ngo 1.22\n",
        )
        .unwrap();
        fs::write(
            fixture.root.join("alpha/alpha.go"),
            b"package alpha\nfunc Twice(v int) int { return v * 2 }\n",
        )
        .unwrap();
        fs::write(fixture.root.join("beta/beta.go"), b"package beta\nimport \"example.test/alpha\"\nfunc Use(v int) int { return alpha.Twice(v) }\n").unwrap();
        fixture
    }

    fn declare_owners(fixture: &Fixture) {
        let contract = |id: &str, project: bool| {
            let ecosystem = if project {
                r#"  "ecosystem": {
    "repository_grammar": 1,
    "standard": {
      "id": "STD-FORTRESS-ENGINEERING",
      "edition": "1.0.0-draft.2"
    }
  },
"#
            } else {
                ""
            };
            r#"{
  "$schema": "urn:fortress:schema:v2:module-contract",
  "schema_version": 2,
  "id": "MODULE_ID",
  "display_name": "MODULE_ID",
ROOT_ECOSYSTEM  "provides": [],
  "requires": [],
  "relationships": [],
  "constraints": [],
  "guarantees": [],
  "features": [],
  "behavior": []
}
"#
            .replace("MODULE_ID", id)
            .replace("ROOT_ECOSYSTEM", ecosystem)
        };
        fs::write(
            fixture.root.join("contract.json"),
            contract("PF-GO-WORKSPACE", true),
        )
        .unwrap();
        fs::create_dir(fixture.root.join("__fortress")).unwrap();
        let mut modules = Vec::new();
        for (directory, id) in [("alpha", "AF-GO-ALPHA-0001"), ("beta", "AF-GO-BETA-0001")] {
            let path = format!("_data/logical_modules/{directory}/contract.json");
            let file = fixture.root.join(&path);
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            fs::write(file, contract(id, false)).unwrap();
            modules.push(json!({
                "module": id, "contract": path, "parent": "PF-GO-WORKSPACE",
                "bindings": [{"path": directory, "kind": "directory"}],
            }));
        }
        fs::write(
            fixture.root.join("__fortress/.fsconfig"),
            serde_json::to_vec(&json!({
                "$schema": "urn:fortress:schema:v3:project-configuration",
                "schema_version": 3,
                "observation_exclusions": [],
                "logical_modules": modules,
            }))
            .unwrap(),
        )
        .unwrap();
    }

    fn selection() -> GoWorkspaceSelection<'static> {
        GoWorkspaceSelection {
            workspace_path: "go.work",
            members: &MEMBERS,
            entry_path: "example.test/beta",
            target_os: "windows",
            target_arch: "amd64",
            comparison: None,
        }
    }

    fn context() -> GoBuildContext {
        GoBuildContext {
            compiler: "gc".into(),
            release_minor: 22,
            cgo_enabled: false,
            test_mode: GoBuildTestMode::ProductionOnly,
            custom_tags: vec![],
            tool_tags: vec!["amd64.v1".into()],
        }
    }

    fn frozen(request: &[u8]) -> Vec<u8> {
        assert_eq!(
            fortress_core::portable::digest(request),
            serde_json::from_slice::<Value>(WORKER).unwrap()["request_sha256"]
                .as_str()
                .unwrap(),
        );
        WORKER.to_vec()
    }

    /// `T-GO-WORKSPACE-V4-002`
    /// Fortress classification: infrastructure
    #[test]
    fn selected_go_dependency_reaches_lifecycle_audit_stack() {
        let fixture = project_named("workspace-v4-lifecycle");
        declare_owners(&fixture);
        let governance = fixture.root.join("__fortress/governance");
        fs::create_dir_all(&governance).unwrap();
        fs::write(
            governance.join("finding_governance.json"),
            serde_json::to_vec(&json!({
                "$schema": "urn:fortress:schema:v2:finding-governance",
                "schema_version": 2,
                "baseline": null,
                "exceptions": [],
                "lifecycle": {
                    "anchors": {},
                    "retirements": {},
                    "exception_reviews": {}
                }
            }))
            .unwrap(),
        )
        .unwrap();
        let audit = audit_repository_with_go_workspace(
            &fixture.root,
            selection(),
            context(),
            &PIN,
            |request| {
                let mut response: Value = serde_json::from_slice(WORKER).unwrap();
                response["request_sha256"] = json!(fortress_core::portable::digest(request));
                let mut bytes = serde_json::to_vec(&response).unwrap();
                bytes.push(b'\n');
                Ok(bytes)
            },
        )
        .expect("selected Go dependency enters lifecycle audit stack");
        let audit = serde_json::to_value(audit).unwrap();
        assert!(audit["findings"].as_array().unwrap().iter().any(|finding| {
            finding["rule_id"] == "ARCH-REALIZATION-001"
                && finding["location"]["path"] == "beta/beta.go"
                && finding["message"]
                    .as_str()
                    .unwrap()
                    .contains("Observed direct Go dependency")
        }));
        assert_eq!(
            audit["finding_governance"]["findings"][0]["lifecycle"],
            "NEW"
        );
    }

    /// `T-GO-WORKSPACE-V4-001`
    /// Fortress classification: infrastructure
    #[test]
    fn verified_workspace_resolves_cross_module_call_and_rejects_forgery() {
        let fixture = project();
        declare_owners(&fixture);
        let actual =
            observe_go_native_workspace(&fixture.root, selection(), context(), &PIN, |request| {
                Ok(frozen(request))
            })
            .expect("frozen native worker response");
        assert!(actual.is_observed());
        let report = serde_json::to_value(&actual).unwrap();
        jsonschema::draft202012::validate(
            &super::registered_schema("go_observation_schema_v4.json"),
            &report,
        )
        .expect("registered workspace observation schema");
        assert_eq!(
            report["observation"]["observed_packages"][1]["calls"][0]["declaration_package"],
            "example.test/alpha"
        );
        assert_eq!(
            report["observation"]["workspace"]["modules"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        let regions = project_native_source_regions(
            &fixture.root,
            "beta/beta.go",
            NativeRegionInput::GoWorkspace(&actual),
            &[],
        )
        .expect("cross-module source regions");
        let regions = serde_json::to_value(regions).unwrap();
        assert!(regions["regions"].as_array().unwrap().iter().any(|region| {
            region["region"] == "DEPENDENCIES"
                && region["coverage"] == "OBSERVED"
                && region["evidence"][0]["source_reference"]
                    .as_str()
                    .unwrap()
                    .contains("#/observation/observed_packages/1/imports/0")
        }));
        let model = compile_repository_source_artifact_model_with_native(
            &fixture.root,
            &[
                NativeSourceArtifactInput {
                    path: "alpha/alpha.go",
                    receipt: NativeRegionInput::GoWorkspace(&actual),
                },
                NativeSourceArtifactInput {
                    path: "beta/beta.go",
                    receipt: NativeRegionInput::GoWorkspace(&actual),
                },
            ],
        )
        .expect("workspace profiles in the shared source artifact model");
        let beta = model
            .artifacts()
            .iter()
            .find(|artifact| artifact.path() == "beta/beta.go")
            .unwrap();
        let beta = serde_json::to_value(beta).unwrap();
        assert_eq!(beta["profile"]["archetype_id"], "GO_PACKAGE_SOURCE");
        assert!(
            beta["profile"]["structural_facts"]
                .as_array()
                .unwrap()
                .iter()
                .any(|fact| {
                    fact["kind"] == "IMPORT_DECLARATION" && fact["name"] == "example.test/alpha"
                })
        );
        verify_workspace_dependencies(&fixture);
        reject_forged_workspace(&fixture, &actual);
    }

    fn verify_workspace_dependencies(fixture: &Fixture) {
        let dependencies = observe_go_workspace_dependencies(
            &fixture.root,
            selection(),
            context(),
            &PIN,
            |request| Ok(frozen(request)),
        )
        .expect("cross-module Implementation Observation");
        let dependencies: Value = serde_json::from_slice(&dependencies).unwrap();
        let resources = [
            super::registered_schema("go_observation_schema_v4.json"),
            super::registered_schema_path(
                "engine/implementation_observation/_data/native_dependency_schema_v1.json",
            ),
        ]
        .into_iter()
        .map(|schema| {
            (
                schema["$id"].as_str().unwrap().to_owned(),
                jsonschema::Resource::from_contents(schema).unwrap(),
            )
        });
        jsonschema::draft202012::options()
            .with_resources(resources)
            .build(&super::registered_schema_path(
                "engine/snapshot_governance/_data/go_dependency_schema_v2.json",
            ))
            .unwrap()
            .validate(&dependencies)
            .expect("registered workspace dependency schema");
        assert_eq!(dependencies["scope"], "SCOPED_SOURCE_OBSERVATION");
        assert_eq!(dependencies["ownership_diagnostics"], json!([]));
        assert_eq!(
            dependencies["dependencies"]["sites"][0]["occurrence"]["file"]["path"],
            "beta/beta.go"
        );
        assert_eq!(
            dependencies["dependencies"]["sites"][0]["target"]["files"][0]["path"],
            "alpha/alpha.go"
        );
        assert_eq!(
            dependencies["dependencies"]["observation"]["module_dependencies"][0]["source_module"],
            "AF-GO-BETA-0001"
        );
        assert_eq!(
            dependencies["dependencies"]["observation"]["module_dependencies"][0]["target_module"],
            "AF-GO-ALPHA-0001"
        );
        let baseline = serde_json::to_value(audit_repository(&fixture.root).unwrap()).unwrap();
        assert!(
            baseline["findings"]
                .as_array()
                .unwrap()
                .iter()
                .all(|finding| { finding["rule_id"] != "ARCH-REALIZATION-001" })
        );
        let audit = audit_repository_with_go_workspace(
            &fixture.root,
            selection(),
            context(),
            &PIN,
            |request| Ok(frozen(request)),
        )
        .expect("ordinary Snapshot audit with admitted Go workspace");
        let audit = serde_json::to_value(audit).unwrap();
        assert_eq!(audit["governance"]["project_authority"], "DECLARED");
        assert!(audit["findings"].as_array().unwrap().iter().any(|finding| {
            finding["rule_id"] == "ARCH-REALIZATION-001"
                && finding["location"]["path"] == "beta/beta.go"
                && finding["message"]
                    .as_str()
                    .unwrap()
                    .contains("Observed direct Go dependency")
        }));
        assert!(audit["rules"].as_array().unwrap().iter().any(|rule| {
            rule["rule_id"] == "ARCH-REALIZATION-001"
                && rule["state"] == "FAILED"
                && rule["detail"]
                    .as_str()
                    .unwrap()
                    .starts_with("Source realization reconciliation")
        }));
        assert!(audit["rules"].as_array().unwrap().iter().any(|rule| {
            rule["rule_id"] == "SOURCE-PROFILE-001" && rule["state"] == "UNSUPPORTED"
        }));
    }

    fn reject_forged_workspace(
        fixture: &Fixture,
        actual: &fortress_core::go_observation::GoNativeWorkspaceObservation,
    ) {
        assert!(matches!(
            project_native_source_regions(
                &fixture.root,
                "go.work",
                NativeRegionInput::GoWorkspace(actual),
                &[],
            ),
            Err(NativeRegionError::SubjectMismatch)
        ));

        let forged =
            observe_go_native_workspace(&fixture.root, selection(), context(), &PIN, |request| {
                let mut value: Value = serde_json::from_slice(&frozen(request)).unwrap();
                value["observed_packages"][1]["calls"][0]["declaration_package"] =
                    json!("example.test/forged");
                let mut bytes = serde_json::to_vec(&value).unwrap();
                bytes.push(b'\n');
                Ok(bytes)
            });
        assert!(matches!(forged, Err(GoObservationError::InvalidResponse)));

        fs::write(
            fixture.root.join("alpha/alpha.go"),
            b"package alpha\nfunc Twice(v string) int { return len(v) * 2 }\n",
        )
        .unwrap();
        assert!(matches!(
            project_native_source_regions(
                &fixture.root,
                "beta/beta.go",
                NativeRegionInput::GoWorkspace(actual),
                &[],
            ),
            Err(NativeRegionError::StaleReceipt)
        ));
        let invalid =
            observe_go_native_workspace(&fixture.root, selection(), context(), &PIN, |request| {
                let response: Value = serde_json::from_slice(INVALID).unwrap();
                assert_eq!(
                    fortress_core::portable::digest(request),
                    response["request_sha256"].as_str().unwrap()
                );
                Ok(INVALID.to_vec())
            })
            .expect("typed native type-checking failure");
        assert!(!invalid.is_observed());
        assert_eq!(
            serde_json::to_value(&invalid).unwrap()["observation"]["status"],
            "INVALID_SOURCE"
        );
        let unavailable = observe_go_workspace_dependencies(
            &fixture.root,
            selection(),
            context(),
            &PIN,
            |request| {
                let response: Value = serde_json::from_slice(INVALID).unwrap();
                assert_eq!(
                    fortress_core::portable::digest(request),
                    response["request_sha256"].as_str().unwrap()
                );
                Ok(INVALID.to_vec())
            },
        )
        .expect("invalid native source retains unavailable dependencies");
        let unavailable: Value = serde_json::from_slice(&unavailable).unwrap();
        assert_eq!(
            unavailable["native_receipt"]["observation"]["status"],
            "INVALID_SOURCE"
        );
        assert!(unavailable["dependencies"].is_null());
        let stale =
            observe_go_native_workspace(&fixture.root, selection(), context(), &PIN, |_| {
                Ok(WORKER.to_vec())
            });
        assert!(matches!(stale, Err(GoObservationError::InvalidResponse)));
    }

    fn profile_workspace(name: &str) -> Fixture {
        use base64::Engine as _;
        const REQUEST: &[u8] = include_bytes!("../_data/go_profile_request_v8.json");
        let fixture = project_named(name);
        declare_owners(&fixture);
        let request: Value = serde_json::from_slice(REQUEST).unwrap();
        let write = |file: &Value| {
            let path = fixture.root.join(file["path"].as_str().unwrap());
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(
                path,
                base64::engine::general_purpose::STANDARD
                    .decode(file["source_base64"].as_str().unwrap())
                    .unwrap(),
            )
            .unwrap();
        };
        for file in request["files"].as_array().unwrap() {
            write(file);
        }
        write(&request["workspace"]["definition"]);
        for module in request["workspace"]["modules"].as_array().unwrap() {
            write(&module["definition"]);
        }
        // The third workspace member requires the same declared Fortress owner
        // used by the complete-package v7 PSM fixture.
        let contract = fs::read_to_string(
            fixture
                .root
                .join("_data/logical_modules/beta/contract.json"),
        )
        .unwrap()
        .replace("AF-GO-BETA-0001", "AF-GO-GAMMA-0001");
        let gamma_contract = fixture
            .root
            .join("_data/logical_modules/gamma/contract.json");
        fs::create_dir_all(gamma_contract.parent().unwrap()).unwrap();
        fs::write(gamma_contract, contract).unwrap();
        let config = fixture.root.join("__fortress/.fsconfig");
        let mut declaration: Value = serde_json::from_slice(&fs::read(&config).unwrap()).unwrap();
        declaration["logical_modules"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "module": "AF-GO-GAMMA-0001",
                "contract": "_data/logical_modules/gamma/contract.json",
                "parent": "PF-GO-WORKSPACE",
                "bindings": [{"path": "gamma", "kind": "directory"}],
            }));
        fs::write(config, serde_json::to_vec(&declaration).unwrap()).unwrap();
        fixture
    }

    /// `T-GO-WORKSPACE-V9-RETURN-001`
    /// Fortress classification: infrastructure
    #[test]
    fn workspace_constant_returns_require_owned_boolean_contracts() {
        let fixture = profile_workspace("workspace-v9-return");
        let source = fixture.root.join("alpha/alpha.go");
        let mut bytes = fs::read(&source).unwrap();
        bytes.extend_from_slice(b"func Ready() bool { return 2 + 3 == 4 }\n");
        fs::write(source, bytes).unwrap();
        let caller = fixture.root.join("beta/beta.go");
        let mut bytes = fs::read(&caller).unwrap();
        bytes.extend_from_slice(b"func CanStart() bool { return alpha.Ready() }\n");
        fs::write(caller, bytes).unwrap();
        let config = fixture.root.join("__fortress/.fsconfig");
        let mut settings: Value = serde_json::from_slice(&fs::read(&config).unwrap()).unwrap();
        let path = fixture
            .root
            .join("authoring/alpha/data/native_function_contracts.json");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let audit = || {
            fortress_core::audit::audit_repository_with_go_workspace_version(
                &fixture.root,
                GoWorkspaceSelection {
                    workspace_path: "go.work",
                    members: &MEMBERS_V7,
                    entry_path: "example.test/alpha",
                    target_os: "windows",
                    target_arch: "amd64",
                    comparison: None,
                },
                context(),
                &CONSTANT_PIN,
                replay_constant_response,
                9,
            )
        };
        let binding = json!({"kind":"directory","path":"authoring/alpha"});
        settings["logical_modules"][0]["bindings"]
            .as_array_mut()
            .unwrap()
            .push(binding.clone());
        fs::write(&config, serde_json::to_vec(&settings).unwrap()).unwrap();
        for required in [false, true] {
            let mut authored = serde_json_canonicalizer::to_vec(&json!({
                "$schema":"urn:fortress:schema:v1:native-function-contracts","schema_version":1,
                "functions":[{"subject":"go_callable_slot:v1:sha256:5cb42617439eec4ba05ea788ef73011071d6f84989bb451c2c513dbdb95480f3","required_return":required}]
            })).unwrap();
            authored.push(b'\n');
            fs::write(&path, authored).unwrap();
            let report = serde_json::to_value(audit().unwrap()).unwrap();
            let rule = report["rules"]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["rule_id"] == "PROGRAM-DOMAIN-001")
                .unwrap();
            assert_eq!(rule["findings"], usize::from(required));
            assert_eq!(
                rule["state"],
                if required { "FAILED" } else { "UNSUPPORTED" }
            );
        }
        #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
        check_resident_go_contract(&fixture, &path);
        settings["logical_modules"][0]["bindings"]
            .as_array_mut()
            .unwrap()
            .pop();
        settings["logical_modules"][1]["bindings"]
            .as_array_mut()
            .unwrap()
            .insert(0, binding);
        fs::write(&config, serde_json::to_vec(&settings).unwrap()).unwrap();
        assert!(matches!(
            audit(),
            Err(fortress_core::audit::AuditError::FunctionContracts(
                fortress_core::semantic_analysis::FunctionContractError::ForeignSymbol {
                    owner, declaring_module, ..
                }
            )) if owner == "AF-GO-ALPHA-0001" && declaring_module == "AF-GO-BETA-0001"
        ));
        verify_forwarded_contract(&path, audit);
    }

    const CONSTANT_PIN: GoCollectorPin<'static> = GoCollectorPin {
        executable_sha256: "sha256:71682bcd1505e0035c23c344ee77948186af653b1a4e9d13cbb10b393a8bae84",
        supervisor_context_sha256: "sha256:0000000000000000000000000000000000000000000000000000000000000009",
        go_toolchain: "go1.22.12",
    };

    fn replay_constant_response(request: &[u8]) -> Result<Vec<u8>, GoObservationError> {
        let wire = include_bytes!("../_data/go_constant_response_v9.json");
        let expected: Value = serde_json::from_slice(wire).unwrap();
        if expected["request_sha256"] != fortress_core::portable::digest(request) {
            return Err(GoObservationError::InvalidResponse);
        }
        Ok(wire.to_vec())
    }

    // The frozen request is specific to windows/amd64 and Go 1.22.12.
    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    fn check_resident_go_contract(fixture: &Fixture, path: &std::path::Path) {
        use fortress_core::candidate::{CandidateRequest, CandidateWorkspace};
        use fortress_core::development_governance::{NoGrantValidator, UnmediatedHost};
        use fortress_core::migration_adapter::CanonicalMigrationAuthority;
        use fortress_core::migration_governance::MigrationOperation;
        use fortress_core::session::SessionOptions;
        use std::sync::atomic::AtomicBool;
        let host = || {
            fortress_core::go_observation::GoOverlayHost::new(
                context(),
                &CONSTANT_PIN,
                replay_constant_response,
            )
        };
        let scratch = Fixture::new("go-resident-storage");
        let storage = scratch.root.join("storage");
        fs::create_dir(&storage).unwrap();
        let mut cold = CandidateWorkspace::open_with_go(&fixture.root, host()).unwrap();
        let mut options = SessionOptions::default();
        options.storage_policy.reserve_bytes = 0;
        options.storage_policy.retain_shared_compiler = false;
        let mut resident = CandidateWorkspace::open_resident_with_go(
            &fixture.root,
            &storage,
            options.clone(),
            host(),
        )
        .unwrap();
        assert!(resident.session_control().is_some());
        assert_eq!(
            cold.base_state().to_canonical_bytes().unwrap(),
            resident.base_state().to_canonical_bytes().unwrap()
        );
        check_workspace_assets(&serde_json::to_value(resident.base_state()).unwrap());
        let original = fs::read_to_string(path).unwrap();
        let proposal = original.replace("\"required_return\":true", "\"required_return\":false");
        assert_ne!(original, proposal);
        let request = CandidateRequest {
            schema_version: 1,
            base_source_ref: cold.base_source_ref().into(),
            context_ref: cold.context_ref().into(),
            operations: vec![MigrationOperation::ReplaceFile {
                path: "authoring/alpha/data/native_function_contracts.json".into(),
                preimage: original.as_bytes().to_vec(),
                postimage: proposal.into_bytes(),
            }],
            comparison_context: fortress_core::state_governance::ComparisonContext::default(),
        };
        let authority = CanonicalMigrationAuthority {
            policy: None,
            host: &UnmediatedHost,
            validator: &NoGrantValidator,
            evaluation_time: None,
            reviewed_initial_intent_ref: None,
            finding_proposal: None,
            identity_plan: None,
        };
        let run = |workspace: &mut CandidateWorkspace| {
            workspace
                .evaluate(
                    "client",
                    "contract",
                    request.clone(),
                    &authority,
                    &AtomicBool::new(false),
                )
                .unwrap()
        };
        let expected = run(&mut cold);
        let actual = run(&mut resident);
        assert_eq!(expected.evaluation_ref(), actual.evaluation_ref());
        assert_eq!(actual.evaluation_mode(), "FULL_REEVALUATION_REQUIRED");
        let result = serde_json::to_value(&actual).unwrap();
        assert!(
            result["fallback_reasons"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v
                    .as_str()
                    .is_some_and(|s| s.contains("native_dependency_trace_unavailable:go")))
        );
        assert!(
            !result["fallback_reasons"]
                .to_string()
                .contains("global_descriptor_missing:")
        );
        check_workspace_assets(&result["predicted_state"]);
        check_admission(&resident, request, actual.predicted_state());
        assert_ne!(result["base_state"], result["predicted_state"]);
        assert_eq!(result["actual_state"], false);
        assert_eq!(fs::read_to_string(path).unwrap(), original);
        drop(resident);
        options.limits.max_symbols = 0;
        assert!(
            CandidateWorkspace::open_resident_with_go(&fixture.root, &storage, options, host())
                .is_err()
        );
    }

    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    fn check_admission(
        resident: &fortress_core::candidate::CandidateWorkspace,
        request: fortress_core::candidate::CandidateRequest,
        predicted: &fortress_core::state_governance::ComparisonState,
    ) {
        use std::sync::atomic::AtomicBool;
        let admission = resident
            .preview_governance_admission(request, &AtomicBool::new(false))
            .unwrap();
        assert_eq!(
            admission
                .pre_admission_state()
                .to_canonical_bytes()
                .unwrap(),
            predicted.to_canonical_bytes().unwrap()
        );
    }

    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    fn check_workspace_assets(state: &Value) {
        let inputs = state["assets"]["inputs"].as_array().unwrap();
        let asset = |path: &str| inputs.iter().find(|v| v["path"] == path).unwrap();
        for (path, module) in [
            ("alpha/alpha.go", "AF-GO-ALPHA-0001"),
            ("beta/beta.go", "AF-GO-BETA-0001"),
            ("gamma/gamma.go", "AF-GO-GAMMA-0001"),
        ] {
            assert_eq!(asset(path)["scope_refs"], json!([module]), "{path}");
        }
        for path in ["go.work", "alpha/go.mod", "beta/go.mod", "gamma/go.mod"] {
            let row = asset(path);
            assert_eq!(row["roles"]["AUTHORITY"], row["content_ref"], "{path}");
        }
    }

    fn verify_forwarded_contract(
        path: &std::path::Path,
        audit: impl Fn() -> Result<fortress_core::audit::AuditResult, fortress_core::audit::AuditError>,
    ) {
        // The same territory may constrain its own wrapper, whose return
        // is bound to the other module's unchanged result.
        let mut forwarded = serde_json_canonicalizer::to_vec(&json!({
            "$schema":"urn:fortress:schema:v1:native-function-contracts","schema_version":1,
            "functions":[{"subject":"go_callable_slot:v1:sha256:31c884ecd62dd7b9b27176a3f80a5d6e2bf201877b329d997b165fdf897646d8","required_return":true}]
        })).unwrap();
        forwarded.push(b'\n');
        fs::write(path, forwarded).unwrap();
        let report = serde_json::to_value(audit().unwrap()).unwrap();
        let mut findings = report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|f| f["rule_id"] == "PROGRAM-DOMAIN-001");
        let legacy = findings.next().unwrap();
        assert_eq!(legacy["location"]["path"], "beta/beta.go");
        let explanation = legacy["message"].as_str().unwrap();
        assert!(explanation.contains("example.test/beta.CanStart"));
        assert!(explanation.contains("returns `false` on normal exit"));
        assert!(explanation.contains("native_function_contracts.json"));
        assert!(explanation.contains("requires `true`"));
        assert!(
            explanation
                .contains("Forwards the result of `example.test/alpha.Ready` at `beta/beta.go:")
        );
        assert!(!explanation.contains("sha256:"));
        assert!(findings.next().is_none());
        let ordinary = path.with_file_name("function_contracts.json");
        let write = |name: &str, required: bool, effects: Value| {
            let draft = json!({
                "$schema":"urn:fortress:schema:v6:function-contracts", "schema_version":6,
                "functions":[{
                    "symbol":format!("go_function:v1:example.test/beta##{name}"),
                    "requires":[], "state_requires":[], "state_ensures":[], "effects":effects,
                    "ensures":[{"return":true,"domain":{"kind":"boolean","include":[required]}}]
                }]
            });
            let text = fortress_core::semantic_analysis::canonicalize_function_contract_json(
                "function_contracts.json",
                &draft.to_string(),
            )
            .unwrap();
            fs::write(&ordinary, text).unwrap();
        };
        write("CanStart", true, Value::Null);
        assert!(matches!(
            audit(),
            Err(fortress_core::audit::AuditError::FunctionContracts(
                fortress_core::semantic_analysis::FunctionContractError::DuplicateSymbol(_)
            ))
        ));
        fs::remove_file(path).unwrap();
        let report = serde_json::to_value(audit().unwrap()).unwrap();
        let finding = report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["rule_id"] == "PROGRAM-DOMAIN-001")
            .unwrap();
        assert_eq!(finding["finding_id"], legacy["finding_id"]);
        assert!(
            finding["message"]
                .as_str()
                .unwrap()
                .contains("authoring/alpha/data/function_contracts.json")
        );
        write("CanStart", false, json!({"allowed":[]}));
        let report = serde_json::to_value(audit().unwrap()).unwrap();
        assert!(
            !report["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|row| row["rule_id"] == "PROGRAM-DOMAIN-001")
        );
        write("Use", true, Value::Null);
        assert!(audit().is_err());
    }

    fn field_effect_workspace() -> Fixture {
        let fixture = profile_workspace("workspace-v9-state");
        fs::write(
            fixture.root.join("alpha/alpha.go"),
            r"package alpha
type Record struct{ Count int }
var Current Record
func Twice(v int) int { return v*2 }
func (r *Record) Set(v int) { r.Count = v }
func (r *Record) Get() int { return r.Count }
func Save(v int) { Current.Count = v }
func Load() int { return Current.Count }
func Local(v int) int { Current := v; return Current }
",
        )
        .unwrap();
        fs::write(
            fixture.root.join("beta/beta.go"),
            r#"package beta
import "example.test/alpha"
func Use(v int) int { return alpha.Twice(v) }
func Top(v int) int { alpha.Save(v); return alpha.Load() }
func Update(r *alpha.Record,v int) int { r.Set(v); return r.Get() }
"#,
        )
        .unwrap();
        fs::write(
            fixture.root.join("gamma/gamma.go"),
            r#"package gamma
import "example.test/alpha"
func Relay(v int) int { if false { alpha.Save(v) }; return alpha.Load() }
"#,
        )
        .unwrap();
        fixture
    }

    /// `T-GO-WORKSPACE-V9-STATE-001`
    /// Fortress classification: infrastructure
    #[test]
    fn workspace_field_effects_require_bound_storage_and_executable_owners() {
        let fixture = field_effect_workspace();
        let selection = || GoWorkspaceSelection {
            workspace_path: "go.work",
            members: &MEMBERS_V7,
            entry_path: "example.test/alpha",
            target_os: "windows",
            target_arch: "amd64",
            comparison: None,
        };
        let pin = GoCollectorPin {
            executable_sha256: "sha256:ad877ceff4dfcfe429dc7969d6eb74423e2b07d62c3a91aa68d5d8d6fe79fcfb",
            supervisor_context_sha256: "sha256:0000000000000000000000000000000000000000000000000000000000000009",
            go_toolchain: "go1.22.12",
        };
        let wire = include_bytes!("../_data/go_state_response_v9.json");
        let response: Value = serde_json::from_slice(wire).unwrap();
        let replay = |request: &[u8]| {
            assert_eq!(
                response["request_sha256"],
                fortress_core::portable::digest(request)
            );
            Ok(wire.to_vec())
        };
        let receipt =
            observe_go_native_workspace_v9(&fixture.root, selection(), context(), &pin, replay)
                .unwrap();
        jsonschema::draft202012::validate(
            &registered_schema_path("engine/program_semantics/_data/go_observation_schema_v9.json"),
            &serde_json::to_value(receipt).unwrap(),
        )
        .unwrap();
        let model = fortress_core::audit::compile_repository_psm_with_go_workspace_v9(
            &fixture.root,
            selection(),
            context(),
            &pin,
            replay,
        )
        .unwrap();
        let model = serde_json::to_value(model).unwrap();
        jsonschema::draft202012::validate(
            &registered_schema_path("engine/program_semantics/_data/program_model_schema_v10.json"),
            &model,
        )
        .unwrap();
        let graph = &model["native_graphs"][0];
        assert_eq!(graph["state_accesses"].as_array().unwrap().len(), 4);
        let mut dead = graph["calls"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|call| call["constant_unreachable"] == true);
        assert!(dead.next().unwrap()["callee"].is_string());
        assert!(dead.next().is_none());
        let result =
            fortress_core::audit::compile_repository_state_effect_with_go_workspace_version(
                &fixture.root,
                selection(),
                context(),
                &pin,
                replay,
                9,
            )
            .unwrap();
        let effects = serde_json::to_value(result.model()).unwrap();
        verify_field_effect_summaries(&effects, graph);
        // Bind a policy to a caller in another package. Its body has no
        // direct writes, but the compiler-resolved call to Save mutates state.
        verify_field_policy_owners(&fixture, selection, &pin, replay);
        verify_environment_binding(&fixture, selection, &pin, replay);
        reject_forged_field_effects(&fixture, selection, &pin, &response);
        assert!(
            graph["source_declarations"]
                .as_array()
                .unwrap()
                .iter()
                .all(|d| d.get("boolean_fields").is_none())
        );
        verify_declared_fields(&fixture, selection, &pin, &response);
    }

    fn verify_field_effect_summaries(effects: &Value, graph: &Value) {
        assert_eq!(effects["semantic_version"], "5.2.0");
        assert_eq!(effects["coverage"]["stateful_functions"], 4);
        for (name, direct, transitive) in [
            (
                "Set",
                json!(["receiver_state_write"]),
                json!(["receiver_state_write"]),
            ),
            (
                "Get",
                json!(["receiver_state_read"]),
                json!(["receiver_state_read"]),
            ),
            (
                "Save",
                json!(["owned_state_write"]),
                json!(["owned_state_write"]),
            ),
            (
                "Load",
                json!(["owned_state_read"]),
                json!(["owned_state_read"]),
            ),
            (
                "Top",
                json!([]),
                json!(["owned_state_read", "owned_state_write"]),
            ),
            (
                "Update",
                json!([]),
                json!(["receiver_state_read", "receiver_state_write"]),
            ),
            ("Relay", json!([]), json!(["owned_state_read"])),
            ("Local", json!([]), json!([])),
        ] {
            let symbol = graph["symbols"]
                .as_array()
                .unwrap()
                .iter()
                .find(|s| s["name"] == name)
                .unwrap();
            let summary = effects["summaries"]
                .as_array()
                .unwrap()
                .iter()
                .find(|s| s["symbol"] == symbol["id"])
                .unwrap();
            assert_eq!(summary["direct_effects"], direct, "{name}");
            assert_eq!(summary["transitive_effects"], transitive, "{name}");
            let reads = matches!(name, "Get" | "Load");
            let writes = matches!(name, "Set" | "Save");
            assert_eq!(summary["stateful"], reads || writes, "{name}");
            assert_eq!(
                summary["field_reads"],
                if reads { json!(["Count"]) } else { json!([]) },
                "{name}"
            );
            assert_eq!(
                summary["field_writes"],
                if writes { json!(["Count"]) } else { json!([]) },
                "{name}"
            );
            assert_eq!(
                summary["effects"],
                if name == "Local" {
                    "UNSUPPORTED"
                } else {
                    "PARTIAL"
                }
            );
        }
    }

    fn verify_field_policy_owners(
        fixture: &Fixture,
        selection: impl Fn() -> GoWorkspaceSelection<'static> + Copy,
        pin: &GoCollectorPin<'_>,
        replay: impl Fn(&[u8]) -> Result<Vec<u8>, GoObservationError> + Copy,
    ) {
        let config = fixture.root.join("__fortress/.fsconfig");
        let mut settings: Value = serde_json::from_slice(&fs::read(&config).unwrap()).unwrap();
        settings["logical_modules"][1]["bindings"]
            .as_array_mut()
            .unwrap()
            .insert(0, json!({"kind":"directory","path":"authoring/beta"}));
        fs::write(&config, serde_json::to_vec(&settings).unwrap()).unwrap();
        let path = fixture
            .root
            .join("authoring/beta/data/function_contracts.json");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let evaluate = |subject: &str, allowed: Value| {
            let draft = json!({
                "$schema":"urn:fortress:schema:v6:function-contracts","schema_version":6,
                "functions":[{"symbol":subject,"requires":[],"ensures":[],"state_requires":[],
                    "state_ensures":[],"effects":{"allowed":allowed}}]
            });
            let canonical = fortress_core::semantic_analysis::canonicalize_function_contract_json(
                "function_contracts.json",
                &draft.to_string(),
            )
            .unwrap();
            fs::write(&path, canonical).unwrap();
            fortress_core::audit::compile_repository_state_effect_with_go_workspace_version(
                &fixture.root,
                selection(),
                context(),
                pin,
                replay,
                9,
            )
        };
        let top = "go_function:v1:example.test/beta##Top";
        let denied = evaluate(top, json!(["owned_state_read"])).unwrap();
        assert_eq!(
            serde_json::to_value(denied.model()).unwrap()["coverage"]["effect_policy_checks"],
            1
        );
        assert_eq!(denied.effect_findings().len(), 1);
        let violations = serde_json::to_value(denied.model().violations()).unwrap();
        assert_eq!(violations[0]["forbidden_effect"], "owned_state_write");
        assert_eq!(violations[0]["rule_id"], "PROGRAM-EFFECT-001");
        let stricter = evaluate(top, json!([])).unwrap();
        assert_eq!(
            serde_json::to_value(stricter.model()).unwrap()["coverage"]["effect_policy_checks"],
            1
        );
        let identities = stricter
            .effect_findings()
            .iter()
            .map(fortress_core::finding::CanonicalFinding::finding_id)
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(identities.len(), 2);
        assert!(identities.contains(denied.effect_findings()[0].finding_id()));
        assert!(
            evaluate(top, json!(["owned_state_read", "owned_state_write"]))
                .unwrap()
                .effect_findings()
                .is_empty()
        );
        assert!(evaluate("go_function:v1:example.test/alpha##Save", json!([])).is_err());
        assert!(evaluate("go_function:v1:example.test/beta##Absent", json!([])).is_err());
        fs::remove_file(&path).unwrap();
    }

    fn verify_environment_binding(
        fixture: &Fixture,
        selection: impl Fn() -> GoWorkspaceSelection<'static>,
        pin: &GoCollectorPin<'_>,
        replay: impl Fn(&[u8]) -> Result<Vec<u8>, GoObservationError> + Copy,
    ) {
        let path = fixture
            .root
            .join("authoring/beta/data/environment_contracts.json");
        let top = "go_function:v1:example.test/beta##Top";
        let evaluate = |continuation: &str| {
            let doc = json!({
                "$schema":"urn:fortress:schema:v3:environment-contracts","schema_version":3,
                "operations":[{"id":"EX-STORE","actor":"ENV-STORE","boundary":top,
                    "retry_policy":"NEVER","retryable_outcomes":[],"idempotency":"IDEMPOTENT",
                    "idempotency_key_parameter":null,"delivery":"AT_MOST_ONCE","interruption_sensitive":false,
                    "atomicity":"UNKNOWN","effect_steps":[],"recovery":null,
                    "outcomes":[{"id":"EX-OUT-FAILED","completion":"COMPLETED","response":"NO_RESPONSE",
                        "timing":"UNBOUNDED","result":"FAILURE","domain":null,"information_flow":[],
                        "state":null,"forbidden_effects":[],"resource":null,
                        "handling":{"continuation":continuation,"terminal":true,"retry":true,
                        "idempotency_key_parameter":null,"duplicate_strategy":"NONE"}}]}]
            });
            jsonschema::draft202012::validate(
                &registered_schema_path(
                    "engine/environmental_semantics/_data/environment_contract_schema_v3.json",
                ),
                &doc,
            )
            .unwrap();
            let canonical =
                fortress_core::environmental_semantics::canonicalize_environment_contract_json(
                    "environment_contracts.json",
                    &doc.to_string(),
                )
                .unwrap();
            fs::write(&path, canonical).unwrap();
            fortress_core::audit::compile_repository_environmental_with_go_workspace_version(
                &fixture.root,
                selection(),
                context(),
                pin,
                replay,
                9,
            )
        };
        let result = evaluate(top).unwrap();
        let model = serde_json::to_value(result.model()).unwrap();
        assert_eq!(result.retry_findings().len(), 1);
        assert_eq!(model["violations"][0]["kind"], "retry_forbidden");
        assert_eq!(model["operations"][0]["handling_totality"], "PARTIAL");
        assert!(evaluate("go_function:v1:example.test/alpha##Save").is_err());
        fs::remove_file(path).unwrap();
    }

    fn verify_declared_fields(
        fixture: &Fixture,
        selection: impl Fn() -> GoWorkspaceSelection<'static>,
        pin: &GoCollectorPin<'_>,
        response: &Value,
    ) {
        let compile = |row: &Value| {
            let mut bytes = serde_json::to_vec(row).unwrap();
            bytes.push(b'\n');
            fortress_core::audit::compile_repository_psm_with_go_workspace_v9(
                &fixture.root,
                selection(),
                context(),
                pin,
                |_| Ok(bytes),
            )
        };
        // The retained Record declaration contains only an integer field.
        // Historical absence and a checked empty inventory remain distinct.
        let declarations = |model: &Value| {
            model["native_graphs"][0]["source_declarations"]
                .as_array()
                .unwrap()
                .iter()
                .find(|d| d["name"] == "Record")
                .unwrap()
                .clone()
        };
        let mut updated = response.clone();
        let key = "boolean_fields_v1";
        let inventory = json!({"body":{"path":"alpha/alpha.go","start_byte":32,"end_byte":45,"start_line":2,"start_byte_column":19},"fields":{}});
        updated["observed_packages"][0]["source_declarations"][0][key] = inventory.clone();
        let model = serde_json::to_value(compile(&updated).unwrap()).unwrap();
        assert_eq!(declarations(&model)["boolean_fields"], json!({}));
        for (field, replacement) in [
            ("/body/end_byte", json!(44)),
            ("/body/path", json!("beta/beta.go")),
            (
                "/fields",
                json!({"Other":{"path":"alpha/alpha.go","start_byte":34,"end_byte":39,"start_line":2,"start_byte_column":21}}),
            ),
        ] {
            let mut wrong = updated.clone();
            *wrong["observed_packages"][0]["source_declarations"][0][key]
                .pointer_mut(field)
                .unwrap() = replacement;
            assert!(compile(&wrong).is_err(), "{field}");
        }
        updated["observed_packages"][0]["source_declarations"][1][key] = inventory;
        assert!(compile(&updated).is_err());
    }

    fn reject_forged_field_effects(
        fixture: &Fixture,
        selection: impl Fn() -> GoWorkspaceSelection<'static> + Copy,
        pin: &GoCollectorPin<'_>,
        response: &Value,
    ) {
        let sites = &response["observed_packages"][0]["state_accesses"];
        for (package, name, marker, field) in [
            (0, "Save", true, "linear_return"),
            (0, "Twice", false, "linear_return"),
            (0, "Save", true, "effect_free_body"),
            (1, "Top", true, "effect_free_body"),
            (0, "Set", true, "effect_free_body"),
            (0, "Twice", false, "effect_free_body"),
        ] {
            let mut forged = response.clone();
            let declaration = forged["observed_packages"][package]["declarations"]
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .find(|row| row["name"] == name)
                .unwrap();
            declaration[field] = json!(marker);
            let mut bytes = serde_json::to_vec(&forged).unwrap();
            bytes.push(b'\n');
            assert!(
                fortress_core::audit::compile_repository_psm_with_go_workspace_v9(
                    &fixture.root,
                    selection(),
                    context(),
                    pin,
                    |_| Ok(bytes)
                )
                .is_err(),
                "{name}"
            );
        }
        for (index, site) in [(0, "base"), (0, "root"), (2, "base")] {
            let mut forged = response.clone();
            forged["observed_packages"][0]["state_accesses"][index]["receiver_alias_v1"] =
                sites[index][site].clone();
            let mut bytes = serde_json::to_vec(&forged).unwrap();
            bytes.push(b'\n');
            assert!(
                observe_go_native_workspace_v9(&fixture.root, selection(), context(), pin, |_| Ok(
                    bytes
                ))
                .is_err()
            );
        }
        let mut untyped = response.clone();
        untyped["observed_packages"][0]["state_accesses"][0]["exit_bool"] = json!(true);
        let mut bytes = serde_json::to_vec(&untyped).unwrap();
        bytes.push(b'\n');
        assert!(
            fortress_core::audit::compile_repository_psm_with_go_workspace_v9(
                &fixture.root,
                selection(),
                context(),
                pin,
                |_| Ok(bytes)
            )
            .is_err()
        );
        for (field, replacement) in [
            ("0/name", json!("Other")),
            ("0/receiver", json!(false)),
            ("0/write", json!(false)),
            ("0/field/path", json!("beta/beta.go")),
            ("1/root", sites[0]["root"].clone()),
            ("1/caller", sites[0]["caller"].clone()),
            ("2/root", sites[2]["base"].clone()),
            ("2/receiver", json!(true)),
            ("3", sites[2].clone()),
        ] {
            let mut tampered = response.clone();
            *tampered["observed_packages"][0]["state_accesses"]
                .pointer_mut(&format!("/{field}"))
                .unwrap() = replacement;
            let mut bytes = serde_json::to_vec(&tampered).unwrap();
            bytes.push(b'\n');
            assert!(
                observe_go_native_workspace_v9(&fixture.root, selection(), context(), pin, |_| Ok(
                    bytes
                ))
                .is_err(),
                "{field}"
            );
        }
    }

    /// `T-GO-WORKSPACE-V9-OPERATIONS-001`
    /// Fortress classification: infrastructure
    #[test]
    fn go_workspace_effects_require_exact_standard_function_objects() {
        let fixture = operation_fixture();
        let selection = || GoWorkspaceSelection {
            workspace_path: "go.work",
            members: &MEMBERS_V7,
            entry_path: "example.test/alpha",
            target_os: "windows",
            target_arch: "amd64",
            comparison: None,
        };
        let pin = GoCollectorPin {
            executable_sha256: "sha256:8d5bb5d831022b74b578d938c65fcc9f34524707460c492072abfea46b849119",
            supervisor_context_sha256: "sha256:0000000000000000000000000000000000000000000000000000000000000009",
            go_toolchain: "go1.22.12",
        };
        let wire = include_bytes!("../_data/go_operation_response_v9.json");
        let response: Value = serde_json::from_slice(wire).unwrap();
        let analyze = |bytes: &[u8]| {
            fortress_core::audit::compile_repository_state_effect_with_go_workspace_version(
                &fixture.root,
                selection(),
                context(),
                &pin,
                |request| {
                    assert_eq!(
                        response["request_sha256"],
                        fortress_core::portable::digest(request)
                    );
                    Ok(bytes.to_vec())
                },
                9,
            )
        };
        let observed = analyze(wire).unwrap();
        let model = serde_json::to_value(observed.model()).unwrap();
        check_native_operations(&fixture, selection, &pin, wire, &model);
        verify_transitive_effects(&model);
        let mut extended = response.clone();
        extended["standard_export_set_ref"] =
            json!("sha256:c8f842efca4898f20056fbabd3e2c19084ae8590c5e6cf877dc35ad71b4d3919");
        let mut bytes = serde_json::to_vec(&extended).unwrap();
        bytes.push(b'\n');
        let extended_analysis = analyze(&bytes).unwrap();
        let extended_model = serde_json::to_value(extended_analysis.model()).unwrap();
        verify_transitive_effects(&extended_model);
        assert_ne!(
            model["native_operation_effects"][0]["declaration_sha256"],
            extended_model["native_operation_effects"][0]["declaration_sha256"]
        );
        check_ssa_operation_binding(&response, analyze);
        verify_operation_contract(&fixture, selection, &pin, &response, wire);
        verify_alias_dispatch(&fixture, selection, &pin);
        verify_resource_operations(selection, &pin);
    }

    fn verify_resource_operations(
        selection: impl Fn() -> GoWorkspaceSelection<'static>,
        base: &GoCollectorPin<'_>,
    ) {
        let fixture = profile_workspace("workspace-v9-resources");
        fs::write(
            fixture.root.join("beta/beta.go"),
            r#"package beta
import ("context";"net";"os")
func Network() {
    ctx,cancel:=context.WithCancel(context.Background())
    defer cancel()
    defer os.Remove("temporary")
    l,err:=net.Listen("tcp4","127.0.0.1:0")
    if err!=nil{return}
    defer l.Close()
    _,_=net.Dial("tcp4",l.Addr().String())
    _=ctx.Err()
}
"#,
        )
        .unwrap();
        let pin = GoCollectorPin {
            executable_sha256: "sha256:5815ab9fa633b5ad5183c92ea7e4d8db98640d88de773d9d67587afa9684cee6",
            ..*base
        };
        let wire = include_bytes!("../_data/go_resources_response_v9.json");
        let mut response: Value = serde_json::from_slice(wire).unwrap();
        let digest = response["request_sha256"].clone();
        let analyze = |bytes: &[u8]| {
            fortress_core::audit::compile_repository_state_effect_with_go_workspace_version(
                &fixture.root,
                selection(),
                context(),
                &pin,
                |request| {
                    assert_eq!(digest, fortress_core::portable::digest(request));
                    Ok(bytes.to_vec())
                },
                9,
            )
        };
        let model = serde_json::to_value(analyze(wire).unwrap().model()).unwrap();
        let schema = registered_schema_path(
            "engine/state_effect_analysis/_data/state_effect_schema_v5.json",
        );
        jsonschema::draft202012::validate(&schema, &model).unwrap();
        let mut effects = model["native_operation_effects"]
            .as_array()
            .unwrap()
            .iter()
            .map(|op| {
                assert_eq!(op["upper_bound"]["state"], "UNKNOWN");
                op["effects"][0].as_str().unwrap()
            })
            .collect::<Vec<_>>();
        effects.sort_unstable();
        assert_eq!(
            effects,
            ["filesystem.write", "network.connect", "network.listen"]
        );
        let mut invalid = model.clone();
        invalid["native_operation_effects"][0]["effects"][0] = json!("unknown.effect");
        assert!(jsonschema::draft202012::validate(&schema, &invalid).is_err());
        response["standard_export_set_ref"] =
            json!("sha256:4ff2871ac521be941d7da0eaef51d1a90a6e30a504774a8b043a03943e1798bc");
        let mut stale = serde_json::to_vec(&response).unwrap();
        stale.push(b'\n');
        assert!(analyze(&stale).is_err());
    }

    fn operation_fixture() -> Fixture {
        let fixture = profile_workspace("workspace-v9-operations");
        fs::write(
            fixture.root.join("alpha/alpha.go"),
            "package alpha\nfunc Keep() bool { return true }\n",
        )
        .unwrap();
        fs::write(
            fixture.root.join("beta/beta.go"),
            r#"package beta
import sys "os"
import "example.test/alpha"
func Use(v int) int { if alpha.Keep() { return v*2 }; return v }
func Save(path string) error {
    if value, ok := sys.LookupEnv("FORTRESS_TEST"); ok {
        return sys.WriteFile(path, []byte(value), 0600)
    }
    return nil
}
func Indirect(path string) error {
    write := sys.WriteFile
    return write(path, nil, 0600)
}
type fake struct{}
func (fake) LookupEnv(key string) (string, bool) { return key, true }
func Shadow() (string, bool) {
    sys := fake{}
    return sys.LookupEnv("X")
}
"#,
        )
        .unwrap();
        fs::write(
            fixture.root.join("gamma/gamma.go"),
            r#"package gamma
import "example.test/beta"
func Top(path string) error { return Relay(path, 1) }
func Relay(path string, n int) error {
    if n > 0 { return Relay(path, n-1) }
    return beta.Save(path)
}
func Isolated() (string, bool) { return beta.Shadow() }
"#,
        )
        .unwrap();
        fixture
    }

    fn check_native_operations(
        fixture: &Fixture,
        selection: impl Fn() -> GoWorkspaceSelection<'static> + Copy,
        pin: &GoCollectorPin<'_>,
        wire: &[u8],
        model: &Value,
    ) {
        jsonschema::draft202012::validate(
            &registered_schema_path(
                "engine/state_effect_analysis/_data/state_effect_schema_v5.json",
            ),
            model,
        )
        .unwrap();
        let sites = model["native_operation_effects"].as_array().unwrap();
        assert_eq!(
            sites.len(),
            2,
            "legacy workers supply no indirect call evidence"
        );
        assert_eq!(sites[0]["caller"], sites[1]["caller"]);
        let affected =
            fortress_core::audit::compile_repository_affected_snapshot_with_go_workspace_version(
                &fixture.root,
                selection(),
                context(),
                pin,
                |_| Ok(wire.to_vec()),
                9,
            )
            .unwrap();
        assert_ne!(sites[0]["catalog_digest"], sites[1]["catalog_digest"]);
        for site in sites {
            let digest = site["catalog_digest"].as_str().unwrap();
            let id = format!("authority:native-operation-summaries:{digest}");
            let units = affected.units();
            assert_eq!(
                units.iter().find(|unit| unit.id() == id).unwrap().digest(),
                digest
            );
            let depends = |name: &str| {
                units
                    .iter()
                    .find(|unit| unit.id() == name)
                    .unwrap()
                    .dependencies()
                    .contains(&id)
            };
            assert!(depends("projection:state-effect"));
            assert!(!depends("projection:psm"));
            assert_eq!(
                units
                    .iter()
                    .filter(|unit| unit.id().starts_with("effect:native:") && depends(unit.id()))
                    .count(),
                1
            );
        }
        assert_ne!(sites[0]["call"], sites[1]["call"]);
        for effect in ["environment.read", "filesystem.write"] {
            let site = sites
                .iter()
                .find(|site| site["effects"] == json!([effect]))
                .unwrap();
            assert_eq!(site["upper_bound"], json!({"state":"UNKNOWN"}));
            assert!(
                site["summary_id"]
                    .as_str()
                    .unwrap()
                    .ends_with(":windows-amd64")
            );
        }
    }

    fn verify_transitive_effects(model: &Value) {
        let sites = model["native_operation_effects"].as_array().unwrap();
        let summaries = model["summaries"].as_array().unwrap();
        let mut lengths = Vec::new();
        for summary in summaries {
            let evidence = summary["effect_evidence"].as_array().unwrap();
            if evidence.is_empty() {
                assert_eq!(summary["effects"], "UNSUPPORTED");
                assert!(!summary["uncertainty"].as_array().unwrap().is_empty());
                continue;
            }
            assert_eq!(summary["effects"], "PARTIAL");
            assert_eq!(evidence.len(), 2);
            assert_eq!(summary["transitive_effects"].as_array().unwrap().len(), 2);
            let direct = summary["symbol"] == sites[0]["caller"];
            assert_eq!(
                summary["direct_effects"].as_array().unwrap().len(),
                if direct { 2 } else { 0 }
            );
            for item in evidence {
                let chain = item["call_chain"].as_array().unwrap();
                assert_eq!(chain[0], summary["symbol"]);
                assert_eq!(chain.last().unwrap(), &sites[0]["caller"]);
                assert_eq!(
                    chain
                        .iter()
                        .map(|id| id.as_str().unwrap())
                        .collect::<std::collections::BTreeSet<_>>()
                        .len(),
                    chain.len()
                );
                assert_eq!(item["source_execution_provenance"], "PRODUCTION_CAPABLE");
                assert!(
                    sites
                        .iter()
                        .any(|site| site["operation_site_id"] == item["operation_site_id"])
                );
                lengths.push(chain.len());
            }
        }
        lengths.sort_unstable();
        assert_eq!(lengths, [1, 1, 2, 2, 3, 3]);
    }

    fn check_ssa_operation_binding(
        response: &Value,
        analyze: impl Fn(
            &[u8],
        ) -> Result<
            fortress_core::state_effect_analysis::StateEffectAnalysisEvaluation,
            fortress_core::audit::AuditError,
        >,
    ) {
        for (field, replacement) in [
            ("package", json!("example.test/alpha")),
            ("identifier/start_byte", json!(178)),
            ("qualifier/path", json!("alpha/alpha.go")),
        ] {
            let mut altered = response.clone();
            *altered["observed_packages"][1]["calls"][1]["standard_function"]
                .pointer_mut(&format!("/{field}"))
                .unwrap() = replacement;
            let mut bytes = serde_json::to_vec(&altered).unwrap();
            bytes.push(b'\n');
            assert!(analyze(&bytes).is_err(), "{field}");
        }

        // The same request with the pinned SSA worker adds one binding.
        let mut linked = response.clone();
        let call = &mut linked["observed_packages"][1]["calls"][4];
        assert_eq!(call["name"], "write");
        let span = |start: u32, end: u32, line: u32, column: u32| {
            json!({"path":"beta/beta.go","start_byte":start,"end_byte":end,
                   "start_line":line,"start_byte_column":column})
        };
        call["standard_function"] = json!({
            "package":"os", "identifier":span(341,350,12,18), "qualifier":span(337,340,12,14),
            "static_binding":{"name":"WriteFile", "variable":span(362,367,13,12)}
        });
        let resolved = analyze(&encode_workspace_reply(&linked)).unwrap();
        let model = serde_json::to_value(resolved.model()).unwrap();
        let sites = model["native_operation_effects"].as_array().unwrap();
        assert_eq!(sites.len(), 3);
        assert_eq!(
            sites
                .iter()
                .filter(|site| site["effects"] == json!(["filesystem.write"]))
                .count(),
            2
        );
        for (field, replacement) in [
            ("static_binding/name", json!("LookupEnv")),
            ("static_binding/variable", span(341, 350, 12, 18)),
            ("identifier", span(362, 367, 13, 12)),
            ("qualifier/path", json!("alpha/alpha.go")),
        ] {
            let mut altered = linked.clone();
            *altered["observed_packages"][1]["calls"][4]["standard_function"]
                .pointer_mut(&format!("/{field}"))
                .unwrap() = replacement;
            assert!(
                analyze(&encode_workspace_reply(&altered)).is_err(),
                "{field}"
            );
        }
    }

    fn encode_workspace_reply(value: &Value) -> Vec<u8> {
        let mut bytes = serde_json::to_vec(value).unwrap();
        bytes.push(b'\n');
        bytes
    }

    fn verify_operation_contract(
        fixture: &Fixture,
        selection: impl Fn() -> GoWorkspaceSelection<'static> + Copy,
        pin: &GoCollectorPin<'_>,
        response: &Value,
        wire: &[u8],
    ) {
        let path = fixture
            .root
            .join("_data/logical_modules/gamma/contract.json");
        let mut document: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        document["$schema"] = json!("urn:fortress:schema:v3:module-contract");
        document["schema_version"] = json!(3);
        document["semantic_policy"] = json!({
            "default":"UNDECLARED", "capabilities":{"allow":[],"deny":[]},
            "effects":{"allow":[],"deny":["filesystem.write"]}
        });
        let contract: fortress_core::contract_coherency::ModuleContract =
            serde_json::from_value(document).unwrap();
        fs::write(path, contract.to_canonical_json().unwrap()).unwrap();
        let audit = fortress_core::audit::audit_repository_with_go_workspace_version(
            &fixture.root,
            selection(),
            context(),
            pin,
            |request| {
                assert_eq!(
                    response["request_sha256"],
                    fortress_core::portable::digest(request)
                );
                Ok(wire.to_vec())
            },
            9,
        )
        .unwrap();
        let report = serde_json::to_value(audit).unwrap();
        assert!(
            report["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|finding| finding["rule_id"] == "ARCH-SEMANTIC-001"
                    && finding["enforcement_eligibility"] == "BLOCK_SUPPORTED"
                    && finding["message"]
                        .as_str()
                        .is_some_and(|text| text.contains("AF-GO-GAMMA-0001")
                            && text.contains("filesystem.write")
                            && text.contains("transitive"))),
            "{}",
            report["findings"]
        );
    }

    fn reject_invalid_return_claims(
        fixture: &Fixture,
        selection: impl Fn() -> GoWorkspaceSelection<'static>,
        pin: &GoCollectorPin<'_>,
        response: &Value,
        receipt: Value,
        rejected: impl Fn(&[u8]) -> bool,
    ) {
        // Exact dispatch alone cannot prove a Boolean return transfer.
        let mut forged = response.clone();
        forged["observed_packages"][2]["calls"][2]["forwards_result"] = json!(true);
        assert!(
            fortress_core::audit::compile_repository_state_effect_with_go_workspace_version(
                &fixture.root,
                selection(),
                context(),
                pin,
                |_| Ok(encode_workspace_reply(&forged)),
                9,
            )
            .is_err()
        );
        let mut partial = forged.clone();
        partial["observed_packages"][2]["calls"][2]["partial_return_flow"] = json!("DIRECT");
        assert!(rejected(&encode_workspace_reply(&partial)));
        forged["observed_packages"][2]["calls"][2]["negates_result"] = json!(true);
        assert!(rejected(&encode_workspace_reply(&forged)));
        let mut conflicting = receipt;
        conflicting["observation"] = forged;
        assert!(
            jsonschema::draft202012::validate(
                &registered_schema_path(
                    "engine/program_semantics/_data/go_observation_schema_v9.json"
                ),
                &conflicting,
            )
            .is_err()
        );
    }

    fn verify_alias_dispatch(
        fixture: &Fixture,
        selection: impl Fn() -> GoWorkspaceSelection<'static> + Copy,
        pin: &GoCollectorPin<'_>,
    ) {
        let gamma = fixture.root.join("gamma/gamma.go");
        let source = fs::read_to_string(&gamma)
            .unwrap()
            .replace(
                "return Relay(path, 1)",
                "relay := Relay; return relay(path, 1)",
            )
            .replace(
                "return beta.Save(path)",
                "save := beta.Save; return save(path)",
            );
        fs::write(gamma, source).unwrap();
        let pin = GoCollectorPin {
            executable_sha256: "sha256:412dd2e00e3e72d0aabb9c15601153c5825c5140ae111df8a90b0a23a212019a",
            ..*pin
        };
        let wire = include_bytes!("../_data/go_alias_response_v9.json");
        let response: Value = serde_json::from_slice(wire).unwrap();
        let observe = |data: &[u8]| {
            observe_go_native_workspace_v9(&fixture.root, selection(), context(), &pin, |request| {
                assert_eq!(
                    response["request_sha256"],
                    fortress_core::portable::digest(request)
                );
                Ok(data.to_vec())
            })
        };
        let receipt = serde_json::to_value(observe(wire).unwrap()).unwrap();
        jsonschema::draft202012::validate(
            &registered_schema_path("engine/program_semantics/_data/go_observation_schema_v9.json"),
            &receipt,
        )
        .unwrap();
        for (field, replacement) in [
            ("local_function/package", json!("example.test/alpha")),
            ("local_function/static_binding/name", json!("Indirect")),
            ("local_function/qualifier/path", json!("beta/beta.go")),
            (
                "declaration",
                response["observed_packages"][2]["calls"][3]["declaration"].clone(),
            ),
            ("resolution", json!("DIRECT_FUNCTION")),
            ("local_function", Value::Null),
        ] {
            let mut altered = response.clone();
            *altered["observed_packages"][2]["calls"][2]
                .pointer_mut(&format!("/{field}"))
                .unwrap() = replacement;
            assert!(
                observe(&encode_workspace_reply(&altered)).is_err(),
                "{field}"
            );
        }
        // A function variable and its enclosing body cannot be relabeled as a literal.
        let mut mislabeled = response.clone();
        let row = &mut mislabeled["observed_packages"][2]["calls"][2];
        row["resolution"] = json!("STATIC_FUNCTION_LITERAL");
        row["literal_target"] = json!({
            "declaration": row["caller_declaration"], "body": row["caller_body"],
            "variable": row["local_function"]["static_binding"]["variable"]
        });
        for key in ["local_function", "declaration", "declaration_package"] {
            row.as_object_mut().unwrap().remove(key);
        }
        assert!(observe(&encode_workspace_reply(&mislabeled)).is_err());
        reject_invalid_return_claims(fixture, selection, &pin, &response, receipt, |reply| {
            observe(reply).is_err()
        });
        let resolved =
            fortress_core::audit::compile_repository_state_effect_with_go_workspace_version(
                &fixture.root,
                selection(),
                context(),
                &pin,
                |_| Ok(wire.to_vec()),
                9,
            )
            .unwrap();
        let model = serde_json::to_value(resolved.model()).unwrap();
        let chains = model["summaries"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|summary| summary["effect_evidence"].as_array().unwrap())
            .filter(|item| item["call_chain"].as_array().unwrap().len() == 3)
            .count();
        assert_eq!(
            chains, 2,
            "both effects reach Top through two function values"
        );
    }

    /// `T-GO-WORKSPACE-V8-SOURCE-001`
    /// Fortress classification: infrastructure
    #[test]
    fn v8_source_declarations_are_pinned_and_source_bound() {
        let fixture = profile_workspace("workspace-v8-source-profile");
        let selection = || GoWorkspaceSelection {
            workspace_path: "go.work",
            members: &MEMBERS_V7,
            entry_path: "example.test/alpha",
            target_os: "windows",
            target_arch: "amd64",
            comparison: None,
        };
        let answer = |request: &[u8], tamper| Ok(profile_reply(request, tamper));
        let observed = observe_go_native_workspace_v8(
            &fixture.root,
            selection(),
            context(),
            &PIN_V8,
            |request| answer(request, false),
        )
        .expect("v8 source facts admitted");
        assert_eq!(
            observed.selected_library_package_paths().unwrap(),
            [
                "example.test/alpha",
                "example.test/beta",
                "example.test/gamma"
            ]
        );
        assert!(observed.matches_native_toolchain("go version go1.22.12 windows/amd64"));
        assert!(!observed.matches_native_toolchain("go version go1.22.12 linux/amd64"));
        let execution_source =
            fortress_core::audit::GoWorkspaceExecutionSource::capture(&fixture.root, &observed)
                .expect("v8 receipt binds exact governed source and authority");
        assert!(execution_source.source_view_digest().starts_with("sha256:"));
        execution_source.revalidate().unwrap();
        verify_source_artifact_declarations(&fixture, &observed);
        verify_profile_psm(&fixture, selection);
        let affected =
            fortress_core::audit::compile_repository_affected_snapshot_with_go_workspace_v8(
                &fixture.root,
                selection(),
                context(),
                &PIN_V8,
                |request| answer(request, false),
            )
            .expect("v8 declarations enter ordinary affected analysis");
        let native_declarations = affected
            .units()
            .iter()
            .filter(|unit| unit.id().starts_with("declaration:native:"))
            .collect::<Vec<_>>();
        assert_eq!(native_declarations.len(), 7);
        assert!(native_declarations.iter().any(|unit| {
            unit.dependencies()
                .iter()
                .any(|dependency| dependency == "source:gamma/gamma.go")
        }));
        verify_profile_lifecycle(&fixture, selection);
        verify_profile_authorization(&fixture, selection, &execution_source);
        reject_forged_source_declarations(&fixture, selection, &observed);
        verify_profile_invalidation(&fixture, selection, &affected);
        check_standard_imports(&fixture, selection);
    }
    const PROFILE_WIRE: &[u8] = include_bytes!("../_data/go_profile_response_v8.json");
    const AFTER_PROFILE_WIRE: &[u8] = include_bytes!("../_data/go_profile_changed_v8.json");
    const PIN_V8: GoCollectorPin<'static> = GoCollectorPin {
        executable_sha256: "sha256:c84ad459e1b4ba0f036b1c86444cec791fdc58357a406864d4c5151ec9e004d4",
        supervisor_context_sha256: "sha256:0000000000000000000000000000000000000000000000000000000000000008",
        go_toolchain: "go1.22.12",
    };
    const PIN_V9: GoCollectorPin<'static> = GoCollectorPin {
        executable_sha256: "sha256:51753461d0506e42a7aa59906146b1b7c8d13e67480162218b1c1536ad653727",
        supervisor_context_sha256: PIN_V8.supervisor_context_sha256,
        go_toolchain: "go1.22.12",
    };

    fn profile_reply(request: &[u8], tamper: bool) -> Vec<u8> {
        let mut response: Value = serde_json::from_slice(PROFILE_WIRE).unwrap();
        response["request_sha256"] = json!(fortress_core::portable::digest(request));
        if tamper {
            response["observed_packages"][0]["source_declarations"][0]["name"] = json!("Bogus");
        }
        let mut bytes = serde_json::to_vec(&response).unwrap();
        bytes.push(b'\n');
        bytes
    }

    fn verify_source_artifact_declarations(
        fixture: &Fixture,
        observed: &fortress_core::go_observation::GoNativeWorkspaceObservation,
    ) {
        let model = compile_repository_source_artifact_model_with_native(
            &fixture.root,
            &[NativeSourceArtifactInput {
                path: "alpha/alpha.go",
                receipt: NativeRegionInput::GoWorkspace(observed),
            }],
        )
        .expect("v8 source facts reach the shared Source Artifact model");
        let alpha = model
            .artifacts()
            .iter()
            .find(|artifact| artifact.path() == "alpha/alpha.go")
            .unwrap();
        let alpha = serde_json::to_value(alpha).unwrap();
        let facts = alpha["profile"]["structural_facts"].as_array().unwrap();
        assert!(facts.iter().any(|fact| fact["kind"] == "TYPE_ALIAS"
            && fact["name"] == "Alias"
            && fact["visibility"] == "EXPORTED"));
        assert!(
            facts
                .iter()
                .any(|fact| fact["kind"] == "VARIABLE_DECLARATION"
                    && fact["name"] == "hiddenVariable"
                    && fact["visibility"] == "PACKAGE_PRIVATE")
        );
    }

    fn verify_profile_psm(
        fixture: &Fixture,
        selection: impl Fn() -> GoWorkspaceSelection<'static> + Copy,
    ) {
        let psm = fortress_core::audit::compile_repository_psm_with_go_workspace_v8(
            &fixture.root,
            selection(),
            context(),
            &PIN_V8,
            |request| Ok(profile_reply(request, false)),
        )
        .expect("v8 declaration facts reach the shared PSM");
        let psm = serde_json::to_value(psm).unwrap();
        assert_eq!(psm["schema_version"], 10);
        let declarations = psm["native_graphs"][0]["source_declarations"]
            .as_array()
            .unwrap();
        assert_eq!(declarations.len(), 7);
        assert!(declarations.iter().any(|fact| fact["kind"] == "TYPE"
            && fact["name"] == "Alias"
            && fact["type_form"] == "ALIAS"
            && fact["exported"] == true));
        assert!(declarations.iter().any(|fact| fact["kind"] == "VARIABLE"
            && fact["name"] == "hiddenVariable"
            && fact["exported"] == false));
        assert!(jsonschema::is_valid(
            &registered_schema_path("engine/program_semantics/_data/program_model_schema_v10.json"),
            &psm
        ));
    }

    fn verify_profile_lifecycle(
        fixture: &Fixture,
        selection: impl Fn() -> GoWorkspaceSelection<'static> + Copy,
    ) {
        let audit = fortress_core::audit::audit_repository_with_go_workspace_v8(
            &fixture.root,
            selection(),
            context(),
            &PIN_V8,
            |request| Ok(profile_reply(request, false)),
        )
        .expect("v8 facts enter ordinary Snapshot audit");
        let audit = serde_json::to_value(audit).unwrap();
        assert!(audit["findings"].is_array());
        assert!(
            audit["rules"].as_array().unwrap().iter().any(|rule| {
                rule["rule_id"] == "SOURCE-PROFILE-001" && rule["state"] == "PASSED"
            })
        );
        assert!(audit["rules"].as_array().unwrap().iter().any(|rule| {
            rule["rule_id"] == "SOURCE-ARTIFACT-001" && rule["state"] == "UNSUPPORTED"
        }));
        assert!(audit["rules"].as_array().unwrap().iter().any(|rule| {
            rule["rule_id"] == "ARCH-REALIZATION-001" && rule["state"] == "FAILED"
        }));
        let captured = fortress_core::audit::capture_finding_adoption_with_go_workspace_v8(
            &fixture.root,
            selection(),
            context(),
            &PIN_V8,
            |request| Ok(profile_reply(request, false)),
        )
        .expect("selected Go findings enter lifecycle capture");
        assert!(captured.findings.iter().any(|finding| {
            finding.rule_id() == "ARCH-REALIZATION-001"
                && audit["findings"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|reported| reported["finding_id"] == finding.finding_id())
        }));
        let baseline = fortress_core::lifecycle_load::propose_baseline(
            &fortress_core::finding_governance::FindingGovernanceDocument::empty_current(),
            &captured.state,
            &captured.findings,
            &captured.standard_id,
            &captured.standard_edition,
        )
        .expect("directional Go finding has an ordered lifecycle subject set");
        let baseline = serde_json::to_value(baseline).unwrap();
        assert!(
            baseline["proposed_governance"]["baseline"]["active_entries"]
                .as_array()
                .unwrap()
                .iter()
                .any(|entry| { entry["finding_id"] == audit["findings"][0]["finding_id"] })
        );
    }

    fn verify_profile_authorization(
        fixture: &Fixture,
        selection: impl Fn() -> GoWorkspaceSelection<'static> + Copy,
        execution_source: &fortress_core::audit::GoWorkspaceExecutionSource<'_>,
    ) {
        let alpha_contract = fixture
            .root
            .join("_data/logical_modules/alpha/contract.json");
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
        let beta_contract = fixture
            .root
            .join("_data/logical_modules/beta/contract.json");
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
        fs::write(
            &beta_contract,
            beta_bytes.replace("  \"requires\": [],", requires),
        )
        .unwrap();
        assert!(execution_source.revalidate().is_err());
        let authorized = fortress_core::audit::audit_repository_with_go_workspace_v8(
            &fixture.root,
            selection(),
            context(),
            &PIN_V8,
            |request| Ok(profile_reply(request, false)),
        )
        .expect("declared Go dependency enters ordinary Snapshot");
        let authorized = serde_json::to_value(authorized).unwrap();
        assert!(authorized["rules"].as_array().unwrap().iter().any(|rule| {
            rule["rule_id"] == "ARCH-REALIZATION-001" && rule["state"] == "PASSED"
        }));
        assert!(
            authorized["findings"]
                .as_array()
                .unwrap()
                .iter()
                .all(|finding| finding["rule_id"] != "ARCH-REALIZATION-001")
        );
        let captured_authorized =
            fortress_core::audit::capture_finding_adoption_with_go_workspace_v8(
                &fixture.root,
                selection(),
                context(),
                &PIN_V8,
                |request| Ok(profile_reply(request, false)),
            )
            .expect("authorized Go state enters lifecycle capture");
        assert!(
            captured_authorized
                .findings
                .iter()
                .all(|finding| finding.rule_id() != "ARCH-REALIZATION-001")
        );
        fs::write(alpha_contract, alpha_bytes).unwrap();
        fs::write(beta_contract, beta_bytes).unwrap();
    }

    fn reject_forged_source_declarations(
        fixture: &Fixture,
        selection: impl Fn() -> GoWorkspaceSelection<'static> + Copy,
        observed: &fortress_core::go_observation::GoNativeWorkspaceObservation,
    ) {
        let value = serde_json::to_value(observed).unwrap();
        assert!(jsonschema::is_valid(
            &registered_schema_path("engine/program_semantics/_data/go_observation_schema_v8.json"),
            &value
        ));
        assert_eq!(
            value["observation"]["observed_packages"][0]["source_declarations"]
                .as_array()
                .unwrap()
                .len(),
            6
        );
        assert_eq!(
            value["observation"]["observed_packages"][1]["source_declarations"]
                .as_array()
                .unwrap()
                .len(),
            0
        );
        assert_eq!(
            value["observation"]["observed_packages"][2]["source_declarations"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        let rejected = observe_go_native_workspace_v8(
            &fixture.root,
            selection(),
            context(),
            &PIN_V8,
            |request| Ok(profile_reply(request, true)),
        );
        assert!(matches!(rejected, Err(GoObservationError::InvalidResponse)));
        let wrong_export = observe_go_native_workspace_v8(
            &fixture.root,
            selection(),
            context(),
            &PIN_V8,
            |request| {
                let mut response: Value = serde_json::from_slice(PROFILE_WIRE).unwrap();
                response["request_sha256"] = json!(fortress_core::portable::digest(request));
                response["observed_packages"][0]["source_declarations"][0]["exported"] =
                    json!(false);
                let mut bytes = serde_json::to_vec(&response).unwrap();
                bytes.push(b'\n');
                Ok(bytes)
            },
        );
        assert!(matches!(
            wrong_export,
            Err(GoObservationError::InvalidResponse)
        ));
    }

    fn verify_profile_invalidation(
        fixture: &Fixture,
        selection: impl Fn() -> GoWorkspaceSelection<'static> + Copy,
        affected: &fortress_core::affected_analysis::AffectedSnapshot,
    ) {
        let native_declarations = affected
            .units()
            .iter()
            .filter(|unit| unit.id().starts_with("declaration:native:"))
            .collect::<Vec<_>>();
        let path = fixture.root.join("alpha/alpha.go");
        let source = fs::read(&path).unwrap();
        let original = b"var hiddenVariable = ExportedConstant";
        assert_eq!(
            source
                .windows(original.len())
                .filter(|bytes| *bytes == original)
                .count(),
            1
        );
        let changed_source = String::from_utf8(source).unwrap().replace(
            "var hiddenVariable = ExportedConstant",
            "var hiddenVariable string = \"ready\"",
        );
        fs::write(&path, changed_source).unwrap();
        let after_answer = |request: &[u8]| {
            let mut response: Value = serde_json::from_slice(AFTER_PROFILE_WIRE).unwrap();
            response["request_sha256"] = json!(fortress_core::portable::digest(request));
            let mut bytes = serde_json::to_vec(&response).unwrap();
            bytes.push(b'\n');
            Ok(bytes)
        };
        let changed_psm = fortress_core::audit::compile_repository_psm_with_go_workspace_v8(
            &fixture.root,
            selection(),
            context(),
            &PIN_V8,
            after_answer,
        )
        .expect("native-tested changed declaration enters PSM");
        let changed_psm = serde_json::to_value(changed_psm).unwrap();
        assert!(
            changed_psm["native_graphs"][0]["source_declarations"]
                .as_array()
                .unwrap()
                .iter()
                .any(|fact| fact["name"] == "hiddenVariable" && fact["type_string"] == "string")
        );
        let changed =
            fortress_core::audit::compile_repository_affected_snapshot_with_go_workspace_v8(
                &fixture.root,
                selection(),
                context(),
                &PIN_V8,
                after_answer,
            )
            .expect("native-tested changed declaration enters affected analysis");
        let delta = fortress_core::affected_analysis::analyze_affected(affected, &changed);
        let delta = serde_json::to_value(delta).unwrap();
        assert_eq!(delta["input_changes"].as_array().unwrap().len(), 1);
        assert_eq!(delta["input_changes"][0]["current_path"], "alpha/alpha.go");
        let recomputed = delta["affected"].as_array().unwrap();
        assert!(recomputed.iter().any(|unit| {
            unit["id"]
                .as_str()
                .is_some_and(|id| id.starts_with("declaration:native:"))
                && unit["state"] == "RECOMPUTE"
        }));
        let gamma = native_declarations
            .iter()
            .find(|unit| {
                unit.dependencies()
                    .iter()
                    .any(|dependency| dependency == "source:gamma/gamma.go")
            })
            .unwrap();
        assert!(
            delta["reusable"]
                .as_array()
                .unwrap()
                .iter()
                .any(|id| id == gamma.id())
        );
    }

    fn check_standard_imports(
        fixture: &Fixture,
        selection: impl Fn() -> GoWorkspaceSelection<'static> + Copy,
    ) {
        fs::write(
            fixture.root.join("alpha/alpha.go"),
            "package alpha\nfunc Keep() bool { return true }\n",
        )
        .unwrap();
        fs::write(
            fixture.root.join("beta/beta.go"),
            "package beta\nimport \"errors\"\nimport \"example.test/alpha\"\nfunc Failure() error { if alpha.Keep() { return errors.New(\"x\") }; return nil }\n",
        )
        .unwrap();

        let replay = |request: &[u8], tamper: &str| {
            let mut response: Value =
                serde_json::from_slice(include_bytes!("../_data/go_profile_response_v9.json"))
                    .unwrap();
            assert_eq!(
                response["request_sha256"],
                fortress_core::portable::digest(request)
            );
            match tamper {
                "local" => {
                    response["observed_packages"][1]["imports"][1]["standard_library"] =
                        json!(true);
                }
                "exports" => response["standard_export_set_ref"] = json!(PIN_V9.executable_sha256),
                "missing" => {
                    response
                        .as_object_mut()
                        .unwrap()
                        .remove("standard_export_set_ref");
                }
                "" => {}
                _ => unreachable!(),
            }
            let mut bytes = serde_json::to_vec(&response).unwrap();
            bytes.push(b'\n');
            Ok(bytes)
        };
        let observe = |tamper: &str| {
            observe_go_native_workspace_v9(&fixture.root, selection(), context(), &PIN_V9, |wire| {
                replay(wire, tamper)
            })
        };
        let with_standard = observe("").expect("compiler-typed standard import admitted");
        let value = serde_json::to_value(with_standard).unwrap();
        assert!(jsonschema::is_valid(
            &registered_schema_path("engine/program_semantics/_data/go_observation_schema_v9.json"),
            &value
        ));
        let imports = &value["observation"]["observed_packages"][1]["imports"];
        assert_eq!(imports[0]["target_package"], "errors");
        assert_eq!(imports[0]["standard_library"], true);
        assert_eq!(imports[1]["target_package"], "example.test/alpha");
        assert!(imports[1].get("standard_library").is_none());
        for tamper in ["local", "exports", "missing"] {
            assert!(matches!(
                observe(tamper),
                Err(GoObservationError::InvalidResponse)
            ));
        }
        let model = fortress_core::audit::compile_repository_psm_with_go_workspace_v9(
            &fixture.root,
            selection(),
            context(),
            &PIN_V9,
            |wire| replay(wire, ""),
        )
        .expect("standard imports preserve local module edges");
        let model = serde_json::to_value(model).unwrap();
        assert!(jsonschema::is_valid(
            &registered_schema_path("engine/program_semantics/_data/program_model_schema_v10.json"),
            &model
        ));
        let graph = &model["native_graphs"][0];
        assert_eq!(graph["packages"].as_array().unwrap().len(), 3);
        let calls = graph["calls"].as_array().unwrap();
        assert_eq!(calls.len(), 2);
        assert!(
            calls
                .iter()
                .any(|call| call["resolution"] == "DIRECT_FUNCTION" && call["callee"].is_string())
        );
        assert!(
            calls
                .iter()
                .any(|call| call["resolution"] == "UNRESOLVED_DECLARATION"
                    && call["callee"].is_null())
        );
        assert_eq!(model["analyzer_coherency"]["checked_cross_module_calls"], 1);

        check_nested_boundary(fixture, selection, &value, replay);
        check_vendor_binding(fixture, selection, &value, observe);
        check_catalog_scope(fixture, selection, replay);
    }

    fn check_nested_boundary(
        fixture: &Fixture,
        selection: impl Fn() -> GoWorkspaceSelection<'static>,
        baseline: &Value,
        replay: impl Fn(&[u8], &str) -> Result<Vec<u8>, GoObservationError>,
    ) {
        let child = fixture.root.join("alpha/nested");
        fs::create_dir(&child).unwrap();
        let manifest = child.join("go.mod");
        let file = child.join("hidden.go");
        fs::write(&manifest, "module example.test/child\ngo 1.22\n").unwrap();
        let mut bindings =
            std::collections::BTreeSet::from([baseline["binding_sha256"].to_string()]);
        for bytes in ["invalid child", "package hidden\nfunc Hidden() {}\n"] {
            fs::write(&file, bytes).unwrap();
            let model = fortress_core::audit::compile_repository_psm_with_go_workspace_v9(
                &fixture.root,
                selection(),
                context(),
                &PIN_V9,
                |wire| replay(wire, ""),
            )
            .unwrap();
            let model = serde_json::to_value(model).unwrap();
            let graph = &model["native_graphs"][0];
            assert!(bindings.insert(graph["receipt_binding_sha256"].to_string()));
            assert_eq!(graph["response_sha256"], baseline["response_sha256"]);
            assert!(
                graph["limitations"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|item| item == "NESTED_MODULE_NOT_SELECTED alpha/nested/go.mod")
            );
            assert!(!graph["packages"].to_string().contains("hidden.go"));
        }
        fs::remove_file(&manifest).unwrap();
        let result = observe_go_native_workspace_v9(
            &fixture.root,
            selection(),
            context(),
            &PIN_V9,
            |wire| {
                let request: Value = serde_json::from_slice(wire).unwrap();
                assert!(
                    request["files"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|f| f["path"] == "alpha/nested/hidden.go")
                );
                Err(GoObservationError::Execution("selected child".into()))
            },
        );
        assert!(matches!(result, Err(GoObservationError::Execution(_))));
        fs::remove_file(file).unwrap();
        fs::remove_dir(child).unwrap();
    }

    fn check_vendor_binding(
        fixture: &Fixture,
        selection: impl Fn() -> GoWorkspaceSelection<'static> + Copy,
        value: &Value,
        observe: impl Fn(
            &str,
        ) -> Result<
            fortress_core::go_observation::GoNativeWorkspaceObservation,
            GoObservationError,
        >,
    ) {
        let vendor = fixture.root.join("vendor");
        fs::create_dir_all(&vendor).unwrap();
        let index = vendor.join("modules.txt");
        let mut bindings = std::collections::BTreeSet::from([value["binding_sha256"].to_string()]);
        for bytes in ["", "## workspace\n", "## workspace\r\n"] {
            fs::write(&index, bytes).unwrap();
            let indexed = serde_json::to_value(observe("").unwrap()).unwrap();
            assert!(bindings.insert(indexed["binding_sha256"].to_string()));
        }
        for conflict in [
            "## workspace\n# example.test/x v1.0.0\n## explicit; go 1.22\nexample.test/x\n",
            "## workspace\n# example.test/nonexistent => ./alpha\n",
        ] {
            fs::write(&index, conflict).unwrap();
            assert!(matches!(
                observe_go_native_workspace_v9(
                    &fixture.root,
                    selection(),
                    context(),
                    &PIN_V9,
                    |_| { panic!("unresolved vendor context reached the worker") }
                ),
                Err(GoObservationError::UnsupportedContext)
            ));
        }
        fs::remove_file(index).unwrap();
        fs::remove_dir(vendor).unwrap();
    }

    fn check_catalog_scope(
        fixture: &Fixture,
        selection: impl Fn() -> GoWorkspaceSelection<'static> + Copy,
        replay: impl Fn(&[u8], &str) -> Result<Vec<u8>, GoObservationError>,
    ) {
        // Catalog edits do not change the Go request. Reuse the exact native
        // response while checking the independently authored ownership evidence.
        let artifact_state = |foreign_link: bool| {
            let report = fortress_core::audit::audit_repository_with_go_workspace_version(
                &fixture.root,
                selection(),
                context(),
                &PIN_V9,
                |wire| replay(wire, ""),
                9,
            )
            .unwrap();
            let report = serde_json::to_value(report).unwrap();
            let rejected = report["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|finding| {
                    finding["rule_id"] == "REPO-REFERENCE-001"
                        && finding["message"]
                            .as_str()
                            .is_some_and(|text| text.contains("Cross-Module Markdown"))
                });
            assert_eq!(rejected, foreign_link);
            report["rules"]
                .as_array()
                .unwrap()
                .iter()
                .find(|rule| rule["rule_id"] == "SOURCE-ARTIFACT-001")
                .unwrap()["state"]
                .clone()
        };
        let catalog = |owner: &str, entries: &str| {
            let dir = fixture
                .root
                .join(format!("_data/logical_modules/{owner}/_docs"));
            fs::create_dir_all(&dir).unwrap();
            fs::write(
                dir.join("code_docs.md"),
                format!("# Code\n\n## Files\n\n{entries}"),
            )
            .unwrap();
        };
        let entry = |name: &str| {
            format!(
                "### [`{name}/{name}.go`](../../../../{name}/{name}.go)\n\nOwns {name} package declarations.\n\n"
            )
        };
        let alpha = entry("alpha");
        assert_eq!(artifact_state(false), "UNSUPPORTED");
        catalog("beta", &entry("beta"));
        catalog("gamma", &entry("gamma"));
        catalog("alpha", &alpha);
        assert_eq!(artifact_state(false), "PASSED");
        let affected =
            fortress_core::audit::compile_repository_affected_snapshot_with_go_workspace_version(
                &fixture.root,
                selection(),
                context(),
                &PIN_V9,
                |wire| replay(wire, ""),
                9,
            )
            .unwrap();
        let dependencies = |id: &str| {
            affected
                .units()
                .iter()
                .find(|unit| unit.id() == id)
                .unwrap()
                .dependencies()
        };
        for id in ["projection:references", "projection:source-artifacts"] {
            assert!(dependencies(id).iter().any(|path| {
                path == "authority:_data/logical_modules/alpha/_docs/code_docs.md"
            }));
            assert!(
                dependencies(id)
                    .iter()
                    .any(|path| path == "source:alpha/alpha.go")
            );
        }
        assert!(
            !dependencies("projection:psm")
                .iter()
                .any(|path| path.ends_with("/code_docs.md"))
        );
        for (invalid, foreign_link) in [
            (alpha.repeat(2), false),
            (
                alpha.replace("../../../../alpha/alpha.go", "../../../../beta/beta.go"),
                true,
            ),
            (alpha.replace("Owns alpha package declarations.", ""), false),
            (entry("beta"), true),
        ] {
            catalog("alpha", &invalid);
            assert_eq!(artifact_state(foreign_link), "UNSUPPORTED", "{invalid}");
        }
    }
}
