"""Verify full Go snapshots with a package's own workers and a pinned external SDK."""
import json
from pathlib import Path

import package_install as distribution

ROOT = Path(__file__).resolve().parents[2]

SUBJECTS = frozenset("""
ARCH-DEPENDENCY-001 ARCH-OWNERSHIP-001 ARCH-REALIZATION-001 ARCH-SEMANTIC-001
CONTRACT-COHERENCY-001 PROGRAM-DOMAIN-001 PROGRAM-EFFECT-001 PROGRAM-INFOFLOW-001
PROGRAM-STATE-001 REPO-REFERENCE-001 SOURCE-ARTIFACT-001 SOURCE-PROFILE-001 STD-ID-001
ccg environmental_analysis information_flow intended_bfg psm realized_bfg reference_resolution
semantic_analysis semantic_conformance source_artifact_model state_effect
""".split())


def go_snapshot_project(project, negative):
    """Two independent packages, a receiver transition and a labeled return path."""
    def write(name, data):
        path = project / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data.encode() if isinstance(data, str) else data)

    def document(path, version, schema, **body):
        data = {"$schema": f"urn:fortress:schema:v{version}:{schema}", "schema_version": version, **body}
        write(path, json.dumps(data, indent=2) + "\n")

    parent = "PF-GO-WORKSPACE"
    empty = dict(relationships=[], constraints=[], guarantees=[], features=[], behavior=[])
    document("contract.json", 2, "module-contract", id=parent, display_name=parent,
             ecosystem=dict(repository_grammar=1, standard=dict(id="STD-FORTRESS-ENGINEERING",
                                                               edition="1.0.0-draft.2")),
             provides=[], requires=[], **empty)
    profile = "engine/standard_registry/_data/cert_full_snapshot_v1.json"
    write(profile, (ROOT / profile).read_bytes())
    write("go.work", "go 1.22\n\nuse (\n ./alpha\n ./beta\n)\n")
    write("alpha/alpha.go", """package alpha
func Ready() bool { x := true; for i := 0; i < 3; i++ { if i == 1 { x = 4 > 3 } }; return x }
type Gate struct { Dirty, Open bool }
func (g *Gate) Unlock() { g.Dirty = false; g.Open = true }
""")
    write("beta/beta.go", """package beta
import "example.test/alpha"
type Predicate func() bool
func CanStart() bool { var f Predicate = alpha.Ready; for i := 0; i < 3; i++ { if i == 1 { f = alpha.Ready } }; return f() }
""")
    facet = "FLOW-CONFIDENTIALITY"
    document("__fortress/governance/information_flow_policy.json", 1, "information-flow-policy",
             facets=[dict(id=facet, direction="higher_is_more_restricted", levels=["PUBLIC", "SECRET"])])
    modules = []
    for name, decision in (("alpha", "Ready"), ("beta", "CanStart")):
        alpha = name == "alpha"
        module = f"AF-GO-{name.upper()}-0001"
        folder = f"_data/logical_modules/{name}"
        data = f"authoring/{name}/data"
        contract = f"{folder}/contract.json"
        modules.append(dict(bindings=[dict(kind="directory", path=p)
                                      for p in sorted((name, f"authoring/{name}"))],
                            contract=contract, module=module, parent=parent))
        deny = ["owned_state_write"] if alpha else ["owned_state_write", "receiver_state_write"]
        document(contract, 3, "module-contract", id=module, display_name=module,
                 provides=[dict(id="CAP-GO-ALPHA", version="0.1.0", visibility="project")] if alpha else [],
                 requires=[] if alpha else [dict(provider="AF-GO-ALPHA-0001", capability="CAP-GO-ALPHA",
                                                 version="^0.1.0")], **empty,
                 semantic_policy=dict(default="UNDECLARED", capabilities=dict(allow=[], deny=[]),
                                      effects=dict(allow=[], deny=deny)))
        write(f"{name}/go.mod", f"module example.test/{name}\n\ngo 1.22\n")
        header = ('package alpha\nimport "testing"' if alpha else
                  'package beta_test\nimport (\n    "testing"\n    beta "example.test/beta"\n)')
        target = decision if alpha else "beta." + decision
        write(f"{name}/{name}_test.go", header + f"""
// `T-AF-CERTIFICATION-0001-R01-{101 if alpha else 102}`
// Fortress classification: infrastructure
func Test{decision}(t *testing.T) {{ if !{target}() {{ t.Fatal("expected true") }} }}
""")
        docs = "# Code\n\n## Files\n"
        for suffix, verb in (("", "Provides"), ("_test", "Checks")):
            path = f"{name}/{name}{suffix}.go"
            docs += f"\n### [`{path}`](../../../../{path})\n\n{verb} the {decision} decision.\n"
        write(f"{folder}/_docs/code_docs.md", docs)
        label = dict(target=dict(kind="return"), facet=facet)
        flow = dict(sources=[dict(label, level="SECRET" if negative else "PUBLIC")] if alpha else [],
                    requires=[] if alpha else [dict(label, maximum="PUBLIC")], ensures=[], transforms=[])
        functions = [dict(symbol=f"go_function:v1:example.test/{name}##{decision}", requires=[],
                          ensures=[{"return": True, "domain": {"kind": "boolean", "include": [True]}}],
                          state_requires=[], state_ensures=[], effects=dict(allowed=[]), information_flow=flow)]
        if alpha:
            states = [dict(id=state, when=[dict(field=field, domain=dict(kind="boolean", include=[value]))
                                           for field, value in (("Dirty", False), ("Open", opened))])
                      for state, opened in (("STATE-CLOSED", False), ("STATE-OPEN", True))]
            document(f"{data}/state_contracts.json", 2, "state-contracts",
                     types=[dict(type="go_nominal:v1:example.test/alpha.Gate", states=states)])
            functions.append(dict(symbol="go_function:v1:example.test/alpha#*example.test/alpha.Gate#Unlock",
                                  requires=[], ensures=[],
                                  state_requires=[] if negative else [dict(target="self", state="STATE-CLOSED")],
                                  state_ensures=[dict(target="self", state="STATE-OPEN")],
                                  effects=dict(allowed=["receiver_state_write"] + ([] if negative else ["may_panic"]))))
        document(f"{data}/function_contracts.json", 6, "function-contracts", functions=functions)
    write("__fortress/.fsconfig", distribution.canonical({
        "$schema": "urn:fortress:schema:v3:project-configuration", "schema_version": 3,
        "logical_modules": modules, "observation_exclusions": []}))


def inspect_go_snapshot(run, exe, output, project, registration, inspect, failed):
    audit = json.loads((output / "audit.json").read_bytes())
    assert {row["rule_id"] for row in audit["findings"]} == failed
    ids = [row["finding_id"] for row in audit["findings"]]
    state = output / "state.json"
    run(exe, "state-view", project, "--go-host", registration, "--format", "json", "--output", state)
    # A passing certificate must not hide missing evidence in the separate static assessment.
    assert json.loads(state.read_bytes())["status"] == ("NEGATIVE" if failed else "PARTIAL")
    cli = json.loads(run(exe, "status", project, "--state", state, "--format", "json"))
    observed = inspect(project, state, ids)
    assert cli["source_freshness"] == observed["source_freshness"] == "FRESH"
    assert cli["state_ref"] == observed["state_ref"] and cli["result"] == observed["result"]
    (output / "inspection.json").write_bytes(json.dumps(observed).encode())


def check_mixed_return(run, exe, output, registration, negative, snapshot):
    """A Rust consumer is not a flow edge or a reason to discard a closed Go sink."""
    project = output / "mixed-project"
    go_snapshot_project(project, negative)
    consumer = project / "beta/src/lib.rs"
    consumer.parent.mkdir()
    (project / "beta/Cargo.toml").write_bytes(
        b'[package]\nname="consumer"\nversion="0.1.0"\nedition="2021"\n')
    consumer.write_bytes(b'pub fn accepts(message: &str) -> bool { message == "1\\n" }\n')
    source = project / "alpha/alpha.go"
    source.write_bytes(source.read_bytes().replace(
        b"return x }", b"return x && Number >= 1 && Number <= 2 }") + b"const Number = 1\n")
    before = snapshot(project)
    dest = output / "mixed-projections"
    run(exe, "projections", project, "--go-host", registration,
        "--output-dir", dest, "--format", "json")
    assert snapshot(project) == before
    model = json.loads((dest / "program_semantic_model.json").read_bytes())
    assert model["languages"] == ["go", "rust"]
    rust, = [s for s in model["symbols"] if s["qualified_name"] == "consumer::accepts"]
    graph, = model["native_graphs"]
    assert graph["language"] == "go" and all(
        call["callee"] != rust["id"] for call in graph["calls"])
    flow = json.loads((dest / "information_flow_analysis.json").read_bytes())
    assert flow["semantic_version"] == "2.4.1"
    coverage = flow["coverage"]
    assert coverage["declared_sinks"] == coverage["sink_checks"] == 1
    assert coverage["sink_violations"] == len(flow["violations"]) == int(negative)
    assert coverage["sink_verification"] == ("PARTIAL" if negative else "PROVEN")
    assert coverage["interprocedural_propagation"] == "PARTIAL"
    assert coverage["external_flow"] == "UNKNOWN"
    summary, = [row for row in flow["summaries"] if row["symbol"] == rust["id"]]
    assert summary["sink_verification"] == "UNKNOWN" and not summary["sinks"]


def mark_generated(project):
    # A marker documents origin but cannot establish the exact generator.
    for name in ("alpha/alpha.go", "beta/beta_test.go"):
        source = project / name
        source.write_bytes(b"// Code generated by native_trial. DO NOT EDIT.\n" + source.read_bytes())


def check_generated_provenance(output):
    model = json.loads((output / "projections/_info/source_artifact_model.json").read_bytes())
    marked = {"alpha/alpha.go", "beta/beta_test.go"}
    assert {item["path"] for item in model["artifacts"]
            if item["provenance"]["kind"] == "GENERATED"} == marked
    assert {item["path"] for item in model["artifacts"] if any(
        c["kind"] == "SOURCE_GENERATED_PROVENANCE_MISSING" for c in item["conclusions"])} == marked
    assert all(item["provenance"]["generator"] is None
               for item in model["artifacts"] if item["path"] in marked)


def qualify_go_snapshots(run, exe, slot, manifest, results, go, snapshot, inspect):
    """Require both compiler selection and fresh native tests for each variant."""
    if not __debug__:
        raise RuntimeError("Go qualification requires active assertions")
    attachment = manifest["build"]["native_go_filesystem"]
    native = manifest["build"]["native_go"]
    assert attachment["format"] == distribution.GO_WORKSPACE_FORMAT
    assert attachment["sdk"] == native["sdk"]
    tool_digest = native["sdk"]["go_executable_digest"]
    assert distribution.hash_file(go)[1] == tool_digest
    worker, = [w for w in native["workers"] if w["edition"] == "tests-v1"]
    path = slot / worker["path"]
    assert distribution.hash_file(path) == (worker["bytes"], worker["sha256"])
    registration = results / "workspace-registration.json"
    selection = json.loads(registration.read_bytes())
    assert selection["executable"] == str(slot / attachment["worker"]["path"])
    context = dict(selection["build_context"], test_mode="REQUIRE_SEPARATE_TEST_CONTEXT")
    tests = results / "test-registration.json"
    tests.write_bytes(json.dumps({
        "$schema": "urn:fortress:host:v1:go-test-registration", "schema_version": 1,
        "executable": str(path), "executable_sha256": "sha256:" + worker["sha256"],
        "toolchain": native["sdk"]["version"], "build_context": context,
    }).encode())
    evidence = {}
    for kind in ("positive", "negative", "generated"):
        negative = kind == "negative"
        output = results / ("go-snapshot-" + kind)
        project = output / "project"
        go_snapshot_project(project, negative)
        if kind == "generated":
            mark_generated(project)
        before = snapshot(project)
        raw = run(exe, "certify", project, "--go-host", tests, "--go-tool", go,
                  "--go-tool-sha", "sha256:" + tool_digest, "--go-scratch", output,
                  "--go-analysis-host", registration, "--projection-output-dir", output / "projections",
                  "--audit-output", output / "audit.json", "--format", "json",
                  success=(0 if kind == "positive" else 1,), timeout=360)
        (output / "certificate.json").write_bytes(raw)
        assert snapshot(project) == before
        cert = json.loads(raw)
        assert cert["profile"] == {"id": "CERT-FULL-SNAPSHOT-V1", "version": 1}
        assert cert["status"] == ("PASS" if kind == "positive" else "FAIL")
        failed = {"PROGRAM-DOMAIN-001", "PROGRAM-EFFECT-001", "PROGRAM-INFOFLOW-001"} if negative else set()
        if kind == "generated":
            check_generated_provenance(output)
            failed = {"SOURCE-ARTIFACT-001"}
        assert len(cert["obligations"]) == len(SUBJECTS)
        assert {item["subject"]: item["status"] for item in cert["obligations"]} == {
            name: "FAIL" if name in failed else "PASS" for name in SUBJECTS}
        assert cert["summary"]["trusted_assertions"] == 0 and not cert["trusted_assertion_dependencies"]
        inspect_go_snapshot(run, exe, output, project, registration, inspect, failed)
        assert snapshot(project) == before
        if kind != "generated":
            check_mixed_return(run, exe, output, registration, negative, snapshot)
        evidence[kind] = cert["certification_digest"]
    return {"status": "PASS", "go_tool_sha256": tool_digest, "certificates": evidence}


def qualify_command_observations(run, exe, slot, manifest, results, cases, snapshot):
    """Replay independently compiled controls with the installed syntax worker."""
    if not __debug__:
        raise RuntimeError("command qualification requires active assertions")
    native = manifest["build"]["native_go"]
    syntax, = [worker for worker in native["workers"] if worker["edition"] == "v1"]
    domain = manifest["build"]["native_go_filesystem"]["worker"]
    for worker in (syntax, domain):
        assert distribution.hash_file(slot / worker["path"]) == (worker["bytes"], worker["sha256"])
    output = results / "command-observations"
    output.mkdir()
    def registration_bytes(record):
        # Registration paths may contain Unicode outside the package manifest subset.
        return json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf8")

    observations = {}
    for label, expected in (("positive", "PASSED"), ("negative", "FAILED"),
                            ("unknown", "UNSUPPORTED"), ("legacy", "UNSUPPORTED")):
        case = cases / ("positive" if label == "legacy" else label)
        project = case / "subject"
        before = snapshot(project)
        host = json.loads((case / ("legacy.json" if label == "legacy" else "host.json")).read_bytes())
        assert host["analyzer"]["executable_sha256"] == "sha256:" + syntax["sha256"]
        assert host["compiler_sha256"] == "sha256:" + native["sdk"]["go_executable_digest"]
        host["analyzer"]["executable"] = str(slot / syntax["path"])
        if label != "legacy":
            assert host["domains"]["analyzer_sha256"] == "sha256:" + domain["sha256"]
        registration = output / (label + ".json")
        registration.write_bytes(registration_bytes(host))
        raw = run(exe, "audit", project, "--go-command-host", registration, "--format", "json",
                  success=(0, 1))
        (output / (label + "-audit.json")).write_bytes(raw)
        audit = json.loads(raw)
        rule, = [item for item in audit["rules"] if item["rule_id"] == "PROGRAM-DOMAIN-001"]
        assert rule["state"] == expected, rule
        assert rule["findings"] == int(label == "negative")
        if label == "positive":
            for key in ("compiler_sha256", "sdk_sha256", "inventory_sha256", "evidence_sha256"):
                invalid = output / (key + ".json")
                invalid.write_bytes(registration_bytes(dict(host, **{key: "sha256:" + "0" * 64})))
                assert run(exe, "audit", project, "--go-command-host", invalid, "--format", "json",
                           success=(2,)) == b""
            unauthorized = output / "project-authority.json"
            unauthorized.write_bytes(registration_bytes(dict(host, evidence=str(project / "contract.json"))))
            assert run(exe, "audit", project, "--go-command-host", unauthorized, "--format", "json",
                       success=(2,)) == b""
        observations[label] = {"domain": expected, "audit": "sha256:" + distribution.digest(raw)}
        assert before == snapshot(project)
    return observations
