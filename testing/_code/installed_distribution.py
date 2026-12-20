"""Exercise the verified package from isolated directories with no Cargo on PATH."""
import argparse
import hashlib
import json
import os
from pathlib import Path
from queue import Queue
import shutil
import subprocess
import sys
from threading import Thread

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "cli/_code"))
sys.path.insert(0, str(ROOT / "editor/testing/_code"))
import package_install as distribution
from host_runner import sample
from go_snapshot_gate import qualify_command_observations, qualify_go_snapshots


def protocol(exe, root, cwd, environment, state=None, findings=None):
    args = [str(exe), "serve", "--mcp", str(root)]
    if state is not None:
        args.extend(["--state", str(state)])
    child = subprocess.Popen(args, cwd=cwd, env=environment,
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    replies = Queue(2)

    def collect():
        while line := child.stdout.readline(2 * 1024**2 + 1):
            replies.put(line)

    reader = Thread(target=collect, daemon=True)
    reader.start()

    def send(request):
        child.stdin.write(json.dumps(request, ensure_ascii=True).encode() + b"\n")
        child.stdin.flush()
        if "id" not in request:
            return None
        line = replies.get(timeout=90)
        assert len(line) <= 2 * 1024**2
        response = json.loads(line)
        assert response["id"] == request["id"]
        return response

    try:
        init = send({"jsonrpc":"2.0","id":1,"method":"initialize","params":{
            "protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"installed-qualification","version":"1"}}})
        assert init["result"]["protocolVersion"] == "2025-11-25"
        send({"jsonrpc":"2.0","method":"notifications/initialized"})
        tools = send({"jsonrpc":"2.0","id":2,"method":"tools/list"})
        only, = tools["result"]["tools"]
        assert only["name"]=="fortress_inspect" and only["annotations"]["readOnlyHint"] is True
        raw = send({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{
            "name":"fortress_inspect","arguments":{"request":{"protocol_version":5,
            "request_id":"installed-status","method":"status","parameters":{}}}}})["result"]
        refused = send({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{
            "name":"migrate_apply","arguments":{"approval":"not-an-authorization"}}})
        assert refused["error"]["data"]["code"] == "TOOL_UNAVAILABLE"
        assert json.loads(raw["content"][0]["text"]) == raw["structuredContent"]
        if findings is not None:
            rows = send({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{
                "name":"fortress_inspect","arguments":{"request":{"protocol_version":5,
                "request_id":"installed-findings","method":"query",
                "parameters":{"kind":"findings","page":{"limit":20}}}}}})["result"]
            reply = rows["structuredContent"]
            assert json.loads(rows["content"][0]["text"]) == reply
            assert reply["state_ref"] == raw["structuredContent"]["state_ref"]
            assert reply["source_freshness"] == "FRESH"
            page = reply["result"]["data"]
            assert page["total"] == len(findings) and page["next_cursor"] is None
            assert sorted(row["id"] for row in page["records"]) == sorted(findings)
        child.stdin.close()
        assert child.wait(timeout=10) == 0
        return raw["structuredContent"]
    finally:
        if child.poll() is None:
            child.kill()
            child.wait(timeout=15)


def snapshot(root):
    return {p.relative_to(root).as_posix():hashlib.sha256(p.read_bytes()).hexdigest()
            for p in root.rglob("*") if p.is_file()}


def publication_evidence(run, exe, slot, results, environment, predicate):
    """A real installed publication requires no Cargo workspace or invented execution."""
    subject = results / "governed publication"
    chapter = subject / "_data/document/origins.md"
    chapter.parent.mkdir(parents=True)
    chapter.write_bytes(b"# Origins\n\nThis chapter describes the first edition.\n")
    request = results / "publication-request.json"
    request.write_text(json.dumps(dict(mode="CANONICAL", project_id="PF-BOOK", display_name="Book")), encoding="utf-8")
    proposal = results / "publication-proposal.json"
    run(exe, "init", subject, "--request", request, "--output", proposal, environment=environment)
    actual = json.loads(run(exe, "init", "apply", subject, "--proposal", proposal, environment=environment))
    assert actual["reconciliation"]["status"] == "EXACT_MATCH_UNVERIFIED"
    output = results / "publication-bundle"
    graph = results / "publication-graph.json"
    certificate = json.loads(run(exe, "certify", subject, "--format", "json", "--evidence-output", graph,
                                 "--bundle-output", output, "--predicate-type", predicate, environment=environment))
    assert certificate["status"] == "PASS"
    evidence = json.loads(graph.read_bytes())
    root, = [n for n in evidence["nodes"] if n["kind"] == "certification_root"]
    assert "test_execution_digest" not in root["payload"] and "governed_content_digest" in root["payload"]
    checked = json.loads(run(sys.executable, "-I", "-B", slot/"share/verify_bundle.py", output,
                             "--predicate-type", predicate))
    cli = json.loads(run(exe, "bundle", "verify", output, "--predicate-type", predicate,
                        environment=environment | {"FORTRESS_VERIFIER_PYTHON":sys.executable}))
    assert checked == cli and checked["integrity"] == "VERIFIED" and checked["authenticity"] == "UNVERIFIED"
    chapter.write_bytes(b"# Origins\n\nThe [next chapter](absent.md) is missing.\n")
    audit = json.loads(run(exe, "audit", subject, "--format", "json", environment=environment, success=(1,)))
    assert any(f["rule_id"] == "REPO-MODULE-001" and f["location"]["path"] == "_data/document/origins.md"
               for f in audit["findings"])
    return {"content_only": "PASS", "independent_replay": checked["integrity"], "broken_reference": "DETECTED"}


def selected_external_evidence(run, exe, slot, results):
    """Exercise a real explicitly selected import and the standalone public consumer."""
    root = results / "external evidence project"
    sample(root)
    binding = json.loads(run(exe, "declare", root))["binding"]
    authority = results / "host collector"
    authority.mkdir()
    sdk = slot / "share/fortress/sdk/provider"
    adapter = sdk / "evidence_adapter_example_v1.json"
    collector = sdk / "example_evidence_collector.py"
    executable = Path(sys.executable).resolve(strict=True)

    def encode(value):
        # These fixture DTOs have ASCII keys and exact integers, while the
        # trusted host selectors must retain Unicode path spelling.
        return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()

    def write(name, value):
        path = authority / name
        path.write_bytes(encode(value))
        return path

    registration = write("registration.json", {
        "$schema": "urn:fortress:host:v1:evidence-collector-registration", "schema_version": 1,
        "executable": str(executable), "executable_digest": "sha256:" + distribution.hash_file(executable)[1],
        "adapter": str(adapter), "adapter_digest": "sha256:" + distribution.hash_file(adapter)[1],
        "script": {"path": str(collector), "digest": "sha256:" + distribution.hash_file(collector)[1]},
    })
    request = write("request.json", {
        "$schema": "urn:fortress:schema:v1:evidence-adapter-exchange", "schema_version": 1,
        "request_id": "installed-example", "operation": "COLLECT", "binding": binding,
        "invocation_scope": "parcel.unit",
    })
    response = json.loads(run(exe, "evidence", "collect", registration, request, root))
    assert response["evidence_admission"] == response["producer_authenticity"] == "UNVERIFIED"
    reported = response["result"]
    assert reported["outcome"] == "REPORTED"
    envelope = encode(reported["envelope"])
    identifier = "sha256:" + distribution.digest(envelope)
    raw_payload = reported["raw_utf8"].encode()
    directory = root / "__fortress/evidence/imports" / identifier.split(":")[1]
    directory.mkdir(parents=True)
    (directory / "envelope.json").write_bytes(envelope)
    (directory / "payload.bin").write_bytes(raw_payload)
    inventory = reported["envelope"]["run_manifest"]["inventory"]
    selection = write("selection.json", {
        "$schema": "urn:fortress:derived:v1:evidence-input-set", "schema_version": 1,
        "binding": binding, "selected": [{"envelope_digest": identifier,
            "payload_digest": "sha256:" + distribution.digest(raw_payload),
            "inventory_digest": "sha256:" + distribution.digest(encode(inventory))}],
    })
    state = authority / "state.json"
    run(exe, "state-view", root, "--evidence-inputs", selection, "--output", state)
    portable = authority / "portable"
    predicate = "https://example.invalid/fortress/assurance/v1"
    exported = json.loads(run(exe, "bundle", "export", root, "--state", state,
                              "--output", portable, "--predicate-type", predicate))
    assert {"provider-envelope:" + identifier,
            "provider-payload:sha256:" + distribution.digest(raw_payload)} <= {
        artifact["id"] for artifact in exported["manifest"]["artifacts"]}
    verified = json.loads(run(sys.executable, "-I", "-B", slot/"share/verify_bundle.py", portable,
                              "--predicate-type", predicate))
    assert verified["integrity"] == "VERIFIED" and verified["authenticity"] == "UNVERIFIED"
    assert json.loads(run(exe, "declare", root))["binding"] == binding
    return {"envelope": identifier, "integrity": verified["integrity"],
            "authenticity": verified["authenticity"]}


def selected_python_worker(run, exe, slot, manifest, results):
    """Exercise the explicitly selected compile-only worker from the installed archive."""
    path = "share/fortress/workers/python_lexical_worker.py"
    worker = slot / path
    _, worker_sha = distribution.hash_file(worker)
    assert worker_sha == next(row["sha256"] for row in manifest["files"] if row["path"] == path)
    if sys.implementation.name != "cpython" or sys.version_info[:2] not in ((3, 12), (3, 13)):
        return {"status": "UNAVAILABLE", "reason": "Qualified CPython 3.12 or 3.13 is unavailable"}
    interpreter = Path(sys.executable).resolve(strict=True)
    descriptor = run(interpreter, "-I", "-S", "-B", worker, "--describe-runtime")
    assert descriptor.endswith(b"\n")
    descriptor_ref = "sha256:" + distribution.digest(descriptor[:-1])
    root = results / "isolated python project"
    root.mkdir()
    member = root / "source.py"
    member.write_bytes(b"def count(value):\n    return value + 1\n")
    before = snapshot(root)
    registration = results / "python-registration.json"
    registration.write_text(json.dumps({
        "$schema": "urn:fortress:host:v1:python-lexical-registration",
        "schema_version": 1,
        "interpreter": str(interpreter),
        "interpreter_sha256": "sha256:" + distribution.hash_file(interpreter)[1],
        "worker": str(worker),
        "runtime_ref": descriptor_ref,
        "grammar": f"cpython{sys.version_info.major}.{sys.version_info.minor}",
    }), encoding="utf-8")
    mode = ("source-artifacts", "--observe-python", root, registration, "source.py", "lexical")
    emitted = run(exe, *mode)
    assert emitted == run(exe, *mode)
    observed = json.loads(emitted)
    report = observed["observation"]["report"]
    assert report["outcome"] == "LEXICAL" and report["target_execution"] == "NOT_RUN"
    assert report["source_ref"] == "sha256:" + before["source.py"]
    assert report["worker_ref"] == "sha256:" + worker_sha
    assert report["runtime_ref"] == descriptor_ref
    assert {scope["name"] for scope in report["observations"]["scopes"]} == {"top", "count"}
    assert snapshot(root) == before
    return {"status": "PASS", "worker": report["worker_ref"], "runtime": descriptor_ref,
            "observation": "sha256:" + distribution.digest(emitted), "source_unchanged": True}


def installed_python_workers(slot, manifest, edition, *companions):
    """Bind a worker and its lexical bootstrap to their installed archive members."""
    resources = {
        name: slot / "share/fortress/workers" / name
        for name in (edition, "python_lexical_worker.py", *companions)
    }
    asset_refs = {}
    for name, asset in resources.items():
        path = asset.relative_to(slot).as_posix()
        asset_refs[name] = "sha256:" + distribution.hash_file(asset)[1]
        assert asset_refs[name] == "sha256:" + next(
            record["sha256"] for record in manifest["files"] if record["path"] == path
        )
    return resources, asset_refs


def selected_python_scalar_worker(run, exe, slot, manifest, results, lexical):
    """Exercise the separate installed scalar mode and its pinned lexical bootstrap."""
    resources, asset_refs = installed_python_workers(slot, manifest, "python_scalar_worker.py")
    if lexical["status"] != "PASS":
        return {"status": "UNAVAILABLE", "reason": lexical["reason"], "assets": asset_refs}

    interpreter = Path(sys.executable).resolve(strict=True)
    subject = results / "isolated python scalar project"
    subject.mkdir()
    source = subject / "subject.py"
    source.write_bytes(b"def subject(gate):\n    return not gate\n")
    before = snapshot(subject)
    record = {
        "$schema": "urn:fortress:host:v1:python-scalar-registration",
        "schema_version": 1,
        "interpreter": str(interpreter),
        "interpreter_sha256": "sha256:" + distribution.hash_file(interpreter)[1],
        "worker": str(resources["python_scalar_worker.py"]),
        "bootstrap": str(resources["python_lexical_worker.py"]),
        "runtime_ref": lexical["runtime"],
        "grammar": f"cpython{sys.version_info.major}.{sys.version_info.minor}",
        "subject": {"source_path": "subject.py", "source_ref": "sha256:" + before["subject.py"],
                    "function": "subject", "exact_bool_parameters": ["gate"]},
    }
    registration = results / "python-scalar-registration.json"
    registration.write_text(json.dumps(record), encoding="utf-8")
    mode = ("source-artifacts", "--observe-python-scalar", subject, registration)
    emitted = run(exe, *mode)
    assert emitted == run(exe, *mode)
    report = json.loads(emitted)
    assert report["scope"] == {"execution": "NOT_RUN", "runtime_argument_types": "UNPROVEN",
                               "canonical_model": "NOT_INCLUDED", "assessment": "NOT_PERFORMED"}
    assert report["request"]["source_ref"] == record["subject"]["source_ref"]
    assert report["request"]["producer"]["worker"] == asset_refs["python_scalar_worker.py"]
    assert report["request"]["producer"]["bootstrap"] == asset_refs["python_lexical_worker.py"]
    observation = report["observation"]
    assert observation["status"] == "LOWERED"
    assert observation["inference"]["status"] == "UPPER_BOUND_UNDER_EXACT_INPUT_ASSUMPTIONS"
    assert observation["inference"]["output_domain"]["values"] == [False, True]
    invalid = results / "stale-python-scalar-registration.json"
    invalid.write_text(json.dumps(record | {"subject": record["subject"] | {
        "source_ref": "sha256:" + "0" * 64,
    }}), encoding="utf-8")
    assert run(exe, "source-artifacts", "--observe-python-scalar", subject, invalid, success=(2,)) == b""
    assert snapshot(subject) == before
    return {"status": "PASS", "assets": asset_refs, "runtime": lexical["runtime"],
            "observation": "sha256:" + distribution.digest(emitted), "source_unchanged": True,
            "stale_subject_refused": True}


def selected_python_environment_worker(run, exe, slot, manifest, results, lexical):
    """Exercise the installed environment observer only in its reviewed interpreter context."""
    edition = "python_environment_worker.py"
    resources, asset_refs = installed_python_workers(slot, manifest, edition, "python_env_origin.py")
    profiles = {
        ("win32", (3, 13, 5)): (
            "sha256:c3c97417572f780314efe1ac3c4d5ce5e3cef99b1d5a93e5faec954a7c3fb7ce",
            "windows/amd64",
        ),
        ("linux", (3, 12, 3)): (
            "sha256:043f738ca7ba9a9f6ee42cb1cf8a5a0cd453a1528d47d45cc021647dcd36802a",
            "linux/amd64",
        ),
    }
    selected = profiles.get((sys.platform, sys.version_info[:3]))
    if selected is None or lexical.get("runtime") != selected[0]:
        return {"status": "UNAVAILABLE", "reason": "Pinned CPython build unavailable",
                "assets": asset_refs}

    runtime, target = selected
    interpreter = Path(sys.executable).resolve(strict=True)
    project = results / "isolated python environment project"
    (project / "src").mkdir(parents=True)
    source = project / "src/subject.py"
    call = b"os.getenv('FORTRESS_INSTALLATION_PROBE')"
    text = b"import os\n\ndef inspect():\n    return " + call + b"\n"
    source.write_bytes(text)
    before = snapshot(project)
    registration = results / "python-environment-registration.json"
    record = {
        "$schema": "urn:fortress:host:v1:python-environment-read-registration",
        "schema_version": 1,
        "interpreter": str(interpreter),
        "interpreter_sha256": "sha256:" + distribution.hash_file(interpreter)[1],
        "worker": str(resources[edition]),
        "bootstrap": str(resources["python_lexical_worker.py"]),
        "runtime_ref": runtime,
        "subject": {"source_path": "src/subject.py", "source_ref": "sha256:" + before["src/subject.py"],
                    "function": "inspect", "exact_bool_parameters": []},
    }
    registration.write_text(json.dumps(record), encoding="utf-8")
    mode = ("source-artifacts", "--observe-python-environment-read", project)
    emitted = run(exe, *mode, registration)
    assert emitted == run(exe, *mode, registration)
    report = json.loads(emitted)
    assert report["$schema"] == "urn:fortress:derived:v1:python-environment-read-source"
    assert report["scope"] == "COMPILE_ONLY_SOURCE_WITH_ISOLATED_DEFINITION"
    data = report["observation"]
    assert data["request"]["source_ref"] == record["subject"]["source_ref"]
    assert data["request"]["producer"]["worker"] == asset_refs[edition]
    assert data["request"]["producer"]["bootstrap"] == asset_refs["python_lexical_worker.py"]
    assert data["installed_definition"]["target"] == target
    assert data["installed_definition"]["origin"] == "FROZEN"
    start = text.index(call)
    assert data["outcome"] == {"status": "CLOSED_LITERAL_SHAPE",
                               "site": {"start_byte": start, "end_byte": start + len(call)}}
    assert data["project_runtime_import_binding"] == "UNESTABLISHED"
    assert data["target_execution"] == "NOT_RUN"
    assert data["effect_projection"] == "NOT_PERFORMED"
    assert data["environment_values_read"] is False
    stale = results / "stale-python-environment-registration.json"
    stale.write_text(json.dumps(record | {"subject": record["subject"] | {
        "source_ref": "sha256:" + "0" * 64,
    }}), encoding="utf-8")
    assert run(exe, *mode, stale, success=(2,)) == b""
    closed = inspect_installed_python_closed_environment(run, exe, (*mode, registration), results)
    assert snapshot(project) == before
    return {"status": "PASS", "assets": asset_refs, "runtime": runtime,
            "observation": "sha256:" + distribution.digest(emitted), "source_unchanged": True,
            "stale_subject_refused": True, "conditional_lookup": closed}


def inspect_installed_python_closed_environment(run, exe, args, results):
    scope = results / "python-environment-root-scope.json"
    scope.write_text(json.dumps({
        "$schema": "urn:fortress:host:v1:python-static-import-scope",
        "schema_version": 1, "inventory": "COMPLETE_SOURCE_ONLY", "roots": ["src"],
    }, sort_keys=True, separators=(",", ":")), encoding="utf-8")
    scope_ref = "sha256:" + distribution.hash_file(scope)[1]
    receipt = run(exe, *args, scope, scope_ref)
    assert receipt == run(exe, *args, scope, scope_ref)
    report = json.loads(receipt)
    assert report["$schema"] == "urn:fortress:derived:v1:python-hypothetical-environment-read"
    assert report["status"] == "CONDITIONAL"
    assert report["runtime_execution"] == "NOT_RUN"
    assert report["actual_project_binding"] == "UNESTABLISHED"
    assert report["canonical_finding_or_certificate"] == "NOT_ISSUED"
    effect = report["effect"]
    assert effect["catalog_disposition"]["effects"] == ["environment.read"]
    assert effect["environment_values_read"] is False
    assert effect["upper_bound"] == {"state": "UNKNOWN"}
    assert run(exe, *args, scope, "sha256:" + "0" * 64, success=(2,)) == b""
    inspected = run(exe, *args, scope, scope_ref, "--policy")
    policy = json.loads(inspected)
    assert policy["$schema"] == "urn:fortress:derived:v1:python-hypothetical-environment-policy"
    assert policy["canonical_conformance"] == "NOT_EVALUATED"
    assert policy["ownership"] is None and policy["authored_policy"] is None
    assert policy["hypothetical_receipt"] == report
    return {"status": "PASS", "receipt": "sha256:" + distribution.digest(receipt),
            "unowned_policy_receipt": "sha256:" + distribution.digest(inspected),
            "stale_scope_refused": True}


def selected_go_environment_worker(run, exe, slot, manifest, results):
    """Exercise the exact packaged environment-read protocol in a clean working directory."""
    attachment = manifest["build"].get("native_go_filesystem")
    if attachment is None or attachment.get("format") not in (
            distribution.GO_STANDARD_OPERATION_FORMAT, distribution.GO_WORKSPACE_LEGACY,
            distribution.GO_WORKSPACE_FORMAT):
        return {"status": "UNAVAILABLE", "reason": "Packaged environment-read protocol unavailable"}
    assert attachment["protocols"][:2] == ["observe-go-filesystem-v1", "observe-go-environment-read-v1"]
    worker = attachment["worker"]
    path = slot / worker["path"]
    size, stamp = distribution.hash_file(path)
    assert (size, stamp) == (worker["bytes"], worker["sha256"])
    assert worker == next(row for row in manifest["files"] if row["path"] == worker["path"])

    project = results / "isolated go environment project"
    project.mkdir()
    call = b'os.LookupEnv("FORTRESS_INSTALLATION_PROBE")'
    text = b'package specimen\nimport "os"\nfunc observe() (string, bool) { return ' + call + b' }\n'
    (project / "fixture.go").write_bytes(text)
    before = snapshot(project)
    # The standalone os mode embeds the original archive map. Only workspace
    # requests use the extra context and net compiler definitions.
    library = attachment["library"]
    _, _, package, exports, generated, _, _ = distribution.GO_FILESYSTEM_PINS[attachment["target"]]
    assert library["generated_asset_ref"] == generated and library["package_source_ref"] == package
    record = {
        "$schema": "urn:fortress:host:v1:go-environment-read-registration",
        "schema_version": 1,
        "executable": str(path),
        "executable_sha256": "sha256:" + stamp,
        "toolchain": attachment["sdk"]["version"],
        "package_source_ref": library["package_source_ref"],
        "export_set_ref": exports,
        "preparation": distribution.GO_FILESYSTEM_RECIPE,
    }
    registration = results / "go-environment-registration.json"
    registration.write_text(json.dumps(record), encoding="utf-8")
    target = attachment["target"].split("-", 1)[0]
    mode = ("psm", "--observe-go-environment-read", project)
    args = (".", "fixture.local/environment", "go1.22", target, "amd64")
    observed = run(exe, *mode, registration, *args)
    assert observed == run(exe, *mode, registration, *args)
    report = json.loads(observed)
    assert report["$schema"] == "urn:fortress:derived:v1:go-environment-read-effects"
    assert report["runtime_execution"] == "NOT_RUN"
    assert report["canonical_finding_or_certificate"] == "NOT_ISSUED"
    assert report["native"]["source"] == {"path": "fixture.go", "sha256": "sha256:" + before["fixture.go"]}
    effects = report["effects"]
    assert effects["upper_bound"] == {"state": "UNKNOWN"}
    [site] = effects["sites"]
    assert text[site["start_byte"]:site["end_byte"]] == call
    assert site["disposition"]["operation"] == "go_os_lookup_env"
    assert site["disposition"]["effects"] == ["environment.read"]
    stale = results / "stale-go-environment-registration.json"
    stale.write_text(json.dumps(record | {"export_set_ref": "sha256:" + "0" * 64}), encoding="utf-8")
    assert run(exe, *mode, stale, *args, success=(2,)) == b""
    swapped = results / "swapped-go-environment-registration.json"
    swapped.write_text(json.dumps(record | {"preparation": distribution.GO_WORKSPACE_LIBRARY_RECIPE}), encoding="utf-8")
    assert run(exe, *mode, swapped, *args, success=(2,)) == b""
    if library["preparation"] == distribution.GO_WORKSPACE_LIBRARY_RECIPE:
        assert library["export_set_ref"] != exports
        mixed = results / "workspace-exports-in-standalone-mode.json"
        mixed.write_text(json.dumps(record | {"export_set_ref": library["export_set_ref"]}), encoding="utf-8")
        assert run(exe, *mode, mixed, *args, success=(2,)) == b""
    assert snapshot(project) == before
    return {"status": "PASS", "worker": "sha256:" + stamp, "protocol": attachment["protocols"][1],
            "observation": "sha256:" + distribution.digest(observed), "source_unchanged": True,
            "stale_exports_refused": True}


def check_go_interface_calls(run, exe, project, args):
    """Distinguish an exact boxed receiver from dynamic dispatch and wrappers."""
    (project / "src/invoke.go").write_bytes(b'''package sample
type Action interface { Apply() int }
type TallyBox struct { N int }
func (c *TallyBox) Apply() int { c.N = 42; return c.N }
type FixedAction struct{}
func (FixedAction) Apply() int { return 7 }
type Outer struct{ FixedAction }
func Known(c *TallyBox) int { var action Action = c; return action.Apply() }
func Value() int { var action Action = FixedAction{}; return action.Apply() }
func Unknown(action Action) int { return action.Apply() }
func Either(c *TallyBox, b bool) int { var action Action = c; if b { action = FixedAction{} }; return action.Apply() }
func Promoted() int { var action Action = Outer{}; return action.Apply() }
func Adapted() int { var action Action = &FixedAction{}; return action.Apply() }
func Merged(c, d *TallyBox, b bool) int { var action Action = c; if b { action = d }; return action.Apply() }
func MaybeNil(c *TallyBox, b bool) int { var action Action; if b { action = c }; return action.Apply() }
''')
    before = snapshot(project)
    [graph] = json.loads(run(exe, *args))["native_graphs"]
    symbols = {row["id"]: row for row in graph["symbols"]}
    invokes = {symbols[row["caller"]]["name"]: row for row in graph["calls"]
               if row["site"]["path"] == "src/invoke.go"}
    assert set(invokes) == {"Known", "Value", "Unknown", "Either", "Promoted", "Adapted", "Merged", "MaybeNil"}
    for name, line in (("Known", 4), ("Value", 6), ("Merged", 4)):
        assert invokes[name]["resolution"] == "STATIC_INTERFACE_METHOD"
        method = symbols[invokes[name]["callee"]]
        assert method["name"] == "Apply" and method["declaration"]["start_line"] == line
    for name in ("Unknown", "Either", "Promoted", "Adapted", "MaybeNil"):
        assert invokes[name]["resolution"] == "UNRESOLVED_INTERFACE_DISPATCH"
        assert invokes[name].get("callee") is None
    assert snapshot(project) == before


def check_go_contract_coverage(run, exe, project, registration, document):
    """Separate proved returns and effects from missing and open claims."""
    source = project / "src/sample.go"
    original = source.read_bytes()
    body = b"""package sample
func Ready() bool { return true }
type Predicate func() bool
func Relay() bool { var f Predicate = Ready; return f() }
"""
    functions = [dict(symbol="go_function:v1:example.test/sample##" + name, requires=[],
                      ensures=[{"return": True, "domain": {"kind": "boolean", "include": [True]}}],
                      state_requires=[], state_ensures=[], effects={"allowed": []})
                 for name in ("Ready", "Relay")]

    def states():
        audit = json.loads(run(exe, "audit", project, "--go-host", registration,
                               "--format", "json", success=(1,)))
        rules = {row["rule_id"]: row["state"] for row in audit["rules"]}
        assert rules["ARCH-SEMANTIC-001"] == "FAILED"  # inherited Rust denial
        return rules["PROGRAM-DOMAIN-001"], rules["PROGRAM-EFFECT-001"]

    try:
        source.write_bytes(body)
        document("function_contracts", 6, functions=functions)
        assert states() == ("PASSED", "PASSED")
        source.write_bytes(body.replace(b"return true", b"return false"))
        assert states() == ("FAILED", "PASSED")
        source.write_bytes(body.replace(b"return f()", b"return !f()"))
        assert states() == ("FAILED", "PASSED")
        source.write_bytes(body.replace(b"func Relay() bool { var f Predicate = Ready;",
                                        b"var Callback Predicate = Ready\nfunc Relay() bool { f := Callback;"))
        assert states() == ("UNSUPPORTED", "UNSUPPORTED")
        source.write_bytes(body)
        functions[1]["effects"] = None
        document("function_contracts", 6, functions=functions)
        assert states() == ("PASSED", "UNSUPPORTED")
    finally:
        source.write_bytes(original)


def check_go_literal_effects(graph, summaries):
    symbols = {s["id"]: s for s in graph["symbols"]}
    ids = {s["name"]: s["id"] for s in graph["symbols"] if s["kind"] in ("FUNCTION", "METHOD")}
    bound = [c for c in graph["calls"] if c["resolution"] == "STATIC_FUNCTION_LITERAL"]
    assert sorted((c["site"]["path"], c["site"]["start_line"], c["activation"]) for c in bound) == [
        ("src/closures.go", 2, "ORDINARY"), ("src/closures.go", 3, "ORDINARY"),
        ("src/closures.go", 4, "DEFERRED"), ("src/closures.go", 5, "GOROUTINE"),
        ("src/closures.go", 6, "DEFERRED"), ("src/closures.go", 6, "ORDINARY"),
        ("src/closures.go", 9, "ORDINARY"), ("src/closures.go", 10, "DEFERRED"),
        ("src/closures.go", 11, "ORDINARY"), ("src/closures.go", 12, "DEFERRED"),
        ("src/closures.go", 12, "ORDINARY"), ("src/closures.go", 13, "ORDINARY"),
        ("src/results.go", 6, "DEFERRED"),
    ]
    assert all(symbols[c["callee"]]["kind"] == "FUNCTION_LITERAL" for c in bound)
    for name in ("Inline", "Captured", "Delayed", "Concurrent", "Nested"):
        summary = summaries[ids[name]]
        write, = [row for row in summary["effect_evidence"] if row["effect"] == "owned_state_write"]
        chain = write["call_chain"]
        assert chain[0] == ids[name] and chain[-1] == ids["Inc"]
        assert len(chain) == (4 if name == "Nested" else 3)
        assert all(symbols[item]["kind"] == "FUNCTION_LITERAL" for item in chain[1:-1])
    for name in ("Unused", "Uncertain"):
        assert "owned_state_write" not in summaries[ids[name]]["transitive_effects"]
    assert summaries[ids["Uncertain"]]["uncertainty"]
    for name, effect, depth in (("WriteOwned", "owned_state_write", 2),
                                ("ReadOwned", "owned_state_read", 2),
                                ("CaptureWrite", "receiver_state_write", 2),
                                ("CaptureNested", "receiver_state_read", 3)):
        summary = summaries[ids[name]]
        assert effect not in summary["direct_effects"]
        evidence, = [row for row in summary["effect_evidence"] if row["effect"] == effect]
        chain = evidence["call_chain"]
        assert len(chain) == depth and chain[0] == ids[name]
        assert all(symbols[item]["kind"] == "FUNCTION_LITERAL" for item in chain[1:])
    assert "receiver_state_write" not in summaries[ids["CaptureRebound"]]["transitive_effects"]
    assert summaries[ids["CaptureRebound"]]["uncertainty"]
    for name in ("CaptureWrite", "CaptureNested", "CaptureRebound"):
        assert summaries[ids[name]]["output_receiver_state"] == {"kind": "UNKNOWN"}


def check_go_receiver_states(run, exe, project, registration, args):
    """Exercise final stores, incomplete evidence and receiver alias controls."""
    config = project / "__fortress/.fsconfig"
    policy = json.loads(config.read_bytes())
    policy["logical_modules"][0]["bindings"].insert(0, {"kind":"directory","path":"authoring/sample"})
    config.write_bytes(distribution.canonical(policy))
    authored = project / "authoring/sample/data"
    authored.mkdir(parents=True)
    def document(name, version, **body):
        data = {"$schema": f"urn:fortress:schema:v{version}:" + name.replace("_", "-"),
                "schema_version": version, **body}
        (authored / (name + ".json")).write_bytes((json.dumps(data, indent=2) + "\n").encode())

    check_go_contract_coverage(run, exe, project, registration, document)
    (project / "src/closures.go").write_bytes(b'''package sample
func Inline() { func() { Inc() }() }
func Captured(b bool) { f := func() { if b { Inc() } }; f() }
func Delayed() { defer func() { Inc() }() }
func Concurrent() { go func() { Inc() }() }
func Nested() { func() { defer func() { Inc() }() }() }
func Unused() { _ = func() { Inc() } }
func Uncertain(b bool) { f := func() { Inc() }; if b { f = func() {} }; f() }
func WriteOwned() { func() { Current.N = 1 }() }
func ReadOwned() { defer func() { _ = Current.N }() }
func (g *Gate) CaptureWrite() { f := func() { g.Open = true }; f() }
func (g *Gate) CaptureNested() { func() { defer func() { _ = g.Open }() }() }
func (g *Gate) CaptureRebound() { f := func() { g.Open = true }; g = &Gate{}; f() }
''')
    (project / "src/gate.go").write_bytes(b'''package sample
type Gate struct { Open, Dirty bool }
func (g *Gate) Unlock() { g.Open = false; g.Open = 2 + 3 == 5; g.Dirty = false }
func (g *Gate) Lock() { g.Open = false; g.Dirty = false }
func (g *Gate) Toggle() { g.Open = !g.Open }
func (g *Gate) Choose(v bool) { if v { g.Open = true }; g.Dirty = false }
func (g *Gate) Later() { defer g.Lock(); g.Open = true }
func (g Gate) Copy() { g.Open = true }
func (g *Gate) Replace(other *Gate) { g = other; g.Open = true }
func (g *Gate) Indirect(other *Gate) { g.Open = true; other.Open = false }
func (g *Gate) Incomplete() { g.Open = true }
func (g *Gate) Join(v bool) int { n := 0; if v { n++ }; g.Open = true; g.Dirty = false; return n }
func (g *Gate) Split(v bool) int { g.Open = true; g.Dirty = false; if v { return 1 }; return 0 }
func (g *Gate) Early(v bool) { if v { return }; g.Open = true; g.Dirty = false }
func (g *Gate) Rewrite(v bool) { g.Open = true; g.Dirty = false; if v { g.Open = false } }
func (g *Gate) Close(v bool) int { g.Open = false; g.Dirty = false; if v { return 1 }; return 0 }
func (g *Gate) Both(v bool) { g.Dirty = false; if v { g.Open = true; return }; g.Open = true }
func (g *Gate) Overwrite(v bool) { g.Dirty = false; if v { g.Open = true }; g.Open = false }
func (g *Gate) Repeat(n int) { g.Dirty = false; g.Open = false; for i := 0; i < n; i++ { g.Open = false } }
''')

    def state(name, opened):
        return dict(id=name, when=[dict(field=field, domain=dict(kind="boolean", include=[value]))
                                   for field, value in (("Dirty", False), ("Open", opened))])

    typ = "example.test/sample.Gate"
    document("state_contracts", 2, types=[dict(type="go_nominal:v1:" + typ,
             states=[state("STATE-CLOSED", False), state("STATE-OPEN", True)])])
    names = ["Both", "Choose", "Close", "Early", "Incomplete", "Indirect", "Join", "Later", "Lock",
             "Overwrite", "Repeat", "Replace", "Rewrite", "Split", "Toggle", "Unlock"]
    (project / "src/results.go").write_bytes(b'''package sample
var Branch bool
func Agree() bool { if Branch { return false }; return 2 + 3 == 4 }
func Disagree() bool { if Branch { return true }; return false }
func Lifted() bool { result := 2 + 3 == 5; return result }
func Deferred() bool { defer func() {}(); return true }
func Wrapped() bool { return Agree() }
func Dead() bool { if false { return false }; return true }
func DynamicResult() bool { return Branch }
func PureWrapper() bool { return Lifted() }
func Cycle() bool { return Cycle() }
func Arithmetic(x int) int { if x < 0 { return -x }; return x * 2 }
func Divide(x int) int { return 10 / x }
func Shift(x int) int { return 1 << x }
func Load(p *int) int { return *p }
func Panic() { panic("stop") }
func Negated() bool { return !Agree() }
type Predicate func() bool
func TypedWrapper() bool { var f Predicate = Agree; return f() }
func CopiedWrapper() bool { f := Lifted; return f() }
var Callback Predicate = Agree
func IndirectResult() bool { return Callback() }
''')
    functions = [
        dict(symbol=f"go_function:v1:example.test/sample#*{typ}#{name}", requires=[], ensures=[],
             state_requires=[], state_ensures=[dict(target="self", state="STATE-OPEN")], effects=None)
        for name in names]
    for name in ["Agree", "Dead", "Deferred", "Disagree", "DynamicResult", "Lifted", "TypedWrapper", "CopiedWrapper", "Wrapped"]:
        functions.append(dict(symbol="go_function:v1:example.test/sample##" + name, requires=[],
                              ensures=[{"return": True, "domain": {"kind": "boolean", "include": [True]}}],
                              state_requires=[], state_ensures=[], effects={"allowed": []}))
    for name in ["Arithmetic", "Cycle", "Divide", "Load", "Panic", "PureWrapper", "Shift"]:
        functions.append(dict(symbol="go_function:v1:example.test/sample##" + name,
                              requires=[], ensures=[], state_requires=[], state_ensures=[],
                              effects={"allowed": []}))
    for name in ("Negated", "IndirectResult"):
        functions.append(dict(symbol="go_function:v1:example.test/sample##" + name, requires=[],
                              ensures=[], state_requires=[], state_ensures=[], effects=None))
    facet = "FLOW-CONFIDENTIALITY"
    policy_path = project / "__fortress/governance/information_flow_policy.json"
    policy_path.parent.mkdir(parents=True, exist_ok=True)
    policy = {"$schema": "urn:fortress:schema:v1:information-flow-policy", "schema_version": 1,
              "facets": [dict(id=facet, direction="higher_is_more_restricted", levels=["PUBLIC", "SECRET"])]}
    policy_path.write_bytes((json.dumps(policy, indent=2) + "\n").encode())
    target = dict(target={"kind": "return"}, facet=facet)
    for function in functions:
        name = function["symbol"].split("#")[-1]
        if name in ("Agree", "Wrapped", "TypedWrapper", "Negated", "IndirectResult"):
            function["information_flow"] = dict(
                sources=[dict(target, level="SECRET")] if name == "Agree" else [],
                requires=[] if name == "Agree" else [dict(target, maximum="PUBLIC")],
                ensures=[], transforms=[])
    document("function_contracts", 6, functions=sorted(functions, key=lambda row: row["symbol"]))
    before = snapshot(project)
    semantic = json.loads(run(exe, "semantic", project, "--go-host", registration,
                              "--format", "json", success=(1,)))
    returns = {row["provenance"]["line"]: row["possible_domain"]["values"]
               for row in semantic["checks"] if row["provenance"]["path"] == "src/results.go"}
    both = [False, True]
    assert returns == {3: [False], 4: both, 5: [True], 6: both, 7: [False], 8: [True], 9: both,
                       19: [False], 20: [True]}
    report = json.loads(run(exe, "state-effect", project, "--go-host", registration,
                            "--format", "json", success=(1,)))
    assert sorted(f["line"] for f in report["violations"]) == [4, 16, 18, 19]
    for failure in report["violations"]:
        assert failure["rule_id"] == "PROGRAM-STATE-001" and failure["counter_states"] == ["STATE-CLOSED"]
        assert failure["path"] == "src/gate.go"
    assert report["coverage"]["exact_states"] == 8 and report["coverage"]["unknown_states"] == 11
    assert report["coverage"]["state_postcondition_checks"] == 8
    [graph] = json.loads(run(exe, *args))["native_graphs"]
    results = {row["name"]: row["id"] for row in graph["symbols"]
               if row["declaration"]["path"] == "src/results.go"}
    summaries = {row["symbol"]: row for row in report["summaries"]}
    check_go_literal_effects(graph, summaries)
    proved = {"Arithmetic", "Lifted", "Dead", "PureWrapper", "CopiedWrapper"}
    opaque = {"Agree", "Deferred", "Disagree", "DynamicResult", "Wrapped", "TypedWrapper", "Cycle",
              "Divide", "Load", "Panic", "Shift"}
    assert report["semantic_version"] == "5.4.0"
    lock, = [item for item in graph["symbols"] if item["name"] == "Lock"]
    assert summaries[lock["id"]]["direct_effects"] == ["receiver_state_write", "may_panic"]
    for name in proved | opaque:
        summary = summaries[results[name]]
        assert (summary["effects"] == "PROVEN") == (name in proved), (name, summary)
        assert bool(summary["uncertainty"]) == (name in opaque), (name, summary)
    flow = json.loads(run(exe, "information-flow", project, "--go-host", registration,
                          "--format", "json", success=(1,)))
    assert sorted((row["line"], row["symbol"]) for row in flow["violations"]) == [
        (7, results["Wrapped"]), (17, results["Negated"]), (19, results["TypedWrapper"])]
    assert all(row["contradicting_levels"] == ["SECRET"] and row["path"] == "src/results.go"
               for row in flow["violations"])
    coverage = flow["coverage"]
    assert coverage["declared_sinks"] == 4 and coverage["sink_checks"] == 3 and coverage["unknown_sinks"] == 1
    summaries = {row["symbol"]: row for row in flow["summaries"]}
    [label] = summaries[results["Negated"]]["return_labels"]
    assert label["level"] == "SECRET" and label["origin"].startswith(results["Agree"] + ":")
    assert summaries[results["IndirectResult"]]["sink_verification"] == "UNKNOWN"
    assert not summaries[results["IndirectResult"]]["return_labels"]
    options = (project, "--go-host", registration, "--format", "json")
    audit = json.loads(run(exe, "audit", *options, success=(1,)))
    assert "PROGRAM-INFOFLOW-001" in {item["rule_id"] for item in audit["findings"]}
    for command in ("check", "findings"):
        assert json.loads(run(exe, command, *options, success=(1,))) == audit
    folder = project.parent / "workspace-projections"
    manifest = json.loads(run(exe, "projections", *options, "--output-dir", folder))
    assert manifest["execution"] == "NOT_RUN" and manifest["certification"] == "NOT_ISSUED"
    assert json.loads((folder / "information_flow_analysis.json").read_bytes()) == flow
    assert snapshot(project) == before


def check_go_manifest_selection(run, exe, project, args, original):
    """The same packages survive comments, but the observation identities must change."""
    work = project / "go.work"
    module = project / "src/go.mod"
    before = work.read_bytes(), module.read_bytes()
    try:
        work.write_bytes(b"// workspace\r\ngo 1.22\r\nuse ./src // local\r\n")
        module.write_bytes("// α\nmodule example.test/sample // selected\ngo 1.22\n".encode())
        expected = snapshot(project)
        observed = json.loads(run(exe, *args))
        assert snapshot(project) == expected
        [old], [new] = original["native_graphs"], observed["native_graphs"]
        assert old != new and set(original["languages"]) == set(observed["languages"])
        def calls(graph):
            return sorted((call["site"]["start_line"], call["resolution"]) for call in graph["calls"])
        assert calls(old) == calls(new)
        module.write_bytes(module.read_bytes() + b"replace example.test/pkg => ../outside\n")
        expected = snapshot(project)
        assert run(exe, *args, success=(2,)) == b"" and snapshot(project) == expected
    finally:
        work.write_bytes(before[0])
        module.write_bytes(before[1])


def selected_go_workspace_worker(run, exe, slot, manifest, results):
    """Check compiler-bound Go calls alongside the installed Rust fixture."""
    attachment = manifest["build"].get("native_go_filesystem")
    if attachment is None or attachment["format"] not in (
            distribution.GO_WORKSPACE_LEGACY, distribution.GO_WORKSPACE_FORMAT):
        return {"status": "UNAVAILABLE", "reason": "No packaged workspace collector"}
    worker = attachment["worker"]
    path = slot / worker["path"]
    assert distribution.hash_file(path) == (worker["bytes"], worker["sha256"])
    project = results / "go workspace project"
    sample(project)
    config = project / "__fortress/.fsconfig"
    policy = json.loads(config.read_bytes())
    policy["observation_exclusions"] = []
    config.write_bytes(distribution.canonical(policy))
    workspace = (b"go 1.22\r\n\r\nuse ./src\r\n" if attachment["format"] == distribution.GO_WORKSPACE_FORMAT
                 else b"go 1.22\n\nuse (\n ./src\n)\n")
    (project / "go.work").write_bytes(workspace)
    (project / "src/go.mod").write_bytes(b"module example.test/sample\n\ngo 1.22\n")
    source = project / "src/sample.go"
    source.write_bytes(b'package sample\nimport "errors"\nfunc Failure() error { return errors.New("x") }\n')
    if attachment["format"] == distribution.GO_WORKSPACE_FORMAT:
        contract = project / "_data/logical_modules/semantic_scope/contract.json"
        intent = json.loads(contract.read_bytes())
        intent["semantic_policy"]["effects"]["deny"].append("filesystem.write")
        contract.write_bytes((json.dumps(intent, indent=2) + "\n").encode())
        source.write_bytes(source.read_bytes() + b'''
func Bound() error { makeError := errors.New; return makeError("x") }
func Dynamic(other func(string) error, choose bool) error {
    makeError := errors.New
    if choose { makeError = other }
    return makeError("x")
}
type Counter struct { N int }
var Current Counter
func Inc() { Current.N++ }
func (c Counter) Read() int { return c.N }
func (c Counter) CopyOnly() { c.N = 1 }
func (c *Counter) Write() { c.N = 2 }
func (c *Counter) Replace(p *Counter) { c = p; c.N = 3 }
func Address() *int { return &Current.N }
func Unreachable() { if false { Current.N = 4 } }
func UnreachableCall() { if false { Inc() } }
''')
    before = snapshot(project)
    registration = results / "workspace-registration.json"
    registration.write_text(json.dumps({
        "$schema": "urn:fortress:host:v9:go-workspace-collector-registration",
        "schema_version": 9, "executable": str(path), "executable_sha256": "sha256:" + worker["sha256"],
        "toolchain": attachment["sdk"]["version"],
        "build_context": {"compiler": "gc", "release_minor": 22, "cgo_enabled": False,
                          "test_mode": "PRODUCTION_ONLY", "custom_tags": [], "tool_tags": ["amd64.v1"]},
    }), encoding="utf-8")
    args = ("psm", "--compile-go-workspace-v9", project, registration, "go.work",
            "example.test/sample", attachment["target"].split("-")[0], "amd64")
    data = run(exe, *args)
    model = json.loads(data)
    assert set(model["languages"]) == {"rust", "go"}
    [graph] = model["native_graphs"]
    ordered = sorted(graph["calls"], key=lambda row: row["site"]["start_line"])
    if attachment["format"] == distribution.GO_WORKSPACE_FORMAT:
        call, bound, dynamic, dead = ordered
        assert dead["constant_unreachable"] and dead["callee"]
        assert all("constant_unreachable" not in row for row in (call, bound, dynamic))
        assert bound["standard_function"] == call["standard_function"]
        assert bound["standard_function"]["name"] == "New"
        assert dynamic.get("standard_function") is None
        names = {symbol["id"]: symbol["name"] for symbol in graph["symbols"]}
        accesses = sorted((names[row["symbol"]], row["field"], row["receiver"], row["read"], row["write"])
                          for row in graph["state_accesses"])
        assert accesses == [("Inc", "N", False, True, True), ("Read", "N", True, True, False),
                            ("Write", "N", True, False, True)]
        # The Rust fixture deliberately violates the filesystem.read denial.
        projections = [json.loads(run(exe, command, project, "--go-host", registration, "--format", "json",
                                      success=(status,)))
                       for command, status in (("semantic", 0), ("state-effect", 0), ("semantic-conformance", 1))]
        assert projections[2]["summary"]["modules_failed"] == 1
        assert len({row["psm_digest"] for row in projections}) == 1
        assert any(row["symbol"] in names and "owned_state_write" in row["direct_effects"]
                   for row in projections[1]["summaries"])
        fields = {names[row["symbol"]]: (row["field_reads"], row["field_writes"])
                  for row in projections[1]["summaries"] if row["symbol"] in names and row["stateful"]}
        assert fields == {"Inc": (["N"], ["N"]), "Read": (["N"], []), "Write": ([], ["N"])}
        selection = ("--root", project, "--go-host", registration, "--format", "json")
        base = json.loads(run(exe, "overlay", "base", *selection))
        operations = results / "go-migration-operations.json"
        operations.write_bytes(b"[]")
        plan = json.loads(run(exe, "migrate", "preview", *selection, "--operations", operations))
        assert plan["base_state_ref"] == plan["target_state_ref"] == base["base_state_ref"]
        assert len(plan["validation_facts"]["EVALUATION_COMPLETED"]["evidence_refs"]) == 1
        original = source.read_bytes()
        change = original.replace(b'import "errors"', b'import ("errors"; "os")')
        change += b'func Try(path string) error { return os.WriteFile(path, nil, 0600) }\n'
        change += b'''func Read(path string) ([]byte,error) { os.ReadFile(path); return os.ReadFile(path) }
func Indirect(path string) ([]byte,error) { read := os.ReadFile; return read(path) }
func List(path string) ([]os.DirEntry,error) { return os.ReadDir(path) }
type localFS struct{}
func (localFS) ReadFile(string) ([]byte,error) { return nil,nil }
func Shadow(os localFS, path string) ([]byte,error) { return os.ReadFile(path) }
func DynamicRead(read func(string) ([]byte,error), path string) ([]byte,error) { return read(path) }
func Dead(path string) { if false { os.ReadFile(path) } }
func EnvGet(key string) string { get := os.Getenv; return get(key) }
func EnvList() []string { return os.Environ() }
func EnvSet(key string) error { set := os.Setenv; return set(key, "fixture") }
func EnvUnset(key string) error { return os.Unsetenv(key) }
func EnvClear() { os.Clearenv() }
func (localFS) Getenv(string) string { return "local" }
func EnvShadow(os localFS) string { return os.Getenv("key") }
func EnvDynamic(get func(string) string) string { return get("key") }
func EnvDead() { if false { os.Clearenv() } }
'''
        request = results / "go-overlay-request.json"
        request.write_bytes(distribution.canonical({
            "schema_version": 1, "base_source_ref": base["base_source_ref"], "context_ref": base["context_ref"],
            "operations": [{"kind": "REPLACE_FILE", "path": "src/sample.go",
                            "preimage": list(original), "postimage": list(change)}],
        }))
        proposal_bytes = run(exe, "overlay", "evaluate", *selection, "--request", request)
        proposal = json.loads(proposal_bytes)
        assert proposal["status"] == "PROPOSED" and proposal["actual_state"] is False
        lifecycle = proposal["finding_lifecycle"]
        [prior] = lifecycle["base_raw_findings"]
        assert prior["location"]["path"] == "src/lib.rs"
        predicted = lifecycle["predicted_raw_findings"]
        assert len(predicted) == len({row["finding_id"] for row in predicted}) == 6
        assert sum(row["finding_id"] == prior["finding_id"] for row in predicted) == 1
        go = [row for row in predicted if row["location"]["path"] == "src/sample.go"]
        assert len(go) == 5 and all(row["enforcement_eligibility"] == "BLOCK_SUPPORTED" for row in go)
        for operation, effect, count in (("WriteFile", "write", 1), ("ReadFile", "read", 3), ("ReadDir", "read", 1)):
            assert sum(f"filesystem.{effect}" in row["message"] and f"::os::{operation}:" in row["message"]
                       for row in go) == count
        assert "state-effect" in proposal["affected_analysis"]["affected_projections"]
        retained = results / "go-overlay-proposal.json"
        retained.write_bytes(proposal_bytes)
        source.write_bytes(change)
        try:
            match = json.loads(run(exe, "overlay", "reconcile", *selection, "--proposal", retained))
            assert match["status"] == "EXACT_MATCH_UNVERIFIED" and match["actual_state"] is False
            assert match["observed_state_ref"] == proposal["predicted_state_ref"]
            assert not match["certification_ref"]
            [edited] = json.loads(run(exe, *args))["native_graphs"]
            symbols = {row["id"]: row["name"] for row in edited["symbols"]}
            state = json.loads(run(exe, "state-effect", project, "--go-host", registration, "--format", "json"))
            environment = {symbols[row["symbol"]]: [e for e in row["direct_effects"] if e.startswith("environment.")]
                           for row in state["summaries"] if symbols.get(row["symbol"], "").startswith("Env")}
            assert environment == {
                "EnvGet": ["environment.read"], "EnvList": ["environment.read"],
                "EnvSet": ["environment.write"], "EnvUnset": ["environment.write"],
                "EnvClear": ["environment.write"], "EnvShadow": [], "EnvDynamic": [], "EnvDead": [],
            }, environment
        finally:
            source.write_bytes(original)
    else:
        [call] = ordered
    assert call["resolution"] == "UNRESOLVED_DECLARATION" and call["callee"] is None
    assert "STANDARD_LIBRARY_IMPORTS_TYPED_FROM_PINNED_EXPORTS" in graph["limitations"]
    assert snapshot(project) == before
    if attachment["format"] == distribution.GO_WORKSPACE_FORMAT:
        check_go_manifest_selection(run, exe, project, args, model)
        check_go_receiver_states(run, exe, project, registration, args)
        check_go_interface_calls(run, exe, project, args)
    source.write_bytes(source.read_bytes().replace(b'New("x")', b'New(1)'))
    assert run(exe, *args, success=(2,)) == b""
    return {"status": "PASS", "model": "sha256:" + distribution.digest(data),
            "worker": "sha256:" + worker["sha256"], "invalid_call_refused": True}


def execute(package, results, history=None, go_tool=None, command_cases=None):
    results.mkdir()
    transfer = results / "received"
    transfer.mkdir()
    archive, = sorted(package.glob("fortress-*.zip"))
    for asset in (archive,package/"manifest.json",package/"manifest.sha256",package/"install.py"):
        shutil.copyfile(asset,transfer/asset.name)
    archive = transfer / archive.name
    manifest_file = transfer / "manifest.json"
    raw = manifest_file.read_bytes()
    expected = (transfer/"manifest.sha256").read_text().strip()
    assert distribution.digest(raw) == expected
    m = distribution.verify(archive, raw)
    assert distribution.hash_file(transfer/"install.py")[1] == m["build"]["installer_sha256"]
    store = results / "User applications - 安装"
    cwd = results / "unrelated working dir"
    cwd.mkdir()
    root = results / "independent project"
    sample(root)
    starting = snapshot(root)
    # Windows system DLL resolution and Linux glibc do not require development tools.
    env = {key:os.environ[key] for key in ("SystemRoot","WINDIR","TEMP","TMP","TMPDIR","USERPROFILE","HOME")
           if key in os.environ}
    env["PATH"] = str(cwd)
    env["PYTHONDONTWRITEBYTECODE"] = "1"

    def run(executable,*args,success=(0,),environment=env,timeout=120):
        r = subprocess.run([str(executable),*map(str,args)],cwd=cwd,env=environment,
                           stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout,check=False)
        assert r.returncode in success,(r.returncode,r.stderr[-4000:],r.stdout[-3000:])
        return r.stdout

    args = ("-I","-B", transfer/"install.py", "install", archive, manifest_file, store,
            "--manifest-sha256", expected)
    slot = Path(json.loads(run(sys.executable,*args))["slot"])
    assert json.loads(run(sys.executable,*args))["slot"] == str(slot)
    exe = slot / "bin" / distribution.executable_name()
    assert distribution.hash_file(exe)[1] == next(x["sha256"] for x in m["files"] if x["path"]==exe.relative_to(slot).as_posix())
    assert run(exe,"--version").decode().strip() == "fortress " + m["product_version"]
    sdk = slot / "share/fortress/sdk"
    extensions = {}
    for family, example in (
        ("layout", "layout_extension_example_v1.json"),
        ("provider", "evidence_adapter_example_v1.json"),
    ):
        fixtures = sdk / family
        report = results / f"{family}-extension-kit.json"
        options = () if family == "layout" else ("--collector", fixtures/"example_evidence_collector.py",
                                                 "--support", fixtures)
        run(sys.executable, "-I", "-B", sdk/"extension_conformance.py", family, "--executable", exe,
            "--fixtures", fixtures, "--example", fixtures/example, "--work-root", results,
            "--report", report, *options)
        tested = json.loads(report.read_bytes())
        assert tested["status"] == "PASS" and tested["executable"] == "sha256:" + distribution.hash_file(exe)[1]
        extensions[family] = tested["counts"]
    cli = json.loads(run(exe,"status","--format","json",root))
    observed = protocol(exe,root,cwd,env)
    assert cli["state_ref"] == observed["state_ref"] and cli["result"]==observed["result"]
    assert cli["result"]["data"]["actual_authority"]["configuration"] == "DECLARED"
    doctor = json.loads(run(exe,"doctor","--format","json",root))
    assert doctor["operational_state"]=="COMPLETED"
    explanation = json.loads(run(exe,"explain","rule:ARCH-SEMANTIC-001","--format","json",root,success=(0,1,2)))
    assert explanation["actual_source_ref"] == observed["actual_source_ref"]
    audit = json.loads(run(exe,"audit","--format","json",root,success=(0,1,2)))
    assert "filesystem.read" in json.dumps(audit)
    edition = json.loads(run(exe,"upgrade","inspect","--root",root,"--format","json"))
    assert edition["edition"]["edition"] == json.loads((root/"contract.json").read_bytes())["ecosystem"]["standard"]["edition"]
    assert edition == json.loads(run(exe,"upgrade","inspect","--root",root,"--format","json"))
    malformed = cwd/"malformed-bundle.zip"
    malformed.write_bytes(b"invalid portable evidence")
    predicate = "https://example.invalid/fortress/assurance/v1"
    verified = run(exe,"bundle","verify",malformed,"--predicate-type",predicate,
                   environment=env | {"FORTRESS_VERIFIER_PYTHON":sys.executable},success=(1,2))
    assert json.loads(verified).get("integrity") != "VERIFIED"
    no_python = run(exe,"bundle","verify",malformed,"--predicate-type",predicate,
                    environment=env | {"FORTRESS_VERIFIER_PYTHON":str(cwd/"absent-python")},success=(1,2))
    assert json.loads(no_python)["error"]["code"] == "VERIFIER_UNAVAILABLE"
    independent = run(sys.executable,"-I","-B",slot/"share/verify_bundle.py",malformed,
                      "--predicate-type",predicate,success=(1,2))
    assert json.loads(independent).get("integrity") != "VERIFIED"
    evidence_state = "malformed or unavailable refused"
    if history is not None:
        portable = cwd / "selected-history"
        shutil.copytree(history, portable)
        checked = json.loads(run(sys.executable,"-I","-B",slot/"share/verify_bundle.py",portable,
                                 "--predicate-type",predicate))
        through_cli = json.loads(run(exe,"bundle","verify",portable,"--predicate-type",predicate,
                                     environment=env | {"FORTRESS_VERIFIER_PYTHON":sys.executable}))
        assert checked == through_cli and checked["integrity"] == "VERIFIED" and checked["authenticity"] == "UNVERIFIED"
        evidence_state = "selected historical integrity verified and malformed or unavailable refused"
    external_evidence = selected_external_evidence(run, exe, slot, results)
    python_worker = selected_python_worker(run, exe, slot, m, results)
    python_scalar = selected_python_scalar_worker(run, exe, slot, m, results, python_worker)
    python_environment = selected_python_environment_worker(run, exe, slot, m, results, python_worker)
    go_environment = selected_go_environment_worker(run, exe, slot, m, results)
    go_workspace = selected_go_workspace_worker(run, exe, slot, m, results)
    if go_tool is not None:
        def inspect(project, state, findings):
            return protocol(exe, project, cwd, env, state, findings)

        go_workspace["snapshot"] = qualify_go_snapshots(run, exe, slot, m, results, go_tool, snapshot, inspect)
    if command_cases is not None:
        go_workspace["commands"] = qualify_command_observations(
            run, exe, slot, m, results, command_cases, snapshot)
    native = results / "uninitialized project"
    (native/"src").mkdir(parents=True)
    (native/"src/lib.rs").write_bytes(b"pub fn original() -> u8 { 7 }\n")
    (native/"Cargo.toml").write_bytes(b'[package]\nname = "distribution_fixture"\nversion = "0.1.0"\nedition = "2024"\n')
    native_bytes = snapshot(native)
    proposal = cwd/"bootstrap.json"
    run(exe,"init",native,"--project-id","PF-DISTRIBUTION-FIXTURE","--display-name","Distribution Fixture","--output",proposal)
    # The system temp directory can be on a different volume from the fixture.
    storage = env | {"FORTRESS_EXECUTION_STORAGE_DIR": str(results / "migration-storage")}
    publication = publication_evidence(run, exe, slot, results, storage, predicate)
    observed_bootstrap = json.loads(run(exe,"init","apply",native,"--proposal",proposal,environment=storage))
    assert observed_bootstrap["certification"] == "NOT_ESTABLISHED"
    assert all(snapshot(native)[name] == digest for name,digest in native_bytes.items())
    assert snapshot(root)==starting
    (store/"unrelated-user-notes.txt").write_bytes(b"keep")
    (results/"installed-path.txt").write_text(str(exe),encoding="utf-8")
    (results/"result.json").write_text(json.dumps({"status":"PASS","manifest_sha256":expected,
        "source_commit":m["source_commit"],"target":m["target"],"installed_executable_sha256":distribution.hash_file(exe)[1],
        "fixture_source_ref":edition["source_ref"],"runtime_path":"isolated empty working directory",
        "source_unchanged":True,"bootstrap_preserved_source":True,"publication":publication,"mcp":"PASS","optional_verifier":evidence_state,
        "extension_kits":extensions,"external_evidence":external_evidence,
        "python_lexical_worker":python_worker,"python_scalar_worker":python_scalar,
        "python_environment_worker":python_environment,"go_environment_worker":go_environment,
        "go_workspace_worker":go_workspace},indent=2),encoding="utf-8")
    return slot


def retire(results):
    installed = Path((results/"installed-path.txt").read_text(encoding="utf-8"))
    slot = installed.parent.parent
    store = slot.parent
    manifest = (results/"received/manifest.sha256").read_text().strip()
    subprocess.run([sys.executable,"-I","-B",str(results/"received/install.py"),"remove",str(store),slot.name,
                    "--manifest-sha256",manifest],check=True,timeout=120)
    assert not slot.exists() and (store/"unrelated-user-notes.txt").read_bytes()==b"keep"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("package", type=Path)
    parser.add_argument("results", type=Path)
    parser.add_argument("--remove", action="store_true")
    parser.add_argument("--history", type=Path)
    parser.add_argument("--go-tool", type=Path, help="verify Go snapshots with the build-pinned external Go executable")
    parser.add_argument("--command-cases", type=Path,
                        help="trusted external positive, negative and unknown compiler fixtures")
    args = parser.parse_args()
    if args.remove:
        retire(args.results.resolve(strict=True))
    else:
        slot = execute(args.package.resolve(strict=True), args.results.resolve(), args.history,
                       args.go_tool.resolve(strict=True) if args.go_tool else None,
                       args.command_cases.resolve(strict=True) if args.command_cases else None)
        print(json.dumps({"status": "PASS", "slot": str(slot)}))
