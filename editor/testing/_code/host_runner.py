"""Qualify the VSIX runtime with a real VS Code Desktop extension host."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import subprocess
import sys
import zipfile


def write_json(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8", newline="\n")


def sample(root: Path) -> None:
    root.mkdir()
    (root / "src").mkdir()
    (root / "src" / "lib.rs").write_bytes(
        b'// unchanged file encoding\r\npub fn value() { let _ = std::fs::read("input"); }\r\n'
    )
    (root / "Cargo.toml").write_bytes(b'[package]\nname = "editor_fixture"\nversion = "0.1.0"\nedition = "2024"\n')
    root_id = "PF-EDITOR-FIXTURE"
    scope = "AF-EDITOR-FIXTURE-SCOPE-0001"
    policy = "_data/logical_modules/semantic_scope/contract.json"
    common: dict[str, object] = dict(provides=[], requires=[], relationships=[], constraints=[],
                                    guarantees=[], features=[], behavior=[])
    write_json(root / "contract.json", {
        "$schema": "urn:fortress:schema:v2:module-contract", "schema_version": 2,
        "id": root_id, "display_name": "Editor Fixture",
        "ecosystem": {"repository_grammar": 1, "standard": {
            "id": "STD-FORTRESS-ENGINEERING", "edition": "1.0.0-draft.2",
        }}, **common,
    })
    write_json(root / policy, {
        "$schema": "urn:fortress:schema:v3:module-contract", "schema_version": 3,
        "id": scope, "display_name": "Observed operations", **common,
        "semantic_policy": {
            "default": "UNDECLARED",
            "capabilities": {"allow": [], "deny": []},
            "effects": {"allow": [], "deny": ["filesystem.read"]},
        },
    })
    write_json(root / "__fortress" / ".fsconfig", {
        "$schema": "urn:fortress:schema:v4:project-configuration", "schema_version": 4,
        "observation_exclusions": [".git"], "assurance_profiles": [],
        "logical_modules": [{"module": scope, "contract": policy, "parent": root_id,
                             "bindings": [{"kind": "directory", "path": "src"}]}],
        "governance": {"default_layout": "native-logical-v1", "module_overrides": [],
                       "selected_profiles": [{"id": "GOV-FORTRESS-NATIVE", "version": "1.0.0",
                            "digest": "sha256:ac541bb1e1dd0f7f6ef6c8f1c1babcbe62c9a13cc507e74ad0058454baa7c475"}]},
    })


def extract_runtime(artifact: Path, destination: Path) -> None:
    destination.mkdir()
    with zipfile.ZipFile(artifact) as bundle:
        entries = bundle.infolist()
        assert len(entries) <= 40 and sum(entry.file_size for entry in entries) <= 1024**2
        for entry in entries:
            if not entry.filename.startswith("extension/") or entry.is_dir():
                continue
            mapped = PurePosixPath(entry.filename).parts[1:]
            assert mapped and all(part not in (".", "..") and ":" not in part and "\\" not in part for part in mapped)
            assert mapped[0] in ("package.json", "README.md", "readme.md", "out")
            if mapped[0] == "out":
                assert len(mapped) == 3 and mapped[1] == "_code" and mapped[2].endswith(".js")
            path = destination.joinpath(*mapped)
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as output:
                output.write(bundle.read(entry))
    assert (destination / "out/_code/extension.js").is_file()


def verify_installation(expected_runtime: Path, installed_runtime: Path) -> None:
    for member in expected_runtime.rglob("*"):
        if member.is_file():
            relative = member.relative_to(expected_runtime)
            installed = installed_runtime / relative
            if relative == Path("package.json"):
                expected = json.loads(member.read_bytes())
                actual = json.loads(installed.read_bytes())
                assert "__metadata" not in expected
                metadata = actual.pop("__metadata", {})
                assert isinstance(metadata, dict)
                assert expected == actual
            else:
                assert member.read_bytes() == installed.read_bytes()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--editor", type=Path, required=True)
    parser.add_argument("--fortress", type=Path, required=True)
    parser.add_argument("--stage", type=Path, required=True)
    parser.add_argument("--results", type=Path, required=True)
    parser.add_argument("--editor-cli", type=Path, help="install and remove the VSIX using the native editor CLI")
    parser.add_argument("--go-host", type=Path, help="pinned external Go workspace registration for native diagnostics and preview")
    parser.add_argument("--xvfb", action="store_true")
    parser.add_argument("--mode", choices=("both", "trusted", "restricted"), default="both")
    args = parser.parse_args()
    stage = args.stage.resolve(strict=True)
    results = args.results.resolve()
    root = Path(__file__).resolve().parents[3]
    assert not results.is_relative_to(root)
    results.mkdir()
    expected_runtime = results / "extension"
    vsix = stage / "fortress-development.vsix"
    extract_runtime(vsix, expected_runtime)
    runtime = expected_runtime
    environment = dict(os.environ, FORTRESS_EDITOR_TEST_EXECUTABLE=str(args.fortress.resolve(strict=True)))
    if args.editor_cli:
        cli = [str(args.editor_cli.resolve(strict=True)), "--user-data-dir", str(results / "installer-profile"),
               "--extensions-dir", str(results / "extensions")]
        subprocess.run([*cli, "--install-extension", str(vsix), "--force"], cwd=results,
                       env=environment, check=True, timeout=120)
        runtime, = (results / "extensions").glob("fortress-development.fortress-inspection-*")
        verify_installation(expected_runtime, runtime)
    control = stage / "out/testing/_code/host.js"
    assert control.is_file()
    modes = ("trusted", "restricted") if args.mode == "both" else (args.mode,)
    for mode in modes:
        workspace = results / mode
        sample(workspace)
        if mode == "trusted":
            second = results / "other-repository"
            sample(second)
            (second / "src/lib.rs").write_bytes(b"pub fn independent() {}\n")
            project = results / "inspection.code-workspace"
            folders = [{"path": workspace.name}, {"path": second.name}]
            environment.pop("FORTRESS_EDITOR_TEST_GO_HOST", None)
            if args.go_host:
                root = Path(__file__).resolve().parents[3]
                sys.path[:0] = [str(root / "testing/_code"), str(root / "cli/_code")]
                from go_snapshot_gate import go_snapshot_project
                go_snapshot_project(results / "go-negative", True)
                folders.append({"path": "go-negative"})
                environment["FORTRESS_EDITOR_TEST_GO_HOST"] = str(args.go_host.resolve(strict=True))
            write_json(project, {"folders": folders})
            workspace = project
        user_data = results / (mode + "-profile")
        write_json(user_data / "User/settings.json", {
            "workbench.startupEditor": "none", "security.workspace.trust.startupPrompt": "never",
            "security.workspace.trust.banner": "never", "extensions.autoUpdate": False,
            "update.mode": "none", "telemetry.telemetryLevel": "off", "chat.disableAIFeatures": True,
            "git.enabled": False, "extensions.autoCheckUpdates": False,
        })
        report = results / (mode + ".json")
        environment["FORTRESS_EDITOR_TEST_REPORT"] = str(report)
        environment["FORTRESS_EDITOR_TEST_RESTRICTED"] = "1" if mode == "restricted" else "0"
        params = [
            str(args.editor.resolve(strict=True)), str(workspace),
            "--extensionDevelopmentPath=" + str(runtime),
            "--extensionTestsPath=" + str(control),
            "--user-data-dir=" + str(user_data), "--extensions-dir=" + str(results / "extensions"),
            "--disable-extensions", "--disable-gpu", "--skip-welcome", "--skip-release-notes",
        ]
        if mode == "trusted":
            params.append("--disable-workspace-trust")
        if args.xvfb:
            xvfb = shutil.which("xvfb-run")
            assert xvfb
            params = [xvfb, "-a", *params]
        log_path = results / (mode + ".log")
        try:
            with log_path.open("xb") as log:
                subprocess.run(params, cwd=results, env=environment, stdout=log, stderr=subprocess.STDOUT,
                               check=True, timeout=480)
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
            with log_path.open("rb") as log:
                log.seek(max(0, log_path.stat().st_size - 8192))
                print(f"Desktop {mode} log tail: {log.read(8192)!r}", file=sys.stderr)
            raise
        assert json.loads(report.read_bytes())["status"] == "PASS"
    if args.editor_cli:
        subprocess.run([*cli, "--uninstall-extension", "fortress-development.fortress-inspection"],
                       cwd=results, env=environment, check=True, timeout=120)
        listing = subprocess.check_output([*cli, "--list-extensions"], cwd=results, env=environment, timeout=120)
        assert b"fortress-development.fortress-inspection" not in listing.lower().splitlines()
        write_json(results / "vsix-installation.json", {"status":"PASS","method":"native CLI install and removal"})
    print(results)


if __name__ == "__main__":
    main()
