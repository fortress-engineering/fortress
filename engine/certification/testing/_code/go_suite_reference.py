"""Independent native replay of the frozen Go 1.22 test transcript fixtures.

This script uses only Python's standard library and the installed Go toolchain.
It checks source reconstruction, frozen payload digests, fresh native execution,
and expected package/test outcomes without invoking Fortress producers.
"""

import hashlib
import json
import os
import pathlib
import subprocess
import sys
import tempfile


DATA = pathlib.Path(__file__).resolve().parent.parent / "_data"
FIXTURE = json.loads((DATA / "go_test_fixture_v1.json").read_text(encoding="utf-8"))


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def outcomes(raw):
    packages = {}
    tests = {}
    for line in raw.splitlines():
        event = json.loads(line)
        if event["Action"] not in ("pass", "fail", "skip"):
            continue
        package = event["Package"]
        test = event.get("Test")
        if test and "/" not in test:
            key = (package, test)
            if key in tests:
                raise AssertionError(f"duplicate terminal test: {key}")
            tests[key] = event["Action"].upper()
        elif not test:
            if package in packages:
                raise AssertionError(f"duplicate terminal package: {package}")
            packages[package] = event["Action"].upper()
    return packages, tests


def expected(variant):
    rows = FIXTURE["positive_tests" if variant == "positive" else "skip_tests"]
    return {(package, name): status for package, name, status in rows}


def check(raw, variant):
    packages, tests = outcomes(raw)
    assert packages == {name: "PASS" for name in FIXTURE["expected_packages"]}, packages
    assert tests == expected(variant), tests


def replay(go_executable, variant, scratch):
    with tempfile.TemporaryDirectory(prefix="fortress-go-tests-", dir=scratch) as directory, \
         tempfile.TemporaryDirectory(prefix="fortress-go-test-cache-", dir=scratch) as cache_directory:
        root = pathlib.Path(directory)
        for relative, content in FIXTURE["files"].items():
            path = root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8", newline="")
        if variant == "skip":
            change = FIXTURE["skip_variant"]
            (root / change["path"]).write_text(change["content"], encoding="utf-8", newline="")
        environment = os.environ.copy()
        environment["GOCACHE"] = cache_directory
        result = subprocess.run(
            [go_executable, *FIXTURE["command"][1:]],
            cwd=root,
            env=environment,
            capture_output=True,
            timeout=120,
        )
        if result.returncode:
            raise AssertionError(result.stderr.decode(errors="replace"))
        check(result.stdout, variant)
    return len(result.stdout)


def main():
    go_executable = sys.argv[1] if len(sys.argv) > 1 else "go"
    scratch = pathlib.Path(sys.argv[2]).resolve() if len(sys.argv) > 2 else None
    if scratch is not None:
        repository = pathlib.Path(__file__).resolve().parents[4]
        if not scratch.is_dir() or scratch.is_relative_to(repository):
            raise AssertionError("scratch must be an existing directory outside the governed repository")
    version = subprocess.run([go_executable, "version"], capture_output=True, text=True, check=True)
    if "go1.22.12 windows/amd64" not in version.stdout:
        raise AssertionError(f"unexpected qualification toolchain: {version.stdout.strip()}")
    for variant in ("positive", "skip"):
        filename = f"go_test_{variant if variant == 'positive' else 'skip'}_v1.jsonl"
        frozen = (DATA / filename).read_bytes()
        assert digest(frozen) == FIXTURE[f"{variant}_raw_digest"]
        check(frozen, variant)
        size = replay(go_executable, variant, scratch)
        print(f"{variant}: frozen digest and fresh native outcomes verified ({size} bytes)")


if __name__ == "__main__":
    main()
