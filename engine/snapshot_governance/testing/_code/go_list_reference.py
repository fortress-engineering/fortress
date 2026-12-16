"""Independent Go 1.22 selected-file replay for the frozen test package."""

import base64
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

DATA = Path(__file__).resolve().parent.parent / "_data"
REQUEST = json.loads((DATA / "go_test_request_v1.json").read_text(encoding="utf-8"))
EXPECTED = json.loads((DATA / "go_test_list_v1.json").read_text(encoding="utf-8"))


def main():
    go = sys.argv[1]
    scratch = Path(sys.argv[2]).resolve()
    repository = Path(__file__).resolve().parents[4]
    if not scratch.is_dir() or scratch.is_relative_to(repository):
        raise AssertionError("scratch must exist outside the repository")
    version = subprocess.run([go, "version"], capture_output=True, text=True, check=True)
    if "go1.22.12 windows/amd64" not in version.stdout:
        raise AssertionError(version.stdout)
    with tempfile.TemporaryDirectory(prefix="fortress-go-list-", dir=scratch) as directory:
        package = Path(directory)
        for file in REQUEST["files"]:
            (package / file["path"]).write_bytes(base64.b64decode(file["source_base64"]))
        (package / "go.mod").write_text("module fixture.local/native\n\ngo 1.22\n", encoding="utf-8")
        cache = package / "cache"
        cache.mkdir()
        environment = os.environ.copy()
        environment["GOCACHE"] = str(cache)
        environment["GOWORK"] = "off"
        environment["GOPROXY"] = "off"
        result = subprocess.run(
            [go, "list", "-json", "."],
            cwd=package,
            env=environment,
            capture_output=True,
            timeout=120,
            check=True,
        )
        native = json.loads(result.stdout)
        observed = {key: native.get(key, []) for key in ("ImportPath", "GoFiles", "TestGoFiles", "XTestGoFiles")}
        assert observed == EXPECTED, (observed, EXPECTED)
        assert not native.get("CgoFiles") and not native.get("Incomplete") and not native.get("Error")
        print("native Go selected production, internal-test and external-test files verified")


if __name__ == "__main__":
    main()
