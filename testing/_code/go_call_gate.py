"""Native Go 1.22 call-resolution integration gate for the v8 workspace worker."""

import base64
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[2]
WORKER = ROOT / "engine/program_semantics/_code"
FIXTURE = ROOT / "engine/snapshot_governance/testing/_data/go_profile_request_v8.json"
SOURCES = {
    "alpha/alpha.go": """package alpha
func One[T any](x T) T { return x }
func Pair[A, B any](a A, b B) A { return a }
type Number int
var Fn = func() int { return 1 }
type Worker interface { Work() }
type Impl struct{}
func (Impl) Work() {}
""",
    "beta/beta.go": """package beta
import "example.test/alpha"
func Use() {
 ((alpha.One[int]))(1)
 alpha.One(1)
 alpha.Pair[int,string](1,"s")
 funcs := map[string]func() int{"x": func() int { return 1 }}
 (funcs["x"])()
 _ = (alpha.Number)(1)
 (alpha.Fn)()
 var worker alpha.Worker = alpha.Impl{}
 (worker.Work)()
 ((alpha.Impl{}).Work)()
}
""",
}
EXPECTED = [
    ("One", "DIRECT_FUNCTION", "example.test/alpha"),
    ("One", "DIRECT_FUNCTION", "example.test/alpha"),
    ("Pair", "DIRECT_FUNCTION", "example.test/alpha"),
    (None, "UNRESOLVED_CALL_FORM", None),
    ("Number", "TYPE_CONVERSION", None),
    ("Fn", "UNRESOLVED_FUNCTION_VALUE", None),
    ("Work", "UNRESOLVED_INTERFACE_DISPATCH", None),
    ("Work", "DIRECT_METHOD", "example.test/alpha"),
]
GENERIC_METHOD_SOURCES = {
    "alpha/alpha.go": """package alpha
type Box[T any] struct { Value T }
func (b Box[T]) Get() T { return b.Value }
type Wrap struct { Box[int] }
""",
    "beta/beta.go": """package beta
import "example.test/alpha"
func Use() int {
 b := alpha.Box[int]{Value: 3}
 return b.Get() + alpha.Box[int].Get(b) + (alpha.Wrap{}).Get()
}
""",
}


def request_with_source(beta_source: str, sources: dict[str, str] = SOURCES) -> bytes:
    request = json.loads(FIXTURE.read_bytes())
    request["target_os"] = "windows" if sys.platform == "win32" else "linux"
    for entry in request["files"]:
        source = beta_source if entry["path"] == "beta/beta.go" else sources.get(entry["path"])
        if source is None:
            continue
        raw = source.encode("utf-8")
        entry["sha256"] = "sha256:" + hashlib.sha256(raw).hexdigest()
        entry["source_base64"] = base64.b64encode(raw).decode("ascii")
    return json.dumps(request, separators=(",", ":")).encode("utf-8")


def observe(worker: Path, wire: bytes, environment: dict[str, str]) -> dict:
    process = subprocess.run(
        [str(worker), "--observe-go-workspace-v8"],
        input=wire,
        capture_output=True,
        env=environment,
        check=True,
    )
    return json.loads(process.stdout)


def main() -> None:
    if not __debug__:
        raise SystemExit("native Go gate requires active assertions")
    if sys.platform not in ("win32", "linux"):
        raise SystemExit("native Go gate supports Windows and Linux amd64")
    go = sys.argv[1] if len(sys.argv) > 1 else shutil.which("go")
    if go is None:
        raise SystemExit("Go 1.22 toolchain is required")
    version = subprocess.run([go, "version"], capture_output=True, check=True, text=True).stdout
    pin = "go1.22.12" if sys.platform == "win32" else "go1.22.2"
    target_os = "windows" if sys.platform == "win32" else "linux"
    if version.strip() != f"go version {pin} {target_os}/amd64":
        raise SystemExit(f"unsupported Go toolchain: {version.strip()}")
    environment = os.environ.copy()
    environment.update(
        CGO_ENABLED="0",
        GO111MODULE="off",
        GOARCH="amd64",
        GOOS=target_os,
        GODEBUG="gotypesalias=0",
        GOAMD64="v1",
        GOENV="off",
        GOFLAGS="",
        GOPROXY="off",
        GOSUMDB="off",
        GOTOOLCHAIN="local",
        GOWORK="off",
    )
    with tempfile.TemporaryDirectory(prefix="fortress-go-native-calls-") as directory:
        worker = Path(directory) / ("collector.exe" if sys.platform == "win32" else "collector")
        files = sorted(str(path) for path in WORKER.glob("*.go") if path.name != "go_workspace_ssa.go")
        subprocess.run(
            [go, "build", "-trimpath", "-buildvcs=false", "-p=1", "-ldflags=-buildid=", "-o", str(worker), *files],
            cwd=directory,
            env=environment,
            check=True,
        )
        observed = observe(worker, request_with_source(SOURCES["beta/beta.go"]), environment)
        assert observed["status"] == "OBSERVED", observed.get("diagnostic")
        beta = next(
            package for package in observed["observed_packages"]
            if package["import_path"] == "example.test/beta"
        )
        calls = [
            (call.get("name"), call["resolution"], call.get("declaration_package"))
            for call in beta["calls"]
        ]
        assert calls == EXPECTED, (calls, EXPECTED)
        generic_methods = observe(
            worker,
            request_with_source(GENERIC_METHOD_SOURCES["beta/beta.go"], GENERIC_METHOD_SOURCES),
            environment,
        )
        assert generic_methods["status"] == "OBSERVED", generic_methods.get("diagnostic")
        method_package = next(
            package for package in generic_methods["observed_packages"]
            if package["import_path"] == "example.test/beta"
        )
        method_calls = [
            (call.get("name"), call["resolution"], call.get("declaration_package"))
            for call in method_package["calls"]
        ]
        assert method_calls == [("Get", "DIRECT_METHOD", "example.test/alpha")] * 3, method_calls
        invalid = SOURCES["beta/beta.go"].replace(
            "((alpha.One[int]))(1)", "((alpha.One[struct{ X int }]))(1)"
        )
        refused = observe(worker, request_with_source(invalid), environment)
        assert refused["status"] == "INVALID_SOURCE", refused
        assert refused["diagnostic"]["code"] == "TYPE_CHECK_REJECTED", refused
    print("native Go v8 call-resolution gate passed")


if __name__ == "__main__":
    main()
