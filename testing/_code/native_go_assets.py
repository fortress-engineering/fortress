"""Build optional Fortress Go workers from a pinned external native SDK."""

from __future__ import annotations

from io import BytesIO
import json
from zipfile import ZipFile
import os
from pathlib import Path
import re
import shutil

from bounded_io import strict_json

from package_install import (
    GO_FILESYSTEM_EDITION, GO_FILESYSTEM_PINS, GO_FILESYSTEM_RECIPE, GO_FILESYSTEM_SOURCES,
    GO_STANDARD_OPERATION_FORMAT, GO_STANDARD_OPERATION_PROTOCOLS,
    GO_WORKSPACE_EXPORTS, GO_WORKSPACE_LIBRARY_RECIPE,
    GO_WORKSPACE_EDITION, GO_WORKSPACE_FORMAT, GO_WORKSPACE_PROTOCOLS, GO_WORKSPACE_SSA_SOURCES,
    GO_FILESYSTEM_NOTICES, GO_TOOLS_SHA256, GO_TOOLS_NOTICES,
    GO_NOTICE_BYTES_LIMIT, GO_SDK_BYTES_LIMIT, GO_SDK_FILES_LIMIT, GO_WORKER_BUILD_FLAGS, GO_WORKER_BYTES_LIMIT,
    GO_WORKER_FORMAT, GO_WORKER_SOURCE_ROOT, GO_WORKER_VERSIONS, GO_WORKERS, HEX,
    PackageError, canonical, digest, directories, hash_file, native_go_environment, native_go_path,
    native_go_filesystem_notices, native_go_filesystem_path, native_go_notice_paths, open_file, ordinary, verify_machine,
)

def stage_manifest_reader(home, sdk, target):
    """Reuse the Go driver's modfile sources from the already pinned SDK inventory."""
    source, _ = sdk_directory(sdk, target, "src", sdk / "src")
    origin = source / "cmd/vendor/golang.org/x/mod"
    destination = home / "src/golang.org/x/mod"
    # Both supported SDKs ship the same notices already included with x/tools.
    for name, expected in GO_TOOLS_NOTICES.items():
        if hash_file(origin / name, GO_NOTICE_BYTES_LIMIT)[1] != expected:
            raise PackageError("Go module parser notices differ from bundled notices")
    for relative in ("internal/lazyregexp/lazyre.go", "module/module.go", "module/pseudo.go",
                     "semver/semver.go", "modfile/print.go", "modfile/read.go",
                     "modfile/rule.go", "modfile/work.go"):
        path = origin / relative
        directories(path.parent)
        original = hash_file(path, _SOURCE_LIMIT)
        staged = destination / relative
        staged.parent.mkdir(parents=True, exist_ok=True)
        with open_file(path) as stream:
            staged.write_bytes(stream.read(_SOURCE_LIMIT + 1))
        if hash_file(staged, _SOURCE_LIMIT) != original:
            raise PackageError("Go module parser source changed during staging")


def stage_ssa(home):
    default = Path(os.environ.get("GOMODCACHE") or Path.home() / "go/pkg/mod")
    archive = Path(os.environ.get("FORTRESS_GO_TOOLS_ZIP") or
                   default / "cache/download/golang.org/x/tools/@v/v0.22.0.zip")
    with open_file(archive) as stream:
        data = stream.read(3175436)
    if digest(data) != GO_TOOLS_SHA256:
        raise PackageError("Go analysis archive differs from pinned x/tools v0.22.0")
    root = home / "src/golang.org/x/tools"
    packages = {"go/analysis", "go/analysis/internal/analysisflags", "go/analysis/unitchecker",
                "go/analysis/passes/buildssa", "go/analysis/passes/nilness",
                "go/analysis/passes/internal/analysisutil", "internal/analysisinternal", "internal/facts",
                "go/types/objectpath", "go/ssa", "go/ast/astutil", "go/types/typeutil", "internal/aliases",
                "internal/typeparams", "internal/stdlib", "internal/versions", "internal/typesinternal"}
    prefix = "golang.org/x/tools@v0.22.0/"
    with ZipFile(BytesIO(data)) as module:
        for name in module.namelist():
            relative = name.removeprefix(prefix)
            if (relative.rpartition("/")[0] in packages and relative.endswith(".go")
                    and not relative.endswith("_test.go")):
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(module.read(name))
        for name in ("LICENSE", "PATENTS"):
            (root / name).write_bytes(module.read(prefix + name))
    return root


WORKER_EDITIONS = (*GO_WORKERS, GO_FILESYSTEM_EDITION, GO_WORKSPACE_EDITION)
_MAX_PATH_BYTES = 512
_GO_EXPORT_ROWS = 160
_GO_EXPORT_BYTES = 128 << 20
_GO_ARCHIVE_BYTES = 16 << 20
_GO_PACKAGE_NAME = re.compile(r"[A-Za-z0-9_]{1,64}")
_SOURCE_LIMIT = 64 << 10
_TIMEOUT = 180
_DEBIAN_ROOT = Path("/usr/lib/go-1.22")
_DEBIAN_LINKS = {
    "src": "../../share/go-1.22/src",
    "pkg/include": "../../../share/go-1.22/pkg/include",
}


def sdk_directory(root, target, logical, location):
    if location.is_symlink():
        expected = _DEBIAN_LINKS.get(logical)
        if target != "linux-x64" or root != _DEBIAN_ROOT or os.readlink(location) != expected:
            raise PackageError("unrecognized linked Go SDK directory")
        location = location.resolve(strict=True)
        directories(location)
        return location, True
    ordinary(location, directory=True)
    return location, False


def inspect_sdk(root, target, project):
    """Hash the explicit SDK command, build data, tool programs and standard sources."""
    if target not in GO_WORKER_VERSIONS or not root.is_absolute() or root.is_relative_to(project):
        raise PackageError("Go worker staging requires an external supported native SDK")
    directories(root)
    executable = "bin/go.exe" if target == "windows-x64" else "bin/go"
    entries = []
    pending = [(logical, root / logical) for logical in ("src", "pkg")]
    split = set()
    population = 0
    total = 0
    go_digest = None

    def record(logical, source):
        nonlocal total, go_digest
        if not logical.isascii() or len(logical) > _MAX_PATH_BYTES:
            raise PackageError("unsupported Go SDK inventory path")
        size, sha = hash_file(source, GO_SDK_BYTES_LIMIT - total)
        total += size
        entries.append({"path": logical, "bytes": size, "sha256": sha})
        if logical == executable:
            go_digest = sha

    directories(root / "bin")
    for name in (executable, "VERSION", "go.env"):
        record(name, root / name)

    while pending:
        logical, physical = pending.pop()
        physical, linked = sdk_directory(root, target, logical, physical)
        if physical.is_relative_to(project):
            raise PackageError("Go SDK inventory overlaps the project")
        if linked:
            split.add(logical)
        for child in physical.iterdir():
            population += 1
            if population > GO_SDK_FILES_LIMIT:
                raise PackageError("Go SDK inventory exceeds bounded population")
            name = logical + "/" + child.name
            if child.is_dir():
                pending.append((name, child))
            else:
                record(name, child)
    if split and split != set(_DEBIAN_LINKS):
        raise PackageError("incomplete reviewed split Go SDK layout")

    return {
        "version": GO_WORKER_VERSIONS[target],
        "digest": digest(canonical({
            "format": "fortress-go-sdk-inventory-v1",
            "split_links": [[path, _DEBIAN_LINKS[path]] for path in sorted(split)],
            "files": sorted(entries, key=lambda entry: entry["path"]),
        })),
        "go_executable_digest": go_digest,
        "layout": "debian-go-1.22-split" if split else "ordinary",
        "files": len(entries),
        "bytes": total,
    }


def validate_selection(sdk, expected, editions):
    if not editions:
        if sdk is not None or expected is not None:
            raise PackageError("Go SDK selection needs one or more explicit worker editions")
        return
    if (sdk is None or not isinstance(expected, str) or not HEX.fullmatch(expected)
            or len(set(editions)) != len(editions) or any(edition not in WORKER_EDITIONS for edition in editions)):
        raise PackageError("select exact Go SDK, inventory digest and unique supported worker editions")


def stage_sources(project, work, ingredients):
    inputs = []
    for name in ingredients:
        logical = GO_WORKER_SOURCE_ROOT + name
        original = project / logical
        _, sha = hash_file(original, _SOURCE_LIMIT)
        copied = work / name
        shutil.copyfile(original, copied)
        if hash_file(copied, _SOURCE_LIMIT)[1] != sha:
            raise PackageError("Go worker source changed during bounded capture")
        inputs.append({"path": logical, "sha256": sha})
    return inputs


def stage_filesystem_library(work, sdk, target, executable, env, cache, owner, run_command, *, workspace=False):
    """Embed only the reviewed target's Go gc archives for the standard os importer."""
    extra = ("context", "net") if workspace else ()
    raw = run_command(work, [str(executable), "list", "-p=1", "-trimpath", "-deps", "-export", "-json", "os", *extra],
                      env, capture=True, workspace=owner, timeout_seconds=_TIMEOUT)
    if not 0 < len(raw) <= 1 << 20:
        raise PackageError("Go filesystem export listing outside its byte envelope")
    decoder = json.JSONDecoder()
    remaining = raw.decode("utf8").lstrip()
    rows = []
    while remaining:
        if len(rows) == _GO_EXPORT_ROWS:
            raise PackageError("Go filesystem export population exceeds its bound")
        _, boundary = decoder.raw_decode(remaining)
        rows.append(strict_json(remaining[:boundary].encode()))
        remaining = remaining[boundary:].lstrip()
    if any(row.get("Standard") is not True or row.get("Incomplete") is True
           or row.get("Error") or row.get("DepsErrors") for row in rows):
        raise PackageError("Go filesystem export listing contains incomplete or nonstandard packages")
    selected = [row for row in rows if row["ImportPath"] == "os"]
    standard, _ = sdk_directory(sdk, target, "src", sdk / "src")
    package = standard / "os"
    directories(package)
    if len(selected) != 1 or Path(selected[0]["Dir"]).resolve(strict=True) != package:
        raise PackageError("Go filesystem export listing has no exact selected os package")
    go_files = selected[0]["GoFiles"]
    if (not isinstance(go_files, list) or not 1 <= len(go_files) <= 128
            or any(not isinstance(name, str) or not name.endswith(".go")
                   or not _GO_PACKAGE_NAME.fullmatch(name[:-3]) for name in go_files)
            or len(go_files) != len(set(go_files))):
        raise PackageError("Go filesystem package source inventory is invalid")
    package_ref = "sha256:" + digest(canonical([
        [name, "sha256:" + hash_file(package / name, 1 << 20)[1]] for name in sorted(go_files)
    ]))
    base = set(selected[0]["Deps"]) | {"os"}
    archive_bytes, archives, definitions = 0, {}, {}
    for row in rows:
        if not row.get("Export"):
            continue
        name, source = row["ImportPath"], Path(row["Export"])
        if name not in base and name not in extra:
            continue
        if (not isinstance(name, str) or len(name) > 180 or name in archives or name in definitions
                or any(not _GO_PACKAGE_NAME.fullmatch(part) for part in name.split("/"))
                or not source.is_absolute() or ".." in source.parts or not source.is_relative_to(cache)):
            raise PackageError("invalid or unowned Go filesystem archive member")
        directories(source.parent)
        size, reference = hash_file(source, _GO_ARCHIVE_BYTES)
        if name in extra:
            # Use the SDK's own export reader. No linker code is needed for
            # these two imports, and the worker never reads an ambient SDK.
            data = run_command(work, [str(executable), "tool", "pack", "p", str(source), "__.PKGDEF"],
                               env, capture=True, workspace=owner, timeout_seconds=_TIMEOUT)
            if not data.startswith(b"go object ") or not 0 < len(data) <= size:
                raise PackageError("invalid Go workspace compiler definition")
            definitions[name] = data
            continue
        archive_bytes += size
        if not size or archive_bytes > _GO_EXPORT_BYTES:
            raise PackageError("Go filesystem archives exceed their byte envelope")
        destination = work / "exports" / (name + ".a")
        destination.parent.mkdir(parents=True, exist_ok=True)
        with open_file(source) as original, destination.open("xb") as output:
            shutil.copyfileobj(original, output, 1 << 20)
        if hash_file(destination, _GO_ARCHIVE_BYTES) != (size, reference):
            raise PackageError("Go filesystem archive changed during ordinary capture")
        archives[name] = "sha256:" + reference
    export_ref = "sha256:" + digest(canonical([
        {"path": name, "sha256": reference} for name, reference in sorted(archives.items())
    ]))
    _, _, expected_package, expected_exports, expected_generated, expected_count, expected_bytes = GO_FILESYSTEM_PINS[target]
    if ("os" not in archives or (package_ref, export_ref, len(archives), archive_bytes)
            != (expected_package, expected_exports, expected_count, expected_bytes)):
        raise PackageError("Go filesystem selected package or archives differ from reviewed qualification")
    entries = ",\n".join(f"{json.dumps(name)}:{json.dumps(ref)}" for name, ref in sorted(archives.items()))
    program = (
        'package main\nimport "embed"\n//go:embed exports\nvar nativeExportFiles embed.FS\n'
        'var selectedNativeExports = includeSelectedNativeExports()\n'
        'func includeSelectedNativeExports() bool {\n'
        '    goFilesystemAssets = &goFilesystemLibrary{\n'
        f'        files: nativeExportFiles, sourceRef: {json.dumps(package_ref)}, '
        f'toolchain: {json.dumps(GO_WORKER_VERSIONS[target])},\n'
        f'        targetOS: {json.dumps(target.removesuffix("-x64"))}, targetArch: "amd64", '
        f'exports: map[string]string{{{entries},\n'
        '        },\n    }\n    return true\n}\n'
    ).encode("ascii")
    generated_ref = "sha256:" + digest(program)
    if generated_ref != expected_generated:
        raise PackageError("Go filesystem generated worker source differs from reviewed recipe")
    with (work / "go_fs_assets.go").open("xb") as staged:
        staged.write(program)
    owner.check_budget()
    recipe = GO_FILESYSTEM_RECIPE
    if workspace:
        recipe = GO_WORKSPACE_LIBRARY_RECIPE
        for name, data in definitions.items():
            destination = work / "exports" / (name + ".a")
            with destination.open("xb") as output:
                output.write(data)
            size, reference = hash_file(destination, _GO_ARCHIVE_BYTES)
            archive_bytes += size
            archives[name] = "sha256:" + reference
        export_ref = "sha256:" + digest(canonical([
            {"path": name, "sha256": reference} for name, reference in sorted(archives.items())
        ]))
        if (export_ref, len(archives), archive_bytes) != GO_WORKSPACE_EXPORTS[target]:
            raise PackageError("Go workspace definitions differ from reviewed qualification")
        owner.check_budget()
    return {"preparation": recipe, "package_source_ref": package_ref,
            "export_set_ref": export_ref, "generated_asset_ref": generated_ref,
            "export_count": len(archives), "export_bytes": archive_bytes}

def build_workers(project, sdk, expected, editions, target, source, owner, run_command):
    """Build the original optional Go attachment for existing preparation callers."""
    if GO_FILESYSTEM_EDITION in editions or GO_WORKSPACE_EDITION in editions:
        raise PackageError("use the complete native artifact builder for filesystem workers")
    members, attachments = build_artifacts(project, sdk, expected, editions, target, source, owner, run_command)
    return members, attachments.get("native_go")


def _command_group(work, sources, library, binary_sha, exe, env, owner, run_command):
    """Record only compiler-resolved dependencies of one successfully linked command."""
    names = [Path(item["path"]).name for item in sources]
    if library:
        names.append("go_fs_assets.go")
    fields = "ImportPath,Name,Dir,GoFiles,CompiledGoFiles,Imports,Deps,Standard,EmbedFiles,Error,Incomplete,DepsErrors"
    raw = run_command(work, [str(exe), "list", "-trimpath", "-buildvcs=false", "-p=1", "-deps",
                             "-export", "-compiled", "-json=" + fields, *names], env, capture=True,
                      workspace=owner, timeout_seconds=_TIMEOUT)
    if not 0 < len(raw) <= 4 << 20:
        raise PackageError("command compiler listing outside byte limits")
    rows = {}
    decoder = json.JSONDecoder()
    remaining = raw.decode("utf8").lstrip()
    while remaining:
        package, end = decoder.raw_decode(remaining)
        remaining = remaining[end:].lstrip()
        name = package["ImportPath"]
        if (not name or name in rows or len(rows) >= 256
                or any(package.get(key) for key in ("Error", "DepsErrors", "Incomplete"))):
            raise PackageError("incomplete or duplicate command package")
        rows[name] = package
    command = rows.pop("command-line-arguments", {})
    if (command.get("Name") != "main" or command.get("GoFiles") != names
            or command.get("CompiledGoFiles") != names or set(command.get("Deps", [])) != set(rows)
            or Path(command["Dir"]).resolve() != work.resolve()):
        raise PackageError("compiler did not select the exact command files")
    dependencies = {}
    for name, row in sorted(rows.items()):
        standard = row.get("Standard", False)
        if not all(re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,95}", part) for part in name.split("/")):
            raise PackageError("unexpected command dependency path")
        root = Path(env["GOROOT" if standard else "GOPATH"]) / "src"
        if Path(row["Dir"]).resolve() != (root / name).resolve():
            raise PackageError("command dependency outside selected inventory")
        if standard:
            dependencies[name] = "sdk"
        elif name.startswith("golang.org/x/tools/"):
            dependencies[name] = "tools"
        elif name.startswith("golang.org/x/mod/"):
            dependencies[name] = "mod"
        else:
            raise PackageError("unreviewed external command package")
    embedded = command.get("EmbedFiles", [])
    if library:
        if "sha256:" + hash_file(work / names[-1], _SOURCE_LIMIT)[1] != library["generated_asset_ref"]:
            raise PackageError("generated command source changed")
        exports = []
        for name in sorted(embedded, key=lambda item: item[8:-2]):
            if not re.fullmatch(r"exports/(?:[a-zA-Z0-9_]+/)*[a-zA-Z0-9_]+\.a", name):
                raise PackageError("unexpected embedded command path")
            exports.append({"path": name[8:-2], "sha256": "sha256:" + hash_file(work / name, _GO_ARCHIVE_BYTES)[1]})
        if (len(exports) != library["export_count"] or
                "sha256:" + digest(canonical(exports)) != library["export_set_ref"]):
            raise PackageError("compiler embedded exports differ from the command recipe")
    elif embedded:
        raise PackageError("undeclared embedded command inputs")
    if any(hash_file(work / Path(item["path"]).name, _SOURCE_LIMIT)[1] != item["sha256"] for item in sources):
        raise PackageError("command source changed during compilation")
    result = {"sources": sources, "binary_sha256": binary_sha,
              "imports": sorted(command.get("Imports", [])), "dependencies": dependencies}
    if library:
        result["library"] = library
    return result


def _compiler_environment(sdk, target, stage, compiler):
    env = {key: os.environ[key] for key in ("SystemRoot", "WINDIR") if key in os.environ}
    selected_environment = native_go_environment(target)
    env.update(selected_environment)
    env.update(GOROOT=str(sdk), GOCACHE=str(compiler / "cache"), GOTMPDIR=str(compiler / "temp"),
               GOMODCACHE=str(compiler / "module-cache"), GOPATH=str(stage / "home"),
               HOME=str(stage / "home"), USERPROFILE=str(stage / "home"),
               PATH=str(stage / "isolated-path"), TEMP=str(compiler / "temp"), TMP=str(compiler / "temp"),
               TMPDIR=str(compiler / "temp"))
    return env, selected_environment


def capture_command_domains(project, sdk, target, build_bytes, analyzer_sha256, owner, run_command):
    """Analyze an already staged build only under a separate trusted executable selection."""
    build = strict_json(build_bytes, maximum=1 << 20)
    stage = owner.staging / "native-go"
    env, selected = _compiler_environment(sdk, target, stage, owner.target / "native-go")
    executable = sdk / ("bin/go.exe" if target == "windows-x64" else "bin/go")
    analyzer = stage / GO_WORKSPACE_EDITION / Path(native_go_filesystem_path(target)).name
    tool = inspect_sdk(sdk, target, project)
    groups = build["groups"]
    if (set(groups) != set(WORKER_EDITIONS) or build["target"] != target
            or build["environment"] != selected or build["tools_archive"] != GO_TOOLS_SHA256
            or build["flags"] != GO_WORKER_BUILD_FLAGS or build["toolchain"] != tool["version"]
            or (build["sdk"], build["compiler"]) != GO_FILESYSTEM_PINS[target][:2]
            or build["sdk"] != tool["digest"] or build["compiler"] != tool["go_executable_digest"]
            or groups[GO_WORKSPACE_EDITION]["binary_sha256"] != analyzer_sha256):
        raise PackageError("command domain build or analyzer mismatch")
    observations = {}
    for edition, group in sorted(groups.items()):
        work = stage / edition
        library = edition in (GO_FILESYSTEM_EDITION, GO_WORKSPACE_EDITION)
        names = (GO_WORKSPACE_SSA_SOURCES if edition == GO_WORKSPACE_EDITION else
                 GO_FILESYSTEM_SOURCES if edition == GO_FILESYSTEM_EDITION else GO_WORKERS[edition][0])
        if ([item["path"] for item in group["sources"]] != [GO_WORKER_SOURCE_ROOT + name for name in names]
                or library != ("library" in group)):
            raise PackageError("unexpected compiler input recipe")
        files = {Path(item["path"]).name: "sha256:" + item["sha256"] for item in group["sources"]}
        if len(files) != len(group["sources"]):
            raise PackageError("overlapping command input names")
        if "library" in group:
            files["go_fs_assets.go"] = group["library"]["generated_asset_ref"]
        output = work / "command_domains.json"

        def verify_inputs():
            if (hash_file(analyzer, GO_WORKER_BYTES_LIMIT)[1] != analyzer_sha256
                    or any("sha256:" + hash_file(work / name, _SOURCE_LIMIT)[1] != ref
                           for name, ref in files.items())):
                raise PackageError("command analyzer or input drift")

        verify_inputs()
        if output.exists():
            raise PackageError("command domain output already present")
        run_command(work, [str(executable), "vet", "-p=1", "-vettool=" + str(analyzer), *files],
                    dict(env, FORTRESS_GO_COMMAND_DOMAINS=str(output)), workspace=owner, timeout_seconds=_TIMEOUT)
        verify_inputs()
        with open_file(output) as stream:
            report = strict_json(stream.read((1 << 20) + 1), maximum=1 << 20)
        if report["schema_version"] != 1 or report["files"] != files:
            raise PackageError("command domain selection mismatch")
        observations[edition] = report
        owner.check_budget()
    if inspect_sdk(sdk, target, project) != tool:
        raise PackageError("command analyzer SDK changed")
    return canonical({
        "$schema": "urn:fortress:evidence:v1:go-command-domains",
        "schema_version": 1, "build": "sha256:" + digest(build_bytes),
        "analyzer": "sha256:" + analyzer_sha256, "groups": observations,
    })


def capture_command_evidence(project, sdk, expected, target, subject, owner, run_command):
    """Capture the reviewed Fortress command recipes without selecting or launching an analyzer."""
    if not isinstance(subject, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", subject):
        raise PackageError("command evidence requires the exact certification source identity")
    groups = {}
    _, attachments = build_artifacts(
        project, sdk, expected, WORKER_EDITIONS, target, (None, subject), owner, run_command,
        command_groups=groups,
    )
    if set(groups) != set(WORKER_EDITIONS):
        raise PackageError("incomplete native command recipe inventory")
    build = attachments["native_go"]
    return canonical({
        "$schema": "urn:fortress:evidence:v1:go-named-commands",
        "schema_version": 1,
        "subject": subject,
        "target": target,
        "compiler": build["sdk"]["go_executable_digest"],
        "toolchain": build["sdk"]["version"],
        "sdk": build["sdk"]["digest"],
        "environment": build["environment"],
        "flags": build["build_flags"],
        "tools_archive": GO_TOOLS_SHA256,
        "groups": groups,
    })


def build_artifacts(project, sdk, expected, editions, target, source, owner, run_command, *, command_groups=None):
    """Stage exact binaries and provenance within the distribution's existing owner."""
    validate_selection(sdk, expected, editions)
    if not editions:
        return {}, {}

    tool = inspect_sdk(sdk, target, project)
    workspace = GO_WORKSPACE_EDITION in editions
    filesystem = GO_FILESYSTEM_EDITION in editions or workspace
    standard_sources = GO_WORKSPACE_SSA_SOURCES if workspace else GO_FILESYSTEM_SOURCES
    if filesystem and (tool["digest"], tool["go_executable_digest"]) != GO_FILESYSTEM_PINS[target][:2]:
        raise PackageError("Go filesystem worker requires the independently qualified SDK inventory")
    if tool["digest"] != expected:
        raise PackageError("Go SDK changed from the independently selected inventory")
    executable = sdk / ("bin/go.exe" if target == "windows-x64" else "bin/go")
    stage = owner.staging / "native-go"
    stage.mkdir()
    compiler = owner.target / "native-go"
    compiler.mkdir()
    for key in ("cache", "temp", "module-cache"):
        (compiler / key).mkdir()
    for key in ("home", "isolated-path"):
        (stage / key).mkdir()
    if workspace:
        tools = stage_ssa(stage / "home")
        stage_manifest_reader(stage / "home", sdk, target)
    env, selected_environment = _compiler_environment(sdk, target, stage, compiler)
    observed = run_command(stage, [str(executable), "version"], env, capture=True, workspace=owner,
                           timeout_seconds=15).decode("ascii").strip()
    if observed != f"go version {tool['version']} {selected_environment['GOOS']}/amd64":
        raise PackageError("the trusted Go tool does not match the requested native host")

    members, workers = {}, []
    groups = {}
    for edition in sorted(edition for edition in editions if edition in GO_WORKERS):
        ingredients, protocols = GO_WORKERS[edition]
        work = stage / edition
        work.mkdir()
        inputs = stage_sources(project, work, ingredients)
        path = native_go_path(edition, target)
        binary = work / Path(path).name
        run_command(work, [str(executable), "build", *GO_WORKER_BUILD_FLAGS, "-o", binary.name, *ingredients],
                    env, workspace=owner, timeout_seconds=_TIMEOUT)
        size, sha = hash_file(binary, GO_WORKER_BYTES_LIMIT)
        with binary.open("rb") as stream:
            verify_machine(stream, target)
        if command_groups is not None:
            groups[edition] = _command_group(work, inputs, None, sha, executable, env, owner, run_command)
        members[path] = binary
        workers.append({"edition": edition, "path": path, "bytes": size, "sha256": sha,
                        "protocols": protocols, "sources": inputs})
        owner.check_budget()

    filesystem_worker = filesystem_library = filesystem_sources = None
    def compile_filesystem(workspace_mode, ingredients):
        edition = GO_WORKSPACE_EDITION if workspace_mode else GO_FILESYSTEM_EDITION
        work = stage / edition
        work.mkdir()
        filesystem_sources = stage_sources(project, work, ingredients)
        filesystem_library = stage_filesystem_library(
            work, sdk, target, executable, env, compiler / "cache", owner, run_command, workspace=workspace_mode,
        )
        path = native_go_filesystem_path(target)
        binary = work / Path(path).name
        run_command(work, [str(executable), "build", *GO_WORKER_BUILD_FLAGS, "-o", binary.name,
                           *ingredients, "go_fs_assets.go"],
                    env, workspace=owner, timeout_seconds=_TIMEOUT)
        size, sha = hash_file(binary, GO_WORKER_BYTES_LIMIT)
        with binary.open("rb") as stream:
            verify_machine(stream, target)
        filesystem_worker = {"path": path, "bytes": size, "sha256": sha}
        if command_groups is not None:
            groups[edition] = _command_group(
                work, filesystem_sources, filesystem_library, sha, executable, env, owner, run_command,
            )
        owner.check_budget()
        return binary, filesystem_worker, filesystem_sources, filesystem_library

    if command_groups is not None and workspace and GO_FILESYSTEM_EDITION in editions:
        compile_filesystem(False, GO_FILESYSTEM_SOURCES)
    if filesystem:
        binary, filesystem_worker, filesystem_sources, filesystem_library = compile_filesystem(
            workspace, standard_sources,
        )
        members[filesystem_worker["path"]] = binary

    notice_sources = ((Path("/usr/share/doc/golang-1.22-src/copyright"),)
                      if tool["layout"] == "debian-go-1.22-split"
                      else (sdk / "LICENSE", sdk / "PATENTS"))
    notices, filesystem_notices = [], []
    for source_path, member_path in zip(notice_sources, native_go_notice_paths(tool["layout"]), strict=True):
        directories(source_path.parent)
        size, sha = hash_file(source_path, GO_NOTICE_BYTES_LIMIT)
        destination = stage / Path(member_path).name
        shutil.copyfile(source_path, destination)
        if hash_file(destination, GO_NOTICE_BYTES_LIMIT) != (size, sha) or size == 0:
            raise PackageError("Go SDK notice changed during staging")
        if workers:
            members[member_path] = destination
            notices.append({"path": member_path, "bytes": size, "sha256": sha})
        if filesystem:
            member = next(path for path in native_go_filesystem_notices(tool["layout"])
                          if Path(path).name == destination.name)
            members[member] = destination
            filesystem_notices.append({"path": member, "bytes": size, "sha256": sha})
    if workspace:
        for name, expected_sha in GO_TOOLS_NOTICES.items():
            member = GO_FILESYSTEM_NOTICES + "tools-" + name
            size, sha = hash_file(tools / name, GO_NOTICE_BYTES_LIMIT)
            if sha != expected_sha:
                raise PackageError("Go analysis notice changed during staging")
            members[member] = tools / name
            filesystem_notices.append({"path": member, "bytes": size, "sha256": sha})
        filesystem_notices.sort(key=lambda notice: notice["path"])

    recorded_sources = [item for worker in workers for item in worker["sources"]] + (filesystem_sources or [])
    if (inspect_sdk(sdk, target, project) != tool
            or any(hash_file(project / item["path"], _SOURCE_LIMIT)[1] != item["sha256"]
                   for item in recorded_sources)):
        raise PackageError("Go SDK or exact worker source changed before package publication")
    common = {
        "target": target, "source_commit": source[0], "source_fingerprint": source[1],
        "build_flags": GO_WORKER_BUILD_FLAGS, "environment": selected_environment, "sdk": tool,
    }
    attachments = {}
    if workers:
        attachments["native_go"] = common | {"format": GO_WORKER_FORMAT, "workers": workers, "notices": notices}
    if filesystem:
        attachments["native_go_filesystem"] = common | {
            "format": GO_WORKSPACE_FORMAT if workspace else GO_STANDARD_OPERATION_FORMAT,
            "protocols": list(GO_WORKSPACE_PROTOCOLS if workspace else GO_STANDARD_OPERATION_PROTOCOLS),
            "worker": filesystem_worker, "sources": filesystem_sources,
            "notices": filesystem_notices, "library": filesystem_library,
        }
        if workspace:
            attachments["native_go_filesystem"]["tools_archive_sha256"] = GO_TOOLS_SHA256
    if command_groups is not None:
        command_groups.update(groups)
    return members, attachments
