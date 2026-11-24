"""Observe a bounded source occurrence of CPython's environment lookup."""

import sys

if (sys.implementation.name != "cpython" or not sys.flags.isolated or not sys.flags.no_site
        or not sys.flags.safe_path or not sys.flags.ignore_environment
        or not sys.dont_write_bytecode or sys.flags.optimize):
    raise SystemExit(3)

import ast
import base64
from hashlib import sha256
from importlib.machinery import FrozenImporter
import json
import os
from pathlib import Path
import re
import stat
import symtable
from types import CodeType
import warnings


REQUEST = "fortress:python:environment-reads-request:1"
RESPONSE = "fortress:python:environment-reads-response:1"
READY = "fortress-host/python-environment-reads-ready/1"
BOOTSTRAP = "sha256:19ca652a6ed8908d128ac231da47b45d0b0a86a9baffaff9626fb2d1609c9836"
MAX_SOURCE = 32 * 1024
MAX_REQUEST = 64 * 1024
MAX_ASSET = 256 * 1024
MAX_FRAME = 4096
PINS = ("worker_ref", "bootstrap_ref", "runtime_ref")
FIELDS = {"schema", "id", "source", "source_path", "source_ref", "byte_count", "function", *PINS}
REF = re.compile(r"sha256:[0-9a-f]{64}\Z")
IDENT = re.compile(r"[A-Za-z_][A-Za-z_0-9]{0,63}\Z")
PATH_PART = re.compile(r"[A-Za-z_0-9][A-Za-z_0-9.-]{0,63}\Z")
IMPORT = re.compile(
    rb"(?:import[ \t]+os|from[ \t]+os[ \t]+import[ \t]+getenv)"
    rb"(?:[ \t]+as[ \t]+[A-Za-z_][A-Za-z_0-9]*)?"
)
CPYTHON = {
    ("win32", (3, 13, 5)): (
        "windows/amd64", "Lib/os.py",
        "sha256:c23fca3eb2b489a0cebd2e9ff65d8af8403c1b0d080da68b3afb2e9666e43394",
    ),
    ("linux", (3, 12, 3)): (
        "linux/amd64", "lib/python3.12/os.py",
        "sha256:316d1b7307fd851bded3423c9d437e0a383c725d993f0fcff2e8b749fe560b62",
    ),
}


class Refuse(Exception):
    """Fixed diagnostic code."""


def stamp(raw):
    return "sha256:" + sha256(raw).hexdigest()


def exact(record):
    return json.dumps(record, sort_keys=True, ensure_ascii=True, allow_nan=False,
                      separators=(",", ":")).encode("ascii")


def publish(record):
    raw = exact(record) + b"\n"
    if len(raw) > MAX_FRAME:
        raise Refuse("FRAME_LIMIT")
    sys.stdout.buffer.write(raw)
    sys.stdout.buffer.flush()


def metadata(path, kind):
    found = path.lstat()
    reparse = getattr(found, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    if reparse or not kind(found.st_mode):
        raise Refuse("NONORDINARY_HOST_ASSET")
    changed = found.st_birthtime_ns if sys.platform == "win32" else found.st_ctime_ns
    return found.st_dev, found.st_ino, found.st_size, found.st_mtime_ns, changed


def member(path, expected):
    if not path.is_absolute():
        raise Refuse("UNBOUND_HOST_ASSET")
    for parent in path.parents:
        metadata(parent, stat.S_ISDIR)
    before = metadata(path, stat.S_ISREG)
    if not 0 < before[2] <= MAX_ASSET:
        raise Refuse("HOST_ASSET_LIMIT")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        opened = os.fstat(stream.fileno())
        if (opened.st_dev, opened.st_ino, opened.st_size, opened.st_mtime_ns) != before[:4]:
            raise Refuse("HOST_ASSET_CHANGED")
        raw = stream.read(MAX_ASSET + 1)
    if len(raw) != before[2] or metadata(path, stat.S_ISREG) != before or stamp(raw) != expected:
        raise Refuse("HOST_ASSET_BINDING_MISMATCH")
    return raw


def installed_definition():
    profile = CPYTHON.get((sys.platform, sys.version_info[:3]))
    if profile is None or sys.maxsize != 2**63 - 1:
        raise Refuse("STDLIB_CONTEXT_UNAVAILABLE")
    amd64 = (os.uname().machine == "x86_64" if sys.platform == "linux"
             else sys.version.endswith("64 bit (AMD64)]"))
    if not amd64 or sys.prefix != sys.base_prefix or sys.exec_prefix != sys.base_exec_prefix:
        raise Refuse("STDLIB_CONTEXT_UNAVAILABLE")
    target, relative, expected = profile
    if (os.__spec__.origin != "frozen" or os.__spec__.loader is not FrozenImporter
            or os.getenv.__module__ != "os" or os.getenv.__globals__ is not vars(os)
            or os.getenv.__globals__["environ"] is not os.environ
            or type(os.environ) is not os._Environ or os.getenv.__defaults__ != (None,)):
        raise Refuse("FROZEN_DEFINITION_UNESTABLISHED")
    source = member(Path(sys.base_prefix) / relative, expected)
    code = os.getenv.__code__
    compile_only = compile(source, code.co_filename, "exec", dont_inherit=True, optimize=0)
    definitions = [item for item in compile_only.co_consts
                   if isinstance(item, CodeType) and item.co_qualname == "getenv"]
    if definitions != [code] or code.co_names != ("environ", "get"):
        raise Refuse("FROZEN_DEFINITION_UNESTABLISHED")
    definition = {"symbol": "os.getenv", "receiver": "os._Environ", "origin": "FROZEN",
                  "target": target, "version": ".".join(map(str, sys.version_info[:3])),
                  "source_ref": expected, "relative_source": relative}
    return definition | {"context_ref": stamp(exact(definition))}


def prepare(arguments):
    if (len(arguments) != 7 or arguments[0] != "--serve"
            or arguments[1::2] != ["--worker-ref", "--bootstrap-ref", "--runtime-ref"]
            or not all(REF.fullmatch(value) for value in arguments[2::2])):
        raise Refuse("UNSUPPORTED_INVOCATION")
    pins = dict(zip(PINS, arguments[2::2], strict=True))
    if pins["bootstrap_ref"] != BOOTSTRAP:
        raise Refuse("BOOTSTRAP_BINDING_MISMATCH")
    worker = Path(__file__)
    member(worker, pins["worker_ref"])
    bootstrap = worker.with_name("python_lexical_worker.py")
    support = member(bootstrap, BOOTSTRAP)
    tool = {"__name__": "_fortress_python_environment_bootstrap", "__file__": str(bootstrap)}
    exec(compile(support, "<fortress-pinned-bootstrap>", "exec", dont_inherit=True, optimize=0), tool)
    try:
        profile, limits = tool["source_gate"]()
        if stamp(tool["exact_json"](tool["runtime"]())) != pins["runtime_ref"]:
            raise Refuse("RUNTIME_BINDING_MISMATCH")
    except tool["Refuse"] as error:
        raise Refuse("RESOURCE_PROFILE_UNAVAILABLE") from error
    definition = installed_definition()
    publish({"schema": READY, "status": "READY", "profile": profile, "limits": limits,
             "stdlib_definition": definition, **pins})
    return tool, pins, definition


def load_request(tool, pins):
    frame = sys.stdin.buffer.read(MAX_REQUEST + 1)
    if len(frame) > MAX_REQUEST:
        raise Refuse("REQUEST_LIMIT")
    try:
        request = json.loads(frame, object_pairs_hook=tool["duplicate_free"], parse_constant=tool["no_constant"])
    except (ValueError, RecursionError, tool["Refuse"]) as error:
        raise Refuse("MALFORMED_REQUEST") from error
    if (type(request) is not dict or set(request) != FIELDS
            or request["schema"] != REQUEST or any(request[key] != pins[key] for key in PINS)
            or not isinstance(request["id"], str) or not tool["ID"].fullmatch(request["id"])
            or not isinstance(request["function"], str) or not IDENT.fullmatch(request["function"])
            or not isinstance(request["source_ref"], str) or not REF.fullmatch(request["source_ref"])):
        raise Refuse("MALFORMED_REQUEST")
    path = request["source_path"]
    if (not isinstance(path, str) or len(path) > 240 or not path.endswith(".py")
            or not all(PATH_PART.fullmatch(part) and not part.endswith(".") for part in path.split("/"))
            or path.split("/")[0].lower() in (".git", "__fortress")):
        raise Refuse("INVALID_SOURCE_PATH")
    size = request["byte_count"]
    if type(size) is not int or not 0 < size <= MAX_SOURCE:
        raise Refuse("SOURCE_LIMIT")
    try:
        source = base64.b64decode(request["source"], validate=True)
    except (TypeError, ValueError) as error:
        raise Refuse("MALFORMED_REQUEST") from error
    if (len(source) != size or stamp(source) != request["source_ref"]
            or base64.b64encode(source).decode("ascii") != request["source"]):
        raise Refuse("SOURCE_BINDING_MISMATCH")
    return request, source


def location(node, raw, tool):
    physical = raw.split(b"\n")
    lines = [line.removesuffix(b"\r") for line in physical]
    line, start, end_line, end = tool["span"](node, lines)
    first = sum(len(value) + 1 for value in physical[:line - 1])
    last = sum(len(value) + 1 for value in physical[:end_line - 1])
    return [first + start, last + end]


def imported_name(node, form):
    if form == "module":
        if not isinstance(node, ast.Import):
            return None
        expected = "os"
    else:
        if not isinstance(node, ast.ImportFrom) or node.level != 0 or node.module != "os":
            return None
        expected = "getenv"
    if len(node.names) != 1 or node.names[0].name != expected:
        return None
    return node.names[0].asname or expected


def classify(tree, scope, function, raw, tool):
    functions = [node for node in tree.body if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                 and node.name == function]
    if len(functions) != 1:
        return "UNAVAILABLE", "MISSING_FUNCTION" if not functions else "AMBIGUOUS_FUNCTION", None
    selected = functions[0]
    calls = [node.value for node in selected.body if isinstance(node, ast.Return)
             and isinstance(node.value, ast.Call)]
    if len(calls) != 1:
        return "UNAVAILABLE", "DIRECT_RETURN_CALL_UNESTABLISHED", None
    target = calls[0]
    site = location(target, raw, tool)
    callee = target.func
    if isinstance(callee, ast.Name):
        name, form, spelling = callee.id, "function", callee.id
    elif isinstance(callee, ast.Attribute) and callee.attr == "getenv" and isinstance(callee.value, ast.Name):
        name, form = callee.value.id, "module"
        spelling = name + ".getenv"
    else:
        return "UNRESOLVED", "INDIRECT_CALLEE", site
    scopes = [item for item in scope.get_children()
              if item.get_type() == "function" and item.get_name() == function
              and item.get_lineno() == selected.lineno]
    if len(scopes) != 1:
        return "UNRESOLVED", "LEXICAL_SCOPE_UNESTABLISHED", site
    binding = scopes[0].lookup(name)
    if binding.is_local():
        return "LOCAL_OR_SHADOWED", None, site
    if len(tree.body) != 2 or tree.body[1] is not selected:
        return "UNRESOLVED", "MODULE_FORM_UNSUPPORTED", site
    imported = tree.body[0]
    if imported_name(imported, form) != name or not binding.is_global() or not scope.lookup(name).is_imported():
        return "UNRESOLVED", "IMPORT_BINDING_UNESTABLISHED", site
    left, right = location(callee, raw, tool)
    import_left, import_right = location(imported, raw, tool)
    start, end = location(selected, raw, tool)
    exact_definition = rb"(?:async[ \t]+)?def[ \t]+" + function.encode("ascii") + rb"[ \t]*\("
    if (not IDENT.fullmatch(name) or raw[left:right] != spelling.encode("ascii", "replace")
            or not IMPORT.fullmatch(raw[import_left:import_right])
            or not re.match(exact_definition, raw[start:end])):
        return "UNRESOLVED", "NONCANONICAL_BINDING_SPELLING", site
    if (len(target.args) != 1 or target.keywords or not isinstance(target.args[0], ast.Constant)
            or type(target.args[0].value) is not str
            or not 0 < len(target.args[0].value) <= 128
            or any(not 32 < ord(char) < 127 or char == "=" for char in target.args[0].value)):
        return "UNRESOLVED", "DYNAMIC_ARGUMENT", site
    args = selected.args
    if (not isinstance(selected, ast.FunctionDef) or selected.decorator_list or selected.returns
            or selected.type_params or args.posonlyargs or args.args or args.kwonlyargs
            or args.vararg or args.kwarg or len(selected.body) != 1):
        return "UNRESOLVED", "FUNCTION_FORM_UNSUPPORTED", site
    return "CLOSED_LITERAL_SHAPE", None, site


def observe(request, source, tool):
    try:
        text = tool["source_text"](source)
        filename = "<fortress-python-environment-source>"
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tool["check_tokens"](text)
            tree = ast.parse(text, filename=filename, mode="exec")
            tool["check_ast"](tree)
            compile(text, filename, "exec", dont_inherit=True, optimize=0)
            scope = symtable.symtable(text, filename, "exec")
        return classify(tree, scope, request["function"], source, tool)
    except (ValueError, SyntaxError, RecursionError, tool["Refuse"]):
        return "UNAVAILABLE", "INADMISSIBLE_SOURCE", None


def main():
    try:
        tool, pins, definition = prepare(sys.argv[1:])
    except (Refuse, ImportError, OSError, ValueError, MemoryError) as error:
        reason = str(error) if isinstance(error, Refuse) else type(error).__name__
        publish({"schema": READY, "status": "UNAVAILABLE", "reason": reason})
        return 3
    try:
        request, source = load_request(tool, pins)
        status, reason, site = observe(request, source, tool)
        if installed_definition() != definition:
            raise Refuse("STDLIB_CONTEXT_CHANGED")
        fields = ("id", "source_ref", "source_path", "byte_count", "function", *PINS)
        publish({
            "schema": RESPONSE, "status": status, "reason": reason, "site": site,
            "installed_context_ref": definition["context_ref"], "target_execution": "NOT_RUN",
            "project_runtime_import_binding": "UNESTABLISHED", "effect_projection": "NOT_PERFORMED",
            "environment_values_read": False, **{key: request[key] for key in fields},
        })
        return 0
    except (Refuse, ImportError, OSError, ValueError, MemoryError) as error:
        reason = str(error) if isinstance(error, Refuse) else type(error).__name__
        publish({"schema": RESPONSE, "status": "REFUSED", "reason": reason})
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
