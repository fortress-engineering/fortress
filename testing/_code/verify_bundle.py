"""Offline public-bundle consumer. Standard library only; no Fortress imports.

Integrity and replay check the supplied record, not producer identity, execution,
semantic correctness, approval, or freshness against an unspecified repository.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
from pathlib import Path, PurePosixPath
import re
import stat
import struct
import sys
import zipfile

sys.dont_write_bytecode = True
MAX_FILE = 32 * 1024 * 1024
MAX_TOTAL = 128 * 1024 * 1024
MAX_ITEMS = 100_000
MAX_JSON_NODES = 2_000_000
MAX_CENTRAL_DIRECTORY = 128 * 1024
SAFE_INTEGER = 9007199254740991
DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
MEMBER = re.compile(r"(?:manifest|statement)\.json\Z|artifacts/[0-9a-f]{64}\.(?:json|bin)\Z")


class Invalid(ValueError):
    """Explicit non-favorable protocol failure."""
    def __init__(self, code, detail):
        super().__init__(detail)
        self.code = code


def require(condition, code, detail):
    if not condition:
        raise Invalid(code, detail)


def closed(value, fields):
    require(isinstance(value, dict) and set(value) == set(fields.split()), "INVALID_RECORD", "unknown or missing public fields")


def edition(value, versions, field="schema_version"):
    """JSON booleans and floats cannot stand in for integer schema editions."""
    return isinstance(value, dict) and type(value.get(field)) is int and value[field] in versions


def sha(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def number(value):
    """ECMAScript decimal presentation of shortest round-trip finite binary64."""
    require(math.isfinite(value), "INVALID_JSON", "non-finite number")
    if value == 0:
        return "0"
    negative = value < 0
    source = repr(abs(value)).lower()
    coefficient, _, exponent = source.partition("e")
    exponent = int(exponent or "0")
    whole, _, fraction = coefficient.partition(".")
    digits = (whole + fraction).lstrip("0").rstrip("0") or "0"
    decimal = len(whole) + exponent
    if whole == "0":
        decimal = exponent - (len(fraction) - len(fraction.lstrip("0")))
    if 0 < decimal <= 21:
        result = digits[:decimal] + ("." + digits[decimal:] if decimal < len(digits) else "0" * (decimal - len(digits)))
    elif -6 < decimal <= 0:
        result = "0." + "0" * -decimal + digits
    else:
        exp = decimal - 1
        result = digits[0] + ("." + digits[1:] if len(digits) > 1 else "") + "e" + ("+" if exp >= 0 else "") + str(exp)
    return ("-" if negative else "") + result


def canonical(value):
    """RFC 8785 public bytes; unsafe integer tokens use decimal-string fields."""
    def emit(item, depth=0):
        require(depth <= 64, "RESOURCE_LIMIT", "JSON depth exceeds 64")
        if item is None:
            return "null"
        if isinstance(item, bool):
            return "true" if item else "false"
        if isinstance(item, int):
            require(abs(item) <= SAFE_INTEGER, "INVALID_JSON", "integer exceeds exact public range")
            return str(item)
        if isinstance(item, float):
            return number(item)
        if isinstance(item, str):
            require(not any(0xD800 <= ord(c) <= 0xDFFF for c in item), "INVALID_JSON", "lone Unicode surrogate")
            return json.dumps(item, ensure_ascii=False, separators=(",", ":"))
        if isinstance(item, list):
            require(len(item) <= MAX_ITEMS, "RESOURCE_LIMIT", "array exceeds admission")
            return "[" + ",".join(emit(x, depth + 1) for x in item) + "]"
        require(isinstance(item, dict) and len(item) <= MAX_ITEMS, "INVALID_JSON", "object expected")
        keys = sorted(item, key=lambda s: s.encode("utf-16-be"))
        return "{" + ",".join(emit(k, depth + 1) + ":" + emit(item[k], depth + 1) for k in keys) + "}"
    try:
        return emit(value).encode("utf-8")
    except (UnicodeError, RecursionError) as error:
        raise Invalid("INVALID_JSON", "invalid Unicode or nesting") from error


def preflight_json(data):
    """Constant-stack allocation admission, followed by the existing JSON decoder."""
    require(len(data) <= MAX_FILE, "RESOURCE_LIMIT", "member exceeds 32 MiB")
    depth = nodes = 0
    quoted = escaped = atom = False
    for byte in data:
        if quoted:
            if escaped:
                escaped = False
            elif byte == 92:
                escaped = True
            elif byte == 34:
                quoted = False
            continue
        if byte == 34:
            quoted, atom = True, False
            nodes += 1
        elif byte in (91, 123):
            depth += 1
            nodes += 1
            atom = False
            require(depth <= 64, "RESOURCE_LIMIT", "JSON depth exceeds 64")
        elif byte in (93, 125):
            depth -= 1
            atom = False
        elif byte in (9, 10, 13, 32, 44, 58):
            atom = False
        elif not atom:
            nodes += 1
            atom = True
        require(nodes <= MAX_JSON_NODES, "RESOURCE_LIMIT", "JSON node admission exceeded")


def parse(data):
    preflight_json(data)
    def pairs(items):
        value = {}
        for key, item in items:
            require(key not in value, "DUPLICATE_KEY", "duplicate JSON member")
            value[key] = item
        return value
    def constant(_):
        raise Invalid("INVALID_JSON", "non-finite JSON number")
    try:
        value = json.loads(data.decode("utf-8"), object_pairs_hook=pairs, parse_constant=constant)
        canonical(value)
        return value
    except (ValueError, UnicodeError, RecursionError) as error:
        if isinstance(error, Invalid):
            raise
        raise Invalid("INVALID_JSON", "malformed UTF-8 JSON") from error


def hashed(value):
    return sha(canonical(value))


def ordered(values, key=lambda x: x):
    keys = [key(x) for x in values]
    require(keys == sorted(set(keys)), "NONCANONICAL_INVENTORY", "identities must be unique and sorted")


def checked_member(name):
    require(isinstance(name, str) and MEMBER.fullmatch(name), "UNSAFE_PATH", "unregistered or unsafe bundle member")
    return name


def no_links(path):
    require(not str(path).startswith(("\\\\", "//")), "UNSAFE_PATH", "network and device roots are not offline bundle inputs")
    absolute = Path(os.path.abspath(path))
    for candidate in [*reversed(absolute.parents), absolute]:
        info = candidate.lstat()
        require(not stat.S_ISLNK(info.st_mode) and not getattr(info, "st_file_attributes", 0) & 0x400,
                "UNSAFE_PATH", "symlink or reparse point")
    return absolute


def preflight_archive(stream):
    """Admit ordinary single-disk, non-ZIP64 central metadata before ZipFile allocates it."""
    size = os.fstat(stream.fileno()).st_size
    require(size <= MAX_TOTAL, "RESOURCE_LIMIT", "archive exceeds 128 MiB")
    stream.seek(max(0, size - 65_557))
    tail = stream.read(65_557)
    offset = tail.rfind(b"PK\x05\x06")
    require(offset >= 0 and offset + 22 <= len(tail), "INVALID_ARCHIVE", "missing ZIP end record")
    _, disk, directory_disk, local_count, count, directory_bytes, directory_offset, comment = struct.unpack_from("<4s4H2LH", tail, offset)
    require(offset + 22 + comment == len(tail), "INVALID_ARCHIVE", "inconsistent ZIP end record")
    require(disk == directory_disk == 0 and local_count == count, "UNSUPPORTED_ARCHIVE", "multi-disk ZIP")
    require(count != 65_535 and directory_bytes != 0xFFFFFFFF and directory_offset != 0xFFFFFFFF,
            "UNSUPPORTED_ARCHIVE", "ZIP64 is outside the qualified archive subset")
    require(count <= 130 and directory_bytes <= MAX_CENTRAL_DIRECTORY, "RESOURCE_LIMIT", "ZIP central directory admission exceeded")
    require(directory_offset + directory_bytes == size - len(tail) + offset,
            "INVALID_ARCHIVE", "prefixed, inconsistent or ambiguous ZIP directory")
    stream.seek(0)
    return count


def _archive_names(archive, expected_count):
    entries = archive.infolist()
    require(len(entries) == expected_count and len(entries) <= 130, "RESOURCE_LIMIT", "archive inventory differs from admitted directory")
    names, expanded = [], 0
    for entry in entries:
        checked_member(entry.filename)
        mode = entry.external_attr >> 16
        require(not stat.S_ISLNK(mode) and (not stat.S_IFMT(mode) or stat.S_ISREG(mode)), "UNSAFE_PATH", "special archive member")
        require(not entry.flag_bits & 1, "UNSUPPORTED_ARCHIVE", "encrypted archive")
        require(entry.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED),
                "UNSUPPORTED_ARCHIVE", "unqualified ZIP compression")
        require(entry.file_size <= MAX_FILE and entry.file_size <= max(1, entry.compress_size) * 1000,
                "RESOURCE_LIMIT", "archive member expansion exceeds admission")
        expanded += entry.file_size
        require(expanded <= MAX_TOTAL, "RESOURCE_LIMIT", "archive expansion exceeds 128 MiB")
        names.append(entry.filename)
    require(len(names) == len(set(n.casefold() for n in names)), "DUPLICATE_IDENTITY", "duplicate archive member")
    return set(names)


def archive_names(path):
    path = no_links(path)
    require(path.is_file(), "UNSAFE_PATH", "archive is not ordinary")
    with path.open("rb") as stream:
        count = preflight_archive(stream)
        with zipfile.ZipFile(stream) as archive:
            return _archive_names(archive, count)


class Reader:
    """Bounded direct reads or ZIP reads; never extract or execute members."""
    def __init__(self, path):
        self.path = no_links(path)
        self.archive = None
        self.container = None
        self.container_identity = None
        self.total = 0
        self.loaded = set()
        if self.path.is_dir():
            names = []
            for child in self.path.iterdir():
                require(len(names) < 130, "RESOURCE_LIMIT", "too many bundle members")
                no_links(child)
                if child.name == "artifacts" and child.is_dir():
                    for leaf in child.iterdir():
                        require(len(names) < 130, "RESOURCE_LIMIT", "too many bundle members")
                        no_links(leaf)
                        require(leaf.is_file(), "UNSAFE_PATH", "non-file artifact")
                        names.append("artifacts/" + leaf.name)
                else:
                    require(child.is_file(), "UNSAFE_PATH", "unregistered directory")
                    names.append(child.name)
            require(len(names) == len(set(n.casefold() for n in names)), "DUPLICATE_IDENTITY", "duplicate directory member")
            self.names = set(names)
        else:
            before = self.path.lstat()
            require(stat.S_ISREG(before.st_mode), "UNSAFE_PATH", "non-file archive")
            try:
                self.container = self.path.open("rb")
                after = os.fstat(self.container.fileno())
                require(os.path.samestat(before, after), "INTEGRITY_ERROR", "archive replaced during admission")
                self.container_identity = after
                count = preflight_archive(self.container)
                self.archive = zipfile.ZipFile(self.container)
                self.names = _archive_names(self.archive, count)
                self.check_container()
            except BaseException:
                self.close()
                raise
        for name in self.names:
            checked_member(name)

    def close(self):
        if self.archive:
            self.archive.close()
        if self.container:
            self.container.close()

    def check_container(self):
        if self.container:
            current = no_links(self.path).stat()
            held = os.fstat(self.container.fileno())
            before = self.container_identity
            require(os.path.samestat(current, held) and os.path.samestat(before, held)
                    and before.st_size == held.st_size == current.st_size
                    and before.st_mtime_ns == held.st_mtime_ns == current.st_mtime_ns,
                    "INTEGRITY_ERROR", "archive changed during verification")

    def read(self, member):
        checked_member(member)
        require(member in self.names, "MISSING_ARTIFACT", "required member missing: " + member)
        require(member not in self.loaded, "DUPLICATE_IDENTITY", "member referenced multiple times")
        self.loaded.add(member)
        if self.archive:
            self.check_container()
            with self.archive.open(member) as stream:
                data = stream.read(MAX_FILE + 1)
            self.check_container()
        else:
            path = no_links(self.path / PurePosixPath(member))
            before = path.stat()
            require(stat.S_ISREG(before.st_mode) and before.st_size <= MAX_FILE, "RESOURCE_LIMIT", "invalid member size/type")
            with path.open("rb") as stream:
                require(os.path.samestat(os.fstat(stream.fileno()), before), "UNSAFE_PATH", "member changed during admission")
                data = stream.read(MAX_FILE + 1)
                after = os.fstat(stream.fileno())
            require(before.st_size == after.st_size and before.st_mtime_ns == after.st_mtime_ns,
                    "INTEGRITY_ERROR", "member changed during read")
            require(os.path.samestat(after, no_links(path).stat()), "INTEGRITY_ERROR", "member replaced during read")
        self.total += len(data)
        require(len(data) <= MAX_FILE and self.total <= MAX_TOTAL, "RESOURCE_LIMIT", "bundle bytes exceed admission")
        return data


def legacy_json(value):
    """Historical serde_json Value ordering, independent of new JCS identities."""
    if isinstance(value, dict):
        return {k: legacy_json(value[k]) for k in sorted(value)}
    if isinstance(value, list):
        return [legacy_json(x) for x in value]
    return value


def native_execution_nodes(nodes, root, binding, obligations):
    """Resolve native Test edges and preserve the legacy single-suite root."""
    def matching(kind):
        return [n for n in nodes.values() if n["kind"] == kind]

    groups = matching("native_suite_collection")
    suites = matching("go_workspace_suite_execution") + matching("rust_workspace_suite_execution")
    providers = matching("controlled_go_provider_envelope") + matching("controlled_cargo_provider_envelope")
    tests = matching("go_test_execution") + matching("rust_test_execution")
    if not suites:
        require(not groups and not providers and not tests and "test_execution_digest" not in root["payload"],
                "MISSING_REFERENCE", "native suite absent")
        return set(), False
    source, = matching("certification_source_snapshot")
    require(len(suites) <= 2 and len(groups) == len(suites) - 1 and
            all(n["subject"] == root["subject"] for n in suites + providers + groups),
            "BINDING_MISMATCH", "native suite subject or multiplicity differs")
    combined = bool(groups)
    parent = groups[0] if combined else suites[0]
    require(root["payload"].get("test_execution_digest") == parent["id"],
            "BINDING_MISMATCH", "native execution digest differs")
    passed = all(n["result"] == "PASS" for n in suites)
    if combined:
        require(parent["inputs"] == sorted(n["id"] for n in suites) and parent["evidence_class"] == "AGGREGATE"
                and parent["payload"] == source["payload"] and parent["producer"] == root["producer"]
                and parent["producer_semantic_version"] == root["producer_semantic_version"]
                and parent["result"] == ("PASS" if passed else "FAIL"),
                "INCONSISTENT_RESULT", "native suite collection differs")
    claimed, expected, used = set(), {}, set()
    for suite in suites:
        go = suite["kind"] == "go_workspace_suite_execution"
        provider_kind = "controlled_go_provider_envelope" if go else "controlled_cargo_provider_envelope"
        records = matching(provider_kind)
        payload = suite["payload"]
        require(suite["evidence_class"] == "EXECUTED_TEST" and suite["result"] in ("PASS", "FAIL")
                and suite["inputs"] == sorted([source["id"], *[r["id"] for r in records]])
                and (not combined or (len(records) == 1 and (go or payload["canonical_unfiltered"] is True))),
                "MISSING_REFERENCE", "native suite provider or source edge differs")
        if records:
            record, = records
            used.add(record["id"])
            envelope = record["payload"]["envelope"]
            raw = record["payload"]["raw_execution_record"]
            require(record["inputs"] == [source["id"]] and record["result"] == "OBSERVED"
                    and record["evidence_class"] == "OBSERVATION"
                    and envelope["format"] == ("GO_SUITE" if go else "CARGO_SUITE")
                    and envelope["run_manifest"]["binding"] == binding
                    and envelope["payload_digest"] == hashed(raw),
                    "BINDING_MISMATCH", "controlled provider differs")
            require(raw["certification_source_digest"] == binding["subject_ref"]
                    and all(raw[k] == payload[k] for k in ("toolchain", "certification_source_digest",
                        "test_inventory_digest", "eligible_test_ids", "ignored_test_ids", "canonical_unfiltered"))
                    and raw["executor"] == suite["producer"] and raw["executor_version"] == suite["producer_semantic_version"]
                    and raw["passed"] is (suite["result"] == "PASS"),
                    "INCONSISTENT_RESULT", "suite differs from provider execution")
            if go:
                require(payload["go_execution"] == raw and payload["command"] == envelope["run_manifest"]["execution"]["arguments"],
                        "BINDING_MISMATCH", "Go execution differs")
            elif combined:
                require(raw["executor"] == "fortress-cargo-artifact-executor" and raw["toolchain"] == "1.97.1"
                        and payload["command"] == ["cargo", "+1.97.1", "--config", "_data/cargo_config.toml", "test",
                         "--manifest-path", "_data/Cargo.toml", "--workspace", "--all-targets", "--all-features",
                         "--message-format=json-render-diagnostics"], "BINDING_MISMATCH", "Cargo artifact execution differs")
        eligible, ignored = payload["eligible_test_ids"], payload["ignored_test_ids"]
        ordered(eligible)
        ordered(ignored)
        ids = set(eligible) | set(ignored)
        require(not claimed.intersection(ids) and len(ids) == len(eligible) + len(ignored)
                and payload["test_inventory_digest"] == hashed(dict(eligible=eligible, ignored=ignored)),
                "BINDING_MISMATCH", "duplicate or substituted native inventory")
        claimed.update(ids)
        if suite["result"] == "PASS" and payload["canonical_unfiltered"] is True:
            for identity in eligible:
                expected[identity] = suite
    require(used == {n["id"] for n in providers} and len(tests) == len(expected),
            "MISSING_REFERENCE", "unbound provider or missing native Test")
    for test in tests:
        suite = expected.pop(test["subject"], None)
        require(suite is not None and test["inputs"] == [suite["id"]] and test["result"] == "PASS"
                and test["kind"] == suite["kind"].replace("workspace_suite", "test")
                and test["evidence_class"] == "EXECUTED_TEST" and test["producer"] == suite["producer"]
                and test["producer_semantic_version"] == suite["producer_semantic_version"],
                "BINDING_MISMATCH", "Test not executed by its selected suite")
    refs = {n["id"] for n in tests}
    external = {n["id"]: n["subject"] for n in matching("external_verification")}
    used_external = set()
    unfiltered = all(n["payload"]["canonical_unfiltered"] is True for n in suites)
    for row in obligations:
        if row["kind"] == "FEATURE_REQUIREMENT":
            support = row["evidence_refs"]
            extra = set(support) - refs
            require(len(extra) <= 1 and all(external.get(ref) == row["subject"] for ref in extra),
                    "BINDING_MISMATCH", "external evidence belongs to another requirement")
            used_external.update(extra)
            require(len(support) == len(set(support))
                    and (row["status"] != "PASS" or (passed and unfiltered and refs.intersection(support))),
                    "INCONSISTENT_RESULT", "requirement execution support differs")
    require(set(external) == used_external, "MISSING_REFERENCE", "unbound external execution assessment")
    return ({parent["id"]} if combined else set()), not passed


def native_requirement_check(artifacts, raw, nodes):
    """Check retained requirement-to-test bindings without deriving intent from execution."""
    if "ccg" not in artifacts or "certification" not in artifacts:
        return
    cert, ccg = artifacts["certification"], artifacts["ccg"]
    root = nodes[cert["certification_digest"]]
    ccg_id = root["payload"]["semantic_artifacts"]["ccg"]
    artifact = nodes[ccg_id]
    digest = sha(raw["ccg"])
    descriptors = [a for a in artifacts["conformance-declaration"]["proof_manifest"] if a["id"] == "ccg"]
    require(artifact["kind"] == "semantic_artifact:ccg" and artifact["payload"]["artifact_digest"] == digest
            and descriptors == [dict(id="ccg", byte_count=len(raw["ccg"]), content_digest=digest)],
            "DIGEST_MISMATCH", "CCG differs from certification or declaration")
    verification = ccg["verification"]
    require(verification["observed_test_source_resolution_supported"] is True,
            "MISSING_REFERENCE", "CCG lacks observed Test declarations")
    declared = {}
    for support in verification["requirement_support"]:
        identity = support["requirement"]
        ids = support["declared_tests"]
        require(identity not in declared and len(ids) == len(set(ids)), "DUPLICATE_IDENTITY", "ambiguous requirement")
        declared[identity] = set(ids)
    executed = {node["subject"] for node in nodes.values()
                if node["kind"] in ("go_test_execution", "rust_test_execution")}
    rows = [r for r in cert["obligations"] if r["kind"] == "FEATURE_REQUIREMENT"]
    require({r["subject"] for r in rows} == set(declared), "MISSING_REFERENCE", "requirement inventory differs")
    for row in rows:
        actual = {nodes[ref]["subject"] for ref in row["evidence_refs"] if nodes[ref]["kind"] != "external_verification"}
        expected = declared[row["subject"]]
        require(actual == expected.intersection(executed) and (row["status"] != "PASS" or actual == expected),
                "BINDING_MISMATCH", "execution evidence differs from declared Tests")


def external_certification_check(artifacts, nodes):
    """Keep suite coverage and authored provider obligations independently necessary."""
    if "certification" not in artifacts:
        return
    decisions = {o["id"]: o for o in artifacts["profile-assessment"]["obligations"]
                 if o["id"].startswith("external-verification:")}
    if "ccg" in artifacts:
        required = {"external-verification:" + item["id"] for item in artifacts["ccg"]["requirements"]
                    if item.get("external_verification") is not None}
        require(required == set(decisions), "BINDING_MISMATCH", "external requirements differ from CCG")
    digest = hashed(artifacts["profile-assessment"])
    root = nodes[artifacts["certification"]["certification_digest"]]
    selected = (artifacts.get("assessment-replay", {}).get("evidence_inputs") or {}).get("selected", [])
    outcomes = {"SATISFIED": "PASS", "NOT_SATISFIED": "FAIL", "NOT_EVALUABLE": "UNSUPPORTED", "INVALID": "INVALID"}
    for row in artifacts["certification"]["obligations"]:
        if row["kind"] != "FEATURE_REQUIREMENT":
            continue
        decision = decisions.get("external-verification:" + row["subject"])
        support = [nodes[ref] for ref in row["evidence_refs"] if nodes[ref]["kind"] == "external_verification"]
        if not support:
            require(not decision or (not selected and row["status"] != "PASS"),
                    "MISSING_REFERENCE", "external execution support absent")
            continue
        node, = support
        require(decision and node["subject"] == row["subject"] and node["evidence_class"] == "EXECUTED_TEST"
                and node["producer"] == root["producer"] == "fortress-certification"
                and node["producer_semantic_version"] == root["producer_semantic_version"] and not node["inputs"]
                and node["payload"] == dict(profile_assessment_digest=digest, obligation=decision)
                and node["result"] == outcomes[decision["decision"]],
                "BINDING_MISMATCH", "external execution assessment differs")
        require((row["status"] != "PASS" or node["result"] == "PASS")
                and (node["result"] != "FAIL" or row["status"] in ("FAIL", "STALE"))
                and (node["result"] != "INVALID" or row["status"] == "INVALID"),
                "INCONSISTENT_RESULT", "external execution verdict differs")


def governed_content_nodes(nodes, root, standard, obligations):
    """Verify retained observations and their edges without asserting factual truth."""
    content = [n for n in nodes if n["kind"] == "governed_content"]
    payload = root["payload"]
    selected = standard in (
        {"id": "STD-FORTRESS-ENGINEERING", "edition": "1.0.0-draft.4"},
        {"id": "STD-FORTRESS-ENGINEERING", "edition": "1.0.0-draft.5"},
    )
    native = "test_execution_digest" in payload
    if not content:
        require("governed_content_digest" not in payload and (native or not selected),
                "MISSING_REFERENCE", "content support absent")
        return set()
    require(selected and len(content) == 1, "BINDING_MISMATCH", "unexpected governed content")
    node = content[0]
    ref = node["id"]
    require(payload.get("governed_content_digest") == ref and node["subject"] == root["subject"]
            and node["result"] == "OBSERVED" and node["evidence_class"] == "OBSERVATION"
            and node["producer"] == "fortress-governed-content"
            and node["producer_semantic_version"] in {"1.0.0","1.1.0","1.2.0","1.3.0","1.4.0","1.5.0"},
            "BINDING_MISMATCH", "content observation identity differs")
    closed(node["payload"], "assessment certification_source_digest standard_edition")
    authority = {n["id"] for n in nodes if n["kind"] in ("certification_source_snapshot", "standard")}
    require(len(authority) == 2 and set(node["inputs"]) == authority
            and node["payload"]["certification_source_digest"] == payload["certification_source_digest"]
            and node["payload"]["standard_edition"] == standard["edition"],
            "BINDING_MISMATCH", "content source or edition differs")
    assessment = node["payload"]["assessment"]
    require(isinstance(assessment, dict) and assessment.get("execution_scope") ==
            ("EXECUTABLE" if native else "CONTENT_ONLY"), "INCONSISTENT_RESULT", "content execution scope differs")
    facts = assessment.get("observations")
    require(isinstance(facts, dict) and facts and all(isinstance(f, dict) for f in facts.values()),
            "MISSING_REFERENCE", "empty or malformed content observations")
    proof = [n for n in nodes if n["kind"] == "standard_rule_evaluation" and n["subject"] == "REPO-MODULE-001"]
    rule = [o for o in obligations if o["kind"] == "STANDARD_RULE" and o["subject"] == "REPO-MODULE-001"]
    require(len(proof) == len(rule) == 1 and ref in proof[0]["inputs"] and proof[0]["id"] in rule[0]["evidence_refs"],
            "MISSING_REFERENCE", "content evaluation edge absent")
    if not native:
        required = {"REPO-MODULE-001", "REPO-DOCS-001", "REPO-REFERENCE-001", "CONTRACT-COHERENCY-001"}
        require(required <= {o["subject"] for o in obligations if o["kind"] == "STANDARD_RULE"}
                and not any(o["kind"] in {"FEATURE_REQUIREMENT", "BEHAVIORAL_REALIZATION",
                                         "BEHAVIORAL_VERIFICATION", "ENVIRONMENTAL_VERIFICATION"} for o in obligations),
                "MISSING_REFERENCE", "content-only scope conflicts with obligations")
    if rule[0]["status"] == "PASS":
        filing = assessment["filing"]
        entries = filing["inventory"]["entries"]
        paths = {entry["path"] for entry in entries if entry["element"] in ("data", "info")}
        kinds = {"SUBSTANTIVE", "SCHEMA", "RECORD", "EXTERNAL", "DERIVED_INDEX"}
        if native:
            kinds.add("NATIVE_BUILD_INPUT")
        else:
            require(any(f.get("status") in {"SUBSTANTIVE", "RECORD", "EXTERNAL"} for f in facts.values()),
                    "MISSING_REFERENCE", "content-only inventory has no substantive observation")
        require(proof[0]["result"] == "PASS" and not filing["violations"] and paths == set(facts)
                and all(f.get("status") in kinds for f in facts.values())
                and (native or not any(entry["element"] == "code" for entry in entries)),
                "INCONSISTENT_RESULT", "content scope does not support the filing verdict")
        for fact in facts.values():
            if fact["status"] == "EXTERNAL":
                require(facts.get(fact["manifest"], {}).get("status") == "RECORD",
                        "MISSING_REFERENCE", "external original lacks a record binding")
            if fact["status"] == "DERIVED_INDEX":
                require(fact["inputs"] and all(facts.get(path, {}).get("status") == "RECORD"
                                               for path in fact["inputs"]),
                        "MISSING_REFERENCE", "derived index lacks observed inputs")
            if fact["status"] == "RECORD":
                require(facts.get(fact["schema"], {}).get("status") == "SCHEMA"
                        and all(facts.get(path, {}).get("status") == "RECORD"
                                for targets in fact.get("references", {}).values() for path in targets),
                        "MISSING_REFERENCE", "record schema or reference absent")
    return {ref}


def graph_check(graph, certification, graph_bytes, binding):
    closed(graph, "$schema schema_version subject standard profile nodes root_obligations coverage provenance")
    closed(graph["standard"], "id edition")
    closed(graph["profile"], "id version")
    require(edition(graph["profile"], range(1, 65536), "version"), "UNSUPPORTED_VERSION", "unsupported native profile edition")
    require(graph["schema_version"] == 2 and graph["$schema"] == "urn:fortress:schema:v2:evidence-graph", "UNSUPPORTED_VERSION", "unsupported Evidence DAG edition")
    require(graph["subject"] == binding["subject_ref"], "BINDING_MISMATCH", "graph subject differs")
    if certification is not None:
        require(graph["subject"] == certification["subject"] and graph["profile"] == certification["profile"], "BINDING_MISMATCH", "certification binding differs")
        require(sha(graph_bytes) == certification["evidence_graph_digest"], "DIGEST_MISMATCH", "original graph bytes differ")
    nodes = graph["nodes"]
    ordered(nodes, lambda n: n["id"])
    by_id = {n["id"]: n for n in nodes}
    dependencies = {}
    semantic = set()
    for node in nodes:
        closed(node, "id kind subject result inputs producer producer_semantic_version evidence_class payload")
        require(node["evidence_class"] in ["AUTHORITY", "OBSERVATION", "STATIC_PROOF", "EXECUTED_TEST", "EXECUTED_SCENARIO", "TRUSTED_ASSERTION", "DEFEATER", "AGGREGATE"]
                and node["result"] in ["PASS", "FAIL", "UNSUPPORTED", "INVALID", "OBSERVED", "ASSERTED"], "UNSUPPORTED_VERSION", "unsupported evidence semantics")
        ordered(node["inputs"])
        pair = (node["kind"], node["subject"])
        require(pair not in semantic, "DUPLICATE_IDENTITY", "conflicting semantic node")
        semantic.add(pair)
        body = {k: legacy_json(node[k]) for k in ["kind", "subject", "result", "inputs", "producer", "producer_semantic_version", "evidence_class", "payload"]}
        encoded = json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode()
        require(sha(encoded) == node["id"], "DIGEST_MISMATCH", "original Evidence DAG node differs")
        require(all(i in by_id for i in node["inputs"]), "MISSING_REFERENCE", "dangling Evidence DAG reference")
        dependencies[node["id"]] = node["inputs"]
    topological(dependencies)
    ordered(graph["root_obligations"])
    require(all(i in by_id for i in graph["root_obligations"]), "MISSING_REFERENCE", "missing graph root")
    closed(graph["coverage"], "authority observation static_proof executed_test executed_scenario trusted_assertion defeater aggregate")
    counts = {k: sum(n["evidence_class"].lower() == k for n in nodes) for k in graph["coverage"]}
    require(counts == graph["coverage"] and all(type(v) is int for v in graph["coverage"].values()), "INCONSISTENT_RESULT", "graph coverage differs")
    if certification is None:
        require(not graph["root_obligations"] and all(n["kind"] == "assessment_replay" and n["evidence_class"] == "OBSERVATION" for n in nodes),
                "INVALID_GRAPH", "application reporting cannot masquerade as implementation certification")
        return by_id
    closed(certification, "$schema schema_version profile subject status certification_digest evidence_graph_digest obligations summary trusted_assertion_dependencies")
    require(edition(certification, [1]) and certification["$schema"] == "urn:fortress:schema:v1:certification-result"
            and certification["certification_digest"] in graph["root_obligations"], "INVALID_CERTIFICATION", "certification root absent")
    root = by_id[certification["certification_digest"]]
    require(root["kind"] == "certification_root" and root["payload"]["certification_source_digest"] == binding["subject_ref"], "BINDING_MISMATCH", "root context differs")
    require(root["payload"]["standard"] == graph["standard"] and root["payload"]["profile"] == graph["profile"]["id"],
            "BINDING_MISMATCH", "native root authority differs from graph")
    profile_node = native_authority_nodes(nodes, graph, root, binding)
    suite_roots, native_failed = native_execution_nodes(by_id, root, binding, certification["obligations"])
    content_roots = governed_content_nodes(nodes, root, graph["standard"], certification["obligations"])
    states = []
    obligation_ids=set()
    for obligation in certification["obligations"]:
        require(obligation["kind"] in ["STANDARD_RULE","FEATURE_REQUIREMENT","BEHAVIORAL_REALIZATION","BEHAVIORAL_VERIFICATION","ENVIRONMENTAL_VERIFICATION","ARTIFACT_FRESHNESS","ASSURANCE_EVIDENCE"],
                "UNSUPPORTED_VERSION","unsupported certification obligation")
        identity=(obligation["kind"],obligation["subject"])
        require(identity not in obligation_ids,"DUPLICATE_IDENTITY","duplicate certification obligation")
        obligation_ids.add(identity)
        failed_suite = native_failed and obligation["kind"] == "FEATURE_REQUIREMENT" and obligation["status"] == "FAIL"
        require((obligation["evidence_refs"] or failed_suite) and all(i in by_id for i in obligation["evidence_refs"]),
                "MISSING_REFERENCE", "certification support absent")
        require(obligation["status"] in ["INVALID", "FAIL", "STALE", "MISSING", "PASS"], "UNSUPPORTED_VERSION", "unknown certification status")
        states.append(obligation["status"])
    aggregate = next((s for s in ["INVALID", "FAIL", "STALE", "MISSING"] if s in states), "PASS")
    require(aggregate == certification["status"], "INCONSISTENT_RESULT", "certification status does not match obligations")
    result_for={"PASS":"PASS","FAIL":"FAIL","INVALID":"INVALID","STALE":"UNSUPPORTED","MISSING":"UNSUPPORTED"}
    require(root["result"] == result_for[aggregate],"INCONSISTENT_RESULT","certification root verdict differs")
    wrappers=[n for n in nodes if n["kind"].startswith("certification_obligation:")]
    require(sorted(hashed(n["payload"]) for n in wrappers) == sorted(hashed(o) for o in certification["obligations"]),
            "MISSING_REFERENCE","original certification obligations differ from the DAG")
    require(graph["root_obligations"] == sorted([root["id"],*[n["id"] for n in wrappers]])
            and {n["id"] for n in wrappers} <= set(root["inputs"]),"MISSING_REFERENCE","certification root support differs")
    require(all(n["result"] == result_for[n["payload"]["status"]] for n in wrappers),"INCONSISTENT_RESULT","obligation node verdict differs")
    require(all(set(n["payload"]["evidence_refs"]) | {profile_node} <= set(n["inputs"]) for n in wrappers), "MISSING_REFERENCE", "obligation support or authority edge omitted")
    trusted = root["payload"]["trusted_assertion_dependencies"]
    require(len(trusted) == len(set(trusted)) and all(ref in by_id and by_id[ref]["evidence_class"] == "TRUSTED_ASSERTION" for ref in trusted),
            "MISSING_REFERENCE", "trusted assertion dependency differs")
    require(set(root["inputs"]) == {n["id"] for n in wrappers} | set(trusted) | suite_roots | content_roots
            and certification["trusted_assertion_dependencies"] == [by_id[ref]["subject"] for ref in trusted],
            "MISSING_REFERENCE", "certification trust closure differs")
    summary = {state.lower(): states.count(state) for state in ["PASS", "FAIL", "STALE", "MISSING", "INVALID"]}
    summary.update(obligations=len(states), trusted_assertions=len(trusted))
    require(certification["summary"] == summary and all(type(v) is int for v in certification["summary"].values()),
            "INCONSISTENT_RESULT", "certification summary differs")
    return by_id


def native_authority_nodes(nodes, graph, root, binding):
    """Bind the original native profile and Standard through their source edges."""
    def only(kind):
        matches=[n for n in nodes if n["kind"]==kind]
        require(len(matches)==1,"MISSING_REFERENCE","native authority node missing or ambiguous: "+kind)
        return matches[0]
    source=only("certification_source_snapshot");standard=only("standard");profile=only("certification_profile")
    require(source["evidence_class"]=="OBSERVATION" and source["subject"]==root["subject"]
            and source["payload"]["certification_source_digest"]==binding["subject_ref"],"BINDING_MISMATCH","native source authority differs")
    require(standard["evidence_class"]==profile["evidence_class"]=="AUTHORITY" and standard["subject"]==graph["standard"]["id"]
            and standard["payload"]["edition"]==graph["standard"]["edition"] and source["id"] in standard["inputs"]
            and standard["id"] in profile["inputs"],"BINDING_MISMATCH","native authority dependency differs")
    definition=profile["payload"]
    flags="require_all_applicable_rules require_all_requirement_tests require_behavioral_realization require_generated_verification require_current_artifacts".split()
    closed(definition,"$schema schema_version id "+" ".join(flags))
    require(edition(definition,[1]) and definition["$schema"]=="urn:fortress:schema:v1:certification-profile"
            and graph["profile"]==dict(id=definition["id"],version=definition["schema_version"])
            and profile["subject"]==definition["id"] and all(type(definition[k]) is bool for k in flags),"BINDING_MISMATCH","native profile definition differs")
    require(definition["id"]!="CERT-FULL-SNAPSHOT-V1" or all(definition[k] for k in flags),"INVALID_PROFILE","native full profile weakened")
    return profile["id"]


def topological(dependencies):
    parents = {key: [] for key in dependencies}
    counts = {key: len(refs) for key, refs in dependencies.items()}
    for key, refs in dependencies.items():
        for ref in refs:
            require(ref in parents, "MISSING_REFERENCE", "dangling dependency")
            parents[ref].append(key)
    ready = sorted(key for key, count in counts.items() if not count)
    order = []
    while ready:
        key = ready.pop()
        order.append(key)
        for parent in parents[key]:
            counts[parent] -= 1
            if not counts[parent]:
                ready.append(parent)
    require(len(order) == len(dependencies), "INVALID_GRAPH", "cyclic dependency graph")
    return order


def conjunction(values):
    values = list(values)
    return "F" if "F" in values else "U" if "U" in values else "T"


def proof_check(proof, known):
    require(edition(proof, [1]), "INVALID_PROOF", "unsupported proof edition")
    closed(proof, "schema_version root_node_id nodes")
    ordered(proof["nodes"], lambda n: n["node_id"])
    nodes = {n["node_id"]: n for n in proof["nodes"]}
    require(proof["root_node_id"] in nodes, "INVALID_PROOF", "missing proof root")
    for node in nodes.values():
        closed(node, "node_id operator required_refs children")
        ordered(node["required_refs"])
        ordered(node["children"])
        require(set(node["required_refs"]) <= known, "INVALID_PROOF", "unknown proof leaf")
        op = node["operator"]
        require(op in ["LEAF", "ALL", "ANY"], "INVALID_PROOF", "unknown proof operator")
        require((op != "LEAF" or not node["children"]) and (op != "ANY" or node["children"])
                and (op != "LEAF" or node["required_refs"]) and (node["required_refs"] or node["children"]),
                "INVALID_PROOF", "empty or unsupported proof expression")
    return nodes, topological({k: n["children"] for k, n in nodes.items()})


def proof_value(proof, nodes, order, states):
    values = {}
    for key in order:
        node = nodes[key]
        child = [values[c] for c in node["children"]]
        choice = ("T" if "T" in child else "U" if "U" in child else "F") if node["operator"] == "ANY" else conjunction(child)
        values[key] = conjunction([choice, *[states.get(r, "U") for r in node["required_refs"]]])
    return values[proof["root_node_id"]]


def assess_obligation(obligation, declaration, expected, evidence, policy, prepared=None):
    def result(state, blocker=None):
        return {"id": obligation["id"], "decision": state, "blockers": [blocker] if blocker else []}
    proof = obligation["proof"]
    if proof is None:
        return result("NOT_EVALUABLE", "REQUIRED_EVIDENCE_MISSING")
    try:
        nodes, order = proof_check(proof, prepared["known"] if prepared is not None else {e["id"] for e in evidence})
    except Invalid:
        return result("INVALID", "INVALID_PROOF")
    claims = prepared["claims"].get(obligation["scope_ref"], []) if prepared is not None else [c for c in declaration["claims"] if c["scope_ref"] == obligation["scope_ref"]]
    contradiction = any(c["truth"] == "SUPPORTED_VIOLATION" for c in claims)
    predicate = obligation["predicate"]
    require(predicate in ["RULE_CHECK", "CONFORMANCE", "EVALUABILITY", "SUCCESSFUL_EXECUTION"], "UNSUPPORTED_VERSION", "unsupported profile predicate")
    kind = "RULE_CHECK" if predicate == "RULE_CHECK" else "SEMANTIC_POLICY" if predicate in ["CONFORMANCE", "EVALUABILITY"] else None
    if kind and (not claims or any(c["kind"] != kind for c in claims)):
        return result("NOT_EVALUABLE", "INCOMPATIBLE_EVIDENCE")
    raw = (all(c["truth"] == "NO_SUPPORTED_VIOLATION" and (predicate != "RULE_CHECK" or c.get("semantic_claim") is None) for c in claims) and not contradiction
           if predicate in ["RULE_CHECK", "CONFORMANCE"] else all(c["truth"] in ["NO_SUPPORTED_VIOLATION", "SUPPORTED_VIOLATION"] for c in claims) if predicate == "EVALUABILITY" else True)
    if not raw and not contradiction:
        return result("NOT_EVALUABLE", "REQUIRED_EVIDENCE_MISSING")
    required = {r for n in nodes.values() for r in n["required_refs"]}
    states, rejection = {}, "REQUIRED_EVIDENCE_MISSING"
    admitted_candidates = [prepared["evidence"][key] for key in sorted(required) if key in prepared["evidence"]] if prepared is not None else evidence
    for leaf in admitted_candidates:
        if leaf["id"] not in required:
            continue
        proposition = leaf["proposition"]
        accepted = (proposition == ("SUPPORTED_VIOLATION" if contradiction else "NO_SUPPORTED_VIOLATION") if predicate in ["RULE_CHECK", "CONFORMANCE"]
                    else proposition in ["NO_SUPPORTED_VIOLATION", "SUPPORTED_VIOLATION"] if predicate == "EVALUABILITY"
                    else proposition in ["EXECUTION_SUCCEEDED", "EXECUTION_FAILED"])
        reason = None
        if leaf["binding"]["context_ref"] != expected["binding"]["context_ref"]:
            reason = "INCOMPATIBLE_CONTEXT"
        elif leaf["binding"] != expected["binding"]:
            reason = "STALE_EVIDENCE"
        elif leaf["scope_ref"] != obligation["scope_ref"]:
            reason = "INCOMPATIBLE_EVIDENCE"
        elif proposition == "UNAVAILABLE":
            reason = "REQUIRED_EVIDENCE_MISSING"
        elif leaf["evidence_class"] != obligation["evidence_class"] or not accepted or (predicate != "SUCCESSFUL_EXECUTION" and not any(leaf["source_ref"] in c["proof_refs"] for c in claims)):
            reason = "INCOMPATIBLE_EVIDENCE"
        elif policy["verified_payloads"].get(leaf["id"]) != leaf["payload_digest"]:
            reason = "UNTRUSTED_EVIDENCE"
        elif obligation["authenticated_producer_required"] and leaf["id"] not in policy["authenticated_evidence"]:
            reason = "PRODUCER_NOT_AUTHENTICATED"
        elif not set(leaf["assumptions"]) <= set(policy["accepted_assumptions"]):
            reason = "ASSUMPTION_NOT_ACCEPTED"
        elif leaf["valid_until"] is not None and (policy["assessment_time"] is None or policy["assessment_time"] > leaf["valid_until"]):
            reason = "EVIDENCE_EXPIRED_OR_TIME_MISSING"
        elif policy["verified_metadata"].get(leaf["id"]) != hashed(leaf):
            reason = "UNTRUSTED_EVIDENCE"
        if reason:
            rejection = reason
        else:
            states[leaf["id"]] = "F" if proposition == "EXECUTION_FAILED" else "T"
    state = proof_value(proof, nodes, order, states)
    if state == "F":
        return result("NOT_SATISFIED", "EXECUTION_FAILED")
    if state == "U":
        return result("NOT_EVALUABLE", rejection)
    return result("NOT_SATISFIED", "SUPPORTED_VIOLATION") if predicate in ["RULE_CHECK", "CONFORMANCE"] and contradiction else result("SATISFIED")


def verify_declared_flow_claim(claim, binding):
    """Validate public scope/proof reporting, without a flow or Rust evaluator."""
    require(isinstance(claim.get("id"), str), "INVALID_RECORD", "claim identity absent")
    if not claim["id"].startswith("rule:flow_claim:"):
        return
    require(isinstance(claim.get("rule_result"), dict), "INVALID_RECORD", "flow rule projection absent")
    detail = claim["rule_result"].get("detail")
    require(isinstance(detail, str), "INVALID_RECORD", "flow claim projection absent")
    flow = parse(detail.encode("utf-8"))
    require(edition(flow, [1]) and flow.get("$schema") == "urn:fortress:schema:v1:information-flow-claim",
            "UNSUPPORTED_VERSION", "unsupported public flow claim")
    closed(flow, "$schema schema_version id operation operation_name module_id slot facet bound verdict source_refs source_names evidence_refs defeaters assumptions reason_codes defeater_records findings coverage")
    require(isinstance(flow["id"], str) and re.fullmatch(r"flow_claim:v1:sha256:[0-9a-f]{64}", flow["id"]) is not None
            and claim["id"] == "rule:" + flow["id"] and claim["scope_ref"] == claim["id"],
            "BINDING_MISMATCH", "flow claim identity differs")
    for name in ["operation", "operation_name", "module_id", "facet", "bound"]:
        require(isinstance(flow[name], str) and bool(flow[name]), "INVALID_RECORD", "empty flow descriptor")
    slot = flow["slot"]
    require(isinstance(slot, dict), "INVALID_RECORD", "flow slot absent")
    kind = slot.get("kind")
    if kind == "return":
        closed(slot, "kind")
    elif kind == "parameter":
        closed(slot, "kind position")
        require(type(slot["position"]) is int and 0 <= slot["position"] <= 65535, "INVALID_RECORD", "invalid flow parameter")
    elif kind == "field":
        closed(slot, "kind owner field")
        require(all(isinstance(slot[k], str) and slot[k] for k in ["owner", "field"]), "INVALID_RECORD", "invalid flow field")
    else:
        raise Invalid("UNSUPPORTED_VERSION", "unsupported flow slot")
    for name in ["source_refs", "source_names", "evidence_refs", "defeaters", "assumptions", "reason_codes", "findings"]:
        values = flow[name]
        require(isinstance(values, list) and all(isinstance(v, str) and v for v in values), "INVALID_RECORD", "invalid flow references")
        ordered(values)
    coverage = flow["coverage"]
    closed(coverage, "scope source_ref context_ref policy_ref governed_source_files parsed_source_files dependency_symbols blocking_eligibility unsupported")
    require(coverage["scope"] == "EXPLICIT_VALUE_TRANSFERS" and coverage["context_ref"] == binding["context_ref"],
            "BINDING_MISMATCH", "flow context or scope differs")
    require(all(isinstance(coverage[k], str) and DIGEST.fullmatch(coverage[k]) for k in ["source_ref", "context_ref", "policy_ref"]),
            "BINDING_MISMATCH", "invalid flow input identity")
    require(coverage["blocking_eligibility"] in ["BLOCK_SUPPORTED", "ADVISORY_ONLY", "NOT_EVALUABLE", "NOT_APPLICABLE"],
            "UNSUPPORTED_VERSION", "unsupported flow blocking eligibility")
    governed, parsed = coverage["governed_source_files"], coverage["parsed_source_files"]
    require(type(governed) is int and type(parsed) is int and 0 <= parsed <= governed <= SAFE_INTEGER,
            "INVALID_RECORD", "invalid flow coverage counts")
    for name in ["dependency_symbols", "unsupported"]:
        require(isinstance(coverage[name], list) and all(isinstance(v, str) and v for v in coverage[name]), "INVALID_RECORD", "invalid flow coverage vocabulary")
        require(len(set(coverage[name])) == len(coverage[name]), "DUPLICATE_ID", "duplicate flow coverage identity")
    records = flow["defeater_records"]
    require(isinstance(records, list) and all(isinstance(v, dict) and isinstance(v.get("id"), str) for v in records),
            "INVALID_RECORD", "flow defeater records absent")
    require(sorted(v["id"] for v in records) == flow["defeaters"], "MISSING_REFERENCE", "flow defeater closure differs")
    require(claim["truth"] == flow["verdict"] and claim["findings"] == flow["findings"]
            and claim["defeater_refs"] == flow["defeaters"] and claim["assumptions"] == flow["assumptions"]
            and claim["reason_codes"] == flow["reason_codes"], "INCONSISTENT_RESULT", "flow projection reporting differs")
    truth = flow["verdict"]
    require(truth in ["SUPPORTED_VIOLATION", "NO_SUPPORTED_VIOLATION", "NOT_EVALUABLE", "NOT_APPLICABLE"],
            "UNSUPPORTED_VERSION", "unsupported flow truth")
    if truth == "NO_SUPPORTED_VIOLATION":
        require(governed > 0 and parsed == governed and not any(flow[k] for k in ["assumptions", "defeaters", "reason_codes", "findings"])
                and flow["source_refs"] and flow["evidence_refs"], "INCONSISTENT_RESULT", "unknown flow presented as favorable")
    if truth == "SUPPORTED_VIOLATION":
        require(flow["findings"] and flow["source_refs"] and flow["evidence_refs"], "MISSING_REFERENCE", "flow witness reporting incomplete")
    if truth == "NOT_EVALUABLE":
        require(flow["defeaters"] and flow["reason_codes"], "MISSING_REFERENCE", "flow uncertainty reporting absent")


def verify_bounded_behavior_claim(claim, binding, proof_manifest):
    """Public integrity/reporting validation; no source execution or semantic replay."""
    if not claim["id"].startswith("rule:behavior_claim:"):
        return
    require(isinstance(claim.get("rule_result"),dict), "INVALID_RECORD", "behavior result missing")
    value=parse(claim["rule_result"]["detail"].encode("utf-8"))
    require(edition(value,[1]) and value.get("$schema")=="urn:fortress:schema:v1:behavior-claim", "UNSUPPORTED_VERSION", "unsupported behavior claim")
    closed(value,"$schema schema_version id instance_ref module_id feature context_ref source_ref inputs profile verdict proposition rule_id reason_codes assumptions coverage counterexample violation_scope flow_provenance findings defeaters defeater_records execution_evidence authorization limitations")
    require(all(isinstance(value[k],str) and value[k] for k in ["module_id","feature"]),"INVALID_RECORD","behavior scope absent")
    require(all(isinstance(value[k],str) and DIGEST.fullmatch(value[k]) for k in ["context_ref","source_ref"]),"BINDING_MISMATCH","behavior subject/context absent")
    closed(value["inputs"],"intended_bfg psm semantic state_effect information_flow environmental realization_contracts")
    require(all(isinstance(d,str) and DIGEST.fullmatch(d) for d in value["inputs"].values()),"BINDING_MISMATCH","behavior input identities absent")
    required_artifacts={a["id"]:a["content_digest"] for a in proof_manifest}
    for input_id,artifact_id in [("intended_bfg","bfg"),("psm","psm"),("semantic","semantic"),("state_effect","state-effect"),("information_flow","information-flow"),("environmental","environmental")]:
        require(required_artifacts.get(artifact_id)==value["inputs"][input_id],"BINDING_MISMATCH","behavior input does not match required artifact")
    closed(value["coverage"],"complete states steps completed_paths reached_checkpoints unsupported_anchors max_states max_steps max_frames state_bytes_limit")
    for field,maximum in [("states",20000),("steps",1000001),("completed_paths",20000)]:
        require(type(value["coverage"][field]) is int and 0<=value["coverage"][field]<=maximum,"INVALID_RECORD","invalid behavior coverage count")
    for field,expected_limit in [("max_states",20000),("max_steps",1000000),("max_frames",16),("state_bytes_limit",67108864)]:
        require(type(value["coverage"][field]) is int and value["coverage"][field]==expected_limit,"UNSUPPORTED_VERSION","unsupported behavior resource semantics")
    for field in ["reached_checkpoints","unsupported_anchors"]:
        items=value["coverage"][field]
        require(isinstance(items,list) and all(isinstance(v,str) and v for v in items),"INVALID_RECORD","invalid checkpoint coverage")
        ordered(items)
    closed(value["flow_provenance"],"analysis_ref claim_refs assumptions interpretation")
    require(value["flow_provenance"]["analysis_ref"]==value["inputs"]["information_flow"] and value["flow_provenance"]["interpretation"]=="CONDITIONAL_UPSTREAM_ONLY","BINDING_MISMATCH","FLOW provenance differs")
    for field in ["claim_refs","assumptions"]:
        items=value["flow_provenance"][field]
        require(isinstance(items,list) and all(isinstance(v,str) and v for v in items),"INVALID_RECORD","invalid FLOW provenance references")
        ordered(items)
    require(isinstance(value["counterexample"],list) and len(value["counterexample"])<=4096,"RESOURCE_LIMIT","invalid behavior counterexample")
    require(all(isinstance(v,dict) and isinstance(v.get("event_ref"),str) and v["event_ref"] for v in value["counterexample"]),"INVALID_RECORD","invalid behavior counterexample event")
    require(isinstance(value["violation_scope"],dict) if value["verdict"]=="SUPPORTED_VIOLATION" else value["violation_scope"] is None and not value["counterexample"],"INCONSISTENT_RESULT","behavior obligation/witness differs")
    expected="behavior_claim:v1:"+sha(canonical({"module":value["module_id"],"feature":value["feature"],"scope":"BOUNDED_CHECKPOINT_ORDER"}))
    instance="behavior_instance:v1:"+sha(canonical({"id":expected,"context":binding["context_ref"],"source":value["source_ref"],"inputs":value["inputs"]}))
    require(value["id"]==expected and value["instance_ref"]==instance and claim["id"]=="rule:"+expected and claim["scope_ref"]==claim["id"] and value["context_ref"]==binding["context_ref"], "BINDING_MISMATCH", "behavior state identity differs")
    require(value["profile"]=="GOV-FORTRESS-BOUNDED-BEHAVIOR" and value["rule_id"]=="BEHAVIOR-REALIZATION-001" and value["execution_evidence"]=="NOT_SUPPLIED" and value["authorization"]=="NOT_ESTABLISHED", "INCONSISTENT_RESULT", "behavior authority or evidence class differs")
    for field in ["findings","defeaters","reason_codes","assumptions"]:
        require(isinstance(value[field],list) and all(isinstance(v,str) and v for v in value[field]), "INVALID_RECORD", "invalid behavior references")
        ordered(value[field])
    require(sorted(v["id"] for v in value["defeater_records"])==value["defeaters"],"MISSING_REFERENCE","behavior defeater closure differs")
    for a,b in [("truth","verdict"),("findings","findings"),("defeater_refs","defeaters"),("reason_codes","reason_codes"),("assumptions","assumptions")]:
        require(claim[a]==value[b], "INCONSISTENT_RESULT", "behavior projection differs")
    truth=value["verdict"]
    require(truth in ["SUPPORTED_VIOLATION","NO_SUPPORTED_VIOLATION","NOT_EVALUABLE","NOT_APPLICABLE"],"UNSUPPORTED_VERSION","unsupported behavior truth")
    complete=value["coverage"].get("complete")
    require(type(complete) is bool,"INVALID_RECORD","behavior completeness absent")
    if truth=="NO_SUPPORTED_VIOLATION":
        require(complete and value["coverage"]["states"]>0 and value["coverage"]["completed_paths"]>0 and not any(value[f] for f in ["findings","defeaters","reason_codes"]),"INCONSISTENT_RESULT","incomplete behavior presented as favorable")
    elif truth=="SUPPORTED_VIOLATION":
        require(value["findings"] and value["reason_codes"],"MISSING_REFERENCE","behavior contradiction evidence absent")
    elif truth=="NOT_EVALUABLE":
        require(not complete and value["defeaters"] and value["reason_codes"],"MISSING_REFERENCE","behavior uncertainty absent")
    else:
        require(not complete and not value["findings"],"INCONSISTENT_RESULT","inapplicable behavior presented as proof")


def replay_check(declaration, assessment, replay):
    require(edition(replay, [1]), "UNSUPPORTED_VERSION", "unsupported replay edition")
    expected, evidence, policy = replay["expected"], replay["evidence"], replay["acceptance"]
    for claim in declaration["claims"]:
        verify_declared_flow_claim(claim, declaration["binding"])
        verify_bounded_behavior_claim(claim, declaration["binding"], declaration["proof_manifest"])
        require(claim["truth"] in ["SUPPORTED_VIOLATION", "NO_SUPPORTED_VIOLATION", "NOT_EVALUABLE", "NOT_APPLICABLE", "AUTHORIZATION"]
                and claim["kind"] in ["RULE_CHECK", "SEMANTIC_POLICY"], "UNSUPPORTED_VERSION", "unsupported claim semantics")
    ordered(expected["obligations"], lambda o: o["id"])
    ordered(evidence, lambda e: e["id"])
    require(expected["binding"] == declaration["binding"] == assessment["binding"], "BINDING_MISMATCH", "replay binding differs")
    require(expected["profile_digest"] == assessment["profile_digest"] and hashed(expected["obligations"]) == assessment["obligation_manifest_digest"], "BINDING_MISMATCH", "profile or obligation manifest differs")
    require(hashed(policy) == assessment["acceptance_policy_digest"], "DIGEST_MISMATCH", "acceptance policy differs")
    require(hashed(declaration) == assessment["declaration_digest"], "DIGEST_MISMATCH", "declaration differs")
    if assessment["schema_version"] == 2:
        inputs = replay.get("evidence_inputs")
        selected = [] if inputs is None else inputs["selected"]
        require(inputs is None or inputs["binding"] == expected["binding"], "BINDING_MISMATCH", "provider input binding differs")
        require(hashed(["provider-evidence-input-set-v1", expected["binding"], selected]) == assessment["evidence_input_digest"], "DIGEST_MISMATCH", "provider input set differs")
    mismatch = expected["artifacts"] != declaration["proof_manifest"] or expected["dimensions"] != declaration["required_dimension_manifest"]
    claims_by_scope = {}
    for claim in declaration["claims"]:
        claims_by_scope.setdefault(claim["scope_ref"], []).append(claim)
    prepared = {"known": {e["id"] for e in evidence}, "evidence": {e["id"]: e for e in evidence}, "claims": claims_by_scope}
    outcomes = ([{"id": o["id"], "decision": "INVALID", "blockers": ["TRUSTED_MANIFEST_MISMATCH"]} for o in expected["obligations"]] if mismatch
                else [assess_obligation(o, declaration, expected, evidence, policy, prepared) for o in expected["obligations"]])
    decision = next((s for s in ["INVALID", "NOT_SATISFIED", "NOT_EVALUABLE"] if any(o["decision"] == s for o in outcomes)), "INVALID" if mismatch else "SATISFIED")
    require(outcomes == assessment["obligations"] and decision == assessment["decision"] and assessment["blockers"] == (["TRUSTED_MANIFEST_MISMATCH"] if mismatch else []),
            "INCONSISTENT_RESULT", "independent profile replay disagrees")
    return decision


def authority_check(authority, replay, declaration, assessment):
    """Validate public authority definitions and the retained binding preimage."""
    preimage = replay["authority_preimage"]
    context_bytes = replay["program_context_utf8"].encode()
    context = parse(context_bytes)
    require(edition(context, [1], "version") and sha(context_bytes) == declaration["binding"]["context_ref"], "BINDING_MISMATCH", "original ProgramContext differs")
    require(len(preimage) == 7 and preimage[0] == "application-authority-v1" and hashed(preimage) == declaration["binding"]["authority_ref"],
            "BINDING_MISMATCH", "authority preimage differs")
    governance = authority["finding_governance_utf8"]
    require((governance is None and preimage[6] is None) or (isinstance(governance,str) and sha(governance.encode()) == preimage[6]),
            "BINDING_MISMATCH", "original finding governance differs")
    external = {"external-verification:" + identity for identity in authority["external_requirements"]}
    require(external == {o["id"] for o in replay["expected"]["obligations"] if o["id"].startswith("external-verification:")},
            "MISSING_REFERENCE", "required external obligation manifest differs")
    layout_bytes = authority["control_layout_utf8"].encode()
    policy_bytes = authority["assessment_policy_utf8"].encode()
    require(sha(layout_bytes) == preimage[1] and sha(policy_bytes) == preimage[2], "DIGEST_MISMATCH", "layout/policy authority differs")
    layout, policy = parse(layout_bytes), parse(policy_bytes)
    require(edition(layout, [5, 6, 7, 8]) and edition(policy, [1]) and policy["id"] == "application-assessment-policy"
            and policy["version"] == "1.0.0", "UNSUPPORTED_VERSION", "unsupported authority semantics")
    manifest_bytes = authority["manifest_utf8"].encode()
    manifest = parse(manifest_bytes)
    require(edition(manifest, [1]) and manifest["$schema"] == "urn:fortress:schema:v1:standard-manifest",
            "UNSUPPORTED_VERSION","unsupported Standard manifest")
    rules = sorted(authority["rules"], key=lambda r: r["path"])
    require(len(rules) == len({r["path"] for r in rules}), "DUPLICATE_IDENTITY", "duplicate authority asset path")
    require(sorted(manifest["rules"]) == [r["path"] for r in rules], "MISSING_REFERENCE", "Standard rule inventory differs")
    digest = hashlib.sha256()
    for data in [b"standard_manifest", manifest_bytes, *[part for r in rules for part in [r["path"].encode(), r["utf8"].encode()]]]:
        digest.update(len(data).to_bytes(8, "big"))
        digest.update(data)
    require("sha256:" + digest.hexdigest() == authority["standard_digest"] == preimage[3], "DIGEST_MISMATCH", "Standard authority differs")
    catalog = parse(authority["profile_catalog_utf8"].encode())
    require(edition(catalog, [1]), "UNSUPPORTED_VERSION", "unsupported profile definitions")
    profiles = {}
    body_keys = ["id", "version", "kind", "layout_id", "active_rules", "semantic_scopes", "required_evidence", "conflicts"]
    for profile in catalog["profiles"]:
        key = (profile["id"], profile["version"])
        require(key not in profiles and hashed({k: profile[k] for k in body_keys}) == profile["digest"], "DIGEST_MISMATCH", "profile definition differs")
        profiles[key] = profile
    references = []
    associations = [[None, p] for p in authority["selected_profiles"]]
    associations.extend([module, p] for module in sorted(authority["module_profiles"]) for p in authority["module_profiles"][module])
    require(associations == preimage[4], "BINDING_MISMATCH", "scoped profile authority differs")
    for module, reference in associations:
        profile = profiles.get((reference["id"], reference["version"]))
        require(profile is not None and reference["digest"] == profile["digest"], "BINDING_MISMATCH", "selected profile digest differs")
        references.append({"module": module, **reference})
    references.sort(key=lambda p: (p["module"] is not None, p["module"] or "", p["id"], p["version"], p["digest"]))
    require(references == declaration["required_dimension_manifest"]["profiles"], "BINDING_MISMATCH", "declaration profile selection differs")
    require(replay["profile_override_modules"] == sorted(authority["module_profiles"]), "BINDING_MISMATCH", "override scopes differ")
    composite = ["application-assessment-policy-v1", preimage[2], replay["profile_layout_id"], references, replay["profile_override_modules"]]
    require(hashed(composite) == assessment["profile_digest"], "BINDING_MISMATCH", "profile composition digest differs")




# Independent public provider-v1 replay. Reused from the qualified standard-library
# reference consumer; no Rust producer, analyzer or project code is imported.
"""Independent bounded XML reference consumer; no Fortress producer imports.

Standard-library parser deliberately shares no code with the Rust adapter.
Its normalized facts must be compared with retained envelope observations.
Parsing does not authenticate a manifest, execute code, or establish completeness.
"""
import io
import json
import math
import re
import xml.etree.ElementTree as ET
_provider_xml_MAX_BYTES = 32 * 1024 * 1024
_provider_xml_MAX_NORMALIZED = 64 * 1024 * 1024
_provider_xml_MAX_ROWS = 100000
_provider_xml_MAX_EXACT = 2 ** 53 - 1

def _provider_xml_require(value, message):
    if not value:
        raise ValueError(message)

def _provider_xml_unique_json(payload):
    _provider_xml_require(len(payload) <= _provider_xml_MAX_BYTES, 'payload byte bound')
    depth = tokens = 0
    quoted = escaped = False
    for byte in payload:
        if quoted:
            if escaped:
                escaped = False
            elif byte == 92:
                escaped = True
            elif byte == 34:
                quoted = False
        elif byte == 34:
            quoted = True
        elif byte in (91, 123):
            depth += 1
            _provider_xml_require(depth <= 64, 'JSON depth bound')
        elif byte in (93, 125):
            depth -= 1
        elif byte in (44, 58):
            tokens += 1
            _provider_xml_require(tokens <= 1000000, 'JSON token bound')

    def pairs(items):
        result = {}
        for key, value in items:
            _provider_xml_require(key not in result, 'duplicate JSON key')
            result[key] = value
        return result

    def integer(value):
        parsed = int(value)
        _provider_xml_require(abs(parsed) <= _provider_xml_MAX_EXACT, 'inexact public integer')
        return parsed

    def constant(_):
        raise ValueError('nonfinite number')

    def floating(value):
        parsed = float(value)
        _provider_xml_require(math.isfinite(parsed), 'nonfinite number')
        return parsed
    value = json.loads(payload.decode('utf-8'), object_pairs_hook=pairs, parse_int=integer, parse_float=floating, parse_constant=constant)
    json.dumps(value, ensure_ascii=False).encode('utf-8')
    return value

def _provider_xml_parse_junit(payload, inventory):
    """Independent XML facts; companion inventory only resolves package ambiguity."""
    _provider_xml_require(len(payload) <= _provider_xml_MAX_BYTES, 'payload byte bound')
    source = payload.decode('utf-8')
    _provider_xml_require(not re.search('<!\\s*(?:DOCTYPE|ENTITY)\\b', source, re.I), 'DTD/entity forbidden')
    _provider_xml_require(all((c in '\t\n\r' or 32 <= ord(c) <= 55295 or 57344 <= ord(c) <= 65533 or (65536 <= ord(c) <= 1114111) for c in source)), 'XML1.0 character')
    declaration = re.match('\\ufeff?<\\?xml\\s+([^?]+)\\?>', source)
    if declaration:
        text = declaration[1]
        _provider_xml_require(re.search('version\\s*=\\s*[\\\'"]1\\.0[\\\'"]', text), 'XML version')
        encoding = re.search('encoding\\s*=\\s*[\\\'"]([^\\\'"]+)[\\\'"]', text)
        _provider_xml_require(not encoding or encoding[1].lower() == 'utf-8', 'XML encoding')
    _provider_xml_require(len(inventory) <= _provider_xml_MAX_ROWS, 'inventory count bound')
    _provider_xml_require(sum((sum((len((item['key'][name] or '').encode('utf-8')) for name in ('package', 'target', 'qualified_name'))) + 128 for item in inventory)) <= _provider_xml_MAX_NORMALIZED, 'inventory normalized bound')
    packages = {}
    for item in inventory:
        native = item['key']
        partial = (native['target'], native['qualified_name'])
        candidate = native['package']
        if partial not in packages:
            packages[partial] = candidate
        elif packages[partial] != candidate:
            packages[partial] = None
    stack, suites, rows, limits = ([], [], {}, set())
    pending = None
    root_seen = False
    charge = events = 0
    for event, elem in ET.iterparse(io.BytesIO(payload), events=('start', 'end', 'pi', 'start-ns')):
        events += 1
        _provider_xml_require(events <= 1000000, 'XML event bound')
        if event == 'start-ns':
            raise ValueError('XML namespace declaration unsupported')
        if event == 'pi':
            limits.add('JUNIT_PROCESSING_INSTRUCTION_UNINTERPRETED')
            continue
        tag = elem.tag
        _provider_xml_require(type(tag) is str and re.fullmatch('[A-Za-z_][A-Za-z0-9_.-]*', tag), 'XML namespace')
        if event == 'start':
            _provider_xml_require(len(stack) < 64 and len(elem.attrib) <= 256, 'XML depth/attribute bound')
            _provider_xml_require(all((re.fullmatch('[A-Za-z_][A-Za-z0-9_.-]*', k) and k != 'xmlns' and (len(v.encode('utf-8')) <= 65536) for k, v in elem.attrib.items())), 'XML attribute')
            attrs = elem.attrib
            if not stack:
                _provider_xml_require(not root_seen and tag in ('testsuite', 'testsuites'), 'JUnit root')
                root_seen = True
            if tag in ('testsuite', 'testsuites'):
                _provider_xml_require(pending is None and (not stack or stack[-1] in ('testsuite', 'testsuites')), 'suite location')
                _provider_xml_require(tag != 'testsuites' or not stack, 'nested testsuites')
                expected = {}
                for name in ('tests', 'failures', 'errors', 'skipped'):
                    if name in attrs:
                        _provider_xml_require(re.fullmatch('[0-9]+', attrs[name]), 'suite count')
                        expected[name] = int(attrs[name])
                        _provider_xml_require(expected[name] <= _provider_xml_MAX_EXACT, 'suite count bound')
                if attrs.get('disabled') not in (None, '0'):
                    limits.add('JUNIT_DISABLED_MEMBERS')
                suites.append(dict(tag=tag, name=attrs.get('name') or None, package=attrs.get('package'), expected=expected, counts=dict.fromkeys(('tests', 'failures', 'errors', 'skipped'), 0)))
                if tag == 'testsuite' and (not attrs.get('name')):
                    limits.add('JUNIT_SUITE_TARGET_UNSPECIFIED')
            elif tag == 'testcase':
                _provider_xml_require(stack and stack[-1] == 'testsuite' and (pending is None) and (len(rows) < _provider_xml_MAX_ROWS), 'case location/count')
                _provider_xml_require(bool(attrs.get('name')), 'native case name')
                name = attrs['name']
                if attrs.get('classname'):
                    name = attrs['classname'] + '::' + name
                _provider_xml_require(len(name.encode('utf-8')) <= 65536, 'native name bound')
                suite = suites[-1]
                package = suite['package'] or packages.get((suite['name'], name))
                if not package:
                    limits.add('JUNIT_PACKAGE_UNRESOLVED')
                native = (package, suite['name'], name)
                charge += sum((len((x or '').encode('utf-8')) for x in native)) + 256
                _provider_xml_require(charge <= _provider_xml_MAX_NORMALIZED, 'normalized output budget')
                _provider_xml_require(native not in rows, 'duplicate/retried native case')
                outcome = 'PASSED'
                if attrs.get('status') in ('notrun', 'skipped'):
                    outcome = 'SKIPPED'
                elif 'status' in attrs and attrs['status'] not in ('run', 'completed'):
                    outcome = 'UNKNOWN'
                    limits.add('JUNIT_STATUS_UNINTERPRETED')
                retry_metadata = any((word in k.lower() for k in attrs for word in ('retry', 'flaky', 'rerun')))
                if retry_metadata:
                    limits.add('JUNIT_RETRY_METADATA')
                pending = dict(key=native, outcome=outcome, terminal=set(), retry_metadata_present=retry_metadata, unknown=False)
            elif tag in ('failure', 'error', 'skipped'):
                if not stack or stack[-1] != 'testcase' or pending is None:
                    limits.add('JUNIT_NONCASE_TERMINAL_STATE')
                else:
                    _provider_xml_require(not pending['terminal'], 'duplicate/conflicting terminal state')
                    pending['terminal'].add(tag)
            elif tag not in ('system-out', 'system-err', 'properties', 'property'):
                limits.add('JUNIT_UNINTERPRETED_ELEMENT')
                if pending:
                    pending['unknown'] = True
                if pending and any((x in tag.lower() for x in ('retry', 'flaky', 'rerun'))):
                    pending['retry_metadata_present'] = True
            stack.append(tag)
        else:
            _provider_xml_require(stack and stack.pop() == tag, 'XML closure')
            if tag == 'testcase':
                terminal = pending['terminal']
                if 'failure' in terminal or 'error' in terminal:
                    pending['outcome'] = 'FAILED'
                elif 'skipped' in terminal:
                    pending['outcome'] = 'SKIPPED'
                if pending['outcome'] == 'SKIPPED' and ('failure' in terminal or 'error' in terminal):
                    limits.add('JUNIT_CONFLICTING_TERMINAL_STATES')
                if pending['outcome'] == 'PASSED' and pending['unknown']:
                    pending['outcome'] = 'UNKNOWN'
                for suite in suites:
                    suite['counts']['tests'] += 1
                    suite['counts']['failures'] += 'failure' in terminal
                    suite['counts']['errors'] += 'error' in terminal
                    suite['counts']['skipped'] += pending['outcome'] == 'SKIPPED' or 'skipped' in terminal
                rows[pending['key']] = dict(outcome=pending['outcome'], retry_metadata_present=pending['retry_metadata_present'])
                pending = None
            elif tag in ('testsuite', 'testsuites'):
                suite = suites.pop()
                for name, count in suite['expected'].items():
                    if count != suite['counts'][name]:
                        limits.add('JUNIT_DECLARED_COUNT_MISMATCH:' + name)
            elem.clear()
    _provider_xml_require(root_seen and (not stack) and (not suites) and (pending is None), 'complete XML syntax')
    return (rows, sorted(limits))

"""Independent SARIF2.1 subset reference; standard JSON parser, no Fortress imports.

Expected fixtures come from SARIF run/invocation/rule/result semantics. Tool
execution success, inventory completeness and findings are separate propositions.
"""
import unicodedata
_provider_sarif_SCOPE = 'run:0/invocation:0'

def _provider_sarif_text(value):
    _provider_xml_require(type(value) is str and 0 < len(value.encode('utf-8')) <= 65536 and (not any((unicodedata.category(c) == 'Cc' for c in value))), 'SARIF text')
    return value

def _provider_sarif_sequence(value, limit=_provider_xml_MAX_ROWS):
    _provider_xml_require(type(value) is list and len(value) <= limit, 'SARIF sequence bound')
    return value

def _provider_sarif_boolean(value):
    _provider_xml_require(value is None or type(value) is bool, 'SARIF boolean')
    return value

def _provider_sarif_parse(payload, manifest):
    document = _provider_xml_unique_json(payload)
    _provider_xml_require(type(document) is dict and document.get('version') == '2.1.0', 'SARIF version')
    runs = _provider_sarif_sequence(document.get('runs'), 1)
    if not runs:
        _provider_xml_require(manifest is None, 'unavailable declared run')
        return ([], ['SARIF_RUN_UNAVAILABLE'], dict(succeeded=None, exit_code=None), None, None)
    run = runs[0]
    _provider_xml_require(type(run) is dict, 'SARIF run')
    tool = run['tool']
    driver = tool['driver']
    name = _provider_sarif_text(driver['name'])
    version = driver.get('semanticVersion')
    if version is None:
        version = driver.get('version')
    if version is not None:
        _provider_sarif_text(version)
    limitations = set()
    if version is None:
        limitations.add('SARIF_TOOL_VERSION_UNAVAILABLE')
    if run.get('externalPropertyFileReferences'):
        limitations.add('SARIF_EXTERNAL_PROPERTIES_UNRESOLVED')
    if tool.get('extensions'):
        limitations.add('SARIF_TOOL_EXTENSIONS_UNINTERPRETED')
    invocations = run.get('invocations')
    invocation = _provider_sarif_sequence(invocations, 1)[0] if invocations else None
    outcome = dict(succeeded=None, exit_code=None)
    if invocation is None:
        limitations.add('SARIF_INVOCATION_SCOPE_UNRESOLVED')
    else:
        _provider_xml_require(type(invocation) is dict, 'SARIF invocation')
        outcome['succeeded'] = _provider_sarif_boolean(invocation.get('executionSuccessful'))
        code = invocation.get('exitCode')
        _provider_xml_require(code is None or (type(code) is int and -2 ** 31 <= code < 2 ** 31), 'SARIF exit code')
        outcome['exit_code'] = code
        for category in ('toolExecutionNotifications', 'toolConfigurationNotifications'):
            for notice in _provider_sarif_sequence(invocation.get(category) or []):
                _provider_xml_require(type(notice) is dict, 'SARIF notification')
                if notice.get('level') == 'error':
                    outcome['succeeded'] = False
        if invocation.get('ruleConfigurationOverrides'):
            limitations.add('SARIF_RULE_OVERRIDES_UNINTERPRETED')
    if outcome['succeeded'] is None:
        limitations.add('SARIF_INVOCATION_STATUS_UNAVAILABLE')
    rules = driver.get('rules')
    if rules is None:
        limitations.add('SARIF_RULE_CATALOG_UNAVAILABLE')
        rules = []
    rules = _provider_sarif_sequence(rules)
    names = []
    known = set()
    for rule in rules:
        rule_id = _provider_sarif_text(rule['id'])
        _provider_xml_require(rule_id not in known, 'duplicate SARIF rule')
        names.append(rule_id)
        known.add(rule_id)
        configuration = rule.get('defaultConfiguration') or {}
        if _provider_sarif_boolean(configuration.get('enabled')) is False or configuration.get('level') == 'none':
            limitations.add('SARIF_DISABLED_RULE')
    results = run.get('results')
    if results is None:
        limitations.add('SARIF_RESULTS_UNAVAILABLE')
        results = []
    results = _provider_sarif_sequence(results)
    facts = {}
    guids = set()
    for result in results:
        _provider_xml_require(type(result) is dict, 'SARIF result')
        guid = result.get('guid')
        if guid is not None:
            _provider_sarif_text(guid)
            _provider_xml_require(guid not in guids, 'duplicate SARIF result GUID')
            guids.add(guid)
        reference = result.get('rule') or {}
        if reference.get('toolComponent'):
            limitations.add('SARIF_EXTERNAL_RULE_COMPONENT_UNINTERPRETED')
            continue
        rule_id = result.get('ruleId')
        index = result.get('ruleIndex')
        if reference.get('id') is not None:
            _provider_xml_require(rule_id is None or rule_id == reference['id'], 'SARIF rule reference conflict')
            rule_id = reference['id']
        if reference.get('index') is not None:
            _provider_xml_require(index is None or index == reference['index'], 'SARIF index reference conflict')
            index = reference['index']
        if index is not None:
            _provider_xml_require(type(index) is int and 0 <= index < len(names), 'SARIF rule index')
            _provider_xml_require(rule_id is None or rule_id == names[index], 'SARIF rule ID/index conflict')
            rule_id = names[index]
        if rule_id is None:
            limitations.add('SARIF_RESULT_RULE_UNRESOLVED')
            continue
        _provider_sarif_text(rule_id)
        if driver.get('rules') is not None and rule_id not in known:
            limitations.add('SARIF_RESULT_RULE_UNREGISTERED')
        fact = facts.setdefault(rule_id, dict(failures=0, unknown=False, not_applicable=False))
        if result.get('suppressions'):
            _provider_sarif_sequence(result['suppressions'])
            limitations.add('SARIF_SUPPRESSED_RESULTS')
            fact['unknown'] = True
        if result.get('baselineState') == 'absent':
            limitations.add('SARIF_NONCURRENT_BASELINE_RESULT')
            fact['unknown'] = True
            continue
        kind = result.get('kind')
        kind = 'fail' if kind is None else kind
        if kind == 'fail':
            fact['failures'] += 1
        elif kind == 'notApplicable':
            fact['not_applicable'] = True
        elif kind != 'pass':
            fact['unknown'] = True
            limitations.add('SARIF_RESULT_REQUIRES_INTERPRETATION')
    complete = outcome['succeeded'] is True and run.get('results') is not None and (not limitations)
    observations = []
    charge = 0
    if manifest is not None:
        _provider_xml_require(manifest['invocation_scope'] == _provider_sarif_SCOPE and manifest['provider'] == name, 'SARIF selected scope')
        _provider_xml_require(version is None or manifest['provider_version'] == version, 'SARIF producer version')
        inventory = _provider_sarif_sequence(manifest['inventory'])
        for member in inventory:
            key = member['key']
            _provider_xml_require(key['namespace'] == 'NATIVE_QUALIFIED' and key['package'] == name and (key['target'] == _provider_sarif_SCOPE), 'SARIF native scope')
            rule = key['qualified_name']
            _provider_xml_require(driver.get('rules') is None or rule in known, 'unregistered SARIF inventory')
            fact = facts.get(rule, {})
            count = fact.get('failures', 0)
            result = 'FAILED' if count else 'UNKNOWN' if fact.get('unknown') else 'NOT_APPLICABLE' if fact.get('not_applicable') else 'PASSED' if complete else 'UNKNOWN'
            observations.append(dict(key=key.copy(), outcome=result, attempts=None, retry_metadata_present=False, finding_count=count if run.get('results') is not None else None))
        if version is None:
            version = manifest['provider_version']
    else:
        for rule, fact in sorted(facts.items()):
            if fact['failures']:
                observations.append(dict(key=dict(namespace='NATIVE_QUALIFIED', package=name, target=_provider_sarif_SCOPE if invocation is not None else None, qualified_name=rule), outcome='FAILED', attempts=None, retry_metadata_present=False, finding_count=fact['failures']))
    for observation in observations:
        charge += 256 + sum((len((value or '').encode('utf-8')) for value in observation['key'].values()))
        _provider_xml_require(charge <= _provider_xml_MAX_NORMALIZED, 'normalized SARIF output budget')
    return (observations, sorted(limitations), outcome, name, version)

"""Independent retained-provider replay and conservative requirement assessment.

No Fortress producer or evaluator is imported. Raw XML/JSON is parsed with the
Python standard library. The caller supplies trusted expected bindings, selected
requirements and current execution descriptors. This consumer cannot receive a
fresh capability through serialized reporting and never authenticates a name.
"""
import hashlib
import json
import re
_provider_reference_DIGEST = re.compile('sha256:[0-9a-f]{64}\\Z')
_provider_reference_UNKNOWN = dict(succeeded=None, exit_code=None)

def _provider_reference_canonical(value):

    def check(value):
        if type(value) is dict:
            _provider_xml_require(all((type(k) is str and k.isascii() for k in value)), 'closed DTO keys')
            for child in value.values():
                check(child)
        elif type(value) is list:
            for child in value:
                check(child)
        elif type(value) is int:
            _provider_xml_require(abs(value) <= 2 ** 53 - 1, 'exact public integer')
        else:
            _provider_xml_require(value is None or type(value) in (str, bool), 'closed DTO value')
    check(value)
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode('utf-8')

def _provider_reference_digest(payload):
    return 'sha256:' + hashlib.sha256(payload).hexdigest()

def _provider_reference_shape(value, fields):
    _provider_xml_require(type(value) is dict and set(value) == set(fields.split()), 'closed record shape')

def _provider_reference_execution(value):
    _provider_reference_shape(value, 'binary_digest tool_digest arguments working_directory inputs environment_dependencies dependencies_complete')
    for field in ('binary_digest', 'tool_digest'):
        _provider_xml_require(value[field] is None or (type(value[field]) is str and _provider_reference_DIGEST.fullmatch(value[field])), 'execution identity')
    _provider_xml_require(value['arguments'] is None or (type(value['arguments']) is list and len(value['arguments']) <= _provider_xml_MAX_ROWS and all((type(a) is str for a in value['arguments']))), 'argv')
    _provider_xml_require(value['working_directory'] in (None, 'SUBJECT_ROOT'), 'execution directory')
    _provider_xml_require(type(value['dependencies_complete']) is bool, 'execution closure status')
    if value['dependencies_complete']:
        _provider_xml_require(all((value[f] is not None for f in ('binary_digest', 'tool_digest', 'arguments', 'working_directory'))), 'incomplete descriptor claiming closure')
    for field in ('inputs', 'environment_dependencies'):
        entries = value[field]
        _provider_xml_require(type(entries) is list and len(entries) <= _provider_xml_MAX_ROWS, 'execution dependency bound')
        names = []
        for entry in entries:
            _provider_reference_shape(entry, 'name digest')
            _provider_xml_require(type(entry['name']) is str and entry['name'], 'execution dependency name')
            _provider_xml_require(type(entry['digest']) is str and _provider_reference_DIGEST.fullmatch(entry['digest']), 'execution dependency identity')
            names.append(entry['name'])
        _provider_xml_require(names == sorted(set(names)), 'execution dependency ambiguity')

def _provider_reference_check_invocation(value):
    _provider_reference_shape(value, 'succeeded exit_code')
    _provider_xml_require(value['succeeded'] is None or type(value['succeeded']) is bool, 'process success')
    _provider_xml_require(value['exit_code'] is None or (type(value['exit_code']) is int and -2 ** 31 <= value['exit_code'] < 2 ** 31), 'process exit')

def _provider_reference_key(value):
    _provider_reference_shape(value, 'namespace package target qualified_name')
    _provider_xml_require(value['namespace'] in ('NATIVE_QUALIFIED', 'GOVERNED_TEST_ID'), 'identity namespace')
    _provider_xml_require(type(value['qualified_name']) is str and value['qualified_name'], 'qualified name')
    for field in ('package', 'target'):
        _provider_xml_require(value[field] is None or (type(value[field]) is str and value[field]), 'native qualifier')
    if value['namespace'] == 'GOVERNED_TEST_ID':
        _provider_xml_require(value['package'] is None and value['target'] is None and value['qualified_name'].startswith('T-'), 'governed namespace')
    return tuple((value[name] for name in ('namespace', 'package', 'target', 'qualified_name')))

def _provider_reference_order(identity):
    ns, package, target, name = identity
    return (0 if ns == 'NATIVE_QUALIFIED' else 1, package is not None, package or '', target is not None, target or '', name)

def _provider_reference_ordered(values, identity):
    keys = [identity(value) for value in values]
    _provider_xml_require(keys == sorted(set(keys), key=_provider_reference_order), 'duplicate/unordered native records')
    return keys

def _provider_reference_go_suite_rows(suite, manifest):
    """Reconstruct controlled Go observations and selection from the retained record."""
    fields = {"authority": "authority_digest", "certification-source": "certification_source_digest",
              "mapping": "mapping_digest", "native-report": "report_digest", "repository": "repository_digest",
              "selection": "selection_digest", "source-view": "source_view_digest", "test-inventory": "test_inventory_digest"}
    _provider_reference_shape(suite, "executor executor_version toolchain tool_digest canonical_unfiltered complete fresh passed "
          "eligible_test_ids ignored_test_ids package_paths packages tests " + " ".join(fields.values()))
    _provider_xml_require(manifest is not None and manifest["invocation_scope"] == "canonical-unfiltered-go-workspace",
            "controlled Go manifest")
    _provider_xml_require(suite["toolchain"] in ("go version go1.22.12 windows/amd64", "go version go1.22.2 linux/amd64")
            and all(type(suite[k]) is str and suite[k] for k in ("executor", "executor_version")), "Go executor")
    _provider_xml_require(suite["fresh"] is True and suite["complete"] is True and type(suite["canonical_unfiltered"]) is bool,
            "incomplete or stale Go suite")
    ids = suite["eligible_test_ids"]
    paths = suite["package_paths"]
    for values in (paths, ids):
        _provider_xml_require(type(values) is list and values and all(type(v) is str and v for v in values)
                and values == sorted(set(values)), "Go selection order")
    _provider_xml_require(suite["ignored_test_ids"] == [] and suite["test_inventory_digest"] ==
            _provider_reference_digest(_provider_reference_canonical(dict(eligible=ids, ignored=[]))), "Go inventory identity")
    _provider_xml_require(suite["certification_source_digest"] == manifest["binding"]["subject_ref"], "Go subject")
    inputs = {name: suite[field] for name, field in fields.items()}
    _provider_xml_require(type(suite["packages"]) is list and len(suite["packages"]) == len(paths), "Go package closure")
    for index, (package, path) in enumerate(zip(suite["packages"], paths)):
        _provider_reference_shape(package, "package native_list_digest compiled_binary_digest")
        _provider_xml_require(package["package"] == path, "Go package identity")
        if package["compiled_binary_digest"] is None:
            _provider_xml_require(suite["executor"] == "fortress-controlled-go-executor" and
                    suite["executor_version"] == "0.2.0", "Go testless package executor")
        else:
            inputs[f"package-{index:06}-binary"] = package["compiled_binary_digest"]
        inputs[f"package-{index:06}-listing"] = package["native_list_digest"]
    _provider_xml_require(all(type(v) is str and _provider_reference_DIGEST.fullmatch(v) for v in [suite["tool_digest"], *inputs.values()]),
            "Go input digest")
    expected = dict(arguments=["go", "test", "-json", "-count=1", *paths], tool_digest=suite["tool_digest"],
                    binary_digest=None, dependencies_complete=False, environment_dependencies=[], working_directory=None,
                    inputs=[dict(name=k, digest=v) for k, v in sorted(inputs.items())])
    _provider_xml_require(_provider_reference_canonical(manifest["execution"]) == _provider_reference_canonical(expected), "Go execution descriptor")
    outcomes = {"PASS": "PASSED", "FAIL": "FAILED", "SKIP": "SKIPPED",
                "PASS_WITH_SKIPPED_SUBTESTS": "SKIPPED"}
    rows = []
    seen = set()
    packages = {p["package"] for p in suite["packages"] if p["compiled_binary_digest"] is not None}
    _provider_xml_require(all(len(path) <= 1024 and re.fullmatch(r"[a-zA-Z0-9_.~/\-]+", path)
                and not {"", ".", ".."}.intersection(path.split("/")) for path in paths), "Go package path")
    _provider_xml_require(type(suite["tests"]) is list and len(suite["tests"]) == len(ids), "Go test closure")
    for test, identity in zip(suite["tests"], ids):
        _provider_reference_shape(test, "id package name outcome")
        pair = (test["package"], test["name"])
        _provider_xml_require(test["id"] == identity and pair[0] in packages and type(pair[1]) is str
                and pair[1].startswith("Test") and len(pair[1].encode("utf-8")) <= 1024
                and not pair[1][4:5].islower() and all(c == "_" or c.isalnum() for c in pair[1])
                and pair not in seen and test["outcome"] in outcomes, "Go test identity or outcome")
        seen.add(pair)
        member = dict(namespace="GOVERNED_TEST_ID", package=None, target=None, qualified_name=identity)
        rows.append(dict(key=member, outcome=outcomes[test["outcome"]] if suite["canonical_unfiltered"] else "UNKNOWN",
                         attempts=None, retry_metadata_present=False, finding_count=None))
    _provider_xml_require(suite["passed"] is all(t["outcome"] == "PASS" for t in suite["tests"]), "Go verdict")
    _provider_xml_require(manifest["inventory"] == [dict(key=r["key"], enabled=True) for r in rows]
            and manifest["inventory_complete"] is True and manifest["filters"] == [] and manifest["assumptions"] == []
            and manifest["filtering_known"] is suite["canonical_unfiltered"]
            and manifest["attempts_complete"] is suite["canonical_unfiltered"], "Go inventory or filters")
    attempts = [dict(key=r["key"], count=1) for r in rows] if suite["canonical_unfiltered"] else []
    _provider_xml_require(manifest["attempts"] == attempts and manifest["invocation"] == dict(succeeded=suite["passed"], exit_code=None),
            "Go attempts or invocation")
    return rows


def _provider_reference_verify(envelope, raw):
    _provider_reference_shape(envelope, '$schema schema_version normalizer_semantic_version format provider provider_version media_type payload_digest run_manifest observations invocation invocation_basis limitations authenticity')
    _provider_xml_require(envelope['$schema'] == 'urn:fortress:derived:v1:provider-evidence' and type(envelope['schema_version']) is int and (envelope['schema_version'] == 1), 'provider edition')
    _provider_xml_require(envelope['normalizer_semantic_version'] == '1.0.0' and envelope['authenticity'] == 'UNVERIFIED', 'normalizer/authenticity')
    _provider_xml_require(len(raw) <= _provider_xml_MAX_BYTES and envelope['payload_digest'] == _provider_reference_digest(raw), 'raw payload binding')
    _provider_xml_require(type(envelope['observations']) is list and len(envelope['observations']) <= _provider_xml_MAX_ROWS, 'row bound')
    observed = _provider_reference_ordered(envelope['observations'], lambda row: _provider_reference_key(row['key']))
    _provider_reference_check_invocation(envelope['invocation'])
    manifest = envelope['run_manifest']
    inventory = []
    attempts = {}
    if manifest is not None:
        _provider_reference_shape(manifest, 'binding provider provider_version invocation_scope execution inventory inventory_complete filters filtering_known attempts_complete attempts invocation payload_digest assumptions')
        for field in ('provider', 'provider_version', 'payload_digest'):
            _provider_xml_require(manifest[field] == envelope[field], 'manifest metadata binding')
        _provider_reference_shape(manifest['binding'], 'subject_ref context_ref authority_ref')
        _provider_reference_execution(manifest['execution'])
        _provider_reference_check_invocation(manifest['invocation'])
        for field in ('inventory_complete', 'filtering_known', 'attempts_complete'):
            _provider_xml_require(type(manifest[field]) is bool, 'manifest completeness flag')
        _provider_xml_require(type(manifest['filters']) is list and all((type(v) is str for v in manifest['filters'])), 'manifest filters')
        _provider_xml_require(type(manifest['assumptions']) is list and manifest['assumptions'] == sorted(set(manifest['assumptions'])), 'manifest assumptions')
        _provider_xml_require(all((type(v) is str and _provider_reference_DIGEST.fullmatch(v) for v in manifest['binding'].values())), 'manifest binding')
        inventory = manifest['inventory']
        _provider_xml_require(type(inventory) is list and len(inventory) <= _provider_xml_MAX_ROWS, 'inventory bound')
        inventory_keys = _provider_reference_ordered(inventory, lambda row: _provider_reference_key(row['key']))
        for member in inventory:
            _provider_reference_shape(member, 'key enabled')
            _provider_xml_require(type(member['enabled']) is bool, 'inventory eligibility')
        inventory_set = set(inventory_keys)
        attempt_keys = _provider_reference_ordered(manifest['attempts'], lambda row: _provider_reference_key(row['key']))
        for row in manifest['attempts']:
            count = row['count']
            _provider_xml_require(type(count) is int and 0 <= count <= 2 ** 53 - 1, 'exact attempt count')
            _provider_xml_require(_provider_reference_key(row['key']) in inventory_set, 'attempt outside inventory')
            attempts[_provider_reference_key(row['key'])] = count
        if manifest['attempts_complete']:
            _provider_xml_require(attempt_keys == inventory_keys, 'attempt accounting')
    kind = envelope['format']
    limits = []
    invocation = _provider_reference_UNKNOWN.copy()
    provider = envelope['provider']
    version = envelope['provider_version']
    basis = 'UNKNOWN'
    if kind == 'JUNIT_XML':
        _provider_xml_require(envelope['media_type'] == 'application/xml', 'media type')
        native, limits = _provider_xml_parse_junit(raw, inventory)
        rows = [dict(key=dict(namespace='NATIVE_QUALIFIED', package=k[0], target=k[1], qualified_name=k[2]), outcome=v['outcome'], attempts=None, retry_metadata_present=v['retry_metadata_present'], finding_count=None) for k, v in native.items()]
        if manifest is not None:
            invocation = manifest['invocation']
            basis = 'COMPANION_MANIFEST'
    elif kind == 'SARIF210':
        _provider_xml_require(envelope['media_type'] == 'application/sarif+json', 'media type')
        rows, limits, invocation, provider, version = _provider_sarif_parse(raw, manifest)
        basis = 'UNKNOWN' if invocation == _provider_reference_UNKNOWN else 'PAYLOAD'
    elif kind == 'GO_SUITE':
        _provider_xml_require(envelope["media_type"] == "application/vnd.fortress.go-suite+json", "Go media type")
        suite = _provider_xml_unique_json(raw)
        rows = _provider_reference_go_suite_rows(suite, manifest)
        invocation = dict(succeeded=suite["passed"], exit_code=None)
        provider, version, basis = suite["executor"], suite["executor_version"], "PAYLOAD"
    elif kind == 'CARGO_SUITE':
        _provider_xml_require(envelope['media_type'] == 'application/vnd.fortress.cargo-suite+json', 'media type')
        suite = _provider_xml_unique_json(raw)
        _provider_xml_require(manifest is not None, 'controlled Cargo manifest')
        complete = suite['passed'] is True and suite['canonical_unfiltered'] is True
        rows = []
        for enabled, ids in ((True, suite['eligible_test_ids']), (False, suite['ignored_test_ids'])):
            for test in ids:
                rows.append(dict(key=dict(namespace='GOVERNED_TEST_ID', package=None, target=None, qualified_name=test), outcome=('PASSED' if enabled else 'SKIPPED') if complete else 'UNKNOWN', attempts=None, retry_metadata_present=False, finding_count=None))
        invocation = dict(succeeded=suite['passed'], exit_code=None)
        basis = 'PAYLOAD'
        provider = suite['executor']
        version = suite['executor_version']
    else:
        raise ValueError('unsupported format')
    for row in rows:
        count = attempts.get(_provider_reference_key(row['key']))
        row['attempts'] = None if row['retry_metadata_present'] and count is not None and (count <= 1) else count
    rows.sort(key=lambda row: _provider_reference_order(_provider_reference_key(row['key'])))
    _provider_xml_require(_provider_reference_canonical(rows) == _provider_reference_canonical(envelope['observations']), 'raw payload does not reproduce normalized rows')
    _provider_xml_require(sorted(limits) == envelope['limitations'], 'raw payload limitation mismatch')
    _provider_xml_require(invocation == envelope['invocation'] and basis == envelope['invocation_basis'], 'raw invocation mismatch')
    _provider_xml_require(provider == envelope['provider'] and version == envelope['provider_version'], 'raw producer mismatch')
    if manifest is not None and invocation['succeeded'] is not None and (manifest['invocation']['succeeded'] is not None):
        _provider_xml_require(invocation['succeeded'] is manifest['invocation']['succeeded'], 'raw/companion invocation conflict')
    accounted = manifest is not None and bool(inventory) and (manifest['inventory_complete'] is True) and (manifest['filtering_known'] is True) and (not manifest['filters']) and (not limits) and (_provider_reference_ordered(inventory, lambda row: _provider_reference_key(row['key'])) == observed) and all((member['enabled'] is True and row['outcome'] in ('PASSED', 'FAILED') and (row['attempts'] == 1) and (not row['retry_metadata_present']) for member, row in zip(inventory, rows)))
    return (rows, accounted)

def _provider_reference_resolve(envelope, raw, expected, requirement, host):
    rows, accounted = _provider_reference_verify(envelope, raw)
    manifest = envelope['run_manifest']
    identity = _provider_reference_digest(_provider_reference_canonical(envelope))
    if envelope['format'] == 'SARIF210' or manifest is None:
        return 'NOT_EVALUABLE'
    if manifest['binding'] != expected or manifest['provider'] != requirement['provider'] or manifest['invocation_scope'] != requirement['invocation_scope']:
        return 'NOT_EVALUABLE'
    if identity not in host.get('admitted_envelopes', []):
        return 'NOT_EVALUABLE'
    if requirement['authenticated_producer_required']:
        return 'NOT_EVALUABLE'
    if any((a not in host.get('accepted_assumptions', []) for a in manifest['assumptions'])):
        return 'NOT_EVALUABLE'
    descriptor = manifest['execution']
    current = host.get('current_executions', {}).get(identity)
    if current is not None:
        _provider_reference_execution(current)
    if descriptor.get('dependencies_complete') is not True or current != descriptor:
        return 'NOT_EVALUABLE'
    if any((descriptor.get(field) is None for field in ('binary_digest', 'tool_digest', 'arguments', 'working_directory'))):
        return 'NOT_EVALUABLE'
    if manifest['inventory_complete'] is not True or not manifest['inventory']:
        return 'NOT_EVALUABLE'
    selected = []
    for selector in requirement['selectors']:
        matches = [member['key'] for member in manifest['inventory'] if member['key']['namespace'] == selector['namespace'] and member['key']['qualified_name'] == selector['qualified_name'] and all((selector[field] is None or member['key'][field] == selector[field] for field in ('package', 'target')))]
        if len(matches) != 1 or _provider_reference_key(matches[0]) in selected:
            return 'NOT_EVALUABLE'
        selected.append(_provider_reference_key(matches[0]))
    if not selected:
        return 'NOT_EVALUABLE'
    by_key = {_provider_reference_key(row['key']): row for row in rows}
    values = [True if accounted else None, envelope['invocation']['succeeded']]
    for identity in selected:
        row = by_key.get(identity)
        if row is None or row['attempts'] != 1 or row['retry_metadata_present'] or (row['outcome'] not in ('PASSED', 'FAILED')):
            values.append(None)
        else:
            values.append(row['outcome'] == 'PASSED')
    return 'NOT_SATISFIED' if False in values else 'SATISFIED' if all((v is True for v in values)) else 'NOT_EVALUABLE'

def external_proof_check(authority, replay, envelopes):
    """Reconstruct the exact mandatory premises, independently of host admission."""
    required = set(authority["external_requirements"])
    text = authority.get("verification_bindings_utf8")
    bindings = {}
    count = 0
    if text is not None:
        document = parse(text.encode())
        closed(document, "$schema schema_version requirements")
        require(edition(document, [1]) and document["$schema"] == "urn:fortress:authored:v1:provider-bindings",
                "UNSUPPORTED_VERSION", "unsupported external verification bindings")
        ordered(document["requirements"], lambda b: b["requirement_id"])
        for binding in document["requirements"]:
            closed(binding, "requirement_id provider invocation_scope selectors authenticated_producer_required")
            identity = binding["requirement_id"]
            count += len(binding["selectors"])
            require(identity in required and type(binding["authenticated_producer_required"]) is bool
                    and all(type(binding[k]) is str and binding[k] for k in ("provider", "invocation_scope"))
                    and type(binding["selectors"]) is list and binding["selectors"] and count <= 10000,
                    "BINDING_MISMATCH", "invalid external verification binding")
            selectors = [dict({"package": None, "target": None}, **s) for s in binding["selectors"]]
            keys = _provider_reference_ordered(selectors, _provider_reference_key)
            bindings[identity] = (binding, keys)

    # Only selected imports participate. Controlled suites cannot fill external slots.
    by_scope = {}
    for digest, (envelope, _, _) in envelopes.items():
        manifest = envelope["run_manifest"]
        if manifest:
            scope = (manifest["provider"], manifest["invocation_scope"])
            by_scope.setdefault(scope, []).append((digest, envelope))
    indexes = {}
    for obligation in replay["expected"]["obligations"]:
        if not obligation["id"].startswith("external-verification:"):
            continue
        identity = obligation["scope_ref"]
        binding, selectors = bindings.get(identity, ({}, []))
        require(identity in required and obligation["id"] == "external-verification:" + identity
                and obligation["predicate"] == "SUCCESSFUL_EXECUTION" and obligation["evidence_class"] == "EXECUTED_TEST"
                and obligation["authenticated_producer_required"] is binding.get("authenticated_producer_required", False),
                "BINDING_MISMATCH", "external obligation differs from authored scope")
        matches = by_scope.get((binding.get("provider"), binding.get("invocation_scope")), [])
        proof = None
        if binding and len(matches) == 1:
            digest, envelope = matches[0]
            manifest = envelope["run_manifest"]
            if (manifest["binding"] == replay["expected"]["binding"] and manifest["inventory_complete"]
                    and envelope["format"] != "SARIF210"):
                if digest not in indexes:
                    indexes[digest] = provider_member_index(manifest["inventory"])
                members = {indexes[digest].get(key) for key in selectors}
                if None not in members and len(members) == len(selectors):
                    facts = ["inventory", "invocation"] + ["member:" + m for m in members]
                    refs = sorted("provider-leaf:" + hashed([manifest["binding"], identity,
                                  "provider-premise:" + hashed([digest, fact])]) for fact in facts)
                    proof = dict(schema_version=1, root_node_id="root", nodes=[
                        dict(node_id="root", operator="ALL", required_refs=refs, children=[])])
        require(obligation["proof"] == proof, "BINDING_MISMATCH", "external execution proof differs from selected members")


def provider_member_index(inventory):
    """Index exact and partially qualified names once. Ambiguity stays unresolved."""
    index = {}
    for member in inventory:
        namespace, package, target, name = _provider_reference_key(member["key"])
        digest = hashed(member["key"])
        for pkg in {package, None}:
            for unit in {target, None}:
                key = (namespace, pkg, unit, name)
                index[key] = None if key in index else digest
    return index


def provider_check(artifacts, raw, replay, graph):
    """Verify original provider reports and their normalized public facts."""
    envelopes = {}
    inputs = replay.get("evidence_inputs")
    if inputs is not None:
        require(inputs["binding"] == replay["expected"]["binding"], "BINDING_MISMATCH", "provider input context differs")
        ordered(inputs["selected"], lambda s: (s["envelope_digest"], s["payload_digest"], s["inventory_digest"] or ""))
        for selected in inputs["selected"]:
            role = "provider-envelope:" + selected["envelope_digest"]
            payload = "provider-payload:" + selected["payload_digest"]
            if role in artifacts and payload in raw:
                envelope = artifacts[role]
                require(hashed(envelope) == selected["envelope_digest"] and sha(raw[payload]) == selected["payload_digest"] == envelope["payload_digest"],
                        "DIGEST_MISMATCH", "selected provider report identity differs")
                rows, accounted = _provider_reference_verify(envelope, raw[payload])
                require(selected["inventory_digest"] == (hashed(envelope["run_manifest"]["inventory"]) if envelope["run_manifest"] else None),
                        "BINDING_MISMATCH", "selected provider inventory differs")
                envelopes[selected["envelope_digest"]] = (envelope, rows, accounted)
    if "authority-assets" in artifacts and (inputs is None or len(envelopes) == len(inputs["selected"])):
        external_proof_check(artifacts["authority-assets"], replay, envelopes)
    if graph:
        for node in graph["nodes"]:
            if node["kind"] in ("controlled_cargo_provider_envelope", "controlled_go_provider_envelope"):
                envelope = node["payload"]["envelope"]
                record = canonical(node["payload"]["raw_execution_record"])
                rows, accounted = _provider_reference_verify(envelope, record)
                require(envelope["run_manifest"]["binding"] == replay["expected"]["binding"], "BINDING_MISMATCH", "controlled execution context differs")
                envelopes[hashed(envelope)] = (envelope, rows, accounted)
    return envelopes


def payload_check(declaration, replay, providers):
    """Reproduce static metadata/payload bindings, never Rust semantic analysis."""
    unresolved = []
    claims = {}
    for claim in declaration["claims"]:
        claims.setdefault(claim["scope_ref"], []).append(claim)
    provider_facts = {}
    for identity, (envelope, rows, accounted) in providers.items():
        manifest = envelope["run_manifest"]
        if not manifest:
            continue
        facts = {"inventory": "EXECUTION_SUCCEEDED" if accounted else "UNAVAILABLE",
                 "invocation": "EXECUTION_SUCCEEDED" if envelope["invocation"]["succeeded"] is True else "EXECUTION_FAILED" if envelope["invocation"]["succeeded"] is False else "UNAVAILABLE"}
        for row in rows:
            facts["member:" + hashed(row["key"])] = ("EXECUTION_SUCCEEDED" if row["outcome"] == "PASSED" else "EXECUTION_FAILED" if row["outcome"] == "FAILED" else "UNAVAILABLE") if row["attempts"] == 1 and not row["retry_metadata_present"] else "UNAVAILABLE"
        assumptions = sorted({"provider-assumption:" + hashed([identity, a]) for a in manifest["assumptions"]})
        for fact, proposition in facts.items():
            reference = "provider-premise:" + hashed([identity, fact])
            provider_facts[(envelope["payload_digest"], reference)] = (manifest["binding"], proposition, assumptions)
    for leaf in replay["evidence"]:
        require(DIGEST.fullmatch(leaf["payload_digest"]), "INVALID_IDENTITY", "invalid leaf payload digest")
        matching = [claim for claim in claims.get(leaf["scope_ref"], []) if leaf["source_ref"] in claim["proof_refs"]]
        if leaf["evidence_class"] in ["STATIC_PROOF", "OBSERVATION"] and matching:
            require(any(hashed(["static-claim-premise-v1", leaf["binding"], hashed(claim), leaf["source_ref"]]) == leaf["payload_digest"] for claim in matching),
                    "DIGEST_MISMATCH", "static premise payload differs")
            require(leaf["id"] == "assessment-leaf:" + hashed([leaf["scope_ref"], leaf["source_ref"]]), "INVALID_IDENTITY", "scoped static leaf identity differs")
        elif leaf["proposition"] != "UNAVAILABLE" or leaf["id"].startswith("provider-leaf:"):
            fact = provider_facts.get((leaf["payload_digest"], leaf["source_ref"]))
            if fact is None:
                unresolved.append("payload bytes or normalized premise not retained for " + leaf["id"])
            else:
                binding, proposition, assumptions = fact
                require(leaf["binding"] == binding and leaf["id"] == "provider-leaf:" + hashed([binding, leaf["scope_ref"], leaf["source_ref"]])
                        and proposition == leaf["proposition"] and leaf["assumptions"] == assumptions,
                        "INCONSISTENT_PROVIDER", "provider fact, scope, assumptions or proposition differs")
    return unresolved


def verify(path, predicate_type, expected_binding=None, expected_profile=None):
    authority = predicate_type.removeprefix("https://").split("/",1)[0]
    require(predicate_type.startswith("https://") and predicate_type.endswith("/v1") and predicate_type.isascii()
            and len(predicate_type) <= 2048 and authority and "@" not in authority and not any(c.isspace() for c in predicate_type),
            "UNSUPPORTED_VERSION", "expected owner predicate must be a bounded explicit HTTPS v1 URI without credentials")
    reader = Reader(path)
    try:
        manifest_bytes = reader.read("manifest.json")
        manifest = parse(manifest_bytes)
        require(isinstance(manifest,dict) and manifest.get("$schema") == "urn:fortress:schema:v1:portable-bundle" and type(manifest.get("schema_version")) is int and manifest["schema_version"] == 1,
                "UNSUPPORTED_VERSION", "unsupported bundle edition")
        closed(manifest, "$schema schema_version binding generation_ref declaration_digest assessment_digest profile_digest certification_result_availability artifacts authority_assets required_nodes required_payloads optional_projection_refs materialization_dependencies unavailable projection_losses")
        require(canonical(manifest) == manifest_bytes, "NONCANONICAL_JSON", "manifest is not JCS")
        statement_bytes = reader.read("statement.json")
        statement = parse(statement_bytes)
        binding = manifest["binding"]
        require(set(binding) == {"subject_ref", "context_ref", "authority_ref"} and all(DIGEST.fullmatch(v) for v in binding.values()), "INVALID_IDENTITY", "invalid exact binding")
        require(statement["_type"] == "https://in-toto.io/Statement/v1" and statement["predicateType"] == predicate_type, "UNSUPPORTED_VERSION", "unsupported statement or predicate")
        require(statement["subject"] == [{"name": "fortress-source", "digest": {"sha256": binding["subject_ref"][7:]}}], "BINDING_MISMATCH", "statement subject differs")
        predicate = statement["predicate"]
        closed(predicate,"schema_version manifest_digest binding profile_digest authenticity")
        require(edition(predicate, [1]) and predicate["manifest_digest"] == sha(manifest_bytes) and predicate["binding"] == binding
                and predicate["profile_digest"] == manifest["profile_digest"] and predicate["authenticity"] == "UNVERIFIED", "BINDING_MISMATCH", "predicate differs")
        require(canonical(statement) == statement_bytes, "NONCANONICAL_JSON", "statement is not JCS")
        artifacts, raw = {}, {}
        ordered(manifest["artifacts"], lambda a: a["id"])
        require(len(manifest["artifacts"]) <= 128, "RESOURCE_LIMIT", "too many artifacts")
        for artifact in manifest["artifacts"]:
            closed(artifact, "id member wire_digest jcs_digest media_type byte_count schema required")
            require(artifact["required"] is True, "UNSUPPORTED_VERSION", "optional artifact descriptor not supported")
            data = reader.read(artifact["member"])
            require(artifact["byte_count"] == len(data) and artifact["wire_digest"] == sha(data), "DIGEST_MISMATCH", "artifact bytes differ")
            binary = artifact["id"].startswith("provider-payload:")
            extension = "bin" if binary else "json"
            require(artifact["member"] == "artifacts/" + sha(data)[7:] + "." + extension, "INVALID_IDENTITY", "artifact media locator differs")
            if binary:
                require(artifact["jcs_digest"] is None and artifact["media_type"] == "application/octet-stream" and artifact["schema"] == "urn:fortress:portable:v1:raw-provider-payload",
                        "UNSUPPORTED_VERSION", "binary report representation differs")
                value = None
            else:
                value = parse(data)
                require(artifact["media_type"] == "application/json" and hashed(value) == artifact["jcs_digest"], "DIGEST_MISMATCH", "artifact JCS identity differs")
                require(artifact["schema"] == value.get("$schema", "urn:fortress:portable:v1:retained-input"), "BINDING_MISMATCH", "artifact schema differs")
            artifacts[artifact["id"]], raw[artifact["id"]] = value, data
        require(reader.loaded == reader.names, "UNREGISTERED_ARTIFACT", "bundle contains unreferenced members")
        require(manifest["authority_assets"] == (["authority-assets"] if "authority-assets" in artifacts else []), "MISSING_REFERENCE", "required authority inventory differs")
        require(all(r in artifacts for r in ["conformance-declaration", "profile-assessment"]), "MISSING_ARTIFACT", "declaration/assessment required")
        declaration, assessment = artifacts["conformance-declaration"], artifacts["profile-assessment"]
        if manifest["generation_ref"] is not None:
            require("control-generation" in artifacts and hashed(artifacts["control-generation"]) == manifest["generation_ref"], "DIGEST_MISMATCH", "original CONTROL generation differs")
            control = artifacts["control-generation"]
            require(edition(control, [1, 2, 3, 4, 5, 6, 7, 8]), "UNSUPPORTED_VERSION", "unsupported CONTROL generation edition")
            require(control["$schema"] == "urn:fortress:derived:v" + str(control["schema_version"]) + ":assessment-generation-manifest", "UNSUPPORTED_VERSION", "CONTROL schema differs")
            original = {a["id"]: a for a in control["artifacts"]}
            for role in ["conformance-declaration", "profile-assessment", "evidence-graph", "certification", "quality-certificate", "verified-bfg"]:
                if role in artifacts:
                    require(role in original and sha(raw[role]) == original[role]["content_digest"] and len(raw[role]) == original[role]["byte_count"], "BINDING_MISMATCH", "CONTROL member differs")
        require(edition(declaration, [1]) and declaration["$schema"] == "urn:fortress:derived:v1:conformance-declaration"
                and edition(assessment, [1, 2]) and assessment["$schema"] == "urn:fortress:derived:v" + str(assessment["schema_version"]) + ":profile-assessment", "UNSUPPORTED_VERSION", "unsupported declaration or assessment")
        require(binding == declaration["binding"] == assessment["binding"], "BINDING_MISMATCH", "artifact binding differs")
        require(hashed(declaration) == manifest["declaration_digest"] == assessment["declaration_digest"] and hashed(assessment) == manifest["assessment_digest"], "DIGEST_MISMATCH", "declaration or assessment identity differs")
        require(manifest["profile_digest"] == assessment["profile_digest"], "BINDING_MISMATCH", "assessment profile differs")
        require(manifest["optional_projection_refs"] == declaration["proof_manifest"], "MISSING_REFERENCE", "projection manifest differs")
        omitted = {a["id"]: a for a in declaration["proof_manifest"] if a["id"] not in artifacts}
        if "control-generation" in artifacts:
            for artifact in artifacts["control-generation"]["artifacts"]:
                if artifact["id"] in artifacts:
                    continue
                product = {k: artifact[k] for k in ["id", "content_digest", "byte_count"]}
                require(product["id"] not in omitted or omitted[product["id"]] == product, "BINDING_MISMATCH", "materialization identities conflict")
                omitted[product["id"]] = product
        require([omitted[k] for k in sorted(omitted)] == manifest["materialization_dependencies"], "MISSING_REFERENCE", "omitted product requirements differ")
        unavailable = list(manifest["unavailable"])
        ordered(unavailable)
        certification_availability = manifest["certification_result_availability"]
        require(certification_availability in ["INCLUDED", "NOT_APPLICABLE_APPLICATION", "UNAVAILABLE"], "UNSUPPORTED_VERSION", "unsupported certification availability")
        if certification_availability == "INCLUDED":
            require("certification" in artifacts, "MISSING_ARTIFACT", "required certification missing")
        elif certification_availability == "NOT_APPLICABLE_APPLICATION":
            require((("control-generation" in artifacts and artifacts["control-generation"]["generation_kind"] == "APPLICATION") or
                    ("state-view" in artifacts and artifacts["state-view"]["$schema"] == "urn:fortress:derived:v3:state-view")) and "certification" not in artifacts,
                    "BINDING_MISMATCH", "application reporting scope differs")
        else:
            unavailable.append("implementation certification unavailable")
        if "evidence-graph" in artifacts:
            by_id = graph_check(artifacts["evidence-graph"], artifacts.get("certification"), raw["evidence-graph"], binding)
            native_requirement_check(artifacts, raw, by_id)
            external_certification_check(artifacts, by_id)
            if "ccg" not in artifacts and any(n["kind"] == "native_suite_collection" for n in by_id.values()):
                unavailable.append("mixed native requirement-to-Test bindings unavailable")
            if certification_availability == "NOT_APPLICABLE_APPLICATION":
                require(artifacts["evidence-graph"]["profile"] == dict(id=manifest["profile_digest"],version=1),
                        "BINDING_MISMATCH", "application graph profile differs")
            require(sorted(by_id) == manifest["required_nodes"], "MISSING_REFERENCE", "required node inventory differs")
            replays = [n for n in by_id.values() if n["kind"] == "assessment_replay"]
            if replays:
                require(len(replays) == 1, "DUPLICATE_IDENTITY", "multiple replay observations")
                for role, key in [("assessment-replay", "replay"), ("authority-assets", "authority"), ("audit", "audit")]:
                    require(role in artifacts and artifacts[role] == replays[0]["payload"][key], "MISSING_REFERENCE", "replay observation binding differs")
            if "state-view" in artifacts:
                view = artifacts["state-view"]
                require(view["schema_version"] == 3 and view["source_ref"] == binding["subject_ref"]
                        and view["portable_evidence_graph"] == artifacts["evidence-graph"]
                        and view["application"]["declaration"] == declaration and view["application"]["assessment"] == assessment,
                        "BINDING_MISMATCH", "captured endpoint differs from portable products")
        else:
            unavailable.append("Evidence DAG unavailable")
        replayed = "UNAVAILABLE"
        if "assessment-replay" in artifacts:
            replay = artifacts["assessment-replay"]
            require(manifest["required_payloads"] == {e["id"]: e["payload_digest"] for e in replay["evidence"]}, "MISSING_REFERENCE", "leaf inventory differs")
            replayed = replay_check(declaration, assessment, replay)
            providers = provider_check(artifacts, raw, replay, artifacts.get("evidence-graph"))
            unavailable.extend(payload_check(declaration, replay, providers))
            unavailable.extend("required evidence unavailable for " + leaf["id"] for leaf in replay["evidence"] if leaf["proposition"] == "UNAVAILABLE")
            if replay.get("evidence_inputs"):
                for selected in replay["evidence_inputs"]["selected"]:
                    for role, identity in [("provider-envelope",selected["envelope_digest"]),("provider-payload",selected["payload_digest"])]:
                        if role + ":" + identity not in raw:
                            unavailable.append("required " + role + ":" + identity)
        else:
            unavailable.append("original assessment replay inputs unavailable")
        if "authority-assets" not in artifacts:
            unavailable.append("original authority assets unavailable")
        elif "assessment-replay" in artifacts:
            authority_check(artifacts["authority-assets"], artifacts["assessment-replay"], declaration, assessment)
            if "evidence-graph" in artifacts:
                standard = parse(artifacts["authority-assets"]["manifest_utf8"].encode())
                require(artifacts["evidence-graph"]["standard"] == {k: standard[k] for k in ["id", "edition"]},
                        "BINDING_MISMATCH", "Evidence DAG Standard differs from original authority")
        freshness = "UNKNOWN"
        if expected_binding or expected_profile:
            supplied = expected_binding or {}
            mismatch = any(binding.get(k) != v for k, v in supplied.items()) or bool(expected_profile and expected_profile != manifest["profile_digest"])
            freshness = "STALE" if mismatch else "MATCHES_SUPPLIED_REFERENCES" if set(supplied) == set(binding) and expected_profile else "PARTIAL_REFERENCE_MATCH"
        return {"schema_version": 1, "integrity": "INCOMPLETE" if unavailable else "VERIFIED", "authenticity": "UNVERIFIED",
                "assessment_replay": replayed, "assurance": "UNVERIFIED", "freshness": freshness,
                "binding": binding, "profile_digest": manifest["profile_digest"], "manifest_digest": sha(manifest_bytes),
                "verification_scope": "PUBLIC_BYTES_REFERENCES_AND_DECLARED_PROOF_ALGEBRA",
                "certification_result_availability": certification_availability,
                "materialization_dependencies": manifest["materialization_dependencies"],
                "unavailable": sorted(set(unavailable)), "limitations": manifest["projection_losses"],
                "unproven": ["PRODUCER_IDENTITY", "ACTUAL_EXECUTION", "SEMANTIC_CORRECTNESS", "EXTERNAL_AUTHORIZATION", "LEAF_TRUST_ADMISSION", "AUTHORED_MANIFEST_DERIVATION"],
                "errors": []}
    finally:
        reader.close()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle")
    parser.add_argument("--predicate-type", required=True)
    for part in ["subject", "context", "authority", "profile"]:
        parser.add_argument("--expected-" + part)
    parser.add_argument("--current-state", help="Explicit independently supplied StateView reference; never captured implicitly")
    args = parser.parse_args(argv)
    try:
        binding = {part + "_ref": getattr(args, "expected_" + part) for part in ["subject", "context", "authority"] if getattr(args, "expected_" + part)}
        profile = args.expected_profile
        reference = None
        require(not args.current_state or not (binding or profile), "INVALID_PARAMETERS", "current-state and explicit expected references are exclusive")
        if args.current_state:
            path = no_links(args.current_state)
            with path.open("rb") as stream:
                view = parse(stream.read(MAX_FILE + 1))
            require(type(view["schema_version"]) is int and view["schema_version"] in [1, 2, 3]
                    and view["$schema"] == "urn:fortress:derived:v" + str(view["schema_version"]) + ":state-view", "UNSUPPORTED_VERSION", "unsupported reference endpoint")
            reference = hashed(view)
            binding = {"subject_ref": view["source_ref"]}
            if view.get("application") is not None:
                app = view["application"]
                require(app["declaration"]["binding"] == app["assessment"]["binding"]
                        and app["declaration"]["binding"]["subject_ref"] == view["source_ref"], "BINDING_MISMATCH", "reference endpoint differs")
                binding = app["declaration"]["binding"]
                profile = app["assessment"]["profile_digest"]
        require(all(isinstance(v,str) and DIGEST.fullmatch(v) for v in binding.values()) and (profile is None or DIGEST.fullmatch(profile)),
                "INVALID_PARAMETERS", "invalid independently supplied identity")
        result = verify(args.bundle, args.predicate_type, binding, profile)
        if reference is not None:
            result["reference_state_digest"] = reference
        code = 0 if result["integrity"] == "VERIFIED" and result["freshness"] != "STALE" else 1
    except (Invalid, OSError, KeyError, TypeError, AttributeError, ValueError, zipfile.BadZipFile, RuntimeError, OverflowError, RecursionError) as error:
        result = {"schema_version": 1, "integrity": "INVALID", "assurance": "UNVERIFIED", "authenticity": "UNVERIFIED", "freshness": "UNKNOWN",
                  "errors": [{"code": getattr(error, "code", "INVALID_BUNDLE"), "message": str(error)[:1024]}]}
        code = 2
    print(canonical(result).decode())
    return code


if __name__ == "__main__":
    raise SystemExit(main())
