#!/usr/bin/env python3
"""Issue and verify the deterministic local Fortress quality certificate.

Issuance executes every canonical local quality gate. Verification is deliberately
lightweight: it validates the PASS claims, certificate stamp, authoritative-source
fingerprint, and durable derived-artifact evidence without executing Rust. Large,
deterministic projections may be materialized in an execution-local cache without
becoming authored repository authority.

The SHA-256 stamp is tamper-evident, not an authenticated signature. A repository
writer can recompute it. Authenticity therefore remains explicitly UNVERIFIED until
an external trusted signing identity is configured.
"""

from __future__ import annotations

import argparse
from contextlib import contextmanager, nullcontext
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from typing import Any, Iterable, Iterator, NamedTuple
import uuid

# Verification must not create an untracked bytecode input before it checks the
# repository fingerprint. Keep the storage adapter import side-effect free.
sys.dont_write_bytecode = True
from bounded_io import (
    copy_ordinary, hash_ordinary, hash_ordinary_with_prefix, inventory, read_ordinary, strict_json,
)
from execution_storage import (
    RunWorkspace,
    StorageError,
    StoragePolicy,
    recover_owned_orphans,
)


CONTROL_ROOT = "__fortress"
CONFIG_PATH = "__fortress/.fsconfig"
LEGACY_CONFIG_PATH = "_data/project.json"
EVIDENCE_ROOT = "__fortress/evidence"
CURRENT_INDEX_PATH = "__fortress/evidence/current.json"
GENERATIONS_PATH = "__fortress/evidence/generations"
CONTROL_LAYOUT_PATH = "engine/project_model/_data/control_layout_v8.json"
CERTIFICATE_ID = "quality-certificate"
CERTIFICATE_MEMBER = "quality_certificate.json"
SCHEMA_ID = "urn:fortress:derived:v3:local-quality-certificate"
SEMANTIC_VERSION = "quality-certificate-v3.0"
PROFILE_ID = "fortress-complete-local-v1"
TOOLCHAIN = "1.97.1"
TRACKED_EVIDENCE = "TRACKED_EVIDENCE"
LOCAL_MATERIALIZATION = "LOCAL_MATERIALIZATION"

def load_installed_artifact_contract() -> tuple[
    tuple[tuple[str, str, str], ...],
    tuple[tuple[str, str, str], ...],
    dict[str, tuple[str, str, str]],
    list[dict[str, Any]],
]:
    """Load the one shared artifact dataset without affecting standalone help."""
    path = Path(__file__).resolve().parents[3] / CONTROL_LAYOUT_PATH
    if not path.is_file():
        return (), (), {}, []
    layout = strict_json(read_ordinary(path, 4 * 1024 * 1024))
    records = layout["artifact_registry"]
    semantic: list[tuple[str, str, str]] = []
    certification: list[tuple[str, str, str]] = []
    metadata: dict[str, tuple[str, str, str]] = {}
    for record in records:
        identifier = record["id"]
        storage = (
            TRACKED_EVIDENCE
            if record["storage"] == "INCLUDED"
            else LOCAL_MATERIALIZATION
        )
        metadata[identifier] = (
            record["owner"],
            record["schema_ref"],
            record["producer_semantic_version"],
        )
        artifact = (identifier, record["logical_path"], storage)
        if record["production_group"] == "SEMANTIC":
            semantic.append(artifact)
        elif record["production_group"] == "CERTIFICATION":
            certification.append(artifact)
        elif record["production_group"] not in {"CERTIFICATE", "APPLICATION", "QUALIFICATION"}:
            raise ValueError(f"unknown artifact production group: {record['production_group']}")
    return tuple(semantic), tuple(certification), metadata, records


(
    SEMANTIC_ARTIFACTS,
    CERTIFICATION_ARTIFACTS,
    ARTIFACT_METADATA,
    INSTALLED_ARTIFACT_RECORDS,
) = load_installed_artifact_contract()
APPLICATION_ARTIFACTS = tuple(
    (r["id"],r["logical_path"],TRACKED_EVIDENCE)
    for r in INSTALLED_ARTIFACT_RECORDS if r["production_group"] == "APPLICATION"
)
QUALIFICATION_ARTIFACTS = tuple(
    (r["id"],r["logical_path"],TRACKED_EVIDENCE)
    for r in INSTALLED_ARTIFACT_RECORDS if r["production_group"] == "QUALIFICATION"
)
ARTIFACTS = SEMANTIC_ARTIFACTS + CERTIFICATION_ARTIFACTS + APPLICATION_ARTIFACTS + QUALIFICATION_ARTIFACTS


def validate_control_artifact_registry(root: Path) -> None:
    """Reject execution against a different or malformed artifact registry."""
    validate_required_gate_contract()
    path = root.resolve() / CONTROL_LAYOUT_PATH
    try:
        layout = strict_json(read_ordinary(path, 4 * 1024 * 1024))
        records = layout["artifact_registry"]
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError) as error:
        raise CertificateError(f"cannot load {CONTROL_LAYOUT_PATH}: {error}") from error
    if records != INSTALLED_ARTIFACT_RECORDS:
        raise CertificateError(
            f"{CONTROL_LAYOUT_PATH} changed after the Python adapter loaded it"
        )

REQUIRED_GATE_IDS = (
    "ARTIFACT_BFG",
    "ARTIFACT_CCG",
    "ARTIFACT_CERTIFICATION",
    "ARTIFACT_CONFORMANCE_DECLARATION",
    "ARTIFACT_ENVIRONMENTAL",
    "ARTIFACT_EVIDENCE_GRAPH",
    "ARTIFACT_INFORMATION_FLOW",
    "ARTIFACT_PROFILE_ASSESSMENT",
    "ARTIFACT_PSM",
    "ARTIFACT_REALIZED_BFG",
    "ARTIFACT_REFERENCES",
    "ARTIFACT_SEMANTIC",
    "ARTIFACT_SEMANTIC_CONFORMANCE",
    "ARTIFACT_SEMANTIC_QUALIFICATION",
    "ARTIFACT_SOURCE_ARTIFACTS",
    "ARTIFACT_STATE_EFFECT",
    "ARTIFACT_VERIFIED_BFG",
    "AUDIT_JSON_DETERMINISM",
    "CLIPPY",
    "DERIVED_ARTIFACT_STORAGE",
    "EXECUTION_STORAGE",
    "FORMAT",
    "FULL_PROFILE_CERTIFICATION",
    "PROJECT_FILING_SYSTEM",
    "PROVIDER_EVIDENCE",
    "RUSTDOC",
    "SCHEMA_AND_STANDARD",
    "SCHEMA_ARTIFACTS",
    "SECURITY_BOUNDARIES",
    "SELF_AUDIT",
    "SELF_MODEL",
    "SEMANTIC_QUALIFICATION",
    "SOURCE_ARCHITECTURE",
    "WORKSPACE_TESTS",
)


class CertificateError(RuntimeError):
    """Raised when issuance or verification cannot establish the certificate."""


def validate_required_gate_contract() -> None:
    """Refuse inconsistent installed coverage before any heavy execution."""
    if REQUIRED_GATE_IDS != tuple(sorted(set(REQUIRED_GATE_IDS))):
        raise CertificateError("installed required gates must be sorted and unique")
    artifact_gates = {
        "ARTIFACT_" + identifier.upper().replace("-", "_")
        for identifier, _, _ in ARTIFACTS
    }
    if artifact_gates != {gate for gate in REQUIRED_GATE_IDS if gate.startswith("ARTIFACT_")}:
        raise CertificateError("installed required gates differ from artifact coverage")


def validate_executed_gates(gates: Any) -> None:
    """Require the complete canonical PASS manifest before publication or acceptance."""
    validate_required_gate_contract()
    if not isinstance(gates, list) or not gates:
        raise CertificateError("quality certificate contains no gates")
    gate_ids: list[str] = []
    for gate in gates:
        if not isinstance(gate, dict):
            raise CertificateError("certificate gate must be an object")
        require_exact_keys(gate, {"id", "status", "command"}, "gate")
        if gate["status"] != "PASS":
            raise CertificateError(f"quality gate is not PASS: {gate['id']}")
        if not isinstance(gate["id"], str) or not gate["id"]:
            raise CertificateError("quality gate identity is empty")
        if not isinstance(gate["command"], str) or not gate["command"]:
            raise CertificateError(f"quality gate command is empty: {gate['id']}")
        gate_ids.append(gate["id"])
    if gate_ids != sorted(gate_ids) or len(gate_ids) != len(set(gate_ids)):
        raise CertificateError("quality gates must be sorted and unique")
    if tuple(gate_ids) != REQUIRED_GATE_IDS:
        raise CertificateError("quality certificate does not bind every required gate")


def sha256_bytes(value: bytes) -> str:
    return "sha256:" + hashlib.sha256(value).hexdigest()


def canonical_payload_bytes(payload: dict[str, Any]) -> bytes:
    return json.dumps(
        payload,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def certificate_stamp(payload: dict[str, Any]) -> str:
    return sha256_bytes(canonical_payload_bytes(payload))


def derived_artifact_paths() -> tuple[str, ...]:
    """Return the canonical logical projection registry."""
    return tuple(sorted(path for _, path, _ in ARTIFACTS))


def derived_artifact_ids() -> tuple[str, ...]:
    """Return canonical logical IDs without exposing physical storage paths."""
    return tuple(sorted(identifier for identifier, _, _ in ARTIFACTS))


def migration_record_roots() -> set[str]:
    """Resolve derived output families from the same installed CONTROL role registry."""
    path = Path(__file__).resolve().parents[3] / CONTROL_LAYOUT_PATH
    layout = strict_json(read_ordinary(path, 4 * 1024 * 1024))
    return {item["path"].rsplit("/", 1)[0] for item in layout["roles"]
            if item["role"] in {"REVIEWED_MIGRATION_PLAN", "MIGRATION_RECEIPT", "HYPOTHETICAL_PROPOSAL", "ONBOARDING_PROPOSAL"}
            and item["source_binding"] == "NONRECURSIVE"}


def excluded_source_paths() -> set[str]:
    """Return generated paths excluded from authoritative source identity."""
    return {EVIDENCE_ROOT, *migration_record_roots()}


def repository_files(root: Path) -> list[str]:
    from heavy_admission import assert_no_incomplete_migration
    try:
        assert_no_incomplete_migration(root)
    except OSError as error:
        raise CertificateError(str(error)) from error
    config = root / CONFIG_PATH
    legacy = root / LEGACY_CONFIG_PATH
    if legacy.is_file() and config.is_file():
        raise CertificateError("dual project configuration authority is invalid")
    if legacy.is_file():
        raise CertificateError(f"{LEGACY_CONFIG_PATH} requires explicit migration")
    try:
        configuration = strict_json(read_ordinary(config, 4 * 1024 * 1024))
        exclusions = configuration["observation_exclusions"]
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError) as error:
        raise CertificateError(f"cannot load {CONFIG_PATH}: {error}") from error
    if not isinstance(exclusions, list) or any(
        not isinstance(item, str) or item == CONTROL_ROOT or item.startswith(CONTROL_ROOT + "/")
        for item in exclusions
    ):
        raise CertificateError("configuration observation exclusions are invalid")
    excluded = {".git", *excluded_source_paths(), *exclusions}
    try:
        normalized = inventory(root, excluded)
    except (OSError, UnicodeError) as error:
        raise CertificateError(f"unsafe or exhausted source inventory: {error}") from error
    if not normalized:
        raise CertificateError("repository input set is empty")
    return normalized


def repository_fingerprint(root: Path) -> tuple[str, int]:
    return repository_source_identities(root)[0]


def repository_source_identities(root: Path) -> tuple[tuple[str, int], str]:
    """Bind local quality and native subject domains to the same observed bytes.

    The local fingerprint retains its existing path/hash framing. Native
    Certification uses big-endian u64 byte lengths and original content.
    These identities describe one source set but are not interchangeable.
    """
    digest = hashlib.sha256()
    native = hashlib.sha256()
    paths = repository_files(root)
    total_bytes = 0
    for relative in paths:
        path = root / Path(relative)
        if not path.is_file():
            raise CertificateError(f"certificate input is not a file: {relative}")
        content = read_ordinary(path, min(512 * 1024 * 1024, 1024 * 1024 * 1024 - total_bytes))
        total_bytes += len(content)
        encoded_path = relative.encode("utf-8")
        digest.update(encoded_path)
        digest.update(b"\0")
        digest.update(str(len(content)).encode("ascii"))
        digest.update(b"\0")
        digest.update(hashlib.sha256(content).digest())
        digest.update(b"\n")
        native.update(len(encoded_path).to_bytes(8, "big"))
        native.update(encoded_path)
        native.update(len(content).to_bytes(8, "big"))
        native.update(content)
    return ("sha256:" + digest.hexdigest(), len(paths)), "sha256:" + native.hexdigest()


def derived_cache_root(root: Path) -> Path:
    """Resolve the execution-local projection cache without persisting its path."""
    configured = os.environ.get("FORTRESS_DERIVED_CACHE_DIR")
    base = Path(configured) if configured else Path(tempfile.gettempdir()) / "fortress-derived"
    cache = (base / "PF-FORTRESS").resolve()
    if cache == root or cache.is_relative_to(root):
        raise CertificateError("derived projection cache must remain outside the repository")
    return cache


def execution_storage_root() -> Path:
    """Resolve the machine-local storage registry shared by Python jobs."""
    return Path(
        os.environ.get(
            "FORTRESS_EXECUTION_STORAGE_DIR", str(Path(tempfile.gettempdir()) / "fx")
        )
    )


def publication_paths(root: Path) -> set[Path]:
    """List existing immutable publication files and the one mutable index."""
    paths = {(root / CURRENT_INDEX_PATH).resolve()}
    generations = root / GENERATIONS_PATH
    if generations.is_dir():
        paths.update(path.resolve() for path in generations.glob("*/*.json") if path.is_file())
    return paths


def cache_subject_directory(root: Path, source_fingerprint: str) -> Path:
    """Map an exact source fingerprint to its machine-local cache directory."""
    algorithm, separator, value = source_fingerprint.partition(":")
    if algorithm != "sha256" or not separator or len(value) != 64:
        raise CertificateError("invalid source fingerprint for derived cache")
    return derived_cache_root(root) / value


def cache_artifact_path(root: Path, source_fingerprint: str, logical_path: str) -> Path:
    """Resolve one logical projection inside its exact-subject cache."""
    return cache_subject_directory(root, source_fingerprint) / Path(logical_path).name


# V2 covers only opaque generated output. Source and JSON readers retain V1 limits.
PROJECTION_MEMBER_BYTES = 512 * 1024 * 1024
PROJECTION_STREAM_BYTES = 1024 * 1024 * 1024
PROJECTION_SET_BYTES = 2 * 1024 * 1024 * 1024


def projection_storage_version(sizes: dict[str, int]) -> int:
    external = {path for _, path, storage in SEMANTIC_ARTIFACTS if storage == LOCAL_MATERIALIZATION}
    total = 0
    version = 1
    for logical, size in sizes.items():
        if type(size) is not int or not 0 < size <= PROJECTION_STREAM_BYTES:
            raise CertificateError(f"invalid projection byte count: {logical}")
        if size > PROJECTION_MEMBER_BYTES:
            if logical not in external:
                raise CertificateError(f"oversized non-streaming projection: {logical}")
            version = 2
        total += size
        if total > PROJECTION_SET_BYTES:
            raise CertificateError("projection set exceeds aggregate budget")
    return version


class FileMaterialization(NamedTuple):
    """A bounded staged projection locator, never reusable semantic authority."""
    path: Path
    byte_count: int
    digest: str


def atomic_write(path: Path, content: bytes | FileMaterialization) -> None:
    """Write generated bytes atomically within their destination directory."""
    if isinstance(content, FileMaterialization) and (
        type(content.byte_count) is not int or not 0 < content.byte_count <= PROJECTION_STREAM_BYTES
        or not isinstance(content.digest, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", content.digest)
    ):
        raise CertificateError("invalid materialization binding")
    if isinstance(content, FileMaterialization) and content.byte_count > PROJECTION_MEMBER_BYTES:
        if not any(storage == LOCAL_MATERIALIZATION and Path(logical).name == path.name
                   for _, logical, storage in SEMANTIC_ARTIFACTS):
            raise CertificateError("unregistered streamed projection destination")
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + "." + uuid.uuid4().hex + ".pending")
    identity = None
    try:
        with temporary.open("xb") as output:
            metadata = os.fstat(output.fileno())
            identity = (metadata.st_dev, metadata.st_ino)
            if isinstance(content, FileMaterialization):
                actual = copy_ordinary(content.path, output, content.byte_count)
                if actual != (content.byte_count, content.digest):
                    raise CertificateError("staged projection differs from its exact binding")
            else:
                output.write(content)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, path)
    finally:
        if identity is not None:
            try:
                metadata = temporary.lstat()
                if stat.S_ISREG(metadata.st_mode) and not getattr(metadata,"st_file_attributes",0) & 0x400 and (metadata.st_dev,metadata.st_ino) == identity:
                    temporary.unlink()
            except FileNotFoundError:
                pass


def selection_key() -> str:
    """Return the stable project/profile/scope/context-family selection key."""
    return sha256_bytes(
        canonical_payload_bytes(
            {
                "project": "PF-FORTRESS",
                "profile": PROFILE_ID,
                "scope": "repository",
                "context_family": "native-static",
            }
        )
    )


def control_layout_digest(root: Path, version: int = 8) -> str:
    """Bind publications to the installed declarative role registry."""
    if version not in (1, 2, 3, 4, 5, 6, 7, 8):
        raise CertificateError("unsupported control layout edition")
    path = root / f"engine/project_model/_data/control_layout_v{version}.json"
    return sha256_bytes(read_ordinary(path))


def manifest_digest(manifest: dict[str, Any]) -> str:
    """Return the content-addressed generation identity."""
    return sha256_bytes(canonical_payload_bytes(manifest))


def artifact_member(identifier: str) -> str:
    """Resolve a registered durable artifact to its safe generation member."""
    if identifier == CERTIFICATE_ID:
        return CERTIFICATE_MEMBER
    for artifact_id, logical_path, storage in ARTIFACTS:
        if artifact_id == identifier and storage == TRACKED_EVIDENCE:
            return Path(logical_path).name
    raise CertificateError(f"artifact is not an included generation member: {identifier}")


def semantic_projection_version(prefix: bytes, *, command_selected: bool = False) -> str:
    """Read the canonical versioned header of the registered semantic projection."""
    _, _, registered_version = ARTIFACT_METADATA["semantic"]
    series = registered_version.rsplit(".", 1)[0]
    versions = re.escape(series.encode()) + rb'\.(?:0|[1-9][0-9]{0,8})'
    if command_selected:
        versions += rb'|2\.2\.0'
    header = b'{\n  "$schema": "urn:fortress:schema:v2:semantic-analysis",\n  "schema_version": 2,\n'
    match = re.match(
        re.escape(header)
        + rb'  "semantic_version": "(' + versions + rb')",\n',
        prefix,
    )
    if match is None:
        raise CertificateError("semantic projection lacks a compatible canonical producer version")
    return match.group(1).decode("ascii")


def build_generation_manifest(
    root: Path,
    certificate: dict[str, Any],
    certificate_bytes: bytes,
    pending_artifacts: dict[str, bytes],
    *,
    semantic_producer: str | None = None,
) -> dict[str, Any]:
    """Build a sorted self-independent generation manifest."""
    descriptors: list[dict[str, Any]] = []
    certificate_artifacts = {record["id"]: record for record in artifact_records(certificate)}
    for identifier, logical_path, storage in ARTIFACTS:
        record = certificate_artifacts[identifier]
        producer, schema_ref, version = ARTIFACT_METADATA[identifier]
        if identifier == "semantic" and semantic_producer is not None:
            version = semantic_producer
        storage_record = (
            {"kind": "INCLUDED", "member_name": artifact_member(identifier)}
            if storage == TRACKED_EVIDENCE
            else {"kind": "EXTERNAL_MATERIALIZATION", "logical_artifact_id": identifier}
        )
        descriptors.append(
            {
                "id": identifier,
                "producer_id": producer,
                "schema_ref": schema_ref,
                "producer_semantic_version": version,
                "content_digest": record["digest"],
                "byte_count": record["bytes"],
                "disposition": "REQUIRED",
                "storage": storage_record,
            }
        )
        if storage == TRACKED_EVIDENCE and logical_path not in pending_artifacts:
            raise CertificateError(f"included artifact bytes are absent: {identifier}")
    producer, schema_ref, version = ARTIFACT_METADATA[CERTIFICATE_ID]
    descriptors.append(
        {
            "id": CERTIFICATE_ID,
            "producer_id": producer,
            "schema_ref": schema_ref,
            "producer_semantic_version": version,
            "content_digest": sha256_bytes(certificate_bytes),
            "byte_count": len(certificate_bytes),
            "disposition": "REQUIRED",
            "storage": {"kind": "INCLUDED", "member_name": CERTIFICATE_MEMBER},
        }
    )
    descriptors.sort(key=lambda item: item["id"])
    return {
        "$schema": "urn:fortress:derived:v8:assessment-generation-manifest",
        "schema_version": 8,
        "generation_kind": "LOCAL_QUALITY",
        "project": "PF-FORTRESS",
        "profile": PROFILE_ID,
        "selection_key": selection_key(),
        "source": {
            "fingerprint": certificate["source"]["fingerprint"],
            "file_count": certificate["source"]["file_count"],
        },
        "control_layout": {
            "id": "fortress-control-layout-v8",
            "digest": control_layout_digest(root),
        },
        "artifacts": descriptors,
    }


def canonical_pretty_json(value: dict[str, Any]) -> bytes:
    """Serialize repository records as deterministic UTF-8/LF pretty JSON."""
    return (json.dumps(value, ensure_ascii=False, indent=2) + "\n").encode("utf-8")


def selection_entries(document: Any) -> dict[str, str]:
    """Validate the closed index and its strictly ordered context-to-generation map."""
    if (
        not isinstance(document, dict)
        or set(document) != {"$schema", "schema_version", "selections"}
        or document["$schema"] != "urn:fortress:derived:v1:assessment-selection-index"
        or document["schema_version"] != 1
        or type(document["schema_version"]) is not int
        or not isinstance(document["selections"], list)
    ):
        raise CertificateError("current selection index shape is unsupported")
    selections: dict[str, str] = {}
    prior = None
    for item in document["selections"]:
        if not isinstance(item, dict) or set(item) != {"selection_key", "generation_digest"}:
            raise CertificateError("current selection index contains invalid entries")
        for value in item.values():
            if not isinstance(value, str) or re.fullmatch(r"sha256:[0-9a-f]{64}", value) is None:
                raise CertificateError("current selection index contains invalid digests")
        key = item["selection_key"]
        if prior is not None and key <= prior:
            raise CertificateError("current selection index keys are not strictly increasing")
        selections[key] = item["generation_digest"]
        prior = key
    return selections


def updated_selection_index(root: Path, generation_digest: str, key: str | None = None) -> tuple[bytes | None, bytes]:
    """Replace only this exact selection while preserving other contexts."""
    path = root / CURRENT_INDEX_PATH
    old = read_ordinary(path) if path.is_file() else None
    if old is None:
        document: dict[str, Any] = {
            "$schema": "urn:fortress:derived:v1:assessment-selection-index",
            "schema_version": 1,
            "selections": [],
        }
    else:
        try:
            document = strict_json(old.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise CertificateError(f"current selection index is invalid: {error}") from error
        if canonical_pretty_json(document) != old:
            raise CertificateError("current selection index bytes are noncanonical")
    selections = selection_entries(document)
    if not isinstance(generation_digest, str) or re.fullmatch(r"sha256:[0-9a-f]{64}", generation_digest) is None:
        raise CertificateError("new generation digest is invalid")
    selections[key if key is not None else selection_key()] = generation_digest
    document["selections"] = [
        {"selection_key": key, "generation_digest": selections[key]}
        for key in sorted(selections)
    ]
    return old, canonical_pretty_json(document)


def write_projection_with_budget(
    workspace: RunWorkspace, path: Path, content: bytes | FileMaterialization
) -> None:
    """Reject a cache write that would exceed the selected local budget."""
    previous = path.stat().st_size if path.is_file() else 0
    workspace.check_projection_budget(max(0, (content.byte_count if isinstance(content, FileMaterialization) else len(content)) - previous))
    atomic_write(path, content)


@contextmanager
def issuance_directory(parent: Path) -> Iterator[Path]:
    """Create child-process-accessible staging with inherited host permissions."""
    directory = parent / f"fortress-issuance-{os.getpid()}-{uuid.uuid4().hex}"
    directory.mkdir(mode=0o777)
    try:
        yield directory
    finally:
        shutil.rmtree(directory)


def cargo_base() -> list[str]:
    configured = os.environ.get("CARGO")
    cargo = configured or shutil.which("cargo")
    if cargo is None:
        candidate = Path.home() / ".cargo" / "bin" / (
            "cargo.exe" if os.name == "nt" else "cargo"
        )
        cargo = str(candidate)
    return [
        cargo,
        f"+{TOOLCHAIN}",
        "--config",
        "_data/cargo_config.toml",
    ]


def remove_transient_cargo_lock(root: Path, preexisting: bytes | None) -> None:
    """Remove only a newly generated copy of the canonical Cargo lock."""
    transient = root / "_data" / "Cargo.lock"
    canonical = root / "_info" / "Cargo.lock"
    if preexisting is not None:
        if not transient.is_file() or transient.read_bytes() != preexisting:
            raise CertificateError("pre-existing _data/Cargo.lock changed during issuance")
        return
    if not transient.exists():
        return
    if not canonical.is_file() or transient.read_bytes() != canonical.read_bytes():
        raise CertificateError("uncertain _data/Cargo.lock ownership; retaining file")
    transient.unlink()


def command_text(parts: Iterable[str]) -> str:
    displayed = list(parts)
    if displayed and Path(displayed[0]).name.lower() in {"cargo", "cargo.exe"}:
        displayed[0] = "cargo"
    elif displayed and Path(displayed[0]).name.lower().startswith("python"):
        displayed[0] = "python"
    elif displayed and Path(displayed[0]).name.lower() in {"fortress", "fortress.exe"}:
        displayed[0] = "fortress"
    for index, part in enumerate(displayed[1:], start=1):
        if Path(part).is_absolute():
            displayed[index] = "<machine-local-path>"
    return " ".join(displayed)


def emit_failed_command_capture(output: bytes) -> None:
    """Disclose captured failure bytes without treating a preview as evidence."""
    maximum = 4 * 1024**2
    tail = output[-maximum:]
    binary = getattr(sys.stderr, "buffer", None)
    print(
        "[local-certificate-failed-capture] "
        + json.dumps(
            {
                "captured_bytes": len(output),
                "captured_digest": sha256_bytes(output),
                "preview_raw_bytes": len(tail),
                "maximum_preview_raw_bytes": maximum,
                "truncated": len(tail) != len(output),
                "encoding": "raw bytes" if binary is not None else "UTF-8 with backslash replacement",
                "qualification_claim": False,
            },
            sort_keys=True,
        ),
        file=sys.stderr,
        flush=True,
    )
    if binary is None:
        sys.stderr.write(tail.decode("utf-8", errors="backslashreplace"))
    else:
        view = memoryview(tail)
        offset = 0
        while offset < len(view):
            written = binary.write(view[offset:])
            if written is None or written <= 0:
                raise OSError("failed capture preview could not be written")
            offset += written
    sys.stderr.flush()


def run_command(
    root: Path,
    command: list[str],
    environment: dict[str, str],
    *,
    capture: bool = False,
    workspace: RunWorkspace | None = None,
    timeout_seconds: int | None = None,
) -> bytes:
    if timeout_seconds is not None and (type(timeout_seconds) is not int or not 1 <= timeout_seconds <= 86400 or workspace is None):
        raise CertificateError("invalid bounded command duration or missing ownership workspace")
    print(f"[local-certificate] {command_text(command)}", flush=True)
    started = time.monotonic_ns()
    supervisor_started = time.process_time_ns()
    process = subprocess.Popen(
        command,
        cwd=root,
        env=environment,
        stdout=subprocess.PIPE if capture else None,
    )
    recorded = False
    descendants_uncertain = False
    try:
        if workspace is not None:
            workspace.record_child(process.pid)
            recorded = True
        while True:
            try:
                output, _ = process.communicate(timeout=1)
                break
            except subprocess.TimeoutExpired:
                if timeout_seconds is not None and time.monotonic_ns() - started >= timeout_seconds * 1_000_000_000:
                    raise CertificateError("RESOURCE_LIMIT: owned diagnostic command duration exhausted")
                if workspace is not None:
                    workspace.check_budget()
    except BaseException:
        # Terminating Cargo does not prove its compiler or test descendants
        # have exited. Retain the child record for next-start review.
        descendants_uncertain = True
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
        raise
    finally:
        if (
            recorded
            and not descendants_uncertain
            and workspace is not None
            and process.poll() is not None
        ):
            workspace.clear_child(process.pid)
        finished = time.monotonic_ns()
        print(
            "[local-certificate-timing] "
            + json.dumps(
                {
                    "command": command_text(command),
                    "wall_time_ns": finished - started,
                    "started_monotonic_ns": started,
                    "finished_monotonic_ns": finished,
                    "supervisor_cpu_time_ns": time.process_time_ns() - supervisor_started,
                    "cpu_scope": "issuer process only; excludes child and descendant CPU",
                    "returncode": process.poll(),
                    "descendants_uncertain": descendants_uncertain,
                },
                sort_keys=True,
            ),
            flush=True,
        )
    if process.returncode != 0:
        error = CertificateError(
            f"quality gate exited {process.returncode}: {command_text(command)}"
        )
        if capture:
            try:
                emit_failed_command_capture(output or b"")
            except Exception as diagnostic_error:
                error.add_note(
                    "Failure capture diagnostic could not be emitted: "
                    + type(diagnostic_error).__name__
                )
        raise error
    return output if capture else b""


def pass_gate(gates: list[dict[str, str]], gate_id: str, command: list[str]) -> None:
    gates.append(
        {
            "id": gate_id,
            "status": "PASS",
            "command": command_text(command),
        }
    )


def timing_checkpoint(phase: str) -> None:
    """Expose issuer overhead boundaries without adding a semantic claim."""
    print(
        "[local-certificate-checkpoint] "
        + json.dumps({"phase": phase, "monotonic_ns": time.monotonic_ns(),
                      "supervisor_cpu_time_ns": time.process_time_ns()}, sort_keys=True),
        flush=True,
    )


def certification_executable(
    root: Path, base: list[str], environment: dict[str, str], workspace: RunWorkspace,
    *, qualification: bool = False,
) -> Path:
    """Stage either registered executable through one checked compiler boundary."""
    name = "semantic_qualification" if qualification else "fortress"
    kind = "bin"
    source = "testing/_code/semantic_qualification.rs" if qualification else "cli/_code/main.rs"
    build = base + [
        "build", "--quiet", "--all-features", "--manifest-path", "_data/Cargo.toml",
        "-p", "fortress-qualification" if qualification else "fortress-cli",
    ]
    if qualification:
        build += ["--bin", name]
    build += ["--message-format=json-render-diagnostics"]
    output = run_command(root, build, environment, capture=True, workspace=workspace)
    try:
        messages = [strict_json(line) for line in output.splitlines()]
    except json.JSONDecodeError as error:
        raise CertificateError("invalid CLI compiler artifact report") from error
    if any(not isinstance(message, dict) for message in messages):
        raise CertificateError("invalid CLI compiler artifact report")
    binaries = []
    for message in messages:
        target = message.get("target", {})
        if (
            message.get("reason") == "compiler-artifact"
            and isinstance(target, dict)
            and target.get("name") == name
            and target.get("kind") == [kind]
            and Path(target.get("src_path", "")).resolve()
            == (root / source).resolve()
            and isinstance(message.get("executable"), str)
        ):
            binaries.append(Path(message["executable"]))
    finished = [m for m in messages if m.get("reason") == "build-finished"]
    if len(binaries) != 1 or len(finished) != 1 or finished[0].get("success") is not True:
        raise CertificateError("missing or ambiguous successful CLI compiler artifact")
    workspace.check_budget()
    executable = binaries[0]
    if not executable.is_absolute() or not executable.resolve(strict=True).is_relative_to(
        workspace.target.resolve(strict=True)
    ):
        raise CertificateError("CLI compiler artifact escapes the owned target")
    before = executable.lstat()
    if not stat.S_ISREG(before.st_mode) or getattr(before, "st_file_attributes", 0) & 0x400:
        raise CertificateError("CLI compiler artifact is linked or not a regular file")
    workspace.reserve(before.st_size)
    staged = workspace.staging / (name + (".exe" if os.name == "nt" else ""))
    digest = hashlib.sha256()
    copied = 0
    with executable.open("rb") as origin, staged.open("xb") as destination:
        while chunk := origin.read(65536):
            copied += len(chunk)
            if copied > before.st_size:
                raise CertificateError("CLI compiler artifact grew during staging")
            destination.write(chunk)
            digest.update(chunk)
        after = os.fstat(origin.fileno())
    identity = lambda m: (m.st_dev, m.st_ino, m.st_size, m.st_mtime_ns)
    if copied != before.st_size or identity(after) != identity(before) or identity(
        executable.lstat()
    ) != identity(before):
        raise CertificateError("CLI compiler artifact changed during staging")
    staged.chmod(stat.S_IMODE(before.st_mode))
    with staged.open("rb") as copied_file:
        if hashlib.file_digest(copied_file, "sha256").digest() != digest.digest():
            raise CertificateError("staged CLI differs from the compiler artifact")
    workspace.check_budget()
    label = "qualification driver" if qualification else "CLI"
    print(f"[local-certificate] staged {label} sha256:{digest.hexdigest()}", flush=True)
    return staged


def semantic_qualification(
    root: Path, base: list[str], environment: dict[str, str], workspace: RunWorkspace,
    executable: Path, frozen: tuple[str, int],
) -> tuple[bytes, list[str], Path]:
    """Invoke test-owned oracles; retain first observations outside disposable staging.

    Production code supplies source/toolchain premises and owns execution only.
    It imports no expected answer, benchmark evaluator or qualification oracle.
    The compact resulting metadata is a separate tool artifact, not evidence
    that this application executed optional semantic rules.
    """
    local, native = repository_source_identities(root)
    if local != frozen:
        raise CertificateError("qualification source changed before evaluation")
    harness = certification_executable(root, base, environment, workspace, qualification=True)
    rustc = shutil.which("rustc", path=environment.get("PATH"))
    if rustc is None:
        raise CertificateError("qualification requires the pinned rustc executable")
    version = run_command(root, [rustc, "+" + TOOLCHAIN, "-vV"], environment,
                          capture=True, workspace=workspace)
    premises = {"candidate_source": local[0], "native_source": native,
                "toolchain": sha256_bytes(version)}
    premises_path = workspace.staging / "qualification-premises.json"
    with premises_path.open("xb") as stream:
        stream.write(canonical_payload_bytes(premises))
    outputs = []
    commands = []
    for suffix in ("first", "replay"):
        retained = workspace.allocate_retained_evidence("semantic-qualification-v1")
        output = workspace.staging / f"semantic-qualification-{suffix}.json"
        command = [sys.executable, "testing/_code/semantic_qualification.py", "--root", str(root),
                   "--executable", str(harness), "--staged-cli", str(executable),
                   "--retained-run", str(retained), "--output", str(output),
                   "--bindings", str(premises_path)]
        run_command(root, command, environment, workspace=workspace)
        if output.stat().st_size > 1024 * 1024:
            raise CertificateError("qualification metadata exceeds 1 MiB")
        content = output.read_bytes()
        report = strict_json(content)
        if (report.get("$schema") != "urn:fortress:derived:v1:semantic-qualification"
                or report.get("schema_version") != 1 or report.get("status") != "PASS"
                or any(report.get("inputs", {}).get("identities", {}).get(k) != value
                       for k, value in premises.items())):
            raise CertificateError("qualification report disagrees with independent issuer premises")
        outputs.append(content)
        commands.append(command)
    if outputs[0] != outputs[1]:
        raise CertificateError("qualification replay differs; both original observations retained")
    if repository_source_identities(root) != (local, native):
        raise CertificateError("qualification source changed while evaluating")
    return outputs[0], commands[0], workspace.staging / "semantic-qualification-first.json"


def command_host_arguments(host: Path | None) -> list[str]:
    """Keep host authority external and independent of the repository working directory."""
    return [] if host is None else ["--go-command-host", str(host.absolute())]


def issue(root: Path, *, command_host: Path | None = None) -> dict[str, Any]:
    """Run a bounded issuer without changing a prior certificate on failure."""
    root = root.resolve()
    validate_control_artifact_registry(root)
    storage_root = execution_storage_root()
    recovered = recover_owned_orphans(root, storage_root, publication_paths(root))
    for item in recovered:
        print(f"[local-certificate] recovery {item['status']}: {item['journal']}")
    with RunWorkspace(root, storage_root, StoragePolicy.from_environment()) as workspace:
        result = _issue(root, workspace, command_host)
        timing_checkpoint("storage_exit_start")
    timing_checkpoint("storage_exit_finished")
    return result


def _issue(root: Path, workspace: RunWorkspace, command_host: Path | None = None) -> dict[str, Any]:
    timing_checkpoint("issuer_setup_start")
    root = root.resolve()
    if not (root / ".git").exists():
        raise CertificateError(f"not a Fortress Git repository: {root}")

    environment = os.environ.copy()
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    environment["CARGO_RESOLVER_LOCKFILE_PATH"] = str(
        (root / "_info" / "Cargo.lock").resolve()
    )
    gates: list[dict[str, str]] = []
    initial_fingerprint, initial_file_count = repository_fingerprint(root)
    workspace.track_projection_root(derived_cache_root(root))
    transient_lock = root / "_data" / "Cargo.lock"
    preexisting_lock = transient_lock.read_bytes() if transient_lock.is_file() else None
    workspace.record_preexisting(transient_lock)

    temporary_root = workspace.staging
    if temporary_root.is_relative_to(root):
        raise CertificateError("certificate temporary output must remain outside the repository")
    temporary_root.mkdir(parents=True, exist_ok=True)
    environment["CARGO_TARGET_DIR"] = str(workspace.target)
    if Path(environment["CARGO_TARGET_DIR"]).resolve().is_relative_to(root):
        raise CertificateError("certificate build target must remain outside the repository")
    timing_checkpoint("issuer_setup_finished")

    with nullcontext(temporary_root) as temporary:
        base = cargo_base()

        storage_test = [
            sys.executable,
            "engine/snapshot_governance/testing/_code/derived_artifact_storage.py",
        ]
        run_command(root, storage_test, environment, workspace=workspace)
        pass_gate(gates, "DERIVED_ARTIFACT_STORAGE", storage_test)

        execution_storage_test = [
            sys.executable,
            "engine/snapshot_governance/testing/_code/execution_storage.py",
        ]
        run_command(root, execution_storage_test, environment, workspace=workspace)
        pass_gate(gates, "EXECUTION_STORAGE", execution_storage_test)

        formatting = base + [
            "fmt",
            "--manifest-path",
            "_data/Cargo.toml",
            "--all",
            "--check",
        ]
        run_command(root, formatting, environment, workspace=workspace)
        pass_gate(gates, "FORMAT", formatting)

        clippy = base + [
            "clippy",
            "--manifest-path",
            "_data/Cargo.toml",
            "--workspace",
            "--all-targets",
            "--all-features",
            "--",
            "-D",
            "warnings",
        ]
        run_command(root, clippy, environment, workspace=workspace)
        remove_transient_cargo_lock(root, preexisting_lock)
        pass_gate(gates, "CLIPPY", clippy)

        schema = base + [
            "test",
            "--manifest-path",
            "_data/Cargo.toml",
            "--all-features",
            "--test",
            "schema_registry",
        ]
        run_command(root, schema, environment, workspace=workspace)
        pass_gate(gates, "SCHEMA_AND_STANDARD", schema)

        filing_system = base + [
            "test",
            "--manifest-path",
            "_data/Cargo.toml",
            "--all-features",
            "--test",
            "filing_system",
            "--test",
            "repo_module_001",
            "--test",
            "repo_docs_001",
        ]
        run_command(root, filing_system, environment, workspace=workspace)
        pass_gate(gates, "PROJECT_FILING_SYSTEM", filing_system)

        source_architecture = base + [
            "test",
            "--manifest-path",
            "_data/Cargo.toml",
            "--all-features",
            "--test",
            "source_architecture",
        ]
        run_command(root, source_architecture, environment, workspace=workspace)
        pass_gate(gates, "SOURCE_ARCHITECTURE", source_architecture)

        self_model = base + [
            "test",
            "--manifest-path",
            "_data/Cargo.toml",
            "--all-features",
            "--test",
            "self_model",
            "--test",
            "repository_grammar",
            "--test",
            "reference_resolution",
            "--test",
            "semantic_conformance",
            "--test",
            "cli",
        ]
        run_command(root, self_model, environment, workspace=workspace)
        pass_gate(gates, "SELF_MODEL", self_model)

        security_directory = workspace.allocate_retained_evidence("security-qualification", 1024 * 1024)
        security_controls_path = security_directory / "controls.json"
        security_controls = [sys.executable, "testing/_code/security_controls.py", "--report", str(security_controls_path)]
        run_command(root, security_controls, environment, workspace=workspace)
        pass_gate(gates, "SECURITY_BOUNDARIES", security_controls)

        artifact_records: list[dict[str, Any]] = []
        pending_artifacts: dict[str, bytes] = {}
        semantic_producer = None
        projection_directory = temporary / "projections"
        audit_output = temporary / "audit.json"
        certification_outputs = {
            "evidence-graph": temporary / "evidence-graph.json",
            "certification": temporary / "certification.json",
            "verified-bfg": temporary / "verified-bfg.json",
        }
        executable = certification_executable(root, base, environment, workspace)
        provider_replay = [sys.executable, "engine/certification/testing/_code/provider_conformance.py",
                           "--executable", str(executable), "--workdir", str(temporary / "provider-replay"),
                           "--report", str(temporary / "provider-replay-report.json")]
        run_command(root, provider_replay, environment, workspace=workspace)
        extension_evidence = workspace.allocate_retained_evidence("extension-conformance", 2 * 1024 * 1024)
        for family, module, example in (
            ("layout", "project_model", "layout_extension_example_v1.json"),
            ("provider", "certification", "evidence_adapter_example_v1.json"),
        ):
            fixture_root = f"engine/{module}/testing"
            kit = [sys.executable, "-B", "testing/_code/extension_conformance.py", family,
                   "--executable", str(executable), "--fixtures", f"{fixture_root}/_data",
                   "--example", f"{fixture_root}/_data/{example}", "--work-root", str(temporary),
                   "--report", str(extension_evidence / f"{family}.json")]
            if family == "provider":
                kit += ["--collector", f"{fixture_root}/_code/example_evidence_collector.py",
                        "--support", f"{fixture_root}/_code"]
            run_command(root, kit, environment, workspace=workspace)
        pass_gate(gates, "PROVIDER_EVIDENCE", provider_replay)
        qualification_bytes, qualification_command, qualification_path = semantic_qualification(
            root, base, environment, workspace, executable,
            (initial_fingerprint, initial_file_count),
        )
        if len(QUALIFICATION_ARTIFACTS) != 1:
            raise CertificateError("qualification production registry is incomplete")
        qualification_id, qualification_logical_path, qualification_storage = QUALIFICATION_ARTIFACTS[0]
        if qualification_storage != TRACKED_EVIDENCE:
            raise CertificateError("compact qualification metadata must remain included")
        pending_artifacts[qualification_logical_path] = qualification_bytes
        artifact_records.append({"id": qualification_id, "digest": sha256_bytes(qualification_bytes),
                                 "bytes": len(qualification_bytes), "storage": qualification_storage})
        pass_gate(gates, "SEMANTIC_QUALIFICATION", qualification_command)
        pass_gate(gates, "ARTIFACT_SEMANTIC_QUALIFICATION", qualification_command)
        certify = [
            str(executable),
            "certify",
            ".",
            "--format",
            "json",
            "--evidence-output",
            str(certification_outputs["evidence-graph"]),
            "--certification-output",
            str(certification_outputs["certification"]),
            "--verified-bfg-output",
            str(certification_outputs["verified-bfg"]),
            "--projection-output-dir",
            str(projection_directory),
            "--audit-output",
            str(audit_output),
            *command_host_arguments(command_host),
        ]
        run_command(root, certify, environment, capture=True, workspace=workspace)
        remove_transient_cargo_lock(root, preexisting_lock)
        timing_checkpoint("artifact_validation_start")
        # The certify boundary executes the canonical unfiltered workspace suite.
        # Governed generator tests prove repeatability; routine issuance binds one
        # exact semantic stack and every resulting canonical digest.
        pass_gate(gates, "WORKSPACE_TESTS", certify)

        timing_checkpoint("projection_integrity_and_materialization_start")
        sizes = {logical: (projection_directory / logical).lstat().st_size
                 for _, logical, _ in SEMANTIC_ARTIFACTS + APPLICATION_ARTIFACTS}
        projection_storage_version(sizes)
        for command_name, logical_path, storage in SEMANTIC_ARTIFACTS + APPLICATION_ARTIFACTS:
            projection = projection_directory / logical_path
            if storage == LOCAL_MATERIALIZATION:
                if command_name == "semantic":
                    byte_count, content_digest, prefix = hash_ordinary_with_prefix(projection, 256, sizes[logical_path])
                    semantic_producer = semantic_projection_version(
                        prefix, command_selected=command_host is not None,
                    )
                else:
                    byte_count, content_digest = hash_ordinary(projection, sizes[logical_path])
                if byte_count != sizes[logical_path]:
                    raise CertificateError(f"projection size changed: {logical_path}")
                # Disposable projections may exist without a selected certificate.
                # Only the final verified generation can make them current evidence.
                write_projection_with_budget(workspace,
                    cache_artifact_path(root, initial_fingerprint, logical_path),
                    FileMaterialization(projection, byte_count, content_digest))
            else:
                projection_bytes = read_ordinary(projection, sizes[logical_path])
                if len(projection_bytes) != sizes[logical_path]:
                    raise CertificateError(f"projection size changed: {logical_path}")
                pending_artifacts[logical_path] = projection_bytes
                byte_count, content_digest = len(projection_bytes), sha256_bytes(projection_bytes)
            pass_gate(
                gates,
                f"ARTIFACT_{command_name.upper().replace('-', '_')}",
                certify,
            )
            artifact_records.append(
                {
                    "id": command_name,
                    "digest": content_digest,
                    "bytes": byte_count,
                    "storage": storage,
                }
            )

        timing_checkpoint("projection_integrity_and_materialization_finished")

        for command_name, logical_path, storage in CERTIFICATION_ARTIFACTS:
            artifact_bytes = certification_outputs[command_name].read_bytes()
            if storage != TRACKED_EVIDENCE:
                raise CertificateError("certification evidence must remain tracked")
            pending_artifacts[logical_path] = artifact_bytes
            pass_gate(
                gates,
                f"ARTIFACT_{command_name.upper().replace('-', '_')}",
                certify,
            )
            artifact_records.append(
                {
                    "id": command_name,
                    "digest": sha256_bytes(artifact_bytes),
                    "bytes": len(artifact_bytes),
                    "storage": storage,
                }
            )

        artifact_files = {
            logical_path: str((projection_directory / logical_path).resolve())
            for _, logical_path, _ in SEMANTIC_ARTIFACTS + APPLICATION_ARTIFACTS
        }
        artifact_files.update(
            {
                logical_path: str(certification_outputs[command_name].resolve())
                for command_name, logical_path, _ in CERTIFICATION_ARTIFACTS
            }
        )
        artifact_files[qualification_logical_path] = str(qualification_path.resolve())
        artifact_manifest = temporary / "schema-artifacts.json"
        artifact_manifest.write_bytes(
            json.dumps(artifact_files, sort_keys=True, separators=(",", ":")).encode("utf-8")
        )
        schema_artifacts = base + [
            "test",
            "--manifest-path",
            "_data/Cargo.toml",
            "--all-features",
            "--test",
            "artifact_schemas",
        ]
        schema_environment = environment.copy()
        schema_environment["FORTRESS_SCHEMA_ARTIFACT_MANIFEST"] = str(artifact_manifest)
        run_command(root, schema_artifacts, schema_environment, workspace=workspace)
        pass_gate(gates, "SCHEMA_ARTIFACTS", schema_artifacts)

        certification_document = strict_json(
            certification_outputs["certification"].read_text(encoding="utf-8")
        )
        if (
            certification_document.get("status") != "PASS"
            or certification_document.get("profile", {}).get("id")
            != "CERT-FULL-SNAPSHOT-V1"
        ):
            raise CertificateError("full-snapshot Certification is not PASS")
        pass_gate(gates, "FULL_PROFILE_CERTIFICATION", certify)

        first_audit = audit_output.read_bytes()
        audit_document = strict_json(first_audit)
        if audit_document.get("outcome") != "PASS":
            raise CertificateError("self-audit from certification stack is not PASS")
        pass_gate(gates, "SELF_AUDIT", certify)
        pass_gate(gates, "AUDIT_JSON_DETERMINISM", certify)
        timing_checkpoint("artifact_validation_finished")

        documentation = base + [
            "doc",
            "--manifest-path",
            "_data/Cargo.toml",
            "--workspace",
            "--all-features",
            "--no-deps",
        ]
        documentation_environment = environment.copy()
        documentation_environment["RUSTDOCFLAGS"] = "-D warnings"
        run_command(root, documentation, documentation_environment, workspace=workspace)
        pass_gate(gates, "RUSTDOC", documentation)

    timing_checkpoint("publication_start")
    gates.sort(key=lambda gate: gate["id"])
    validate_executed_gates(gates)
    artifact_records.sort(key=lambda artifact: artifact["id"])
    source_fingerprint, source_file_count = repository_fingerprint(root)
    if (
        source_fingerprint != initial_fingerprint
        or source_file_count != initial_file_count
    ):
        raise CertificateError(
            "repository inputs changed while local quality gates were executing: "
            f"before={initial_fingerprint}/{initial_file_count} "
            f"after={source_fingerprint}/{source_file_count}"
        )
    from security_qualification import compose as compose_security_qualification
    security_record = compose_security_qualification(
        source_fingerprint, [gate["id"] for gate in gates],
        read_ordinary(security_controls_path, 64 * 1024),
        read_ordinary(root / "engine/snapshot_governance/_docs/code_docs.md", 1024 * 1024),
    )
    security_record_path = security_directory / (security_record["record_id"].removeprefix("sha256:") + ".json")
    with security_record_path.open("xb") as stream:
        stream.write(canonical_pretty_json(security_record))
        stream.flush()
        os.fsync(stream.fileno())
    print(f"security qualification {security_record['record_id']} retained={security_record_path}", flush=True)
    payload: dict[str, Any] = {
        "$schema": SCHEMA_ID,
        "schema_version": 3,
        "semantic_version": SEMANTIC_VERSION,
        "project": "PF-FORTRESS",
        "profile": PROFILE_ID,
        "claim": "LOCAL_QUALITY_GATES_PASS",
        "trust": {
            "level": "untrusted-local",
            "tamper_evidence": "SHA-256",
            "authenticity": "UNVERIFIED",
            "limitation": (
                "Digest stamps detect mutation and staleness but are not signatures; "
                "authenticated antiforgery requires an external trusted signing identity."
            ),
        },
        "source": {
            "fingerprint": source_fingerprint,
            "file_count": source_file_count,
            "excluded_self": CERTIFICATE_ID,
            "excluded_derived_artifacts": list(derived_artifact_ids()),
        },
        "toolchain": {
            "rust": TOOLCHAIN,
            "cargo_config": "_data/cargo_config.toml",
            "resolver_lockfile": "_info/Cargo.lock",
            "build_artifacts": "external-temporary-directory",
            "derived_projections": "external-subject-addressed-cache",
        },
        "gates": gates,
        "artifacts": artifact_records,
        "audit_json_digest": sha256_bytes(first_audit),
    }
    document = dict(payload)
    document["certificate_stamp"] = certificate_stamp(payload)
    workspace.set_lifecycle("VALIDATING")
    certificate_bytes = (
        json.dumps(document, ensure_ascii=False, indent=2) + "\n"
    ).encode("utf-8")
    if semantic_producer is None:
        raise CertificateError("qualified semantic producer identity is missing")
    generation_manifest = build_generation_manifest(
        root, document, certificate_bytes, pending_artifacts, semantic_producer=semantic_producer,
    )
    generation_id = manifest_digest(generation_manifest)
    generation_name = generation_id.removeprefix("sha256:")
    generation_root = root / GENERATIONS_PATH / generation_name
    generation_files = {
        generation_root / "manifest.json": canonical_pretty_json(generation_manifest),
        generation_root / CERTIFICATE_MEMBER: certificate_bytes,
    }
    for identifier, logical_path, storage in ARTIFACTS:
        if storage == TRACKED_EVIDENCE:
            generation_files[generation_root / artifact_member(identifier)] = pending_artifacts[logical_path]
    old_index, index_bytes = updated_selection_index(root, generation_id)
    index_path = root / CURRENT_INDEX_PATH
    workspace.prepare_publication(index_path, index_bytes, generation_files)
    for path, content in sorted(generation_files.items(), key=lambda item: str(item[0])):
        if path.is_file():
            if read_ordinary(path) != content:
                raise CertificateError(
                    f"immutable generation member differs: {path.relative_to(root).as_posix()}"
                )
        else:
            atomic_write(path, content)
    if (read_ordinary(index_path, 4 * 1024 * 1024) if index_path.is_file() else None) != old_index:
        raise CertificateError("current selection index changed during publication")
    atomic_write(index_path, index_bytes)
    workspace.publish(generation_id)
    timing_checkpoint("publication_finished")
    print(
        f"issued {CURRENT_INDEX_PATH} generation={generation_id} "
        f"certificate={document['certificate_stamp']}"
    )
    return document


def require_exact_keys(value: dict[str, Any], expected: set[str], context: str) -> None:
    actual = set(value)
    if actual != expected:
        raise CertificateError(
            f"{context} fields differ: missing={sorted(expected - actual)} "
            f"extra={sorted(actual - expected)}"
        )


def load_selected_generation(
    root: Path,
    *, historical: bool = False,
) -> tuple[bytes, dict[str, Any], dict[str, Any], Path]:
    """Resolve and validate exactly the selected immutable generation."""
    index_path = root / CURRENT_INDEX_PATH
    try:
        index_bytes = read_ordinary(index_path, 4 * 1024 * 1024)
        index = strict_json(index_bytes.decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise CertificateError(f"cannot load {CURRENT_INDEX_PATH}: {error}") from error
    if canonical_pretty_json(index) != index_bytes:
        raise CertificateError("current selection index bytes are noncanonical")
    selections = selection_entries(index)
    generation_id = selections.get(selection_key())
    if generation_id is None:
        raise CertificateError("current selection is missing or ambiguous")
    generation_root = root / GENERATIONS_PATH / generation_id.removeprefix("sha256:")
    manifest_path = generation_root / "manifest.json"
    try:
        manifest_bytes = read_ordinary(manifest_path, 4 * 1024 * 1024)
        manifest = strict_json(manifest_bytes.decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise CertificateError(f"cannot load selected generation manifest: {error}") from error
    if canonical_pretty_json(manifest) != manifest_bytes:
        raise CertificateError("selected generation manifest bytes are noncanonical")
    if manifest_digest(manifest) != generation_id:
        raise CertificateError("selected generation directory does not match manifest digest")
    require_exact_keys(
        manifest,
        {
            "$schema", "schema_version", "generation_kind", "project", "profile",
            "selection_key", "source", "control_layout", "artifacts",
        },
        "generation manifest",
    )
    version = manifest["schema_version"]
    if type(version) is not int or version not in ((1, 2, 3, 4, 5, 6, 7, 8) if historical else (8,)) or manifest["$schema"] != f"urn:fortress:derived:v{version}:assessment-generation-manifest" or manifest["generation_kind"] != "LOCAL_QUALITY" or manifest["project"] != "PF-FORTRESS" or manifest["profile"] != PROFILE_ID or manifest["selection_key"] != selection_key():
        raise CertificateError("selected generation manifest identity is unsupported")
    if manifest["control_layout"] != {"id": f"fortress-control-layout-v{version}", "digest": control_layout_digest(root, version)}:
        raise CertificateError("selected generation control layout is stale or invalid")
    descriptors = manifest.get("artifacts")
    if not isinstance(descriptors, list) or not descriptors:
        raise CertificateError("selected generation contains no artifacts")
    identifiers = [item.get("id") for item in descriptors if isinstance(item, dict)]
    if identifiers != sorted(identifiers) or len(identifiers) != len(set(identifiers)):
        raise CertificateError("generation artifact descriptors are not canonical")
    certificate_path = None
    for descriptor in descriptors:
        require_exact_keys(
            descriptor,
            {
                "id", "producer_id", "schema_ref", "producer_semantic_version",
                "content_digest", "byte_count", "disposition", "storage",
            },
            "generation artifact",
        )
        storage = descriptor["storage"]
        if not isinstance(storage, dict) or storage.get("kind") not in {"INCLUDED", "EXTERNAL_MATERIALIZATION"}:
            raise CertificateError("generation artifact storage is invalid")
        if storage["kind"] == "INCLUDED":
            require_exact_keys(storage, {"kind", "member_name"}, "included storage")
            member = storage["member_name"]
            if not isinstance(member, str) or Path(member).name != member or not member.endswith(".json") or member == "manifest.json":
                raise CertificateError("generation member name is unsafe")
            path = generation_root / member
            try:
                content = read_ordinary(path)
            except OSError as error:
                raise CertificateError(f"included generation member is missing: {member}") from error
            if len(content) != descriptor["byte_count"] or sha256_bytes(content) != descriptor["content_digest"]:
                raise CertificateError(f"included generation member is invalid: {member}")
            if descriptor["id"] == CERTIFICATE_ID:
                certificate_path = path
        else:
            require_exact_keys(storage, {"kind", "logical_artifact_id"}, "external storage")
            if storage["logical_artifact_id"] != descriptor["id"]:
                raise CertificateError("external artifact locator differs from its logical ID")
    if certificate_path is None:
        raise CertificateError("selected generation lacks the quality certificate")
    try:
        certificate_bytes = read_ordinary(certificate_path, 4 * 1024 * 1024)
        document = strict_json(certificate_bytes.decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise CertificateError(f"cannot load selected quality certificate: {error}") from error
    if not isinstance(document, dict):
        raise CertificateError("quality certificate root must be an object")
    canonical_document = (
        json.dumps(document, ensure_ascii=False, indent=2) + "\n"
    ).encode("utf-8")
    if certificate_bytes != canonical_document:
        raise CertificateError("quality certificate bytes are not canonical UTF-8/LF JSON")
    if "certificate_stamp" not in document:
        raise CertificateError("quality certificate stamp is absent")
    payload = dict(document)
    stamp = payload.pop("certificate_stamp")
    expected_stamp = certificate_stamp(payload)
    if stamp != expected_stamp:
        raise CertificateError(
            f"certificate stamp mismatch: {stamp!r} != {expected_stamp!r}"
        )
    return certificate_bytes, document, manifest, generation_root


def load_certificate(root: Path, *, historical: bool = False) -> tuple[bytes, dict[str, Any]]:
    """Load canonical certificate bytes from the exact current selection."""
    certificate_bytes, document, _, _ = load_selected_generation(root, historical=historical)
    return certificate_bytes, document


def artifact_records(document: dict[str, Any]) -> list[dict[str, Any]]:
    """Validate and return the complete canonical artifact registry."""
    artifacts = document.get("artifacts")
    if not isinstance(artifacts, list) or not artifacts:
        raise CertificateError("certificate contains no derived artifacts")
    paths: list[str] = []
    expected_storage = {identifier: storage for identifier, _, storage in ARTIFACTS}
    for artifact in artifacts:
        if not isinstance(artifact, dict):
            raise CertificateError("artifact stamp must be an object")
        require_exact_keys(artifact, {"id", "digest", "bytes", "storage"}, "artifact")
        relative = artifact["id"]
        if relative not in expected_storage:
            raise CertificateError(f"unknown artifact ID: {relative!r}")
        if artifact["storage"] != expected_storage[relative]:
            raise CertificateError(f"artifact storage mismatch: {relative}")
        if not isinstance(artifact["bytes"], int) or artifact["bytes"] <= 0:
            raise CertificateError(f"invalid artifact byte count: {relative}")
        digest = artifact["digest"]
        if not isinstance(digest, str) or not digest.startswith("sha256:"):
            raise CertificateError(f"invalid artifact digest: {relative}")
        paths.append(relative)
    if paths != sorted(paths) or len(paths) != len(set(paths)):
        raise CertificateError("artifact stamps must be sorted and unique")
    if paths != list(derived_artifact_ids()):
        raise CertificateError("certificate does not bind the complete derived artifact set")
    return artifacts


def local_materialization_states(
    root: Path,
    document: dict[str, Any],
    actual_fingerprint: str,
) -> list[dict[str, str]]:
    """Classify local projection bytes relative to the current source subject."""
    recorded_fingerprint = document["source"]["fingerprint"]
    states: list[dict[str, str]] = []
    artifacts = artifact_records(document)
    paths = {identifier: logical for identifier, logical, _ in ARTIFACTS}
    projection_storage_version({paths[a["id"]]: a["bytes"] for a in artifacts
                                if a["storage"] == LOCAL_MATERIALIZATION})
    for artifact in artifacts:
        if artifact["storage"] != LOCAL_MATERIALIZATION:
            continue
        if recorded_fingerprint != actual_fingerprint:
            state = "STALE"
        else:
            logical_path = paths[artifact["id"]]
            path = cache_artifact_path(root, recorded_fingerprint, logical_path)
            if not path.is_file():
                state = "MISSING"
            else:
                byte_count, content_digest = hash_ordinary(path, max(PROJECTION_MEMBER_BYTES, artifact["bytes"]))
                state = (
                    "CURRENT"
                    if byte_count == artifact["bytes"]
                    and content_digest == artifact["digest"]
                    else "INVALID"
                )
        states.append({"id": artifact["id"], "status": state})
    return states


def verify(root: Path) -> dict[str, Any]:
    root = root.resolve()
    validate_control_artifact_registry(root)
    certificate_bytes, document, manifest, generation_root = load_selected_generation(root)
    require_exact_keys(
        document,
        {
            "$schema",
            "schema_version",
            "semantic_version",
            "project",
            "profile",
            "claim",
            "trust",
            "source",
            "toolchain",
            "gates",
            "artifacts",
            "audit_json_digest",
            "certificate_stamp",
        },
        "certificate",
    )
    if document["$schema"] != SCHEMA_ID or document["schema_version"] != 3:
        raise CertificateError("unsupported quality certificate schema")
    if document["semantic_version"] != SEMANTIC_VERSION:
        raise CertificateError("unsupported quality certificate semantic version")
    if document["project"] != "PF-FORTRESS" or document["profile"] != PROFILE_ID:
        raise CertificateError("quality certificate project/profile mismatch")
    if document["claim"] != "LOCAL_QUALITY_GATES_PASS":
        raise CertificateError("quality certificate does not claim passing local gates")
    trust = document["trust"]
    if not isinstance(trust, dict):
        raise CertificateError("certificate trust must be an object")
    require_exact_keys(
        trust,
        {"level", "tamper_evidence", "authenticity", "limitation"},
        "trust",
    )
    if (
        trust["level"] != "untrusted-local"
        or trust["tamper_evidence"] != "SHA-256"
        or trust["authenticity"] != "UNVERIFIED"
    ):
        raise CertificateError("certificate overstates local evidence trust")

    toolchain = document["toolchain"]
    if not isinstance(toolchain, dict):
        raise CertificateError("certificate toolchain must be an object")
    require_exact_keys(
        toolchain,
        {
            "rust",
            "cargo_config",
            "resolver_lockfile",
            "build_artifacts",
            "derived_projections",
        },
        "toolchain",
    )
    if toolchain != {
        "rust": TOOLCHAIN,
        "cargo_config": "_data/cargo_config.toml",
        "resolver_lockfile": "_info/Cargo.lock",
        "build_artifacts": "external-temporary-directory",
        "derived_projections": "external-subject-addressed-cache",
    }:
        raise CertificateError("quality certificate toolchain is not canonical")
    stamp = document["certificate_stamp"]

    source = document["source"]
    if not isinstance(source, dict):
        raise CertificateError("certificate source must be an object")
    require_exact_keys(
        source,
        {
            "fingerprint",
            "file_count",
            "excluded_self",
            "excluded_derived_artifacts",
        },
        "source",
    )
    if source["excluded_self"] != CERTIFICATE_ID:
        raise CertificateError("certificate self-exclusion is not canonical")
    if source["excluded_derived_artifacts"] != list(derived_artifact_ids()):
        raise CertificateError("certificate derived-artifact exclusions are not canonical")
    actual_fingerprint, actual_count = repository_fingerprint(root)
    if source["fingerprint"] != actual_fingerprint or source["file_count"] != actual_count:
        raise CertificateError(
            "quality certificate is stale: "
            f"recorded={source['fingerprint']}/{source['file_count']} "
            f"actual={actual_fingerprint}/{actual_count}"
        )

    gates = document["gates"]
    validate_executed_gates(gates)

    if manifest["source"] != {
        "fingerprint": source["fingerprint"],
        "file_count": source["file_count"],
    }:
        raise CertificateError("generation and certificate source bindings differ")
    descriptor_by_id = {item["id"]: item for item in manifest["artifacts"]}
    for artifact in artifact_records(document):
        descriptor = descriptor_by_id.get(artifact["id"])
        if descriptor is None or descriptor["content_digest"] != artifact["digest"] or descriptor["byte_count"] != artifact["bytes"]:
            raise CertificateError(
                f"generation descriptor differs from certificate: {artifact['id']}"
            )

    materialization = local_materialization_states(root, document, actual_fingerprint)
    counts = {
        state: sum(1 for item in materialization if item["status"] == state)
        for state in ("CURRENT", "MISSING", "STALE", "INVALID")
    }

    print(
        "quality certificate PASS "
        f"source={actual_fingerprint} stamp={stamp} "
        f"generation=sha256:{generation_root.name} "
        "authenticity=UNVERIFIED "
        f"local_materialization={counts}"
    )
    return document


def materialize(root: Path, *, command_host: Path | None = None) -> None:
    """Reconstruct exact certified bulk projections in the local subject cache."""
    root = root.resolve()
    validate_control_artifact_registry(root)
    recovered = recover_owned_orphans(
        root, execution_storage_root(), publication_paths(root)
    )
    for item in recovered:
        print(f"[materialize] recovery {item['status']}: {item['journal']}")
    with RunWorkspace(
        root, execution_storage_root(), StoragePolicy.from_environment()
    ) as workspace:
        _materialize(root, workspace, command_host)


def selected_certification_subject(root: Path) -> str:
    """Read the exact subject from the already integrity-checked selected generation."""
    _, _, _, generation = load_selected_generation(root)
    record = strict_json(read_ordinary(generation / artifact_member("certification"), 4 * 1024 * 1024))
    subject = record.get("subject") if isinstance(record, dict) else None
    if not isinstance(subject, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", subject):
        raise CertificateError("selected certification subject is unavailable")
    return subject


def load_projection_materialization(directory: Path, subject: str, paths: set[str]) -> dict[str, tuple[int, str]]:
    """Check a bounded external completion marker and every required physical member."""
    record = strict_json(read_ordinary(directory / "manifest.json", 1024 * 1024), maximum=1024 * 1024)
    if not isinstance(record, dict):
        raise CertificateError("projection materialization must be an object")
    require_exact_keys(record, {"$schema", "schema_version", "claim", "source_domain", "source_ref", "execution", "certification", "authenticity", "complete", "files", "phase_measurements"}, "projection materialization")
    version = record["schema_version"]
    if (type(version) is not int or version not in (1, 2)
        or record["$schema"] != f"urn:fortress:diagnostic:v{version}:projection-materialization"
        or record["claim"] != "STATIC_PROJECTIONS_ONLY" or record["source_domain"] != "CERTIFICATION_SOURCE_IDENTITY" or record["source_ref"] != subject
        or record["execution"] != "NOT_RUN" or record["certification"] != "NOT_ISSUED"
        or record["authenticity"] != "UNVERIFIED" or record["complete"] is not True
        or not isinstance(record["files"], list) or len(record["files"]) != len(paths)
        or not isinstance(record["phase_measurements"], list) or len(record["phase_measurements"]) > 64):
        raise CertificateError("incomplete or incompatible projection materialization")
    phase_fields = {"phase", "wall_time_ns", "process_cpu_time_ms", "resident_bytes_before", "resident_bytes_after", "platform_virtual_bytes_before", "platform_virtual_bytes_after", "collector_wall_time_ns"}
    for phase in record["phase_measurements"]:
        if not isinstance(phase, dict) or set(phase) != phase_fields or not isinstance(phase["phase"], str) or not re.fullmatch(r"[a-z_]+", phase["phase"]):
            raise CertificateError("invalid diagnostic phase descriptor")
        for key in phase_fields - {"phase"}:
            number = phase[key]
            if number is None and key not in {"wall_time_ns", "collector_wall_time_ns"}:
                continue
            if type(number) is not int or not 0 <= number <= 9007199254740991:
                raise CertificateError("invalid diagnostic phase count")
    result = {}
    for entry in record["files"]:
        if not isinstance(entry, dict):
            raise CertificateError("materialized projection descriptor must be an object")
        require_exact_keys(entry, {"logical_path", "file_name", "bytes", "digest"}, "materialized projection")
        logical = entry["logical_path"]
        if (not isinstance(logical, str) or logical not in paths or logical in result
            or entry["file_name"] != Path(logical).name or type(entry["bytes"]) is not int
            or not isinstance(entry["digest"], str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", entry["digest"])):
            raise CertificateError("unsafe or ambiguous projection identity")
        result[logical] = (entry["bytes"], entry["digest"])
    if set(result) != paths or len({Path(path).name for path in paths}) != len(paths):
        raise CertificateError("missing or ambiguous projection files")
    if projection_storage_version({path: pair[0] for path, pair in result.items()}) != version:
        raise CertificateError("incompatible projection storage version")
    for logical, binding in result.items():
        if hash_ordinary(directory / Path(logical).name, binding[0]) != binding:
            raise CertificateError("materialized projection differs from its completion marker")
    return result


def _materialize(root: Path, workspace: RunWorkspace, command_host: Path | None = None) -> None:
    """Execute one leased materialization without changing declaration truth."""
    document = verify(root)
    workspace.track_projection_root(derived_cache_root(root))
    source_fingerprint = document["source"]["fingerprint"]
    expected = {artifact["id"]: artifact for artifact in artifact_records(document)}
    environment = os.environ.copy()
    environment["CARGO_RESOLVER_LOCKFILE_PATH"] = str(
        (root / "_info" / "Cargo.lock").resolve()
    )
    environment["CARGO_TARGET_DIR"] = str(workspace.target)
    if Path(environment["CARGO_TARGET_DIR"]).resolve().is_relative_to(root):
        raise CertificateError("materialization build target must remain outside the repository")

    temporary_root = workspace.staging
    if temporary_root.is_relative_to(root):
        raise CertificateError("materialization temporary output must remain outside the repository")
    temporary_root.mkdir(parents=True, exist_ok=True)
    expected_subject = selected_certification_subject(root)
    supported = {logical_path for _, logical_path, _ in SEMANTIC_ARTIFACTS}
    local = {logical_path for _, logical_path, storage in ARTIFACTS if storage == LOCAL_MATERIALIZATION}
    if not local.issubset(supported):
        raise CertificateError("unsupported local projection family requires canonical reconstruction")
    executable = certification_executable(root, cargo_base(), environment, workspace)
    directories = [temporary_root / ("materialize-" + uuid.uuid4().hex + suffix) for suffix in ("-first", "-second")]
    manifests = []
    for directory in directories:
        # Separate cold processes reconstruct all shared facts independently.
        run_command(root, [str(executable), "projections", ".", *command_host_arguments(command_host), "--format", "json", "--output-dir", str(directory)], environment, workspace=workspace)
        manifests.append(load_projection_materialization(directory, expected_subject, supported))
        if repository_fingerprint(root)[0] != source_fingerprint:
            raise CertificateError("source changed during independent projection reconstruction")
    for identifier, logical_path, storage in SEMANTIC_ARTIFACTS:
        first, second = (manifest[logical_path] for manifest in manifests)
        if first != second:
            raise CertificateError(f"nondeterministic derived artifact: {identifier}")
        if storage == LOCAL_MATERIALIZATION:
            record = expected[identifier]
            if first != (record["bytes"], record["digest"]):
                raise CertificateError(f"generated projection does not match certified digest: {logical_path}")
            write_projection_with_budget(workspace,
                cache_artifact_path(root, source_fingerprint, logical_path),
                FileMaterialization(directories[0] / Path(logical_path).name, *first))
    # Temporary outputs belong to this leased staging directory and are removed
    # by the existing lifecycle only after both independent checks complete.

    states = local_materialization_states(root, document, source_fingerprint)
    if any(item["status"] != "CURRENT" for item in states):
        raise CertificateError("local projection materialization is incomplete")
    workspace.set_lifecycle("VALIDATING")
    workspace.publish(source_fingerprint)
    print(f"materialized {len(states)} certified projections for {source_fingerprint}")


def artifact_status(root: Path) -> bool:
    """Report local projection state without conflating absence with conformance."""
    root = root.resolve()
    validate_control_artifact_registry(root)
    _, document = load_certificate(root)
    actual_fingerprint, _ = repository_fingerprint(root)
    states = local_materialization_states(root, document, actual_fingerprint)
    priorities = {"CURRENT": 0, "MISSING": 1, "STALE": 2, "INVALID": 3}
    overall = max((item["status"] for item in states), key=priorities.__getitem__)
    output = {
        "source_fingerprint": actual_fingerprint,
        "certificate_source_fingerprint": document["source"]["fingerprint"],
        "status": overall,
        "artifacts": states,
    }
    print(json.dumps(output, ensure_ascii=False, indent=2) + "\n", end="")
    return overall == "CURRENT"


def clean_materializations(root: Path) -> None:
    """Remove idle Python-owned subject projections, retaining unknown cache data."""
    root = root.resolve()
    validate_control_artifact_registry(root)
    recovered = recover_owned_orphans(
        root, execution_storage_root(), publication_paths(root)
    )
    for item in recovered:
        print(f"[clean] recovery {item['status']}: {item['journal']}")
    cache = derived_cache_root(root)
    if cache.name != "PF-FORTRESS" or cache == Path(cache.anchor):
        raise CertificateError("refusing to remove an unexpected cache target")
    allowed = {
        Path(logical_path).name
        for _, logical_path, storage in ARTIFACTS
        if storage == LOCAL_MATERIALIZATION
    }
    removed = 0
    retained: list[str] = []
    with RunWorkspace(
        root, execution_storage_root(), StoragePolicy.from_environment()
    ) as workspace:
        workspace.track_projection_root(cache)
        if cache.is_dir():
            for subject in cache.iterdir():
                if (
                    subject.is_symlink()
                    or not subject.is_dir()
                    or re.fullmatch(r"[0-9a-f]{64}", subject.name) is None
                ):
                    retained.append(subject.name)
                    continue
                entries = list(subject.iterdir())
                if any(
                    entry.is_symlink() or not entry.is_file() or entry.name not in allowed
                    for entry in entries
                ):
                    retained.append(subject.name)
                    continue
                shutil.rmtree(subject)
                removed += 1
        workspace.set_lifecycle("VALIDATING")
        workspace.publish(f"cleaned-subjects:{removed}")
    print(f"removed {removed} idle subject caches; retained {len(retained)} unknown entries")


def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "operation",
        choices=("issue", "verify", "materialize", "artifact-status", "clean"),
    )
    parser.add_argument("repository", nargs="?", default=".")
    parser.add_argument("--go-command-host", type=Path, action="append", metavar="REGISTRATION")
    arguments = parser.parse_args()
    hosts = arguments.go_command_host or []
    if hosts and (len(hosts) != 1 or arguments.operation not in ("issue", "materialize")):
        parser.error("--go-command-host requires one registration for issue or materialize")
    arguments.go_command_host = hosts[0] if hosts else None
    return arguments


def main() -> int:
    arguments = parse_arguments()
    try:
        if arguments.operation == "issue":
            issue(Path(arguments.repository), command_host=arguments.go_command_host)
        elif arguments.operation == "verify":
            verify(Path(arguments.repository))
        elif arguments.operation == "materialize":
            materialize(Path(arguments.repository), command_host=arguments.go_command_host)
        elif arguments.operation == "artifact-status":
            return 0 if artifact_status(Path(arguments.repository)) else 2
        else:
            clean_materializations(Path(arguments.repository))
    except (CertificateError, StorageError, OSError, subprocess.SubprocessError) as error:
        print(f"quality certificate error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
