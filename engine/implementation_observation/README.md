# Implementation Observation

## Purpose

Implementation Observation exists so Fortress can establish source-level architectural facts independently from the contracts that describe intended architecture.

## Responsibility

Analyze exact snapshot-bound implementation source with supported language semantics and emit deterministic, normalized dependency observations with precise provenance, without interpreting those observations as architectural authorization.

## Scope

### Includes

Language-neutral observation facts, snapshot content verification, explicit source ownership backed by physical Module containment, authored logical path binding, or analysis-only Cargo authority, structural Cargo target-role and Rust namespace analysis, scoped dependency projection from independently admitted native Go and Python observations, normalized dependencies, deterministic evidence ordering, and explicit unsupported or unresolved coverage.

### Excludes

CCG compilation, dependency authorization, architecture findings, capability-to-symbol realization, direct non-Rust frontend execution, call or control-flow graphs, runtime tracing, external-package governance, and restructuring recommendations.

## Rationale

Implementation Observation separates its source analyzer from parent-local verification so fixtures and assertions cannot become observed repository authority.

The Testing child supplies synthetic snapshot-bound source ecosystems to the public analyzer while this parent exclusively owns observation facts and analyzer semantics.

## Semantics

Callers supply a snapshot fingerprint, exact file bytes with expected size and digest, and one canonically resolved ownership relation. Physical Module `_code/` containment and authored logical path bindings produce declared ownership; unmatched source retains deterministic Cargo analysis ownership. The Rust analyzer consumes that relation without reinterpreting paths. Cargo observation also records mechanical library, proc-macro, binary, build-script, integration-test, benchmark, and example source roles for profile consumers without turning those roles into Module intent.

**Observation**

Defines the language-neutral snapshot input, source observation, evidence, normalized dependency, issue, and result contracts.

Explicitly selected native source inventory uses the same physical code containment
as Rust after authored logical binding resolution. An ambiguous logical binding
keeps ownership unresolved. Native containment establishes authored placement
from the declared Module and physical path while language observation remains
independently scoped.

**Rust**

Inline namespace traversal carries its physical lookup directory through nested modules and path overrides. This preserves existing source provenance and shares the same Rust module lookup rules as Program Semantics; missing source never becomes a successful observation.

The supported top-level Cargo `tests/*.rs` inventory is observed when automatic test discovery is enabled, matching Program Semantics. `autotests=false` suppresses implicit roots while retaining explicitly declared test targets. This is source observation, not actual test execution or complete Cargo build reproduction.

The Implementation Observation Module owns this schema and its existing
source-level evidence vocabulary.

The projection links exact import or reference sites to admitted package and
file endpoints. The scope preserves ownership uncertainty and conditionality.

## Constraints

Analysis is stateless and owns only process-local ordered source indexes, namespace maps, observations, and coverage issues.

Snapshot mismatches and invalid supported Cargo or Rust syntax return typed errors; invalid ownership and unsupported constructs remain explicit issues; unresolved supported references remain observations and never become conforming facts.

The writer bounds source bytes and output rows, verifies each admitted file
digest, and constructs observations from the selected native receipt.

The compatibility catalog identifies the writer and schema version for
historical inspection.

Equal snapshot bytes and analyzer semantics yield identically ordered observations; declared dependencies never influence what is observed; Cargo analysis territories never become authored Modules; Project Filing violations do not hide otherwise analyzable source; cross-package references preserve the package facade boundary; and mutation, unsupported semantics, and unresolved targets remain explicit.
