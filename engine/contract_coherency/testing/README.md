# Contract Coherency Testing

## Purpose

Contract Coherency Testing exists to prove the semantic compiler behavior introduced directly by Contract Coherency.

## Responsibility

Verify Contract v2 compilation, provenance, dependency and constraint closure, contradiction detection, support topology, canonical serialization, graph digest stability, and Fortress self-CCG freshness at the immediate parent boundary.

## Scope

### Includes

Positive, negative, boundary, complex ecosystem, determinism, provenance, logical satisfiability, unsupported-semantics, and committed self-artifact checks for the parent Feature.

### Excludes

Architecture Evaluation behavior, Snapshot Governance orchestration, source dependency realization, BFG compilation, empirical certification evidence, and verification of Features owned by sibling or descendant Modules.

## Semantics

Cargo invokes the explicit integration-test target, which compiles deterministic in-memory or repository-backed graphs and compares exact facts, violations, provenance, bytes, and digests.

Fortress maintainers author these fixtures from the Contract v2 and CCG semantic contracts; they are not generated implementation output.

Each fixture is a complete distributed contract ecosystem with explicit expected semantic entity counts and verification inputs.

## Constraints

Tests are stateless apart from process-local fixtures and temporary external outputs.

Any missing fact, incorrect closure, imprecise violation, provenance gap, nondeterminism, or stale self-CCG fails the test target.

A fixture is valid when every contract is canonically serializable, every identity and reference is well formed, and its expected counts describe the compiled graph exactly.

Fixtures change only when supported CCG semantics or their normative conformance expectations change.

Fixtures remain deterministic, assert precise violations, and never present declared support topology as executed proof.
