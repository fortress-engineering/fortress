# Testing

## Purpose

Provide parent-local evidence for the semantic-analysis behavior introduced by Semantic Analysis.

## Responsibility

Verify Function Contract validation, value-domain operations, supported refinement and fixed-point propagation, semantic contradictions, coverage truthfulness, deterministic artifacts, and live Fortress self-analysis without claiming proof of unsupported semantic classes.

## Scope

### Includes

Positive, negative, boundary, recursive, partial-operation, ownership, counter-domain, determinism, schema, and self-application cases for AF-SEMANTIC-ANALYSIS-0001.

### Excludes

Program Semantics extraction tests, tests for ancestor or sibling Features, BFG realization, generalized symbolic execution, runtime evidence, and product capability ownership.

## Semantics

Cargo invokes the explicit semantic_analysis test target, which constructs snapshot-bound Rust PSM fixtures, resolves canonical contracts, executes semantic analysis, and compares exact domains, coverage states, findings, and canonical bytes.

The case authors froze expected results before running the installed native
compiler and interpreter on the bounded authored inputs.

The fixture binds exact authored source and native compiler observations to
returned-value tables and expected supported-scope dispositions.

## Constraints

Tests use deterministic process-local fixture models and temporary values only; no persistent state is mutated.

Any incorrect domain operation, missed supported contradiction, false proof, ownership breach, nondeterministic output, stale self artifact, or unexpected live finding fails the parent-local test target.

Exact producer and source admission, all expected singleton return
comparisons, and explicit unavailable results are required. The fixture
supplies no project runtime or contract authority.

The test replays actual compiler observations under its independently bound
fixture source and adjusts only their request correlation ID.

Every non-infrastructure Test ID maps to exactly one Semantic Analysis requirement, fixtures assert exact semantic conclusions, and unsupported behavior remains uncertainty rather than passing evidence.

The `semantic_preparation.rs` R05 controls compare every prepared evaluation with the same cold producer, including changed reverse dependencies, disconnected trajectories, changed stopping and widening rounds, graph inventory changes and owner retention limits.
