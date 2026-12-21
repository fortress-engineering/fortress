# Behavioral Semantics

## Purpose

Behavioral Semantics exists to make explicitly authored Feature behavior mechanically intelligible without confusing intended flow with program execution.

## Responsibility

Compile CCG-preserved Contract v2 checkpoint declarations into deterministic Intended Behavioral Flow Graphs, validate graph-level coherency, derive explainable reachability, boundary, loop, dominator, and post-dominator facts, and preserve provenance for every conclusion.

## Scope

### Includes

Per-Feature intended flow compilation; explicit modeled, unmodeled, and incoherent states; distributed descendant-owned checkpoints; trigger and terminal reachability; decision viability; strongly connected component and loop interpretation; Module participation and boundary crossings; dominators and post-dominators; canonical serialization; and BEHAVIOR-FLOW-001 findings.

### Excludes

Contract parsing, architectural containment authority, source observation, function and call graphs, value or data flow, state and effect semantics, implementation realization, runtime evidence, visualization coordinates, natural-language satisfiability, and claims that intended behavior executes.

## Rationale

Behavioral Semantics separates production compilation from parent-local verification so graph algorithms and normative behavior findings can evolve behind one durable capability boundary.

The parent owns production behavioral semantics, while its Testing child proves those semantics through canonical CCG fixtures and the live Fortress audit Feature without claiming responsibilities owned by Contract Coherency or Snapshot Governance.

## Semantics

Callers provide one coherent immutable CCG. The compiler indexes checkpoints by Feature, builds canonical adjacency, derives reachability, SCC, boundary, dominator, and post-dominator facts, normalizes contradictions, and serializes the complete intended view without enumerating trigger-to-terminal paths.

The schema and rule are specification-authored under the Fortress draft Standard and maintained with their provider-independent compiler and conformance evidence.

The Data defines the canonical Intended BFG v1 document surface and the BEHAVIOR-FLOW-001 proposition applied only to Features containing authored checkpoints.

## Constraints

Execution is stateless beyond deterministic process-local graph indexes and derived collections.

Missing root interpretation, canonical serialization failure, or finding normalization returns an explicit typed error. Graph contradictions remain represented in the BFG and become BEHAVIOR-FLOW-001 findings rather than causing a crash.

Both JSON documents must remain valid UTF-8 canonical JSON, use registered schema and rule identities, declare only supported semantics, and preserve stable field, applicability, remediation, and logic metadata.

The v1 schema remains stable for its representation identity; compiler semantic changes are versioned explicitly, while the draft rule changes only through reviewed Standard evolution.

Compilation is deterministic, snapshot-independent authored intent remains distinct from observed execution, loops remain legal when they can reach a terminal, every derived fact is explainable from contract provenance, unmodeled Features are never represented as passing modeled flows, and serialized graphs contain no timestamps, machine paths, presentation geometry, or implementation realization claims.
