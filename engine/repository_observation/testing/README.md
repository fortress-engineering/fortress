# Repository Observation Testing

## Purpose

This verification Module exists to prove only the Repository Observation Feature introduced directly by its immediate parent Module.

## Responsibility

Materialize direct fixture records in disposable repositories, compare observed content facts, and map each result exclusively to parent-owned requirements.

## Scope

### Includes

Rust verification logic and direct JSON records providing evidence for the immediate parent's local Feature.

### Excludes

Ancestor, sibling, or descendant Feature requirements; persisted runtime repositories; project ownership meaning; snapshot stabilization; and normative observation policy.

## Semantics

**native cases**

Preserves two independently recorded physical inventories with five files
each. The Go tree contains a module, workspace, implementation, test source,
and empty asset. The Python tree contains a project manifest, nested package
and implementation, test source, and empty asset. The fixture retains the
frozen original byte inventory digest, per-file sizes and SHA-256 identities,
expected exact manifest and immutable view identities, and a same-size
source change for each ecosystem. CLI artifact modeling and semantic analysis
have separate qualification evidence.

## Constraints

Temporary repositories are isolated, fixtures are deterministic, and no runtime material becomes governed source.

R04 controls in `bounded_observation.rs` verify optional operational bounds while preserving ordinary observation facts. Source/file, directory-entry and path limits fail explicitly; fitting inputs compare with the unbounded canonical producer.
