# Reference Resolution

## Purpose

Make governed Module relocation a low-churn operation by separating stable semantic identity from current repository placement and execution-local machine location.

`AF-FOO-0001` and `CAP-FOO` identify what an engineering entity is; `platform/foo` records where it is currently placed in the repository; a path such as `C:\\work\\fortress\\platform\\foo` is machine-local execution state and never persistent authority. A physical move preserves identity unless the authored contract intentionally changes semantics.

## Responsibility

Resolve CCG identities into canonical repository paths, classify understood references, reconcile path-only projections, inventory legitimate resolution boundaries, and preview physical relocation without redefining architecture.

## Scope

### Includes

CCG-backed Module lookup, portable path normalization, Markdown relationship projection, Rust native import identities and crate-root path boundaries, Cargo workspace and target paths, REPO-REFERENCE-001 findings, deterministic semantic-delta and relocation simulation, and a focused derived resolution index.

### Excludes

Automatic filesystem moves, arbitrary source rewriting, non-Rust language profiles, authored component manifests, temporal rename history, natural-language path inference, and semantic changes hidden as relocation.

## Rationale

Reference Resolution separates the production resolver from the immediate parent-local Testing responsibility that proves its stable-identity, projection, rule, Rust/Cargo, and relocation semantics.

Production Code derives location knowledge from the CCG; Testing exercises that API without owning architectural identity, repository placement, or a second resolution table.

## Semantics

The Code owns deterministic stable-identity resolution, understood reference classification, physical-boundary inventory, projection reconciliation, semantic delta, and relocation-preview semantics.

The resolver consumes one immutable CCG and exact snapshot file map, indexes governed Module identity and current location, structurally parses only understood Markdown, Cargo, registry, and Rust reference forms, and emits one canonical location projection plus normalized rule findings.

**Reference**

The semantic-reference identity projection reuses the existing relocation envelope and excludes occurrence paths. It asserts no whole-program equivalence.

Both records are specification-authored from the stable-identity and explicit-resolution-boundary doctrine introduced by this Module.

The rule governs understood cross-Module references; the schema represents current Module locations, classified references, registered physical boundaries, source CCG identity, and deterministic summary counts without duplicating the CCG.

## Constraints

All indexes and simulations are process-local and derived from immutable inputs; no authored component inventory or relocation history is retained.

Malformed understood inputs return typed errors, while machine-local persistence, stale navigation, unregistered cross-Module traversal, and identity/location disagreement become deterministic REPO-REFERENCE-001 findings. Unsupported language ecosystems remain outside the claimed evaluator boundary.

Rule and schema identities must remain registry-unique, paths must be portable and canonical, enums are closed, and the derived projection must bind the exact source CCG digest and resolver semantic version.

Compatible clarifications retain schema v1; incompatible representation changes require a new schema identity. A changed CCG or understood projection input requires regeneration rather than manual artifact editing.

Identical CCG and snapshot reference inputs yield byte-identical resolution output; a pure Module move requires zero semantic-reference edits; persisted resolved paths are repository-relative, forward-slash normalized, case-exact, and free of dot segments; machine-absolute paths never become governed authority.

References use the narrowest stable authority shared by source and target: same-Module references may remain relative, cross-Module Fortress relationships use stable IDs, Rust code uses stable crate/module surfaces, Cargo and registries are explicit authored location boundaries, Markdown navigation is a generated physical projection, and machine-local paths remain runtime-only. Relocation simulation deliberately reports semantic changes separately so a move cannot hide a changed provider, capability, dependency, or Feature relationship.
