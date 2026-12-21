# Testing

## Purpose

Produce parent-local verification evidence for the state and effect semantics introduced directly by State and Effect Analysis.

## Responsibility

Exercise State Contract validation, typestate classification and transition composition, direct and transitive effects, policy contradictions, uncertainty, and canonical serialization for the immediate parent Feature.

## Scope

### Includes

Positive and negative synthetic PSM fixtures, State and Function Contract fixtures, deterministic summaries and artifacts, exact normalized findings, retained operation-summary research comparisons, and live self-analysis execution.

### Excludes

Verification of Program Semantics extraction, Semantic Analysis lattice behavior, unrelated Standard rules, product Features owned by other Modules, and runtime system behavior.

## Semantics

Cargo runs the explicit test target against deterministic synthetic models and the live repository compiler APIs.

Maintainers record reviewed source bindings, summary strategies, and expected behavior from the governing requirements and exact dependency sources.

The Data supplies controlled comparison inputs consumed by this Module's verification code. Standard Registry owns the installed catalog authority, and State and Effect Analysis owns its interpretation.

## Constraints

Fixtures are process-local, use isolated temporary repositories where needed, and do not mutate governed production state.

Assertions compare exact classifications, findings, coverage, provenance, and canonical bytes so semantic regressions fail the workspace test gate directly.

Consumers require valid UTF-8 JSON, exact source identities, canonical contexts, explicit unresolved premises, and expected outcomes matching each retained scenario.

Maintainers update the retained comparison through reviewed changes alongside its verifier when supported summary semantics or qualified source contexts change.

Every non-infrastructure test identity maps to exactly one immediate-parent requirement; fixtures remain deterministic and contain no production contract authority.

R07 controls in `effect_preparation.rs` compare exact cold/prepared seeds, closure iterations, causal witnesses, typestate/policy assembly and authority outcomes; test retention and disconnected reuse; and reject stale or inconsistent current-PSM primitive proofs without rejecting ordinary externally established references.
