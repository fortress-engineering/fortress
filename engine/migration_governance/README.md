# Migration Governance

## Purpose

Apply explicit exact-state governance migrations recoverably without claiming filesystem-wide atomicity.

## Responsibility

Own immutable planning, deterministic operation lowering, journaled mutation, conflict-preserving recovery and verified final receipts through injected canonical evaluation and OPS resource ports.

## Scope

### Includes

Bounded regular-file creation, replacement, relocation and owned deletion; exact preimages/postimages; explicit graph dependencies; trusted authorization consumption; same-volume external staging; durable operation journals; cancellation, resume and rollback; actual-target validation; immutable proposal and receipt records. Directory trees are represented by reviewed file sets; arbitrary recursive directory mutation is excluded.

The [operations example](_data/migration_operations_example_v1.json) shows readable paths and exact byte arrays for preview input.

### Excludes

New parsers, semantic evaluators, authorization authorities, onboarding/admission/upgrade orchestration, hostile-filesystem transactions and filesystem-wide atomicity.

## Rationale

Migration Governance owns one transaction engine and delegates its acceptance controls to its Testing Module.

Testing consumes the public Engine facade and established canonical adapters. Production code imports no test oracle or synthetic approval validator.

## Semantics

Validate immutable bytes; request complete canonical evaluation and existing AUTHORITY decisions through injected ports; allocate an exclusive same-volume OPS lease; synchronize preparation and write-ahead intents; verify each mutation; independently reobserve and evaluate actual state; publish a receipt last.

Migration Governance owns application and recovery records; Standard Registry catalogs their schemas. Existing Snapshot, State, Finding and Development Governance owners retain their independent authority.

Plan and receipt identities use RFC 8785 JCS and SHA-256 with their own digest field set to the empty string. SourceView, canonical subject, state, transition and authority references retain their existing distinct digest domains. Exported approval references and grant provenance never recreate process-local validated grants.

**migration plan schema v2**

Current migration plans admit the versioned comparison context containing StateView v3 original-authority cells. Historical v1 plans/receipts are preserved; old reviewed plans require fresh exact revalidation and regeneration when evaluator or endpoint representation changes. No original schema bytes, semantic finding identities, historical verdicts or authorization proofs are rewritten.

**edition upgrade schema v1**

Proposed endpoint authority, compatibility, semantic comparison, optional bounded admission assessment and the sole-writer plan. The proposal digest covers RFC 8785 JSON with its own digest field empty. Historical declarations and wire identities retain their original digest algorithms. The migration plan and any later application receipt have their own identities.

## Constraints

Plans and receipts are immutable derived records. Active journals, original bytes, staged postimages and native ownership identities remain external under OPS. Completion never requires a transition database.

Typed errors retain the transaction reference. Unknown bytes, changed native ownership, missing evidence, incomplete journals and failed validation retain recovery material and block fresh certification. There is no implicit rollback or claim of filesystem-wide atomicity.

Apply recompiles the entire immutable target and compares the exact reviewed plan identity before allocating a source-writing transaction. Public readers reject duplicate keys, incompatible versions, tampering and bounded resource violations. Missing validation is NOT_EVALUABLE, never satisfaction.

Version 1 is additive. Plans are proposals exported only explicitly; receipts preserve historical established application facts. External active journals and original byte slots remain recoverable after failure and are not compiler cleanup targets.

Preview does not mutate the repository. Applying requires exact current inputs and applicable trusted authorization. Recovery never intentionally overwrites independently changed bytes. Missing evidence, failed validation and ambiguous ownership cannot produce a successful receipt. Active migration state blocks fresh assessment until verified completion or recovery.

**Hypothetical integration**

OVERLAY consumes the existing operation graph, canonical evaluator and original-authority boundary for immutable predictions. MIGRATE remains the sole source writer and owner of leases, WAL, recovery and verified receipts. A candidate prediction or post-write inspection is not a migration receipt. Registered proposal exports share the existing immutable-record writer.

Current MigrationPlan v2 publishes the existing operation and authorization meanings with a StateView v3-capable comparison context. v1 plans and receipts remain historical/readable. Exact reviews bind their original evaluator and endpoint identities; changing those bindings requires reviewed regeneration, never implicit plan migration or renewed permission.
