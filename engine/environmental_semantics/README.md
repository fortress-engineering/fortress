# Environmental Semantics

## Purpose

Environmental Semantics exists to make nondeterministic external outcomes, retries, duplicate delivery, interruption, and recovery explicit program obligations.

## Responsibility

Environmental Semantics validates Module-local external boundary contracts, composes every admissible outcome with the canonical program/value/state/effect/information-flow stack, and rejects supported undefined handling or unsafe retry and recovery behavior.

## Scope

### Includes

This Module owns generic outcome algebra, exact boundary binding, handling totality, completion certainty, qualitative timing, retry/idempotency checks, duplicate delivery, bounded durable-step interruption, recovery checks, fault-scenario derivation, coverage, and deterministic derived information.

### Excludes

This Module excludes provider-specific API knowledge, source parsing, numeric real-time proof, arbitrary operating-system and hardware modeling, general distributed-system model checking, probabilistic failure reasoning, and certification claims.

## Rationale

The parent separates environmental product semantics from its parent-local verification evidence.

Testing consumes synthetic and live semantic inputs without becoming environmental authority or owning provider-specific models.

## Semantics

Contract loading resolves exact PSM ownership and existing domain/state/flow identities before analysis. Analysis then evaluates each outcome independently, checks reachable continuations and supported effects, and aggregates only after outcome handling is established.

Maintainers author the schemas and draft rule records; analysis output remains derived Info outside this Module.

The contract schema defines generic external nondeterminism and recovery declarations, the analysis schema defines deterministic derived conclusions, and three rules separate handling totality, retry safety, and interruption recovery.

## Constraints

Execution is process-local and deterministic; all maps, closures, summaries, and scenarios derive from snapshot-bound semantic inputs.

Invalid authority returns typed errors, supported contradictions become rule-specific canonical findings, and incomplete external, timing, durability, or call semantics remain explicit coverage.

Every Data file is canonical JSON, schema-valid, registered exactly once, and uses closed generic vocabularies rather than provider-specific assumptions.

Schema and rule changes are reviewed with analyzer semantics and conformance evidence; superseded representations remain only in Git history.

Environmental Semantics considers every declared outcome possible, preserves unknown completion, treats atomicity as an explicit authority, derives deterministic fault scenarios, and never converts environmental uncertainty into safety evidence.
