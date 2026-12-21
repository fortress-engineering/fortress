# Engine

## Purpose

The Engine exists to provide one provider-independent boundary through which Fortress semantics can be loaded, observed, evaluated, and consumed without presentation or service-provider coupling.

## Responsibility

Compose the implemented core capabilities behind a stable Rust library facade while assigning each durable semantic responsibility to its narrowest child Module.

## Scope

### Includes

The crate facade, package contract, and integration of affected analysis, standard registry, finding model, contract coherency, Behavioral Semantics, Behavioral Realization, project model, repository observation, implementation observation, Program Semantics, Semantic Analysis, State and Effect Analysis, Information Flow, Environmental Semantics, Certification, architecture evaluation, Snapshot Governance, and State Governance capabilities.

### Excludes

Terminal rendering, hosted-provider adapters, persistent jobs, onboarding, deployment, attestation, and capability-specific semantics owned by the child Modules.

## Semantics

Cargo builds the explicit library target; the facade resolves child source paths at compile time and exposes their public contracts to callers.

## Constraints

The facade owns no persistent state and delegates process-local evaluation state to the responsible child capability.

Compile-time boundary violations fail the build; child runtime errors remain typed and propagate without presentation-specific conversion.

The Engine forbids unsafe code, denies warnings and broken documentation, preserves provider independence, and exposes child behavior without inventing a parallel source taxonomy.
