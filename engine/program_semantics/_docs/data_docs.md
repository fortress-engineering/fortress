# Data

## Role

The Module owns the canonical schema that consumers use to validate persisted Program Semantic Model documents.

## Origin

The schema is specification-authored as part of the current Fortress draft implementation.

## Semantics

It defines the language-neutral, observed-implementation representation for nominal types, impl blocks, symbols, static and residual call resolution, neutral body/control structure, structured places, state reads, mutations, initial transfers, Module boundaries, graph derivations, coverage, unsupported semantics, and provenance.

## Validity

PSM documents must use the registered schema identity and version, canonical enumerations and required fields, deterministic arrays, repository-relative provenance, and no timestamps or machine paths.

## Lifecycle

The schema changes only when the supported PSM document contract changes; incompatible representations require a new schema version rather than an in-place semantic reinterpretation.

## Files

### [`go_test_schema_v1.json`](../_data/go_test_schema_v1.json)

Defines the separately versioned closed Go test declaration report. It distinguishes
selection and package roles, direct standard testing import syntax, unresolved
parameter identity, invalid declaration forms and package-level barriers.

### [`program_model_schema_v3.json`](../_data/program_model_schema_v3.json)

Defines the retained PSM v3 serialized structure for historical projection interpretation.

### [`program_model_schema_v4.json`](../_data/program_model_schema_v4.json)

Defines the retained PSM v4 structure with explicit executable-symbol execution provenance and deterministic production-capable, test-only, and unknown-provenance coverage counts.

### [`program_model_schema_v5.json`](../_data/program_model_schema_v5.json)

Retains the historical PSM v5 structure with versioned drift-tolerant semantic identities, legacy aliases, stable operation-site identities, and execution-provenance counts.

### [`program_model_schema_v6.json`](../_data/program_model_schema_v6.json)

Defines the current PSM shape with an explicit program context, a per-occurrence syntactic operation inventory, and distinct file observation, opening, parsing, and symbol coverage.

### [`rust_signature_catalog_v1.json`](../_data/rust_signature_catalog_v1.json)

Defines the closed Rust 1.97.1 external constructor and receiver-preserving builder signature set used for bounded `Command` and `OpenOptions` propagation. It contains type facts only; operational effect authority remains in State/Effect Analysis.

### [`rust_signature_schema_v1.json`](../_data/rust_signature_schema_v1.json)

Defines the closed wire shape and pinned toolchain identity for the bounded Rust signature catalog.

### [`go_observation_schema_v1.json`](../_data/go_observation_schema_v1.json)

Defines the standalone exact-source Go native observation report. Its closed dispositions and source spans preserve uncertainty, wire context and process provenance without granting semantic, policy or certification authority.


### [`go_body_schema_v1.json`](../_data/go_body_schema_v1.json)

Defines exact standalone native Go body observations and their scoped result
value domains, including source, producer, context and authority provenance.
Boolean values remain JSON booleans. Integer bounds and exclusions use
canonical signed decimal strings within int64. Unavailable package or body
results retain explicit dispositions.

### [`go_body_schema_v2.json`](../_data/go_body_schema_v2.json)

Defines exact native Go integer-operation observations. Addition, subtraction
and multiplication produce conservative result domains within the native
signed int64 range. The original v1 schema and identities retain their meaning.

### [`go_observation_schema_v2.json`](../_data/go_observation_schema_v2.json)

Defines the standalone version 2 Go build-selection projection. It binds the separately admitted target context, complete selected and excluded source inventory, physical declaration and call positions, and the original observed source and authority. No certification obligation is inferred from a matching source.

### [`go_observation_schema_v3.json`](../_data/go_observation_schema_v3.json)

Defines the actual-state, exact-source native Go module observation, its explicit build and module context, physical imports and locations, and verified observation status. Earlier single-package projections keep their historical wire contracts.

### [`go_observation_schema_v4.json`](../_data/go_observation_schema_v4.json)

Defines the exact-source Go workspace receipt with its root `go.work`, bounded member module identities, package inventory, selected files, declarations, imports and calls. This new schema retains the separate v3 module receipt and does not imply ordinary PSM or certification coverage.

### [`go_call_schema_v1.json`](../_data/go_call_schema_v1.json)

Declares the source-bound Go call relation report. Every admitted static
target remains distinct from target body availability and evaluation.
The report references first-order identities without changing their schema.

### [`go_observation_schema_v5.json`](../_data/go_observation_schema_v5.json)

Defines the separate pinned Go workspace receipt with caller-bound static call sites. Each call identifies a function, function literal, or package initializer; function callers include declaration and body source spans. The receipt remains a bounded native source observation, without ordinary PSM or execution claims.

### [`program_model_schema_v7.json`](../_data/program_model_schema_v7.json)

Adds typed, source-bound native language graphs to the canonical PSM. The retained v6 Rust projection and its historical schema remain unchanged. The initial v7 producer lowers a verified Go workspace v5 receipt into package, executable symbol, call, and shared topology facts; unresolved calls and frontend limitations remain explicit.

### [`go_observation_schema_v6.json`](../_data/go_observation_schema_v6.json)

Defines the receiver-qualified Go workspace receipt. Compiler-verified method declarations carry their native receiver type, while functions have no receiver. The v4 and v5 receipt schemas remain unchanged.

### [`program_model_schema_v8.json`](../_data/program_model_schema_v8.json)

Adds receiver-qualified native method symbols to the shared PSM graph. The v6 Rust and v7 Go projections remain versioned separately; interface dispatch without a proven target remains unresolved.

### [`go_observation_schema_v7.json`](../_data/go_observation_schema_v7.json)

Defines the independently pinned whole-workspace Go receipt. Every declared pure Go library package must appear in the verified response, including packages disconnected from the canonical entry; method receivers retain compiler-qualified identity.

### [`program_model_schema_v9.json`](../_data/program_model_schema_v9.json)

Defines the shared PSM envelope for a verified whole-workspace Go v7 receipt. The native graph includes every selected package and retains direct, unresolved, ownership, and topology facts without changing historical Rust or Go model versions.

### [`go_observation_schema_v8.json`](../_data/go_observation_schema_v8.json)

Defines the closed v8 Go workspace receipt with compiler-bound top-level type, constant, and variable declarations.

### [`go_observation_schema_v9.json`](../_data/go_observation_schema_v9.json)

Defines the closed Go workspace receipt with compiler-typed imports from an exact pinned standard-library export set. Optional `local_replacements` retains each dependency version, module definition digest, root and package map separately from workspace members. The worker loads these packages through imports. Their tests remain outside the workspace suite. For a field accessed through a local pointer that SSA resolves to the original receiver, `receiver_alias_v1` identifies the local declaration, `base` identifies its use, and `root` retains the receiver declaration. A complete `receiver_stores` bound requires a source witness for each store and no retained calls in the method.

`boolean_fields_v1` binds the struct body and its direct Boolean fields to exact source spans. The compiler supplies this inventory independently of method accesses. A present empty inventory differs from a historical receipt without field declarations.

### [`program_model_schema_v10.json`](../_data/program_model_schema_v10.json)

Defines the shared PSM v10 native graph with a separate inventory of compiler-bound noncallable source declarations. The optional `boolean_fields` map on a struct supports state-contract binding without asserting a read, write, or exit state.
