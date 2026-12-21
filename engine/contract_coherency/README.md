# Contract Coherency

## Purpose

Contract Coherency exists so Fortress can compile distributed authored engineering intent into one explainable semantic model before any rule interprets that intent independently.

## Responsibility

Compile canonical Module Contract v2/v3 authority, physical Module containment, standard rule logic, and supported verification declarations into a deterministic Contract Coherency Graph; preserve optional authored Module semantic policy without interpreting implementation; derive effective relationships and obligations; reject contradictions within implemented semantics; and preserve provenance for every source and derived fact.

## Scope

### Includes

Contract v2/v3 parsing and canonical serialization, semantic-policy authority preservation, ecosystem identity indexing, capability and dependency closure, rule implication and conflict closure, effective constraints, guarantee support topology, parent-local verification topology, global behavioral checkpoint identity, Feature/Module ownership, transition integrity and provenance preservation, canonical CCG serialization, graph digests, and explicit unsupported semantic classes.

### Excludes

Repository byte observation, source dependency realization, trigger or terminal cardinality, reachability, branch viability, SCC or dominator interpretation, behavioral-flow compilation, empirical test execution evidence, certification, onboarding, temporal governance, arbitrary natural-language theorem proving, and presentation-specific graph visualization.

## Rationale

Contract Coherency separates its executable semantic responsibility from parent-local verification so conformance evidence never becomes graph authority.

The Testing child invokes the public compiler against synthetic and live stabilized inputs, while this parent exclusively owns semantic compilation and conclusions.

## Semantics

Callers provide stabilized repository files, the exact selected standard, and optional supported verification facts; the compiler validates local and ecosystem intent, derives fixed-point closures, records provenance, constructs coherency findings, and serializes only after deterministic completion.

**Graph**

The native `module_contract_schema` metadata accessor exposes the current owned
schema for readable authoring guidance. Clients consume that API rather than
including a cross-Module physical schema path; canonical validation remains owned
by `ModuleContract`.

The CCG exposes the exact source-observed Test facts supplied at compilation, preserving the distinction between absent observation and a complete empty set. Certification verification binding resolution consumes these CCG facts so the graph and Test ownership cannot diverge by consulting a separate language-specific list.

Fortress maintainers author these schemas as part of the draft standard implementation boundary.

The Module Contract schema constrains distributed architectural intent, while the CCG schema constrains its deterministic derived semantic projection without becoming another authored authority.

**module contract schema v7**

Use v7 when a records collection declares `references`. Each entry names a required `field`, the owning `module` ID and the target `scope`. Declare entries once in field order. Each referenced identity must resolve uniquely in that collection. JSON Schema governs allowed cardinality and representation. A record reference conveys no execution or factual authority.

## Constraints

Compilation is stateless and owns only process-local immutable source indexes, ordered graph facts, and derivation records.

Invalid authored facts produce sorted typed CCG violations; supported logical contradictions produce an incoherent graph without choosing a winner; serialization and digest failures return typed errors rather than partial output.

Both schemas must be valid JSON Schema 2020-12 documents with unique stable URNs, closed object shapes, explicit required fields, and references that resolve through the schema registry.

Schema identity changes only for representation-breaking changes; compatible clarification remains within the active draft and Git preserves superseded history.

Equal semantic inputs produce byte-identical LF-terminated CCG JSON and the same SHA-256 digest; provided capabilities remain distinct from requirements and reachability; declaration-integrity contradictions fail without priority or override; graph-level behavioral conclusions remain owned by Behavioral Semantics; and every CCG conclusion retains canonical source or derivation provenance.
