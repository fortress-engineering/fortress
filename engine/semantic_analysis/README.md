# Semantic Analysis

## Purpose

Establish whether value states admitted at one supported program boundary remain valid at every downstream boundary they can reach.

## Responsibility

Consume the canonical Program Semantic Model and distributed Function Contracts, propagate conservative semantic value domains through supported intra- and interprocedural flow to a deterministic fixed point, and expose supported contradictions with exact provenance and counter-domains.

## Scope

### Includes

Function Contract v3/v4 loading for value-domain obligations, static-type-relative domain validation, Boolean and integer lattices, Option and Result states, enum variants, tuple products, branch refinement, recursive fixed points, call precondition checks, postcondition proofs, modeled partial operations, impossible-state reachability, property-specific coverage, canonical summaries, findings, serialization, and digesting.

### Excludes

Rust parsing or call extraction, automatic contract inference, Function Contract state/effect/information-flow interpretation, BFG realization, heap alias analysis, concurrency, arbitrary dynamic dispatch, string-language proof, security flow proof, natural-language inference, and symbolic theorem proving.

## Rationale

Semantic Analysis separates production contract/domain reasoning from the parent-local verification responsibility that proves its lattice, flow, contradiction, determinism, and self-application semantics.

Production Code derives semantic conclusions from PSM and Function Contract authority, while Testing supplies exact positive, negative, boundary, recursive, and live-repository evidence without owning product Features.

## Semantics

The Code defines Function Contract resolution, the semantic-domain lattice, the PSM-consuming abstract interpreter, fixed-point summaries, coverage states, counter-domain conclusions, and rule-facing findings.

The loader validates distributed contracts against PSM ownership and types. The interpreter initializes every function from its authored preconditions or full static domains, evaluates supported neutral body structure, composes callee summaries, joins branches, widens loops and recursion, then performs a final deterministic proof pass.

**Semantic**

Interprets PSM control/value facts, derives recursive summaries, checks contracts and partial operations, records coverage, serializes derived Info, and normalizes PROGRAM-DOMAIN-001 findings. Caller-indexed call views retain every call in its original PSM order, preserving first-match resolution while avoiding repeated scans of unrelated calls.

An impossible-state assertion reached only through unmodeled pattern selection has an unsupported reachability check. This includes a later match arm whose selection depends on an earlier unmodeled pattern and loop entry conditioned on an unmodeled pattern. Supported reachable contradictions still generate findings. Semantic Analysis 2.0.1 records the new producer semantics under the existing artifact schema. Historical artifacts retain their original producer identity.

Prepared evaluation retains exact initialized and synchronous symbol-round domains under current program context, type, contract, body, caller and reverse-dependency bindings. A changed provider invalidates every dependent trajectory. Replayed units use their original round index; missing later rounds execute the same transfer, join and widening functions through the current global stop and cap. Final summaries, checks, diagnostics, headers and findings are always rebuilt from current inputs. Configurable owner retention caps bound admitted round payloads; omitted caches cause reconstruction and never change domain meaning.

The same statement interpreter can evaluate an explicitly admitted native
scalar body against its declared parameter premises. The returned result is a
conservative type-bound set of possible return values. Go fixed-width int64
and bounded Python literal values have distinct domain identifiers. Native
Boolean equality and inequality use exact admitted input values. Ordering and
equality of singleton integer domains are decided within the same native scalar
type. A singleton native comparison can rule out an unreachable branch. A residual
control path or an opaque result has no inferred domain. Native bodies are
excluded from governed Rust function contracts and findings. Their evaluation
is not certification or proof of runtime execution.

**Native return contract**

Native guard evidence reuses the typed scalar expression and statement
interpreter. A closed expression of literals has a separate proof category.
Local guard evidence uses the incoming scalar environment and the full admitted
parameter domains. Branch joins retain competing values and abrupt paths stop
contributing state. A local proof applies when the guard is reached under those
premises.
Literal Booleans and integers, supported comparisons, and Boolean negation
can establish one exact branch value. Ambiguous source locations, bindings,
calls, and other nonconstant expressions retain unknown branch selection.

**Native sensitivity**

Mixed scalar types, unsupported bodies, residual paths and nonsingleton
bounds remain unavailable. This includes guard forms the existing interpreter
cannot refine. The result carries the admitted occurrence and stays outside
the canonical flow and proof lanes. Runtime invocation, termination and
effects remain independently unestablished.

Finite native call analysis reuses the existing Boolean interpreter and singleton
input model. It evaluates each exact body once per valuation after its targets
are available. Cycles, unknown bodies, unsupported domains, incomplete
valuations and resource limits yield an unavailable result. A complete table
is a bounded static returned-value observation.

**Native calls**

Composed analysis reuses the ordinary Rust domain evaluation and interprets
each admitted native body under its exact scalar input premises. It retains a
finite Boolean or decimal integer upper bound when established and preserves
unresolved transfers or missing nonempty bounds. A Python literal witness
retains its bounded literal type independently of a declared Go int64 result.

Both schemas are specification-authored for the current draft. Optional function_contracts.json files are authored by the Module that physically owns each contracted PSM symbol.

Function Contracts narrow admitted parameters and output promises while carrying state/effect and information-flow obligations for responsible downstream analyzers without duplicating static signatures. Semantic Analysis documents contain derived value-domain summaries, checks, violations, coverage, unsupported classes, and authority digests.

**function contract schema v6**

Retains v5 Rust contracts and admits Go effects and Boolean return guarantees by `go_function:v1:<import path>#<compiler receiver type>#<name>`. Free functions use an empty receiver. For example, `go_function:v1:example.test/sample##Read` selects the package function. Resolution requires one observed body in the declaring Module. A singleton Boolean return guarantee requires a package function with signature `func() bool`. Both authoring formats bind that requirement to the same callable slot and reject duplicate guarantees.

## Constraints

Canonical analysis uses process-local immutable indexes, evolving environments and fixed-point summaries from one PSM and one Function Contract set. Optional preparation retains bounded exact round payloads separately from the finished immutable evaluation.

Invalid or foreign contracts fail loading. Supported domain contradictions become normalized findings. Unsupported expressions, dispatch, aliases, effects, and domain classes remain explicit partial, unknown, or unsupported coverage and conservatively retain possibilities.

Contracts must be canonical JSON, target unique same-Module PSM symbols and parameters, and express domains contained by the static type. Derived results must match registered schemas, use deterministic order, exclude timestamps and absolute paths, and bind to exact PSM and contract digests.

Authored contracts change with intentional function semantics. Schemas change only through explicit semantic evolution; derived results are regenerated whenever their PSM, contract input, or analyzer version changes.

Absent preconditions admit the full static type domain; uncertainty only widens possible states; supported recursive analysis converges deterministically; authored postconditions are proved rather than trusted; findings include representable abstract counter-domains; and unsupported semantics never become evidence of safety.

Prepared evaluation uses the same transfer and final proof functions as cold evaluation. Dependency-closed synchronous trajectories may be replayed, but current global iteration, widening, stopping, diagnostics and provenance remain unchanged. Operational retention limits affect work only. Parent-local R05 controls verify replay, invalidation, extension and eviction equality.
