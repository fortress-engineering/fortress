# Code

## Role

The Code defines Function Contract resolution, the semantic-domain lattice, the PSM-consuming abstract interpreter, fixed-point summaries, coverage states, counter-domain conclusions, and rule-facing findings.

## Execution

The loader validates distributed contracts against PSM ownership and types. The interpreter initializes every function from its authored preconditions or full static domains, evaluates supported neutral body structure, composes callee summaries, joins branches, widens loops and recursion, then performs a final deterministic proof pass.

## State

Canonical analysis uses process-local immutable indexes, evolving environments and fixed-point summaries from one PSM and one Function Contract set. Optional preparation retains bounded exact round payloads separately from the finished immutable evaluation.

## Failure Semantics

Invalid or foreign contracts fail loading. Supported domain contradictions become normalized findings. Unsupported expressions, dispatch, aliases, effects, and domain classes remain explicit partial, unknown, or unsupported coverage and conservatively retain possibilities.

## Files

### [`function_contract.rs`](../_code/function_contract.rs)

Loads canonical distributed Function Contract v3/v4 sources, enforces symbol ownership and static-type compatibility for value domains, preserves state/effect and information-flow obligations for downstream owners, and computes their input digest.

### [`domain.rs`](../_code/domain.rs)

Implements deterministic value-domain subset, intersection, join, difference, bottom/top, and widening semantics.

### [`semantic.rs`](../_code/semantic.rs)

The scoped native Boolean return comparison consumes an admitted
zero-argument body and an independently supplied expected value. It reuses
the existing return-domain interpreter and Boolean subset and intersection
operations. A sufficient nonempty bound establishes a match or exclusion.
Unknown control, unavailable body bounds, arguments and non-Boolean results
remain unresolved. Authored identity and original authority are resolved by
the caller before using the comparison for project inspection.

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

### [`native_return_contract.rs`](../_code/native_return_contract.rs)

Reads the exact supported version of native Boolean return requirements. It
bounds JSON decoding and validates canonical format and distinct sorted
callable references. Snapshot Governance owns original territory selection
and exact body linkage. The reader has no source mutation capability.

Native guard evidence reuses the typed scalar expression and statement
interpreter. A closed expression of literals has a separate proof category.
Local guard evidence uses the incoming scalar environment and the full admitted
parameter domains. Branch joins retain competing values and abrupt paths stop
contributing state. A local proof applies when the guard is reached under those
premises.
Literal Booleans and integers, supported comparisons, and Boolean negation
can establish one exact branch value. Ambiguous source locations, bindings,
calls, and other nonconstant expressions retain unknown branch selection.

### [`native_sensitivity.rs`](../_code/native_sensitivity.rs)

Compares returned values from one admitted native body under every valuation
of one to four exact Boolean inputs. It uses the existing statement
interpreter and requires a singleton Boolean return under every valuation
before comparing inputs. Each comparison changes one parameter while
holding the other inputs fixed. The first differing witness follows
declaration order with the first parameter the low bit. A complete table
can also establish a stable return for one parameter within this model.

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

### [`native_calls.rs`](../_code/native_calls.rs)

Evaluates the selected finite Boolean call dependency closure through the
existing domain interpreter. Retains exact occurrences and reports explicit
unavailability when a dependency, valuation or resource premise fails.

Composed analysis reuses the ordinary Rust domain evaluation and interprets
each admitted native body under its exact scalar input premises. It retains a
finite Boolean or decimal integer upper bound when established and preserves
unresolved transfers or missing nonempty bounds. A Python literal witness
retains its bounded literal type independently of a declared Go int64 result.
