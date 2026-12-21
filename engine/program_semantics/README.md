# Program Semantics

## Purpose

Provide a trustworthy implementation-semantic substrate beneath architectural Modules and intended Feature behavior.

## Responsibility

Analyze exact snapshot-bound source into deterministic language-neutral facts about nominal declarations, implementation blocks, executable symbols, typed interfaces and local expressions, calls, initial value transfers, and supported cross-Module execution boundaries without treating implementation facts as authored intent.

## Scope

### Includes

Stable Cargo package and target interpretation, explicit known or unknown feature/cfg and platform context, structural Rust syntax analysis, canonical executable identities, nominal structs/enums/traits/aliases and impls, recursive type normalization, local expression-type propagation, type-directed inherent and concrete trait method resolution, one accounted outcome for each enumerated syntactic operation, separate observed/opened/parsed/symbol-bearing file coverage, stable residual-resolution reasons, call-graph derivations, initial value-transfer topology, neutral body/control structure for downstream reasoning, Testing classification, analyzer coherency, provenance, canonical serialization, and deterministic digesting.

### Excludes

Behavioral checkpoint realization, capability-to-symbol mapping, Function Contract interpretation, value-domain reasoning, function correctness, complete Rust trait solving, user-defined dereference chains, macro expansion, general effects, alias/heap flow, symbolic execution, dynamic-dispatch proof, security flow proof, and automatic contract generation.

## Rationale

Program Semantics separates its production analyzer from the parent-local verification responsibility that proves symbol, type, call, transfer, determinism, and coherency semantics.

Production Code emits the model, while Testing exercises exact supported and unsupported boundaries without becoming a second analyzer or program-feature owner.

## Semantics

The Code defines the language-neutral PSM and the Rust-specific translator that emits nominal type, impl, executable, typed-expression, call, neutral body/control, transfer, derivation, coverage, coherency, and provenance facts.

The immutable model exposes borrowed `semantic_inputs` in the same canonical provenance order and with the same path, role and digest fields as serialized PSM evidence. Consumers can validate exact input coverage without constructing a second full-model JSON representation. The borrowed descriptors carry no mutable state or reuse authority.

The orchestrator verifies snapshot-bound bytes, consumes application files already partitioned by the project context, derives Cargo package and target contexts, builds a workspace-wide nominal/interface/impl index, propagates supported local static types, resolves only unique type-directed call targets, derives graph and transfer topology, assigns structurally established execution provenance, reconciles cross-Module calls with Implementation Observation, and serializes canonical output. The CONTROL role registry admits required active configuration as identity input and excludes nonrecursive or unrecognized `__fortress` payloads from application parsing. A Cargo root or an explicit source binding beneath the control root is a typed failure; an include or macro body remains an explicit coverage barrier. PSM v6 binds source, Cargo, explicit context, ownership, and stable Module-identity inputs that can alter program semantics, allowing unrelated Module policy changes to reuse identical PSM bytes while exact-snapshot certification remains independently complete.

The Rust 1.97.1 signature catalog supplies exact return types only for the registered `std::process::Command` and `std::fs::OpenOptions` constructors and receiver-preserving builder methods. These signature facts are separate from State/Effect operation classification. Local bindings use the bounded `UNKNOWN`, `KNOWN`, `FINITE_ALTERNATIVES`, and `CONFLICT` lattice, join branch environments conservatively, and iterate loop environments to a fixed point with an eight-iteration cap. Exceeding the nesting or iteration cap emits a `type_worklist_limit` coverage barrier. Exact package, crate, module, and type paths select same-name methods when available; a simple name with multiple candidates remains ambiguous.

Supported dereference inference is limited to structural references and raw pointers. Trait objects, unresolved trait selection, callbacks/function pointers, macro bodies, user-defined dereference, and unsupported external operations remain explicit residual calls or coverage barriers. A local `Drop` implementation produces an implicit-destructor barrier because scope execution and destructor effects are not proven. Calling a local async function without an enclosing `.await` records `ASYNC_BODY_NOT_POLLED` and does not propagate the body effects; a directly awaited local call may resolve normally. The structural envelope closes the measured release cases without a rustc/HIR dependency. The independent qualification corpus required for an accuracy claim is not yet available, so this decision is retained as unscored rather than presented as a general Rust-resolution result.

**Rust semantic identity specification.** Fortress assigns semantic identity from the strongest deterministic Rust and Cargo structure represented by the production PSM. Identity is separate from source occurrence: repository-relative paths, spans, exact spelling, and causal paths remain evidence. The current executable namespace is `rust_symbol:v2:sha256`, computed from canonical structured identity material. The former `rust_symbol:sha256` token-stream digest is retained only as a legacy alias for explicit reference and finding-governance migration.

Two supported declarations are the same semantic executable when their language, Cargo package/crate identity, Rust module namespace, executable kind, owning type and trait, item name, receiver form, ordered parameter types and arity, return type, generic semantic structure, relevant bounds, `async`, `unsafe`, `const`, and declared ABI/`extern` qualifiers are equal. Generic type, const, and lifetime declarations are alpha-normalized by declaration order, and their authored names are replaced consistently in types, bounds, defaults, and `where` predicates.

Identity deliberately excludes parameter binding names, generic/lifetime spelling, whitespace, comments and documentation, line and column, checkout root, repository-relative source placement, formatter output, diagnostic wording, parser allocation identity, collection traversal order, and attributes whose semantics are not explicit qualifiers above. Execution provenance and Fortress Module ownership remain separate facts. Owner, type, bound, default, and ABI syntax is token-normalized after alpha-renaming. Unsupported syntax retains deterministic normalized structural spelling; Fortress does not claim compiler-level type equivalence, macro-generated identity, arbitrary alias equivalence, trait selection, or semantic equivalence across unsupported syntax.

**Source occurrences and operation sites.** A source occurrence contains the current repository-relative path, span, exact spelling, and analyzer provenance. The `rust_operation_site:v1:sha256` identity binds the containing current symbol, canonical resolved or stable exceptional operation identity, operation kind, and zero-based source-order ordinal among matching operations inside that symbol. It survives line insertion, formatting, parameter renaming, and unrelated operation insertion while distinguishing repeated calls. Inserting, removing, or reordering an otherwise identical earlier operation can change subsequent ordinals; without HIR or an authored operation anchor Fortress cannot truthfully distinguish them more strongly.

**Semantic findings.** Two supported semantic-policy findings are the same violation when governing rule identity, owning Fortress Module stable identity, policy target kind and target, violation kind, and stable operation-site identity are equal. Coordinates, diagnostics, entry symbol, transitive caller fan-in, full call chains, evidence ordering, and execution provenance remain causal evidence rather than finding identity. A distinct direct operation site remains a distinct finding.

**Legacy migration.** Every current executable exposes its exact-snapshot token-stream ID as a non-authoritative alias. A legacy reference resolves only when that alias maps to exactly one current symbol; successful resolution normalizes in memory and reports legacy use, while missing or ambiguous aliases fail. Ordinary audit, check, and certification never rewrite authority. The explicit identity-migration command reports and applies only reviewed, exact-snapshot, unambiguous symbol-reference and finding-governance replacements, preserves baseline/exception metadata, never adds unrelated findings, and refuses incomplete or many-to-one mappings. Historical schemas retain their historical meaning.

Independent cold compilation executes the same complete Rust producer and final assembler with no previous preparation. After every caller has resolved, it consumes uniquely owned body/caller contributions into the finished model instead of copying those facts into preparation that the cold caller immediately drops. This changes temporary ownership only: all analyses, fixed-point work, dependency recording, sorting and canonical facts still execute. The prepared path retains its existing copies, units, counters and reuse validation. No parser syntax crosses threads and no cold result is supplied by a resident cache.

The producer carries its analyzer descriptor alongside its facts in both cold and prepared analysis. The shared assembler derives the language list from that descriptor. The private boundary keeps the existing Rust v6 document, coverage, provenance, and preparation semantics.

Rust and bounded native call analysis submit directed adjacency to the same Program Semantics graph assembly. Both derive reachability, recursion and topology ordering through that assembly. Only the Rust prepared path supplies retained component inputs. Native call bindings compare the target body with the independently admitted file digest from the producer's source input. Matching declaration coordinates and context identities alone cannot substitute a body from different bytes. Bounded Go and Python analysis preserves unavailable target sites and removes callers with unavailable targets from its leaf list. The Rust v6 representation and the native reports retain their existing identities and evidence scope.

**Program**

Defines canonical language-neutral PSM v6 types, nominal and impl facts, executable-symbol provenance, syntactic operation outcomes, file coverage, structured places and mutations, input/output boundaries, canonical serialization, digests, resolution/coverage summaries, and analyzer coherency.

**Rust**

Semantic version 6.2.0 adds argument and direct return-consumer movements at resolved external operation sites. Nodes bind to existing operation-site identities, so distinct calls remain distinct. These observations assign no security labels, sanitization claims, completeness or external implementation proof. Unsupported receivers and nested/dynamic semantics remain bounded by the existing frontend.

Translates snapshot-bound Cargo manifests and structurally parsed Rust declarations, nominal types, impls, explicit signatures, supported expression types, calls, and transfers into the language-neutral PSM. It resolves unique inherent and concrete trait implementation methods from proven receiver types, applies the bounded local type lattice and installed signature catalog, classifies known external ownership, and preserves ambiguity, dynamic dispatch, unpolled async bodies, expression and statement macros, custom dereference, destructor uncertainty, and missing type information as explicit residual states. Macro bodies are not expanded; their invocation sites remain opaque calls.

Inline module traversal retains its own lookup directory, including nested and explicit path components, while source evidence remains bound to the original physical files. This follows the Rust Reference module source rules; missing external module bytes remain an explicit failure. Native repository adoption regressions exercise both existing namespace observers together.

Unresolved feature/custom cfg conditions, conditional attributes and disabled empty alternatives retain unknown execution provenance; they cannot give a positive witness production blocking authority. A syntactic test requirement remains test-only, including conjunctions that require test, while an explicit `not(test)` remains production-capable. Target selection records caller facts but does not claim that cfg selection has been applied to the AST.

Cold and prepared compilation share the final assembler. Prepared parse and declaration contributions, body facts, caller outcomes and graph units remain private to a coordinator; the finished owned PSM is `Send + Sync`. Reuse accepts unchanged input or one isolated ordinary free-function body change with exact exterior bytes and unchanged context/ownership/declarations. Every body and caller in that changed file is rebuilt to refresh shifted spans. Removed contribution spellings are not carried into a fresh type registry. Graph reuse compares complete weak-component members, edges and relevant symbol metadata, retains global Tarjan DFS-root emission order, and rebuilds split, merged or changed components. Neutral query records retain successful and missed name, type, import, cfg and destructor reads. Work counters count executed or replayed owner units; cache accounting stays outside model identity.

**Reachability**

Cold construction moves complete graph results into the PSM instead of cloning them into an immediately discarded preparation. Resident graph reuse retains its complete component membership, edge and symbol-metadata checks, historical Tarjan ordering and conservative reconstruction. These implementation strategies preserve the existing model and analyzer semantic versions because their supported meanings and canonical bytes are unchanged. Their new operational strategy contract is version 1; any semantic difference requires separate producer versioning and qualification.

**Collector**

Uses the Go standard library parser and type checker to observe one explicit source-only package. The reviewed host builds and selects this helper separately. It reads a bounded request on stdin and writes one bounded JSON frame to stdout. It runs no project code, package resolver, compiler or subprocess. Explicit Go 1.17 and 1.22 contexts on Windows and Linux amd64 are admitted. The closed observation refuses dependency, build directive, test, generated/foreign and unsupported context. Declaration-site resolutions and syntactic activation markers do not establish execution, control flow, effects, or stable cross-revision symbol identity.

**Go body**

The explicitly selected integer edition also lowers signed int64 addition,
subtraction and multiplication from the verified package type check.

Adds an explicit scalar body mode when built together with the single-file
collector. Native Go name resolution and type checking verify ordered local
bindings. Admitted statements include short declarations, assignment,
conditionals and return over exact bool and signed-int64 scalars. Constants
are admitted through native type information and exact ranges. Exact bool
equality and inequality plus ordering and equality of exact int64 values use
the existing comparison expression. Runtime arithmetic, dynamic or external calls, methods, goroutines, defer, limited
identifiers and larger bodies retain explicit refusal. The worker never
imports or executes repository code.

**Collector build context**

Version 2 binds the exact complete supplied inventory, sorted source digests, package identity, target, Go language version, explicit cumulative compiler release and architecture tags, custom tags and test mode. It asks the native Go build library to match only admitted virtual files. Selection never calls package resolution or reads an ambient source path. Each admitted source records its exact digest and distinct selected, excluded, unsupported or unavailable outcome. Inputs including dependencies, cgo, generated code, external test context and non-build compiler directives remain unsupported. The two declared test modes either exclude matching test input as production-only or require a separately established test context.

This standalone interface projects direct source-body and external-declaration observations for the selected inputs. It grants no repository authority or complete package, linkage, effect, runtime, or certification conclusion. Snapshot Governance integration must independently bind the complete physical source inventory and the trusted build context before using the selected source set. Targets describe compile selection and do not establish operational platform support.

**Collector local imports**

The request adds an exact module root directory, declared module path, digest-bound `go.mod` bytes and explicit directory-to-import-path mappings to the build-selection input. The observer accepts a bounded `go.mod` containing only its module and Go 1.22 directives. The context digest covers the sorted source inventory, build context and exact module file identity and mapping. An optional type comparison names two independently selected package-scoped type declarations. Request hashing retains the comparison selectors as exact input. All spans refer to the physical source bytes and use the existing byte/line conventions.

The Go file matcher reads only admitted virtual bytes. A single `go/types` package universe resolves local imports reachable from the selected entry. No standard library, ambient source, default importer, cgo, generated or foreign inputs, runnable main packages, separate test context, module replacements, vendoring, internal visibility or workspace behavior is inferred. The trusted host still has to establish the complete original ordinary source inventory, its module boundaries and exact build context before admitting a request. The worker does not discover these from the project filesystem.

A successful result gives per-package lexical import occurrences, aliases, declaration and call positions, and any requested native nominal-type identity comparison. Static qualified function and method associations include the exact declaring package and source site. Function values, interface calls and unsupported call forms retain unresolved states. An unavailable import, unsupported input, cycle, resource limit or type checking error yields a typed refusal with no projected package facts. This protocol exposes source observations only. It establishes neither runtime behavior nor semantic or certification authority. The explicit CLI and Snapshot Governance admission bind actual source and an independently registered worker.

**Go workspace ssa**

An independently selected command analysis runs the pinned Go nilness
analyzer with the compiler's SSA builder. It records source offsets for
loads, stores and field addresses. Only direct allocations establish a
non-nil operand here. Unknown operands and operations without a source
location remain explicit. The analysis never executes the command.

The v9 worker uses Go SSA to bind static function values and observe field loads and stores on package variables and receivers. It follows compiler-constant branches and distinguishes value copies from pointer receivers. Dynamic targets and unknown aliases remain open.

**Native body**

Accepts the selected native frontend's bounded scalar body attachment after
verified exchange framing. The attachment binds the exact physical source
bytes, evaluation, runtime registration and exchange receipt. The owner checks
ordinary portable source paths, source hashes, identifier and statement ranges,
physical UTF-8 coordinates, declared scalar scopes, and ordered structure.
The pinned native producer establishes language syntax, definite lexical
binding and supported control facts. Separately admitted exact calls can
reference closed source declarations. Other calls, arithmetic, aliasing,
arbitrary truthiness and scope ambiguity remain outside this intake.
The lowered body retains the checked physical declaration and exact source
and evaluation bindings. Callable linkage checks those bindings before it
attaches the body. Python helper resolution uses the same checked
declaration as the body instead of retaining a separate copy.

Go fixed-width signed 64-bit values and Python bounded integer literal
witnesses have distinct representations. Only independently selected exact
boolean assumptions bind Python parameters. The attachment constructs existing
ProgramBody, ProgramStatement and ProgramExpression values and preserves the
original version 6 model. Its digest names one exact occurrence. It grants
no authority to infer stable symbol equivalence, project conformance, effect
freedom, or execution evidence.

The explicit abrupt-control edition binds a supported Go panic or Python
raise to a distinct occurrence. It retains the language-specific statement
and refuses incompatible language or physical source spans. Older body
editions cannot admit this statement.

**Python scalar**

The Go module dependency adapter consumes only compiler-admitted import
occurrences. Each target uses the complete selected source files of its
verified Go package. The snapshot owner separately supplies original Fortress
ownership. Exact logical Module contract files selected by that authority
remain part of the original snapshot and separate from the Go compiler input.
Unrecognized files in the selected module still prevent observation. Native
scope remains source-level and bounded by the original worker request.

**Python filesystem**

The explicit Go bound-call reader admits a separate worker response version.
It checks ordered Boolean arguments, call sites and known declaration spans
before constructing existing Program Call expressions. Dynamic function
values and unsupported type forms retain explicit limitations. Pure call
resolution and recursion are recorded without inferring an actual return.

Compile-only Python call admission verifies that each reported local helper
precedes the first executable body statement, belongs to the selected source
declaration and has an exact ordered Boolean interface. Reused body admission
and exact call locations preserve shared Program Semantics identities.

**Python environment**

The composed model retains one ordinary Rust v6 model and an explicit native
selection admitted against the same original source. It borrows admitted
native bodies and preserves each producer's context and occurrence. The Rust
model retains its historical identity and the native portion describes only
selected declarations. Complete topology and cross-language relationships
require additional observations.

The separate `--observe-go-workspace-v5` mode extends the v4 worker with source-bound caller identity for each static call site. It records enclosing function or function literal declaration and body spans; package initializer calls have their own caller kind. The v4 response remains unchanged. Rust admission verifies the new caller spans and declaration association against captured source. This is prerequisite evidence for a multilingual PSM, which is not produced by this mode.

**Go workspace graph**

The authored Go workspace member parser derives canonical module roots and paths from exact captured `go.work` and `go.mod` bytes using the native workspace observer's strict definitions. It neither executes Go nor infers a package set.

The v8 production workspace request keeps test-only directories in the physical source binding but omits them from the production semantic package inventory. A separate native test observation and complete package join must establish their test facts; the v8 receipt continues to describe only production library packages.

The schema is specification-authored as part of the current Fortress draft implementation.

It defines the language-neutral, observed-implementation representation for nominal types, impl blocks, symbols, static and residual call resolution, neutral body/control structure, structured places, state reads, mutations, initial transfers, Module boundaries, graph derivations, coverage, unsupported semantics, and provenance.

**go observation schema v9**

Defines the closed Go workspace receipt with compiler-typed imports from an exact pinned standard-library export set. Optional `local_replacements` retains each dependency version, module definition digest, root and package map separately from workspace members. The worker loads these packages through imports. Their tests remain outside the workspace suite. For a field accessed through a local pointer that SSA resolves to the original receiver, `receiver_alias_v1` identifies the local declaration, `base` identifies its use, and `root` retains the receiver declaration. A complete `receiver_stores` bound requires a source witness for each store and no retained calls in the method.

`boolean_fields_v1` binds the struct body and its direct Boolean fields to exact source spans. The compiler supplies this inventory independently of method accesses. A present empty inventory differs from a historical receipt without field declarations.

## Constraints

Retain disconnected packages and compiler-qualified method receivers when projecting a native call graph. An unavailable body leaves the downstream topology uncertain. A matching bounded receipt alone cannot establish ordinary program coverage or execution.

Canonical analysis owns deterministic process-local indexes from one immutable input set. Optional coordinator preparation retains exact reusable units between requests, separately from immutable finished models; cache eviction changes work only.

Snapshot mutation, malformed supported source, missing ownership, or analyzer disagreement returns a typed error. Ambiguous or unsupported language semantics remain explicit coverage facts instead of failures or invented exact targets.

PSM documents must use the registered schema identity and version, canonical enumerations and required fields, deterministic arrays, repository-relative provenance, and no timestamps or machine paths.

The schema changes only when the supported PSM document contract changes; incompatible representations require a new schema version rather than an in-place semantic reinterpretation.

Identical semantic inputs produce byte-identical PSM documents and digests; semantic input identity binds Rust bytes, Cargo authority, explicit analysis context, project ownership configuration, and stable Module identity while leaving unrelated Module policy to downstream conformance; certification separately binds the resulting PSM to the complete exact repository snapshot. Unknown target, feature, cfg, toolchain, or generated-input semantics never imply a known empty context. Every enumerated call has an outcome; unexpanded macro bodies and unsupported implicit operations remain coverage barriers. Every fact retains deterministic source provenance; ordinary repository placement is not a semantic-analysis admission condition; exact resolution is never assigned to unsupported or ambiguous Rust semantics; missing project or test governance remains explicit; Testing and production symbols remain distinguishable where authority supports it; and no PSM fact or analysis territory is represented as architecture or behavioral intent.

Optional preparation preserves the cold PSM producer and canonical schema. Parser/declaration/body/caller units remain coordinator-local, while finished owned models support immutable concurrent readers. Complete current bindings permit reuse; declaration, context, ownership, import or destructor uncertainty requires conservative reconstruction. Counters report actual work and never add semantic evidence. Parent-local Testing covers these preparation guarantees under R09.
