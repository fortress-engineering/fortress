# Behavioral Realization

## Purpose

Behavioral Realization exists to determine whether supported implementation semantics realize a Feature's explicitly modeled meaningful behavior without bypassing its required behavioral structure.

## Responsibility

Behavioral Realization validates distributed checkpoint-to-anchor declarations, derives a language-neutral implementation-event graph from canonical upstream models, projects next meaningful checkpoint transitions, reconciles them with the Intended BFG, and detects supported dominator bypasses and terminal or decision contradictions.

## Scope

### Includes

This Module owns Behavior Realization Contract v1, exact semantic anchor resolution, coverage-aware event reachability, checkpoint and Feature realization states, intended/realized edge reconciliation, dominator-bypass analysis, verification-obligation projection, Realized BFG v1, and the two behavioral realization rule evaluators.

### Excludes

This Module excludes source reparsing, runtime traces, automatic checkpoint inference, natural-language intent matching, capability-to-symbol realization, presentation geometry, dynamic execution probabilities, certification, and changes to the Intended BFG or CCG.

## Rationale

The parent separates production behavioral-reconciliation semantics from its parent-local verification evidence.

Testing consumes synthetic and live canonical semantic inputs without becoming behavioral authority, reparsing source, or claiming runtime execution evidence.

## Semantics

The directly owned Code validates realization authority, builds semantic implementation events from already-compiled models, and reconciles those events with meaningful Intended BFG checkpoints.

Contract loading resolves complete opt-in and exact anchor identity first. Realization then lowers supported program control and calls, composes state/effect, information-flow, and environmental events, derives next-checkpoint paths, checks intended dominators, and canonicalizes one Realized BFG.

**Realization**

Selected native control evidence uses the existing strict event lowering over the
exact bound body and its original declared owner. Unsupported conditions or
expressions retain partial paths. Native fallthrough remains unresolved, and no
native event establishes an authored checkpoint or bypass result. The abrupt
control report consumes closed and local scalar guard proofs from Semantic
Analysis. A local proof holds when its guard is reached under the admitted
input domains. Competing values and unsupported predicates keep partial
coverage. Earlier local assignments can still have separate event coverage
limits.

**Governance**

Negative claims require complete relevant paths, authored edge coverage and supported terminal accounting. A supported counterexample may establish contradiction before an unrelated unknown continuation. Traversal is deterministic and bounded by states, work, stack depth and charged graph/state memory; exhaustion yields NOT_EVALUABLE. Readable selectors use the existing PSM identity service and reject ambiguity. Existing v1 realized output remains the default; explicit optional selection adds version 2 bounded_analysis without rewriting historical evidence.

Maintainers author the schemas and draft rule records; distributed realization contracts are authored by their owning Modules, while Realized BFG output remains derived Info resolved through the registered CONTROL artifact role.

The contract schema defines exact checkpoint-to-semantic-anchor bindings, the graph schema defines coverage-aware realized Feature conclusions, and two rules separate general realization coherence from proven dominator bypasses.

## Constraints

Execution is deterministic and process-local. Event graphs, reachability, edge states, bypasses, verification obligations, and digests derive only from immutable semantic inputs and distributed realization contracts.

Invalid or incomplete realization authority returns typed errors, proven semantic contradictions become rule-specific findings, and incomplete implementation knowledge remains explicit partial, unknown, or unsupported coverage.

Every Data file is canonical JSON, schema-valid, registered exactly once, and uses a closed semantic anchor vocabulary rather than arbitrary prose or source-name inference.

Schema and rule changes are reviewed with analyzer semantics and parent-local evidence; historical public schemas retain their original meanings, and produced evidence remains in immutable CONTROL generations.

Behavioral Realization never turns missing semantic coverage into realization or bypass freedom, never promotes internal helpers to behavioral checkpoints, retains derivation evidence for every realized edge and bypass, and emits canonical deterministic results without claiming runtime execution or verification evidence.

**Optional bounded checkpoint governance**

Compose GOV-FORTRESS-BOUNDED-BEHAVIOR with a compatible canonical or native layout profile, explicitly at project or Module scope, after reviewing its bounded claim. It is an optional add-on and does not replace mandatory layout governance. Authored CCG checkpoints and Intended BFG retain independent authority. The claim covers explicit static entry/return checkpoint order, required transitions, mandatory dominators and terminal containment in supported direct-call paths. It does not prove that a function named authorize implements authorization, that a sanitizer performs its declaration, or that a path actually executed.

For a small workflow with authored CHK-START → CHK-AUTH → CHK-MUTATE → CHK-END and Feature AF-WORKFLOW-0001, a developer can preview complete bindings without extracting hashes:

```console
fortress behavior-author ./workflow --feature AF-WORKFLOW-0001 --checkpoint CHK-START=sample::entry --checkpoint CHK-AUTH=sample::authorize --checkpoint CHK-MUTATE=sample::mutate --checkpoint CHK-END=sample::entry --return CHK-END --format human
fortress behavior-author --schema
fortress serve --stdio ./workflow --behavior-authoring
```

The resulting v3 contract includes the exact context and readable names. It remains PROPOSED with accepted_authority=false. Review it as the distributed Module _data/behavior_realization_contracts.json declaration; normal contract admission checks intent membership, ownership and complete bindings. Bind requirements to tests using the existing EVIDENCE verification-binding format separately. Execution evidence never replaces static realization, and accepted exceptions never prove checkpoint correctness.

The optional selected realized graph is version 2; its bounded_analysis reports independent source/context/input identities, static verdicts, coverage, counterexample events, canonical defeaters and conditional FLOW provenance. NOT_EVALUABLE includes unknown branches, loop admission/exit, unresolved calls, recursion, unsupported expressions, ambiguous or alternative anchors without proven exclusivity, insufficient effect/state/environment evidence, Boolean return refinements requiring closure of authored Function Contract premises, and resource exhaustion. Unmodeled Features remain unmodeled. A missing path never becomes evidence of checkpoint execution or absence of bypass. Identical-operation reorder anchoring retains the existing documented PSM limitation.

The frozen positive and reordered controls have the same named call/effect set but different ordering verdicts, establishing value beyond simple adjacency inventory. Eleven pinned Rust entry-probe controls independently adjudicated expected finite source traces. This is automated source adjudication, not a human authoring study, independent security audit or population accuracy claim. The readable consumer example is covered by proposal/admission regressions. Performance observations are diagnostic only.

The lowering scope was checked against the primary Rust Reference on [operand evaluation order](https://doc.rust-lang.org/reference/expressions.html#evaluation-order-of-operands), [call convergence](https://doc.rust-lang.org/reference/expressions/call-expr.html) and [return control transfer](https://doc.rust-lang.org/reference/expressions/return-expr.html). Unsupported mechanisms retain uncertainty. STANDARD_RC and RELEASE must rerun integration when contract, graph, claim, selector or protocol versions change; no workflow admission, migration or unified-IR authority is introduced.
