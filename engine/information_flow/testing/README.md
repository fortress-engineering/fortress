# Testing

## Purpose

Information Flow Testing exists to prove the security-classification behavior introduced directly by its parent Module.

## Responsibility

This Module supplies parent-local evidence for policy validation, conservative propagation, sink enforcement, trusted transitions, determinism, and live analysis.

## Scope

### Includes

It includes positive and negative policy, contract, propagation, field, call, security-boundary, coverage, and freshness fixtures.

### Excludes

It excludes product capability ownership, descendant Feature verification, source parsing, and certification claims.

## Semantics

Cargo invokes the explicit information_flow test target against synthetic PSM inputs and the live repository.

**Information flow**

The assignment-and-return control also exercises two functions with identically named parameters and local bindings but different integrity labels. Each return and violation must remain attached to its complete symbol identity when binding edges use keyed candidate lookup.

The test author supplied these finite Rust consumer examples before analyzer scoring. The pinned compiler independently executes every u8 input, including both possible callback behaviors. No independent human or maintainer validation is claimed.

`operation_cases_v1.json` separates authored classification expectations from actual executable source checks. The falsely declared sanitizer intentionally behaves differently from its declaration. `operation_cases_schema_v1.json` closes the five-case vocabulary and input bounds.

**native flow cases v1**

Fourteen exact Go and Python witness fixtures bind seven paired finite Boolean
programs. The independently frozen oracle fixes each program's truth table and
the expected source-site data and condition references. Native runtime checks
and the typed body fixture have separate evidence roles. Runtime results do
not establish a proof or verify a production information-flow lane.

## Constraints

Fixtures use temporary process-local inputs and do not persist mutable test state.

Any policy, flow, finding, diagnostic, determinism, or freshness mismatch fails the corresponding test.

Strict schema/JSON validation, byte-bound source identities, independent compilation, exhaustive finite execution and matching bounded analyzer results are mandatory. This evidence covers only the named controls.

Changes require renewed source adjudication and conformance. These fixtures never become production semantic authority or application execution evidence.

Fixtures remain deterministic, parent-local, explicitly mapped to one requirement each, and do not silently convert unsupported security semantics into passing evidence.
