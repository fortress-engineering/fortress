# Semantic Reference Oracle

## Purpose

Provide an independently authored reference interpreter for the qualification protocol's restricted primitive language.

## Responsibility

Compute potential effect unions, explicit policy truth and production eligibility from primitive integer and boolean inputs. The responsibility was authored before candidate scoring: the interpreter is pure and therefore deliberately denies filesystem writes and process spawning. Its policy is intent, not a summary inferred from Fortress observations.

## Scope

### Includes

Two potential operation families, pure instructions, explicitly unknown instructions, reachability, ALLOW and DENY intent, absent policy, absent subject, missing source support, and production versus test-only eligibility. Effect unions occupy the closed three-bit domain 0 through 7; other DENY inputs are invalid. Exhaustive pattern matches express the pure reference logic without implicit operator dispatch. Every reference function is real executable source and is consumed by the test-owned qualification driver.

### Excludes

Rust parsing, Fortress evaluator imports, arbitrary source-language inference, application evidence, runtime execution assertions, file access, process execution, human adjudication, population accuracy and general control/data-flow qualification.

## Rationale

The Semantic Reference Oracle keeps its pure interpreter separate from verification of the locally owned Feature.

The child consumes the parent capability through its explicit dependency and supplies local requirement evidence without changing the qualification protocol or expected answers.

## Semantics

The test-owned driver calls the pure reference port before requesting candidate observations. Independent literal unit controls also exercise the interpreter. No fixture operation is executed by this Module.

The Semantic Reference Oracle owns its package metadata under the shared workspace version and toolchain constraints.

The library exports only its pure primitive interpreter. Its local Testing module consumes this native surface without cross-Module file imports. The package has no Fortress evaluator dependency.

## Constraints

Only integer and boolean values participate; the interpreter retains no state and performs no I/O.

Unknown instructions have an unknown effect upper bound. Invalid dispositions or effect selectors are invalid policy, missing support is not evaluable, and absent executable subject is nonapplicable. These states never become favorable absence evidence.

The manifest resolves its library and local test roots exactly and remains a member of the declared workspace. Package metadata does not assert that tests ran or that any application conforms.

Changes to the library surface, toolchain or interpreter require the qualification protocol's current source and oracle bindings to be renewed.

Identical primitive inputs produce identical reference outputs. A sufficient positive survives an unrelated unknown instruction; absent policy and ALLOW never prove absence; zero source support never produces a favorable negative. Only an independently supported production witness permits blocking in this restricted reference table.
