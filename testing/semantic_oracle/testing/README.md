# Semantic Reference Oracle Testing

## Purpose

Verify the pure reference interpreter against independently authored literal controls.

## Responsibility

Check primitive instruction meaning, reachability, effect unions, policy precedence, uncertainty, nonapplicability, absent policy and production eligibility.

## Scope

### Includes

Literal integer and boolean truth-table controls without Fortress imports or held-out candidate evaluation.

### Excludes

Production evaluator authority, corpus scoring, inferred expected answers, I/O, process execution, empirical accuracy and statistical assurance.

## Semantics

Cargo invokes the explicit reference-oracle test target, which imports only the parent helper and primitive language operations.

## Constraints

All inputs and expected values are local literals. No external resource or held-out candidate observation is consumed.

An unexpected primitive effect, policy truth or blocking result fails the relevant requirement test.

Expected values are literal protocol states. A disagreement fails the test; neither production output nor observed effects rewrite the reference expectation.
