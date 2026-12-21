# Finding Model

## Purpose

The Finding Model exists so every evaluator can describe snapshot-bound rule violations through one provider-independent representation without placing that shared contract inside any one rule family.

## Responsibility

Validate, normalize, deterministically order, and content-address canonical finding and defeater evidence; define the neutral evidence-reference and acyclic proof shape used by claim consumers; derive stable lifecycle identity independently of presentation; and evaluate authored legacy baseline and finding-specific exception authority without changing raw conformance or derived epistemic limitations.

## Scope

### Includes

Finding definitions, occurrences, source spans and locations, evaluator provenance, failure state, closed defeater kinds and strengths, stable defeater scopes and retirement conditions, canonical proof graphs and evidence citations, deterministic ordering, stable identity eligibility, baseline lifecycle, explicit exception disposition, progressive enforcement, typed construction errors, and the authored finite span-presence state/effect intent of FindingLocation.

### Excludes

Normative rule meaning, repository observation, architecture analysis, general heap-state reasoning, rule execution, certification, broad rule waivers, approval workflow, and the decision that a particular violation exists.

## Rationale

Finding Model separates provider-independent production representations from the direct Testing Module that verifies their shared proof contract.

Production Code owns findings, defeaters, governance authority, and proof shape. Testing exercises those boundaries through the public engine facade and introduces no second evaluator or identity authority.

## Semantics

Evaluators construct validated rule metadata, stable violation discrimination, exact occurrence evidence, evaluator provenance, and scoped derived limitations; the model separates stable semantic identity from presentation, computes SHA-256, and returns immutable sortable findings and defeaters. Defeating evidence prevents unsupported favorable conclusions without erasing proven violations, while limiting evidence records bounded enforcement authority. Finding governance then performs keyed baseline and exception matching independently.

**Proof**

RetirementReason and RetirementEvidence are neutral exact-state data for comparison consumers. They introduce no grant validation, baseline rewrite or State Governance dependency.

Finding governance authority is project-authored against stable rule/finding identities; state/function declarations are authored from exact PSM symbol and nominal identities.

The finding-governance schema separates baseline lifecycle and exception disposition from conformance. The State Contract classifies FindingLocation as spanned or unspanned from its direct Option field; Function Contract v3 promises that with_span returns the spanned state and permits only the supported receiver-state write needed to establish it.

## Constraints

Anchored review preserves the original retirement history. Read older unanchored records under their original rules without inventing missing anchors.

The model is stateless and owns only immutable process-local finding values.

Invalid rule or entity identities, tiers, paths, spans, discriminators, baseline authority, exception authority, collisions, or serialization return typed errors and never produce favorable partial governance.

Contracts must be canonical JSON, target Finding Model-owned PSM identities, use valid Semantic Value Domains, resolve direct fields and state identities, and remain synchronized with Function Contract v3 and State Contract v1 schemas.

The declarations change only when the governed FindingLocation lifecycle or with_span semantics intentionally changes; PSM identity changes require explicit migration and fresh derived analysis.

Equal semantic violation identity produces the same stable ID despite line, wording, checkout-root, or semantically transparent Module-location drift; equal derived limitation semantics produce the same defeater ID without coordinates or diagnostic prose; unsafe finding identity is explicitly baseline-ineligible; baseline and exception authority never converts a violation into PASS; and invalid authority fails closed.

Finding governance v2 retains original admissions and complete retired-entry evidence under the single registered active authority. Baseline creation refuses replacement and maintenance cannot expand it. Only sufficient comparable RESOLVED or SUBJECT_REMOVED records may prune explicitly selected entries. Serialized records must be rederived from their authoritative compared states before use; hashes do not authenticate producers or approve governance changes.

Exceptions retain their exact finding/authority anchor, rationale, grant citation and explicit review policy. A reference is not a verified grant. Current exceptions affect enforcement only with a comparable current scope, a current explicit-time review result and process-local authorization admitted through AUTHORITY. A review or expiry never changes raw FAIL. Legacy readers preserve original bytes and history; missing anchors remain unresolved and legacy assertions are visibly not reverified.
