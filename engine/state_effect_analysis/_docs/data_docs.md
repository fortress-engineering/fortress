# Data

## Role

The Module owns schemas defining its distributed authored contracts, operation-summary grammar, and deterministic derived output plus the two draft Standard rules that govern supported state and effect contradictions.

## Origin

Schemas and rule records are specification-authored Fortress engineering authority maintained with the analyzer semantics.

## Semantics

The Data defines State Contract v1, historical and current State/Effect Analysis output, Operation Summary Catalog v1 grammar, PROGRAM-STATE-001, and PROGRAM-EFFECT-001 without containing generated analysis results. Standard Registry supplies the installed catalog authority consumed under this grammar.

## Validity

Each JSON document must satisfy canonical serialization, schema identity, closed object grammar, stable identifiers, registry consistency, and the owning evaluator semantics.

## Lifecycle

Files change deliberately when supported state/effect semantics or the draft Standard evolves and are reviewed with matching Code, contracts, tests, and generated Info.

## Files

### [`operation_summary_schema_v1.json`](../_data/operation_summary_schema_v1.json)

Defines the closed Operation Summary Catalog v1 wire grammar and the constraints required before a catalog can supply effect authority.

### [`program_effect_rule.json`](../_data/program_effect_rule.json)

Defines the opt-in function effect-policy rule evaluated from supported direct and transitive effects.

### [`program_state_rule.json`](../_data/program_state_rule.json)

Defines the typestate obligation rule evaluated from supported state contracts, transitions, and calls.

### [`state_contract_schema_v2.json`](../_data/state_contract_schema_v2.json)

Go `go_nominal:v1:<import path>.<type>` selects a compiler-declared struct in the owning Module. A v6 Function Contract can require a named state on `self` for a pointer method. The evaluator needs observed Boolean fields and a final value for every predicate field on normal return. Missing exit evidence yields unknown.

### [`state_contract_schema_v1.json`](../_data/state_contract_schema_v1.json)

Defines canonical distributed declarations of finite states over direct nominal fields and Semantic Value Domains.

### [`state_effect_schema_v1.json`](../_data/state_effect_schema_v1.json)

Defines the retained State/Effect Analysis v1 envelope for historical projection interpretation.

### [`state_effect_schema_v2.json`](../_data/state_effect_schema_v2.json)

Defines retained State/Effect Analysis v2 output with a structured effect catalog, capability consequences, operation-classification coverage, and causal evidence.

### [`state_effect_schema_v3.json`](../_data/state_effect_schema_v3.json)

Defines retained deterministic State/Effect Analysis v3 output whose direct and transitive causal evidence retains entry-symbol and direct-origin execution provenance.

### [`state_effect_schema_v4.json`](../_data/state_effect_schema_v4.json)

Defines retained deterministic State/Effect Analysis v4 output whose direct and transitive evidence carries the stable underlying operation-site identity independently of causal paths and source coordinates.

### [`state_effect_schema_v5.json`](../_data/state_effect_schema_v5.json)

Defines current deterministic State/Effect Analysis v5 output with the exact operation-summary catalog digest and per-site selected authority, context observations, upper bounds, premise and assumption references, and explicit unresolved reasons.

### [`go_environment_catalog_v1.json`](../_data/go_environment_catalog_v1.json)

Binds Go environment reads and writes to observed SDK contexts. These lower bounds establish neither execution nor environment values. The whole-operation upper bound remains unknown.

### [`native_filesystem_catalog_v1.json`](../_data/native_filesystem_catalog_v1.json)

Uses the existing Operation Summary v1 schema and exact selector semantics. It binds four reviewed Go and Python native contexts to the same filesystem write effect vocabulary. Its records are observed and partial. This catalog serves the standalone projection and leaves the installed Rust catalog and its canonical evaluation identity intact.

### [`python_env_catalog_v1.json`](../_data/python_env_catalog_v1.json)

Selects two reviewed isolated CPython profiles for conditional `os.getenv` lookup. Each entry binds the installed definition, concrete receiver and target, and references an independent control of the stock operation on synthetic inputs. Both entries retain an unknown whole-operation upper bound.

### [Go resource operations](../_data/go_resource_catalog_v1.json)

The workspace consumer binds Go's standard `net.Dial`, `net.Listen` and `os.Remove` to the selected compiler, target, package source and export set. The [native controls](../testing/_data/go_resource_reference_v1.json) exercise a loopback transfer and deferred removal on Windows and Linux. These partial summaries identify an operation when reached. Success, ordering, resource lifetime and the upper bound remain unresolved.
