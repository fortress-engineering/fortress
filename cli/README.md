# CLI

## Purpose

The CLI exists to expose implemented Fortress operations through deterministic terminal and machine-readable interfaces without moving provider-independent semantics into presentation code.

## Responsibility

Own command registration, argument validation, process exit behavior, human rendering, and schema-versioned JSON rendering for version, help, raw repository audit, progressive finding checks, reviewable baseline/exception proposals, Module ownership inspection, semantic inspection, and exact-snapshot local certification.

Status, doctor, query, explain, author and `serve --stdio` are thin adapters over the single Snapshot Governance inspection facade. Human and JSON render the same result fields; the versioned protocol is independent of any editor, host or transport framework.

See the [local extension guide](_data/extension_guide.txt) for explicit layout inspection, evidence adapter selection, trusted local collection, and the two independently executable conformance kits.

## Scope

### Includes

The native process boundary, built-in command registry, CLI package and command declarations, supported audit, finding listing/checking, baseline capture/create/review/prune proposals, exception list/review/create/retire proposals, declared/logical/analysis-only Module inspection, semantic-analysis formats, local certification formats, and explicit failure behavior for malformed or unsupported input. Prune refuses to retire entries from absence alone until comparable subject, authority, and coverage evidence is available.

**Governed publications and datasets**

For canonical onboarding, use `fortress init . --request ../request.json --format json` with the request and saved proposal outside the subject. Select `CANONICAL` and review the root contract's exact Standard edition. Under `1.0.0-draft.4`, an authored Markdown collection may use `{"scope":"_data/document","responsibility":"Publish the handbook","representation":{"kind":"markdown"}}` in the v5 contract's `content` array. Flat Data needs an explicit role. Use v6 for declared code blocks and v7 for references between record collections. The Data catalog of Module `AF-CONTRACT-COHERENCY-0001` describes these versions. A native logical binding preserves existing paths and does not establish canonical filing.

Review the proposed ownership, operations, limitations and unresolved choices before applying an authorized proposal with `fortress init apply . --proposal ../proposal.json`. Reconciliation reports agreement with the prediction. Use `fortress audit . --format json` to inspect applicable, failed and unsupported rules. Use `fortress certify . --evidence-output ../evidence.json --format json` with an external output path to inspect the full assessment. Content-only certification requires affirmative inventory coverage. Hybrid subjects retain their native execution requirements. An evidence match establishes the specified integrity check and confers no authority over the underlying factual claim.

**Declared information-flow inspection**

`fortress information-flow [path] --format human|json` reports the same versioned analysis with independent applicability, findings and uncertainty. `fortress flow-author --schema` prints operation-policy guidance. A readable preview can use `fortress flow-author . --source sample::credential --sink sample::log --facet FLOW-CONFIDENTIALITY --level SECRET --bound PUBLIC --format json`; existing finite facets are required. The canonical proposal includes the current context and policy preimage; it remains UNAPPROVED.

`serve --stdio --flow-authoring` explicitly preloads an immutable PSM/policy authoring context for typed RPC v3 flow_author requests. Ordinary serve does not prepare one and returns UNAVAILABLE for this method. Preparation is read-only and does not execute project code. Later queries perform no hidden semantic analysis. A declared declassifier or endorsement is a visible assumption, never automatic proof of implementation or external approval.

### Excludes

Core standard or rule semantics, cryptographic attestation, hosted-provider execution, persistent jobs, and commands without real implementation.

## Semantics

**Documentation workflow**

Run `fortress docs check` from a Draft.5 repository. Capture `fortress docs preview --format json` outside the repository and review the operations before `fortress docs sync --plan PATH`. A changed base requires a fresh preview. Use `fortress docs recover` with the retained plan and transaction identifier after an interruption. The storage root must be absolute, outside the subject, and on the same volume. The local agent preview exposes the difference without granting write access.

The native entrypoint delegates arguments to the CLI library, which resolves the command registry, validates options, invokes Engine behavior, renders the selected format, and returns a process status. Local certification runs the unfiltered Rust suite with an absolute Cargo target outside the governed repository, then emits content-addressed evidence for lightweight hosted freshness/stamp verification.

Local certification always runs the selected suite. An explicit external Cargo target retains builds in short fc- subdirectories with a full SHA-256 identity keyed by canonical workspace path, certification source digest and any paired Go executable digest. The caller manages that target's retention. Without an explicit target the issuer removes its private build directory after execution. Cargo must report a successful build and include each selected Test source. A nonzero process exit without a failing harness summary leaves execution evidence incomplete. A suite failure blocks certification without attributing failure to every Test.

**Go body command**

Add `--flow EXACT_OCCURRENCE` to the existing Go scalar body invocation to
inspect one lowered body. Copy the exact `binding` from its original receipt.
A changed source or producer can make the occurrence unavailable. The report
retains both the original body receipt and the scoped flow disposition.

**Go fs command**

```text
fortress psm --observe-go-filesystem PROJECT HOST_REGISTRATION DIRECTORY PACKAGE_PATH go1.22 linux amd64
```

Select the matching platform and locally reviewed worker prepared with
`INSTALLED_STDLIB_GC_NO_CGO_V1` and pinned Windows Go 1.22.12 or Linux
Go 1.22.2. A qualified static `os.WriteFile` call can expose a conditional
filesystem write effect at the source location. Control-flow reachability,
runtime execution, complete effect bounds, and missing or indirect effects
remain unresolved. The command issues no canonical finding or certificate.

Append `--policy SOURCE_PATH` to inspect the original declared Module policy
for the exact selected Go source. The report retains authored effect and
capability precedence alongside the read-only evidence. Runtime reachability
and canonical conformance remain unevaluated.

Append `--policy SOURCE_PATH` to `psm --observe-go-environment-read`
and supply the exact path of the selected source file. Select an ordinary
one-file Go package directory that contains only the admitted Go source.
The result includes
the original declared Module and contract identity where available, the
authored disposition of each modeled environment read, and the original
effect observation. Local or unresolved calls receive no invented policy
decision. A denial and the observed conditional effect remain separate.

**Go observation command**

`audit PROJECT --go-command-host REGISTRATION` admits independently selected
draft.3 named-file commands without running tests. The same selection on
`certify` retains the full Rust suite. The command profile refuses Go test
files and simultaneous workspace selection. Use the workspace hosts for
governed Go test execution. A command observation supplies no test result.

For a Draft.4 publication or dataset, ordinary `certify PROJECT` uses the
installed Standard and full Snapshot profile. When the complete inventory
establishes supported content without executable responsibilities, the
Evidence Graph records `governed_content_digest` and omits test execution.
This establishes scoped engineering checks only. Unresolved classification
cannot grant an execution waiver. Hybrid projects retain native obligations.

The external host pins the analyzer, compiler, SDK and exact build record.
Its independent inventory pin covers the compact, recursively key-sorted UTF-8
JSON object containing `groups` and `tools_archive`. The host must establish
the complete recipe set independently before selecting evidence. Receipt
integrity alone cannot establish who produced it.

The v2 command host also selects an external domain report bound to that
exact build and the independently verified analysis executable. V1 retains
compiler-only scope. Direct SSA allocations establish a non-nil operand,
explicit nil contradicts the required domain, and indirect values remain
unknown. Unlocated and generated operations supply no source proof. Every
selected group needs positive source evidence for a scoped domain pass.

For a governed Rust and Go workspace, add `--with-rust-suite` to `certify`
with both Go hosts. This also executes Cargo against `_data/Cargo.toml`.
Each suite contributes its own Test evidence to the same snapshot. Follow a
requirement’s evidence references to inspect the native executions. A passing
pair of local tests leaves any untested interaction between the programs open.

For static review, `state-view`, `declare` and `assess` use the same options
as `projections`. Supply the analysis registration with `--go-host` and the
Test registration with `--go-test-host`, plus `--go-tool`, `--go-tool-sha`
and `--go-scratch`. Discovery checks the selected Test sources without
running either suite. Retained execution inputs still require separate admission.

Use those same options with a v9 analysis registration for Overlay and
Migration when contracts reference Go Tests. Keep the selection fixed
from base through reconciliation. Fortress compiles private copies of
the selected sources under the external scratch directory. A proposal
can include a compiling Test whose assertion would fail at runtime.

To retain the exact products from that run, add `--bundle-output DIRECTORY`
and `--predicate-type URI` with the owner’s versioned HTTPS predicate.
Run `fortress bundle verify DIRECTORY --predicate-type URI` offline to
check the evidence against the declared Tests. Integrity alone establishes
neither the signer’s identity nor a passing certification verdict.

Select the original Go module and target context using the existing module
inspection arguments. Append `--authored-return FUNCTION BODY_REGISTRATION`
to compare a zero-argument Boolean callable with its original requirement.
Supply both registrations outside the repository with independent executable
and runtime pins. Keep the authored document in its declared logical Module
data directory outside the selected closed Go module prefix. The runtime
produces a bounded static comparison with independently reported body and
declaration provenance.


Append `--authored-call-return FUNCTION BODY_REGISTRATION` for a bounded
zero-argument Boolean call closure. This mode reports the exact root
occurrence, dependency occurrences, and the observed return or unavailable
reason alongside the original authored requirement.

Runs the explicitly selected, digest-pinned Go collector with the shared bounded subprocess supervisor. Returns the independent native observation projection after source and authority revalidation.

For declaration-only test inspection, build the reviewed helper from
`collector.go`, `collector_build_context.go` and `go_test_observer.go` and place its executable
and [test registration](_data/go_test_registration_v1.json) outside the observed repository.
The registration pins Go 1.22.12 on Windows x64 or Go 1.22.2 on Linux x64 and
uses `REQUIRE_SEPARATE_TEST_CONTEXT` with an explicit target and tag selection.

```text
fortress psm --observe-go-tests PROJECT HOST_REGISTRATION DIRECTORY PACKAGE_PATH go1.22 linux amd64
```

The observer sees one closed directory without ancestor module or workspace
inputs. It reports direct standard test signatures, `TestMain` hooks and
unsupported or invalid shapes. Package compilation, runner eligibility,
benchmark and fuzz declarations, examples, subtests, third-party frameworks,
coverage and verification remain outside this observation.

**Explicit Go compiler observations**

An independently pinned scalar-body collector can also observe a bounded Go
body without project code execution. Its registration uses
`urn:fortress:host:v1:go-body-registration` with the existing version,
executable path, executable SHA-256 and toolchain fields. Build the collector
outside the observed project with the reviewed Go compiler and the two exact
files documented by Program Semantics (`AF-PROGRAM-SEMANTICS-0001`),
collector.go and go_body.go.

```text
fortress psm --observe-go-body PROJECT HOST_REGISTRATION DIRECTORY PACKAGE_PATH go1.22 linux amd64
```

The receipt identifies exact original source, authority, target and native
producer. Supported free functions have named bool or int64 inputs and one
unnamed bool or int64 result, and use the documented bounded local scalar
statements. Other functions have source-bound unavailable outcomes. Package
invalidity, unsupported dependencies and resource limits are distinct. The
observation reports conservative return value domains for admitted scalar
inputs. Inspect the aligned `value_domains` alongside `functions`.
An inferred integer range uses exact inclusive decimal strings, even at the
full int64 endpoints. Unavailable bodies or inferences have an explicit reason.
Execution, effects, conformance and certification remain separate.

Ordinary PSM remains the existing Rust-backed model. The Go observation
command uses an independently selected native helper and emits a separate
versioned report.

~~~text
fortress psm --observe-go PROJECT HOST_REGISTRATION DIRECTORY PACKAGE_PATH go1.22 linux amd64
fortress psm --observe-go PROJECT HOST_REGISTRATION DIRECTORY PACKAGE_PATH go1.22 linux amd64 --source-regions src/entry.go
~~~

Use a host-owned registration outside the project. Declare the absolute
collector executable, its exact SHA-256, and the expected Go toolchain. Use a
complete closed package directory with no external imports. The target OS is
explicit. A directory of . selects the project root.

The registration schema is urn:fortress:host:v1:go-collector-registration with
schema_version 1 and the executable, executable_sha256 and toolchain fields.
The host verifies the executable immediately before launch, isolates its
environment and bounds the exchange. The command reports package-local typed
declarations and supported call observations. Build selection, imported
packages, foreign bodies, dynamic dispatch and runtime effects may remain
unresolved. The report conveys no finding, certification or write authority.

**Explicit Go build selection**

For filename and build-constraint selection, use the separately reviewed helper
built from collector.go and collector_build_context.go. Register the combined
executable outside the repository with its own exact digest and toolchain. The
registration uses urn:fortress:host:v2:go-build-collector-registration and
schema_version 2. It also requires the exact build_context defined by the
[registration schema](_data/go_collector_schema_v2.json).

~~~text
fortress psm --observe-go-build PROJECT HOST_REGISTRATION DIRECTORY PACKAGE_PATH go1.22 linux amd64
~~~

Select compiler gc, release_minor 22, cgo_enabled false, test_mode
PRODUCTION_ONLY, custom_tags [], and tool_tags ["amd64.v1"] for the default
registered Go 1.22 amd64 production context. Specify
REQUIRE_SEPARATE_TEST_CONTEXT to leave a matching test file explicitly
unresolved. The v2 report preserves selected and excluded source digests,
physical spans and the exact source, authority, execution and context bindings.
Use the separate v1 command and v1 registration for the legacy closed-package
projection. External imports, actual test execution and runtime behavior remain
outside the reported build-selection scope.

**Closed Go module observations**

Use the separate v3 [host registration](_data/go_collector_schema_v3.json) with the worker built from all three Go collector sources. The registration and executable live outside the observed repository. The qualified host runs Go 1.22.12 on Windows x64 or Go 1.22.2 on Linux x64.

~~~text
fortress psm --observe-go-module PROJECT HOST_REGISTRATION . example.test/module example.test/module/app linux amd64
~~~

The module directory is relative to the project. A dot selects the project root. The selected module path must match the captured go.mod bytes. The supported module file declares only a module and Go 1.22. Its source consists of ordinary Go library packages with explicit target selection. An exact package path may include the canonical _code directory. This selection does not expand native wildcard discovery. Dependency resolution is confined to captured directories in that module. Module and workspace indirection, vendoring, external dependencies, cgo, generated or non-Go compiler input and ambiguous module roots are outside the supported scope. The command invokes no project tools.

Optionally append four arguments giving the left package, left type name, right package and right type name. Both declarations must be in the reachable package graph. The receipt distinguishes lexical imports, static declaration associations and unresolved dispatch. It carries exact actual-source, governing authority, build context and worker identities, separately from PSM analysis and certification.

**Closed Go workspace observations**

Build the worker from `collector.go`, `collector_build_context.go`, `collector_local_imports.go` and `collector_workspace.go`. Select a separately pinned v4 [host registration](_data/go_collector_schema_v4.json), a project-root `go.work`, entry package and target:

~~~text
fortress psm --observe-go-workspace PROJECT HOST_REGISTRATION go.work example.test/beta windows amd64
fortress source-artifacts --observe-native-go-workspace PROJECT HOST_REGISTRATION go.work example.test/beta windows amd64 --source-model beta/beta.go
fortress source-artifacts --observe-native-go-workspace PROJECT HOST_REGISTRATION go.work example.test/beta windows amd64 --dependencies
fortress audit PROJECT --go-workspace HOST_REGISTRATION go.work example.test/beta windows amd64 --format json
~~~

The host enumerates the workspace's explicit member manifests; Rust admission rechecks their exact source bytes, module paths and package mapping before sending a bounded request. The v4 worker checks local imports across the member modules. The source and host are revalidated before publishing the typed receipt. The optional `--source-regions` or `--source-model` projection applies that receipt to one selected file through the shared Source Artifact Model. `--dependencies` projects selected imports and authored Module ownership through the shared Implementation Observation adapter. The selected ordinary audit merges verified Go implementation facts with its Rust facts under one governed Snapshot and can report supported direct dependency contradictions. When finding-lifecycle authority is present, the selected audit uses the shared lifecycle stack for those facts. Go semantic rules remain explicitly unsupported. This selected audit does not issue a certificate or feed affected analysis. The current context accepts a simple Go 1.22 workspace with pure-Go library packages and does not claim standard library, external dependencies, tests, cgo, generated code or runtime semantics.

**Inspect original Go Module dependencies**

Use the existing pinned Go v3 collector with the trailing `--dependencies`
option:

```text
fortress psm --observe-go-module PROJECT HOST_REGISTRATION . example.org/component example.org/component/api linux amd64 --dependencies
```

Use `--dependency-intent` in place of `--dependencies` to compare the exact
positive Go observations with directed original CCG relationships. The
report preserves the original dependency evidence. Missing native evidence
or original intent has its own disposition.

The report embeds the original native receipt and relates each admitted import
to the exact selected files of its target package. Where the original governing
configuration supplies unambiguous owners for both ends, the report shows a
directed source relationship between those Modules. Ownership diagnostics and
unresolved or unavailable native inputs remain visible. A source relationship
provides observational evidence for review. Runtime behavior, authorization,
and assessment have separate inputs.

**Package install**

The optional native Go distribution attachment uses the established v1 package manifest's bounded build metadata. The installer cross-checks recognized worker and notice identities against the exact file inventory, verifies each native executable header, and sets executable permissions only on admitted application members. Body and test commands select separate exact external registrations and staged executables. Installation does not create a registration.

**Candidate command**

```text
fortress overlay evaluate --root REPOSITORY --request REQUEST --native-inspection HOST_DESCRIPTOR --format json
```

Choose the Go package context and exact target source path, function and
postimage digest in the descriptor. A Python descriptor selects the existing
trusted scalar registration for the target postimage and ordered Boolean
inputs. Place the descriptor and registrations outside the observed
repository. This mode returns the original assessment and the opt-in native
report. The native report describes finite returned-value sensitivity in the
proposed body, with separate original and target bindings and no evaluated
cross-state semantic comparison. Local preview export is unavailable in this
mode.


Adapts explicit overlay base/evaluate/inspect/reconcile requests to the existing Snapshot Governance service. Human and JSON projections preserve all fields. No apply method, production grant validator or execution-assertion reader is installed; explicit export retains a non-authoritative role-resolved proposal. See candidate examples.

**Hypothetical source proposals**

`fortress overlay` exposes explicit read-only analysis. It never applies source edits or accepts JSON as external approval or execution evidence.

```text
fortress overlay base --root <repository> --format json
fortress overlay evaluate --root <repository> --request <external-request.json> --format json
fortress overlay evaluate --root <repository> --request <external-request.json> --storage-root <existing-external-OPS-root> --export --format json
fortress overlay inspect --root <repository> --proposal <proposal.json> --format human
fortress overlay reconcile --root <repository> --proposal <proposal.json> --format json
```

For a small edit to one UTF-8 file, supply a [source edit request](../engine/snapshot_governance/_data/source_edit_request_schema_v1.json) to the same evaluate command. Copy the base and context from the base command. Use the SHA-256 digest of the original file bytes, including line endings, for `file_ref`. For example, if the file begins with `pub fn value()`, the name starts at byte 7.

```json
{
  "schema_version": 1,
  "base_source_ref": "sha256:<exact base digest>",
  "context_ref": "sha256:<exact context digest>",
  "path": "src/lib.rs",
  "file_ref": "sha256:<exact file digest>",
  "edits": [
    {"start_byte": 7, "expected": "value", "replacement": "amount"}
  ]
}
```

All offsets address the original bytes. Use empty expected text to insert and an empty replacement to delete. Overlaps, repeated starts, stale inputs and offsets inside a character fail. The proposal contains the original and replacement file contents. Review it accordingly. Literal edits do not search for callers or establish semantic safety. Use the full operation format below for changes spanning files.

The base command explicitly evaluates and returns `base_source_ref`, `context_ref`, `base_state_ref` and `trusted_base_authority`. Copy exact base/context references into a request. Keep request files outside the compared repository; creating or changing an input request inside its physical inventory invalidates that base. Obtain exact preimage bytes through an admitted repository view; paths alone are insufficient.

```json
{
  "schema_version": 1,
  "base_source_ref": "sha256:<exact physical base digest>",
  "context_ref": "sha256:<exact original context digest>",
  "operations": [
    {"kind":"REPLACE_FILE","path":"src/lib.rs","preimage":[47,47,32,65,10],"postimage":[47,47,32,66,10]}
  ]
}
```

This example replaces the exact bytes `// A\n` with `// B\n`; it is not a valid request until both digest placeholders and preimage match the actual base. Operation variants and limits are the existing MIGRATE vocabulary, documented by the public candidate-request schema. Repeat `--original-state <exact comparison-state reference>` up to sixteen times to preload original historical evidence for baseline retirement. The existing CONTROL history loader resolves each explicit reference; missing history is never reconstructed as verified. Optional `comparison_context` carries explicit comparison inputs and unverified citations. `--client` and `--candidate` select isolated buffer IDs. The default complete cold evaluator creates no runtime storage; supplying an existing external storage root enables qualified SESSION preparation.

For protected governance, `--base-selection` accepts the existing preview-selection schema to describe the original policy. This CLI remains an unmediated preview with NoGrantValidator. Missing authority produces an explicit authorization error beside predicted results. No base-selection JSON can construct an authenticated grant, assessor admission or CandidateWritePermit. Production trusted hosts must use the existing AUTHORITY port and their independently established execution boundary.

Both formats render the same immutable assessment fields. Every finished hypothetical result says `status: PROPOSED`, `actual_state: false`; raw conformance, enforcement, assurance and permission remain distinct. Explicit `--export` retains only a role-resolved non-authoritative proposal and reports its path. No current generation is published. Reconciliation of a retained record can establish `EXACT_MATCH_UNVERIFIED` or `DIVERGED`; it cannot restore original permission or runtime evidence from strings. Only a trusted in-process host using original-state authorization and independent current execution can request actual verification.

**Read-only RPC inspection**

```text
fortress serve <repository> --stdio --proposal <proposal.json>
```

```json
{"protocol_version":5,"request_id":"proposals","method":"candidate","state_ref":null,"context_ref":null,"parameters":{"candidate_ref":null,"page":{"limit":50}}}
```

The response lists explicitly loaded candidate `evaluation_ref` values. Request one to retrieve every original field through exact JSON pointers:

```json
{"protocol_version":5,"request_id":"details","method":"candidate","state_ref":null,"context_ref":null,"parameters":{"candidate_ref":"sha256:<loaded evaluation_ref>","page":{"limit":50,"cursor":null}}}
```

Pass the returned `next_cursor` unchanged until it is null. Paging is bound to the exact loaded proposal and service state. Responses use the existing request IDs, context/state checks, bounded frame/response sizes, structured errors, cancellation and progress protocol. Older versions explicitly reject `candidate`; later unsupported versions are rejected. No RPC method applies a proposal, executes project code, repairs state or starts expensive analysis while formatting. Evaluation is an explicit CLI or typed CandidateWorkspace operation, independent of any editor, agent host or transport framework.

**Main**

The native `declare`, `assess`, and `state-view` commands render Certification-owned canonical JSON application artifacts. They execute no verification provider and do not reuse a successful certificate as the endpoint. `state-view` reports missing or invalid authored authority without crossing the strict governed-analysis boundary. Assessment exit success is reserved for a satisfied exact application profile; local implementation qualification is a separate command and artifact.

**Governance inspection workflow**

`fortress status .` separates the actual observed source and authority, selected
historical evidence, raw dimension truth, progressive residue/enforcement, profile
assessment, unknown semantics, local materialization and unauthenticated provenance.
`--format json` returns the exact same fields. `--timing` writes observational cold
loading and warm query durations to stderr; timings impose no certification gate.

`fortress doctor .` reads configuration, authority, bounded source inventory,
selected evidence, cache availability, host platform and storage metadata. It does
not execute compilers, build scripts, tests, provider commands or project hooks,
probe writeability, regenerate artifacts, clean storage or repair configuration.
Missing declared toolchains and unexecuted toolchain availability remain explicit.

Examples using readable selectors:

```text
fortress query modules . --limit 20 --format json
fortress query modules . --selector "Snapshot Governance"
fortress query policy "Snapshot Governance" .
fortress query dependents "Certification" .
fortress query routes "Snapshot Governance" . --target CAP-CERTIFICATION
fortress query relationships "Snapshot Governance" .
fortress query references "Snapshot Governance" .
fortress explain rule:STD-ID-001 . --limit 20
fortress author "Snapshot Governance" . --target filesystem.write --disposition DENY
```

Module IDs, full display-name paths separated by `::`, unique display names and
canonical Module paths are supported. Ambiguity returns all canonical candidates;
select one explicitly. Consumers require providers: dependents queries retain that
direction. Route rows distinguish `DECLARED_PERMITTED` exact capability requirements
from `OBSERVED` implementation records. A path never creates transitive permission.
Authoring previews are `PROPOSED`, bind the contract preimage, and print validated
canonical contract bytes. They never write authority or accept their own proposals.

`fortress explain <finding-or-claim-or-obligation-or-defeater-id> .` links governing
rule text, rationale, failure prevention, recorded scope, reasons, uncertainty,
support/counterevidence, provenance and remediation. Pass `--state <existing-file>`
when a complete already-generated StateView is available. Historical generations
that omitted the complete obligation/evidence-admission metadata disclose that gap;
no evaluator runs to fill it. Minimal support is stated only for a matching recorded
single-premise conclusion. Other proof alternatives remain visible without an
invented minimality claim. Missing evidence is an unresolved dependency, never proof.

**Protocol v1 and downstream integration**

`fortress serve --stdio .` loads once, then accepts strict UTF-8 JSON lines. The core
request, response and method DTOs are independent of stdio, IDE, MCP, LSP and agent
frameworks. Future IDE and host integrations consume these DTOs unchanged; resident
sessions can supply immutable inputs to the same `QueryService::new` constructor.
No future transition, mutation or host-authorization method is implied by this API.

```json
{"protocol_version":1,"request_id":"discover","method":"status","state_ref":null,"context_ref":null,"parameters":{}}
```

Copy the response's `state_ref` and, where present, `context_ref` into later requests.
These identify the loaded query input, including its selected evidence and observed
availability. A different identity returns `STATE_MISMATCH`. Context describes the
recorded evaluation; it is not a claim that the current host matches that context.

```json
{"protocol_version":1,"request_id":"modules","method":"query","state_ref":null,"context_ref":null,"parameters":{"kind":"modules","page":{"limit":20,"cursor":null}}}
{"protocol_version":1,"request_id":"stop","method":"cancel","state_ref":null,"context_ref":null,"parameters":{"request_id":"modules"}}
{"protocol_version":1,"request_id":"poll","method":"progress","state_ref":null,"context_ref":null,"parameters":{"request_id":"modules"}}
```

`protocol` enumerates methods and operational limits. `status` and `doctor` take
empty parameter objects; `query`, `explain`, `author`, `cancel` and `progress` have
strict typed parameters in the registered request schema. Unsupported versions and
methods return structured errors, with no optimistic fallback. Active request IDs
must be unique. Cancellation is cooperative and handled by a bounded input reader
while a query runs; a completed request is not retroactively cancelled. Progress
reports `QUEUED_OR_RUNNING` or `NOT_ACTIVE`, never a fabricated completion percentage.

The adapter admits sixteen active requests and applies bounded queue backpressure.
Frames are limited to 65,536 bytes, responses to 1,048,576 bytes, pages to 200 rows,
and the immutable index to 100,000 records and 64 MiB of serialized row data. Cold
loading admits at most 128 MiB of source, 50,000 source entries, 32 MiB per evidence
file and 128 MiB aggregate retained evidence. These are resource-safety limits, not
performance qualification thresholds. Oversized or malformed frames recover at the
next newline. An oversized answer returns `RESOURCE_LIMIT`; callers can reduce a
page size. No partial answer is silently presented as complete.

Paged results carry exact total, offset, rows and a query/state-bound continuation.
Continue until `next_cursor` is null. Page size can change without losing records;
a continuation from another query or loaded state is rejected. Evidence nodes and
provenance partitions are separate rows, preserving shared paths without expanding
proof expressions into exponential alternatives. Human rendering traverses the same
response fields; no format-specific evaluator or alternative permission logic exists.

Current limits: toolchain execution and producer authentication are not performed by
inspection; omitted raw payloads and historical proof metadata remain unavailable.
Only existing declared direct capability edges and supplied observed routes are
reported; arbitrary inferred route alternatives and global proof minimization are
not asserted. Read safety uses bounded optimistic filesystem observation and rejects
linked evidence paths; it is not a filesystem lock against a malicious host.

Every response envelope carries `actual_source_ref` (observed at loading),
`selected_source_ref` and `source_freshness`. A stale selected result never
establishes current conformance, even when a caller reads only a single policy or
explanation page. Later source edits require explicit loading of a new immutable
input; querying an existing handle never runs hidden analysis.

The stdio adapter cancels active work and returns if output closes. A stream owner
must close input during shutdown so the single blocked read-only reader can release
its immutable handle; the native process can exit on output failure.

**Exact state comparison**

`fortress transition capture .` writes a bounded canonical comparison-state to
stdout. Save captures outside the compared repository so an output file cannot
change that repository's subject. Capture explicitly evaluates installed owners,
without running project scripts or an old evaluator. Comparison of supplied files
is read-only and uses the one State Governance comparator.

For a Go workspace, pass the same `--go-host` and optional Test discovery
arguments as `state-view` to each `transition capture`. Compare the two saved
files to retain the selected Module bindings and build inputs. Static capture
does not run the project’s tests or establish cross-language runtime behavior.

```text
fortress transition capture . > ../before-state.json
fortress transition capture . > ../after-state.json
fortress transition --from ../before-state.json --to ../after-state.json . --format json
fortress transition --from generation:sha256:299aa181a09dac32ff9b36c2c5134c7060586b60b48d60cd05d866eb0dec7050 --to current .
```

The final example deliberately retains NOT_COMPARABLE dimensions when a generation
lacks the necessary historical source/authority or complete StateView metadata.
It preserves the original declaration and assessment; historical PASS never becomes
current proof. `current` is an explicit bounded capture, not a latest-green lookup.
There is no transition database or automatic durable publication.

Input identities, four axes, semantic truth, coverage, evidence/assurance and finding
dispositions remain independent. A verdict change is never labelled a regression,
improvement or code fix. Finite policy implication requires the same vocabulary,
quantifier, scope, context and interpretation. Guarantee implication supports only
ALL of unchanged exact requirement definitions; prose changes are noncomparable.
Adding or removing a property is reported separately from strengthening a promise.
Missing findings remain not observed or incomparable; retirement observations cannot
edit baselines. Authorization references always remain NOT_VALIDATED citations.

`--limit` and `--cursor` page every delta and incomparability until next_cursor is
null. The analysis_ref binds the entire result independently of page size. A cursor
from another state/context is rejected. Atomic oversized rows return RESOURCE_LIMIT;
the full bounded native compare_states API remains available. No data is silently
truncated. Input and result documents admit 32 MiB, 50,000 total comparison records,
eight merge parents and four counterfactual cells. Loading admits sixteen states
and 128 MiB aggregate state bytes. Prepared comparisons are retained in a bounded
process-local cache of at most four results and 64 MiB. Paging a retained result
only projects immutable records; eviction never changes its content address. These
are safety quotas, not speed guarantees.

**Protocol v2 comparison**

Protocol v1 schema files and result meanings remain unchanged. Protocol v2 adds
`transition`; existing methods are also available under v2. Begin with explicit
preloading, then use the small `protocol` inventory to select exact state references:

```text
fortress serve --stdio . --comparison-state ../before-state.json --comparison-state ../after-state.json
```

```json
{"protocol_version":2,"request_id":"inventory","method":"protocol","parameters":{}}
{"protocol_version":2,"request_id":"comparison","method":"transition","parameters":{"from_state_ref":"sha256:<advertised-before>","to_state_ref":"sha256:<advertised-after>","page":{"limit":20}}}
```

Comparison requests never load files, execute endpoint analysis, repair state or
validate grants. `comparison_context` accepts explicit evaluated common-authority
cells and authorization citations. Large already-loaded cells can instead be named
in `counterfactual_state_refs`. Software identity is projected from complete SUBJECT
roles; governing identity binds complete INTENT, AUTHORITY and GOVERNANCE roles plus
Standard, profiles, evaluator, scope and context. Original full-source and declaration
authority references remain intact. A controlled cell must carry its original
StateView and complete owner assets to support the contrast. Bind all projected
subjects and governing identities exactly; missing cells
stay incomparable, duplicate or wrong-subject cells fail, and no cell implies a
physical cause or authenticated approval. The pure compare_merge API labels base
and each parent independently, without choosing a causal parent.

AUTHORITY, RATCHET, MIGRATE, OVERLAY and UPGRADE must consume the same versioned
TransitionAnalysis, completeness records and Finding Model retirement observations.
They must rerun state_transitions, transitions, query, schema and source-ownership
integration gates if these interfaces change. This capability implements no agent
admission, migration/upgrade workflow or deployment rollback policy.

**Finding command**

`baseline admission` takes explicit immutable operations and optional original history. The same optional Go host and test selection as Overlay apply to both admission endpoints. A selected host must reproduce the reviewed evidence during authorized reobservation. With a review it previews the exact governed postimage and, with an explicit base selection, the shared migration plan. The installed CLI supplies no production grant or trusted history attestation. `explain --proposal` and the same stdio query project loaded proposals or the registered current admission records without running an analyzer.

**Reviewed repository adoption**

Existing repositories use native/logical governance by default. Discovery observes source, Cargo package boundaries, tests, supported semantic coverage, existing contracts and active governance; package boundaries are suggestions for review, not inferred responsibilities or permission. It executes no project build scripts. Module contracts remain application-owned beside their declared locations; metadata lives only in the registered control namespace. Native application preserves all original source and Cargo bytes and does not create canonical `_data` or `_info` directories.

```text
fortress init <repository> --project-id PF-MY-PROJECT --display-name "My Project" --output <external-review.json>
fortress init inspect <repository> --proposal <external-review.json> --format human
fortress init inspect <repository> --proposal <external-review.json> --module <readable-selector-or-stable-ID>
fortress init review <repository> --proposal <external-review.json> --finding <explicit-finding-ID> --output <external-reviewed-residue.json>
fortress init apply <repository> --proposal <external-reviewed-residue.json>
fortress status <repository> --format json
fortress doctor <repository> --format json
```

In canonical mode, a publication already filed under `_data/document/` can receive a proposed Draft.4 contract and companion catalog. Inspect the proposed ownership and responsibilities before applying. For flat Data, reviewed datasets, references or derived indexes, use `--request` with explicit `authority_files` for the Module contracts. `source_operations` can describe exact moves into the chosen Elements. Applying the reviewed proposal preserves the selected preimages and does not itself certify the result. Run `audit` and `certify` on the resulting repository.

Review selects only the named eligible findings from the proposal's exact evaluated target. No `--finding` arguments means an explicit empty selection. No option silently absorbs every finding. The original unbaselined assessment remains in the immutable reviewed proposal, and raw violations remain visible independently from enforcement. Findings that lack stable eligible identities cannot enter the baseline. Application rechecks the complete reviewed source and prediction before MIGRATE writes anything. Unsupported or unavailable semantics remain uncertain; a clean enforcement disposition is not comprehensive semantic conformance.

`--request <external-request.json>` supplies typed explicit choices instead of inline identity flags. Minimal native authoring is `{"schema_version":1,"project_id":"PF-MY-PROJECT","display_name":"My Project"}`. Optional governance and assurance selections use installed readable profile IDs, resolved to exact references by the registry. Explicit logical Module choices declare stable identity, display name, application-owned contract path, parent identity and existing file/directory selectors. Duplicate ownership, identity or readable selectors require resolution; ambiguous matches never choose the first candidate. Exact authored contracts and configuration may be supplied as authority files; observed dependencies never become generated ALLOW declarations.

Strict adoption uses `--mode canonical` and all current canonical filing, direct lowercase snake_case child Modules, reserved Elements and documentation requirements. It creates only required missing documents, preserves existing files, and offers explicit exact-preimage source operations through the request when relocation or documentation replacement is needed. Remaining structural violations block readiness; a baseline cannot waive mandatory canonical structure. Conflicting, partial, dual or case-colliding governance requires an explicit repair proposal and the original trusted authorization boundary. The CLI contains no production grant validator and cannot turn an unsigned reference into permission.

```text
fortress init <repository> --project-id PF-MY-PROJECT --display-name "My Project" --mode canonical --output <external-canonical-review.json>
fortress init recover <repository> --proposal <external-review.json> --transaction <retained-transaction-reference> --recovery rollback
fortress init recover <repository> --proposal <external-review.json> --transaction <retained-transaction-reference> --recovery resume
fortress serve <repository> --stdio --proposal <external-review.json>
```

The existing protocol v5 candidate method pages the explicitly loaded embedded hypothetical assessment; formatting or querying never starts onboarding analysis. Discovery and inspect output paths must be external, link-safe, new or byte-identical. Applied reviews are retained under the registered `__fortress/proposals/onboarding/` family and verified migration receipts under `__fortress/records/migrations/`; neither becomes active authority or current execution evidence. Active journals, staging and rollback material stay in lifecycle-managed external OPS storage. Recovery preserves independently changed bytes and reports conflict rather than overwriting them. A successful resume independently reobserves and reconciles the actual target, retains the reviewed proposal, and still establishes no runtime certification. Completed rollback explicitly verifies original bytes.

Historical v1 bootstrap records retain their reader and explicit `init --legacy` adapter. Its old baseline shortcut accepts only an empty finding set; nonempty residue requires the current exact reviewed interface. This safety restriction never silently widens a baseline.

**Downstream adoption interfaces**

Admission and host integrations must preserve the exact base, context, candidate, original authority and reviewed intent identities and supply only independently validated scoped authorization through the existing trusted port. Upgrade tooling consumes the same migration plan, journal and recovery owner; it must not add another writer. Distribution tooling preserves public schemas and retained historical comparison projections without claiming authentication of unsigned records. Pilot studies consume the frozen pinned-repository protocol and distinguishes mechanical qualification from independent human adoption and original-policy reproduction. All consumers must preserve raw truth, enforcement, assurance and actual execution independently. These are integration contracts, not implementations of those capabilities.

The current shared physical SourceView and migration boundary admits bounded regular-file content: 32 MiB of complete physical source, 50,000 files and 1,024 operations. Arbitrary symbolic-link/reparse source entries are not followed or silently repaired; unsupported physical inventory is an explicit refusal. Git worktree metadata remains excluded and actual worktrees are qualified separately. The native CLI uses one joined review worker with an 8 MiB stack; these are resource-admission limits, not latency certification criteria. Canonical source relocation and first baseline admission use separate reviewed steps so newly changed implementation cannot silently become accepted historical residue.

Offline verification uses `FORTRESS_VERIFIER_PYTHON` when explicitly configured in the trusted host environment; it must name an absolute installed interpreter outside both input trees. Otherwise only absolute host PATH directories are searched, without shell execution or candidate-local executables. Python runs with `-I -B` and the installed consumer on stdin. Each output pipe is limited to 1 MiB and the invocation to 180 seconds. These are operational safety budgets, not responsiveness certification thresholds. This adapter does not sandbox an untrusted interpreter or supervise arbitrary descendant trees; its reviewed consumer never spawns them.

**Diagnostics**

For explicitly selected native control inspection, launch the installed host
with `fortress serve --stdio PROJECT --native-control-registration ABSOLUTE_FILE SHA256`.
The same optional configuration is available through local `--mcp`. Use the
existing externally owned native program selection and independently pinned
producer registrations. Reports are prepared once at startup. The protocol v5
`protocol` response advertises `native_control_explanations` when available.
The v5 `status` response lists exact native selectors and source-at-load
bindings. Pass a selected identity to `explain` and follow its continuation
cursor for the complete event and edge records. Reload after source changes.
Project input and inspection requests do not select executable registrations.

**Projection command**

fortress projections [path] --output-dir new-external-directory --format json explicitly constructs one complete canonical static stack. For named commands, supply --go-command-host registration with the independently selected evidence used during issuance. This excludes workspace and test options and produces no execution evidence. The destination parent must exist and be ordinary; the final directory must be new and outside source. Existing paths, traversal, unsafe ancestors and observable directory or member replacement are refused. Retained native handles validate completed files, and manifest.json is written last. Interrupted output is incomplete and may be discarded only by its established owner. The operation is not a transaction over repository authority and does not claim protection against an actively hostile operating system or filesystem-wide atomicity.

The versioned diagnostic manifest identifies the certification-source domain, exact member hashes and sizes, completion and separate producer costs. `STATIC_PROJECTIONS_ONLY`, `NOT_RUN`, `NOT_ISSUED` and `UNVERIFIED` distinguish materialization from execution, certification and authenticity. The command never runs Cargo, build scripts or repository providers. Human rendering and JSON serialize the same result; machine errors remain explicit. Issuance prints separate unfiltered-suite and producer-phase diagnostics on stderr while leaving canonical stdout and certificate products unchanged.

**Upgrade a governed project**

Run `fortress upgrade inspect --root PROJECT --format json` to read the exact Standard pin, physical source, canonical state and original authority. Run `fortress upgrade compatibility --from SCHEMA --to SCHEMA` to see the two exact registered capabilities. An installed runtime reader can inspect its own declared shape. Separate readable editions may be incomparable. An unregistered shape, absent reader or undeclared reverse conversion is unsupported.

| Original | Proposed | Supported workflow |
| --- | --- | --- |
| Configuration v2 or v3 at the registered control role | Configuration v4 with original native selection | Generate an exact replacement with `upgrade preview`. It preserves logical bindings and exclusions and makes the existing native default explicit. |
| Qualified draft Standard pin | Distinct draft edition with identical rule documents | Supply explicit exact operations for the manifest and the authored root contract's edition pin. The installed evaluator continues to bind the same rule documents. |
| Exact current profile selections | Another installed, resolver-compatible selection | Supply an explicit configuration replacement. Review the original and target claims, evidence and assessment. |
| A Standard with changed rule documents | Another pinned edition | Compare exact rule bytes and governing relationships. A writer plan is withheld when the installed evaluator cannot establish the new rule meaning. |
| Legacy Rust symbols or pre-anchor finding references | Exact owner-confirmed current identities | Use the existing `identity-migrate` preview and its owner-produced migration plan. Ambiguous or anchored historical references stay original. |
| Historical registered CONTROL layout and locator inputs | Current installed layout | Inspect through the original reader where supported. Retained generations are never rewritten or selected as evidence of a new state. |

Prepare an editions JSON object with `from_bundle` and `to_bundle`, each containing the exact `standard_id`, `edition` and `release_digest` returned by discovery or independently bound to the qualified offline documents. To convert only the configuration shape, use the same edition pin on both sides and omit `--operations`. For an existing-owner identity or contract schema preview, supply --transform identity and leave out the operations file. To preview reviewed edits, supply existing MigrationOperation JSON through `--operations`. Give `--base-selection` the existing original-policy preview format used by `migrate preview`. A preview policy file cannot confer authorization. Set `preview_admission` to `true` in the editions selection to explicitly evaluate the same operations for eligibility under the existing admission model. Mixed changes and previously governed findings retain their respective limitations.

```sh
fortress upgrade inspect --root ./project --format json
fortress upgrade compatibility --from urn:fortress:schema:v3:project-configuration --to urn:fortress:schema:v4:project-configuration
fortress upgrade preview --root ./project --editions editions.json --base-selection original-policy.json --format json
```

Review the proposal's exact operations, historical declaration, four comparison axes, independent profile assessments and authorization requirements. A scoped trusted embedding passes the exact proposed plan to `TrustedMediator` for independent, one-use authorization and MIGRATE application. Use the existing recovery transaction ref after an interruption. Verify the resulting receipt and observe the resulting repository separately. Run new certification for the target source and authority when current assurance is required. Historical evidence remains available under its original immutable generation. There is no stable Standard publication or profile default change in this workflow.

The reproducible `native_edition_upgrade_reuses_review_and_preserves_original_source` integration test demonstrates permission refusal followed by an exact independently reviewed write through the controlled host boundary.

**Python observe command**

The explicit Python mode accepts host-owned registration and worker files outside the candidate repository. Independently select the installed CPython image and its protected runtime-library dependencies. Run the same reviewed worker with the selected interpreter's `-I -S -B --describe-runtime` entry to inspect the runtime descriptor before trusting it. The invocation is `PYTHON -I -S -B WORKER --describe-runtime`. The runtime reference is the SHA-256 of the canonical descriptor without its terminal newline. File digests use the original bytes. The trusted registration fields are recorded in CLI data documentation.

The one-process exchange releases exact source only after the bounded worker emits the expected readiness frame. Linux checks 96 MiB address-space and one second CPU limits. Windows verifies a 96 MiB nested Job commit limit and one active process, with the parent's five-second wall deadline. Hard Windows CPU enforcement remains unavailable in the tested nested configuration. Dependency custody stays with the independently selected host. The worker does not evaluate, import or build the project.

Use the same external lexical registration for explicit test declaration
inspection. Roots are repository-relative directories, or `.` for the whole
repository. The declared default naming profile uses `test_*.py` and
`*_test.py` filenames and the `test` function prefix. Each selected file
uses the existing five-second compile-only exchange. The command never starts
pytest or imports project source. Configuration and hook markers remain
uninterpreted, and importability, dynamic or class-based collection,
execution and coverage stay unestablished. The default naming behavior
was checked on Windows with pytest 9.0.1 and on Linux with pytest 7.4.4.

```text
fortress source-artifacts --observe-python-tests PROJECT HOST_REGISTRATION tests
```

Readiness failure and changed tool or source bytes yield explicit unavailable errors. Successful output carries the exact original source and authority, selected grammar, and scoped lexical observations. Runtime import and call targets, effects and execution remain unresolved. This path contributes no current findings, assessment, grant or certificate. Default source-artifact and PSM behavior stays on the existing paths.

The explicit static import mode reuses this same lexical worker and readiness
frame. It checks an independently pinned external ordered root scope before
dispatch, then rechecks the external scope and host assets after the exchange.
Snapshot Governance supplies the actual-state result and scoped limitations.

**Native integer domains**

Append `--integer-domains` to the explicit Go body or Python scalar command.
Go uses its independently registered integer worker for closed signed int64
bodies. Python uses the reviewed integer edition of the pinned compile-only
worker. Both analyze addition, subtraction and multiplication in the existing
scalar interpreter. Bounds remain conservative. Python reports unavailable
inference when a calculation exceeds the represented signed 128-bit range.
Both version 2 reports encode integer endpoints as decimal strings.
The invocation selects the edition. Omitting the new options preserves the earlier interpretation.

**Exact native source regions**

Run `fortress psm --observe-go-environment-read PROJECT HOST_REGISTRATION
DIRECTORY PACKAGE_PATH go1.22 TARGET_OS amd64` to inspect direct standard Go
`os.LookupEnv` calls under the selected closed Go SDK. Use an independently
prepared native collector and the Go environment-read registration schema.
A positive site records a conditional `environment.read` effect. The command
does not access variable values, assert variable presence, or run project code.
The report preserves unavailable, local and indirect call cases.

The Go command accepts `--source-regions SOURCE_PATH` for a canonical
repository-relative Go file within the selected compiler observation.
Use the same option with `--observe-go-module` for a file selected by
the exact native module, build context, and reachable package traversal.
An inventoried file excluded by that selection remains unsupported.
Source Architecture reports callable declarations and implementation regions
using the same admitted receipt. Module mode also reports verified local import
locations in the selected file. Nominal types require their separate explicit
comparison mode and carry no declaration coverage in this report. The report retains the original authority,
source manifest, current bytes, and native receipt identities. Regions
outside the observed scope remain unsupported.

**Explicit Python lexical observations**

Use `fortress source-artifacts --observe-python PROJECT HOST_REGISTRATION SOURCE_PATH lexical` from a trusted host. The selected path is a repository-relative `.py` file. Use `syntax` for the narrower parser-only result. The mode returns a separate machine-readable observation.

Use `--source-model SOURCE_PATH` on the explicit Go package and module commands,
or `--source-model` after Python lexical, syntax, or static import selection.
This returns the ordinary Source Artifact Model with the selected file's
revalidated native observations when the file has existing Source Artifact
membership. Use the scoped region report for unowned files. Ownership, responsibility, verification and
profile selection still come from their existing inputs. A missing native fact
leaves its coverage unsupported, and the model carries no certification
conclusion. Run `--source-regions` to inspect the producer's availability.

Append `--source-regions` to lexical or syntax mode to inspect the corresponding
Source Architecture region report. Lexical mode can expose observed
declarations and limitations on unresolved imports. Syntax mode records
the narrower syntax-only availability. The same flag follows the root-scope
and digest arguments in imports mode. Dependency evidence then points to the
verified static lookup for each source import. An unresolved lookup retains an
explicit coverage limit. Each report revalidates the exact
source state and retains the native receipt reference.

Keep the host registration, interpreter and exact reviewed worker outside the project. The supplied registration pins the interpreter executable, selected CPython runtime descriptor and grammar. The worker must match the bytes shipped with Fortress. Review the available runtime context and platform limits before launching. See Python worker setup.

**Static Python import inspection**

Use the same independently pinned CPython lexical host with
`fortress source-artifacts --observe-python PROJECT HOST_REGISTRATION SOURCE_PATH imports ROOT_SCOPE ROOT_SCOPE_SHA256`.
Keep the root-scope file outside the repository. Its independently selected
digest is SHA-256 over its canonical JSON bytes, including the exact root order.
A scope is an analysis selection, with no project authority or execution grant.

Use `dependency-intent` in place of `imports` to compare admitted static
dependency edges with authored Module relationships. The selected roots
and exact static origin remain in the evidence. The comparison covers
observed edges and their original governing intent. Runtime import behavior,
absence of a dependency, and full-project conformance remain unestablished.


The scope uses `urn:fortress:host:v1:python-static-import-scope`, schema version 1,
an `inventory` value of `COMPLETE_SOURCE_ONLY`, and one to four explicitly
ordered `roots` relative to the repository. Roots must be disjoint and contain
only admitted ordinary Python source. An incomplete scope, wrong digest or
project-owned host input is refused. Conflicting names, unavailable roots and
unsupported root contents are reported separately from lookup absence.

The report retains the original source, evaluator context, authority and
compile-only lexical artifact. Static lookup can identify a source file or
ordered namespace portions under the selected roots. Missing results are scoped
to that admitted inventory. Empty directories, dynamic imports, runtime
package discovery and from-import member resolution remain unresolved.

**Static Python dependency evidence**

Use the same invocation with `dependencies` in place of `imports` to join
unique authored Module ownership to exact Python file origins under the
selected roots. The versioned result embeds the original lexical/import
receipt and retains separate source, observation and ownership identities.
Coordinates are zero-based byte offsets in the captured source, including
UTF-8 and original line endings. A from-import row describes its base
without resolving its named member. Namespace, missing, unowned and
ambiguous endpoints remain visible. The resulting edges express scoped
source evidence. Runtime behavior, dependency absence, enforcement,
assurance and certification are outside this inspection.

**Python fs command**

```text
fortress source-artifacts --observe-python-filesystem PROJECT REGISTRATION ROOT_SCOPE ROOT_SCOPE_SHA256 [--policy]
```

With `--policy`, the report includes the selected original Module contract and its authored disposition for a modeled hypothetical site. Without the option, the original receipt retains its existing schema and meaning.

The supported operation has one closed literal `pathlib.Path.write_bytes`
shape. A local alternative, unsupported source, missing installed origin or
changed source prevents the conditional projection. Actual project imports,
runtime execution, physical write effects and their upper bound stay unresolved.

```text
fortress source-artifacts --observe-python-environment-read PROJECT REGISTRATION [ROOT_SCOPE ROOT_SCOPE_SHA256 [--policy]]
```

Use the environment-read registration schema to bind the selected source
digest, function, and trusted interpreter. Store the exact reviewed
`python_environment_worker.py` and `python_lexical_worker.py` side by
side outside the project. The supported interpreter descriptors bind CPython
3.13.5 on Windows x64 and CPython 3.12.3 on Linux x64. Admission checks their
exact component hashes and installed definitions.

The result describes the physical source call and the isolated installed
definition separately. Local shadowing, rebinding, dynamic targets, and
unsupported function forms remain explicit. A direct source shape establishes
neither actual runtime import binding nor execution, environment values,
effects, findings, or certification.

To model the conditional read, provide an independently authored, SHA-256-pinned import root scope and place the reviewed `python_env_origin.py` alongside the two source workers. A local alternative or uncertain source scope prevents projection. The optional result keeps runtime execution, actual import binding and certification unresolved.

With the closed import scope, `--policy` displays the original declared Module's effective decision for that conditional site, when the owner and site are established. A missing policy is reported explicitly. The policy report retains the conditional evidence and supplies no application permission.

**Explicit Python scalar inspection**

Run `fortress source-artifacts --observe-python-scalar PROJECT HOST_REGISTRATION`
on a Windows x64 or Linux x64 host with an independently pinned CPython 3.12 or
3.13 installation. Use the matching `python_scalar_worker.py` and
`python_lexical_worker.py` assets beside the installed `bin` directory under
`share/fortress/workers`. Select the absolute paths to both sibling files
outside the project. The installation
must keep the interpreter, libraries and assets under independent trusted
control. The registration and interpreter paths are also absolute and
external to the project.

The separate registration uses
`urn:fortress:host:v1:python-scalar-registration` and schema version 1. Supply
`interpreter`, `interpreter_sha256`, `worker`, `bootstrap`, `runtime_ref` and
`grammar`. The grammar values are `cpython3.12` and `cpython3.13`. Select the
runtime independently from the lexical worker's isolated
`--describe-runtime` descriptor. Its digest uses exact canonical descriptor
bytes without the framing LF. Under `subject`, supply `source_path`,
`source_ref`, `function` and `exact_bool_parameters`. The source path is
repository-relative and the SHA-256 pin binds the exact subject bytes.
List only independently established exact bool parameters in declaration order.
For a zero-parameter function use the empty array. The current worker can
select an ordinary function from a source file with up to sixteen distinct
ordinary definitions. Module-level execution and runtime global call targets
remain unresolved. The receipt pins the worker that established the result.

An admitted body with a conditional output bound appears as `LOWERED` and
`UPPER_BOUND_UNDER_EXACT_INPUT_ASSUMPTIONS`. A body can be lowered while an
inferred domain remains unavailable. Unsupported syntax or scope has an
explicit unavailable disposition. The observation reports unproven runtime
argument types, compile-only execution, and no assessment.

For direct data movement in a Python scalar body, add `--flow` to the
explicit scalar invocation. The original scalar receipt remains available in
the returned envelope. Condition inputs are listed separately from the
unsupported control-influence analysis.

For comparison with an original authored Boolean return requirement, run
`fortress source-artifacts --observe-python-scalar PROJECT HOST_REGISTRATION --contract MODULE ROOT_SCOPE ROOT_SCOPE_SHA256`.
Supply the absolute external root-scope file and independently pinned canonical
digest used for static import scope selection.
`MODULE` selects one top-level lexical module. The registration supplies the
function name and pins its exact path and bytes. Use an empty
`exact_bool_parameters` array. Fortress checks the registration against the
original resolved subject before sending any source to the worker.

The displayed requirement comes from the original Module's captured
`native_function_contracts.json`. Missing, conflicting or unsupported
requirements remain explicit. The result reports a compile-only, bounded
comparison and preserves uncertainty about runtime imports, execution and
certification.

Replace `--contract` with `--contract-call-return` to select the finite
compile-only local call closure. The version 2 report retains its exact
dependency occurrences. Rebinding, missing scope and incomplete closure
remain explicit and there is no target execution.

Use `--call-topology` with the Python scalar command to inspect the exact
admitted lexical call graph. Use `--call-topology EXACT_OCCURRENCE` with the
Go body command after obtaining an occurrence from `--bound-calls`. The
topology distinguishes known directed calls, recursion, and unresolved
targets. The selected language receipt and exact call sites are retained.

Use `--call-sensitivity` with the same trusted call registration to compare
the modeled returned Boolean through the admitted call closure. Supply the
exact occurrence with Go. Python uses the subject and ordered Boolean
parameters from the registration. The report binds the exact dependencies,
shows a paired input witness when the return changes, and withholds
comparisons for incomplete closures. A constant return in this model
provides no assurance about other observations such as effects or timing.

Use `--call-module-boundaries` with the same trusted registration to
inspect original logical ownership for each admitted static call. Supply
the occurrence for Go. The report retains the scoped call graph and
uses the existing CCG comparison for observed cross-Module dependencies.
Unowned endpoints and incomplete call closures remain explicit. A
comparison with an empty record set provides no absence guarantee.

**Native program command**

Use `fortress realized-bfg --compose-abrupt-program-events PROJECT REGISTRATION SHA256`
with host-owned registrations for the explicitly selected Go and Python
workers. The report retains the original source and binds static control
exits to exact body occurrences. The Go edition requires a compiler-resolved
predeclared panic with one string literal. The Python edition admits a bare
raise in the existing closed ordinary function scope. The selected Python
Boolean parameter model describes ordered analysis premises. Exact scalar
expressions and local values can establish one branch when the guard is reached
within the admitted model. Competing values retain partial coverage. Shadowed Go
names, unsupported operands or handlers, and unestablished source ownership
remain unavailable. The report records no named exception, recovery, retry,
runtime effect reachability, checkpoint fulfillment or process exit.


Use `fortress information-flow --compose-program-flows PROJECT REGISTRATION SHA256`
to inspect selected Go and Python source-site transfers and finite returned-value
sensitivity on the same original source as the standard Rust information-flow
result. Python registrations may select an exact ordered Boolean input model for
this command. The report identifies lexical parameter models separately from
zero-argument links. The command requires the same declared repository that ordinary
`information-flow` requires. Empty data edges and an invariant Boolean result
supply no native sink classification, proof of noninterference or assurance.


Inspects up to eight selected Go and Python callables from one original source and authority. The command validates the exact external selection and shares one immutable source capture across the pinned collectors. It revalidates that capture before publishing the existing Program Semantics bodies. A constant Boolean result uses the existing bounded domain analysis. The response retains the original producer context and source evidence, with coverage limited to the selected declarations and runtime execution unobserved.

**Native return command**

Serializes the same typed original native return observation for both language
commands. It retains the exact source and governing authority even if the
subject is unavailable. Each linked comparison preserves its separate native
scope, exact declared owner, original intent, and static return bound.

**Go workspace command**

The Go body command accepts `--bound-calls` with an explicitly pinned
collector built from the matching native worker. The command reports exact
call sites and target body availability. The ordinary Go body and return
sensitivity modes retain their existing contracts.

Use `--call-return exact-occurrence` on the same Go body command and host
registration to inspect a Boolean return table for an occurrence reported by
`--bound-calls`. The first parameter is the low bit in table order. The table
covers only the selected closed scalar model. Missing bound bodies and cycles
remain unavailable.

Use the existing Python scalar host registration with --call-return to inspect
finite Boolean returns for a selected local call closure. The call mode
requires the current pinned scalar worker and its matching bootstrap.
Unresolved lexical scopes, mutable targets and unsupported arguments are
reported with the exact source binding.


The existing candidate `--native-inspection` option accepts
`urn:fortress:host:v2:native-candidate-inspection` with `schema_version` set to
`2` and `analysis` set to `FINITE_CALL_RETURN`. The same independent Go or
Python host selection pins the exact postimage. Edition 1 descriptors retain
their original finite single-body sensitivity behavior.

A version 3 `--native-inspection` descriptor selects `ORIGINAL_CALL_DEPENDENCIES` for the retained overlay. The projection inspects native Go or Python calls in the exact proposed source. It uses original dependency intent when the governing graph and authority agree. Changed authority or governing graph makes the projection unavailable. The overlay stays unapplied and carries both source identities.

A version 4 `--native-inspection` descriptor selects `INTEGER_DOMAIN` for
the retained overlay. Both independently configured workers use the same
integer semantics as the matching current-state inspection. The report
identifies the exact selected postimage and both governing authorities.
It supplies the candidate's conservative result bounds or an explicit
unavailable disposition. The report establishes no comparison, execution,
applied change or actual certificate.

Use `fortress psm --inspect-native-return-coverage PROJECT REGISTRATION SHA256`
to include every bounded original native return requirement alongside the selected
comparisons. The version 2 report distinguishes a declared requirement whose
subject was omitted from the selection, conflicting declarations for the same
slot, and a selected subject without a supported comparison. Each declaration
retains the owning Module, original file digest and required value. Missing
governance, unsupported territory and invalid documents produce an unavailable
inventory. Only original governed discovery can report an empty inventory.
The report does not establish whole-program coverage, runtime behavior or certification.

Use `fortress psm --compare-native-program-returns PROJECT REGISTRATION SHA256`
to compare the same selected callables against exact original authored
Boolean return requirements. It uses the same external registration and
native worker admission as selected body inspection. Each result identifies
its declaration, original source and authority, exact evaluator context and
the supporting authored document when available. Missing ownership or
requirements, conflicting ownership, invalid documents and an unresolved
static bound remain visible. The comparison analyzes only selected bodies.
It leaves project execution, canonical enforcement and certification outside
the assessment.

Use `fortress psm --compose-program-model PROJECT REGISTRATION SHA256` to
inspect the ordinary Rust Program Semantic Model and selected Go or Python
bodies over a shared repository capture. The report references the exact
Rust v6 artifact by digest. Use ordinary `fortress psm` to inspect that
artifact. The native component retains individual producer contexts and
explicit selection coverage. Cross-language calls and full project
conformance remain unevaluated.

Use `fortress semantic --compose-program-domains PROJECT REGISTRATION SHA256`
to inspect the existing Rust domain result and static scalar bounds for
selected native bodies. The report retains the source, authority, producer
context and input assumptions for each selected declaration.

Use `fortress semantic --compose-program-calls PROJECT REGISTRATION SHA256`
to inspect finite local call closures for selected Go and Python bodies.
Each completed result retains the exact body occurrence, ordered Boolean
valuations, and admitted dependency occurrences. Recursive or incomplete
closures retain explicit limitations. Python remains a lexical inspection,
and the report keeps runtime execution and project conformance separate.

**Native environment command**

The pinned v5 workspace path uses a distinct [host registration](_data/go_collector_schema_v5.json) and worker flag:

~~~text
fortress psm --observe-go-workspace-v5 PROJECT HOST_REGISTRATION go.work example.test/beta windows amd64
fortress source-artifacts --observe-native-go-workspace-v5 PROJECT HOST_REGISTRATION go.work example.test/beta windows amd64 --source-model beta/beta.go
~~~

Its receipt binds static call sites to physical caller source. It does not produce the ordinary Program Semantic Model or certify the project.

The pinned v5 registration also supports the ordinary PSM and Snapshot audit paths:

~~~text
fortress psm --compile-go-workspace-v5 PROJECT HOST_REGISTRATION go.work example.test/beta windows amd64
fortress audit PROJECT --go-workspace-v5 HOST_REGISTRATION go.work example.test/beta windows amd64 --format json
~~~

The PSM command returns schema v7 with Go package, symbol, call, and shared topology facts. Both routes require the same exact-source host binding and refuse mismatched Module ownership or implementation edges.

The complete authored Go suite can now produce a typed Go Certification execution record with its pinned tool, package list, exact source and authority, selected-file mapping and individual governed Test outcomes. The ordinary certify command has not yet admitted that record.

The complete authored Go workspace observation now prepares a separate, source-bound Certification Test inventory before execution. It slices each pinned module-pattern `go list` output into its original package records, reconciles every registered Test observer against the native selected files and exact Snapshot bytes, requires complete authored Test governance, and returns the ordinary Certification subject, source-view and authority identities with the governed declaration locations. Later execution must match this preparation; it does not itself establish Test ownership or issue a certificate.

**offline verifier v1.txt**

Embeds the exact standalone public Python consumer from Testing as an immutable CLI resource. Regenerate this byte-for-byte copy from `testing/_code/verify_bundle.py` when that consumer changes. The CLI regression gate rejects drift; the adapter executes these reviewed bytes in isolated Python, never a candidate repository script. This resource introduces no second implementation or authority.

**python worker schema v1**

Versioned host registration for the independently selected interpreter. The schema requires an absolute host interpreter and worker path in production. The executable SHA-256, runtime descriptor hash and exact grammar identify the selected binding. The worker path must contain the reviewed implementation shipped with the running Fortress executable.

**python lexical schema v1**

Versioned Python lexical observation envelope. It records the exact source, context, authority, selected interpreter, registration and resource profile. The nested Source Architecture report retains syntax, scope, module validity, source spans and explicit runtime limitations. This shape is an observational projection, with no portable authority or assessment meaning.

**program flow composition v1**

Defines the canonical Rust information-flow reference and selected native source-site
data transfers and finite Boolean return comparisons. Native rows retain their own
body occurrences, producer contexts and coverage. The report exposes no independently
established native classification, full control influence or cross-language propagation.

## Constraints

Command execution is process-local; repository audit state is loaded for one invocation and no persistent job state is created.

Malformed input, unsupported operations, invalid repository state, or evaluated rule failure returns non-success with an explicit diagnostic; no failure becomes a certification claim.

See [local development installation](./_data/install_guide.txt) for verified portable archives, the VS Code extension, and offline assurance verification.

The overlay command evaluates exact immutable proposals and inspects post-write agreement without applying source changes. RPC v5 exposes complete preloaded proposal fields with bounded paging. Hypothetical outcomes remain PROPOSED, never actual certification or permission; CLI records cannot recreate external grants or execution proof.

`fortress query findings . --format json` pages retained finding records and their recorded enforcement. Protocol v5 advertises this optional query through `finding_inventory`. Existing editions and query kinds keep their prior wire meaning. The inventory supplies a matching source file digest only when the selected subject equals the newly observed source. A missing digest leaves source navigation unverified.

Unsupported commands and options return non-success; audit succeeds only when every evaluated mandatory rule passes; non-applicable rules are reported separately from PASS; progressive check may accept visible baselined or explicitly excepted residue without labeling it PASS; baseline never grows during ordinary validation; semantic inspection renders authored ALLOW entries as authorizations rather than conformance results and preserves existing coverage/uncertainty boundaries; `certify` returns success only for a truthful full-profile PASS based on current local execution; JSON and human output remain deterministic; no command labels static realization as executed evidence or a digest stamp as an authenticated signature.

Portable evidence commands consume already-retained products:

```text
fortress bundle export . --output portable-evidence --predicate-type https://OWNER/assurance/v1
fortress bundle export . --state captured-state.json --output portable-state --predicate-type https://OWNER/assurance/v1
fortress sarif . --generation sha256:EXACT_GENERATION --output findings.sarif
fortress sarif --audit retained-audit.json --output diagnostics.sarif
fortress bundle verify portable-evidence --predicate-type https://OWNER/assurance/v1 --format human
fortress bundle verify portable-state --predicate-type https://OWNER/assurance/v1 --current-state independently-captured-state.json
python -I -B testing/_code/verify_bundle.py portable-evidence --predicate-type https://OWNER/assurance/v1
```

Choose an owner-controlled predicate URI explicitly; no public namespace or issuer is assumed. `--generation` and `--selection` are exact alternatives, and `--state` admits an explicitly captured StateView3. Ambiguity, missing historical metadata and unsupported versions are errors or incomplete results, never latest-PASS fallbacks. Independently supplied `--expected-subject`, `--expected-context`, `--expected-authority` and `--expected-profile` distinguish reference agreement from unknown current freshness. Integrity verification does not authenticate a producer or prove execution, semantics or authorization. SARIF is a lossy finding/diagnostic view, with no assurance gate authority.

Capture state files outside the observed repository to avoid changing the subject while capturing it. `--current-state` compares independently supplied original references without running capture or analysis; it is mutually exclusive with individual expected references. `sarif --audit` projects explicit retained diagnostics; optional matching declaration and authority files add claims and rule metadata. Missing declarations never imply passing claims. Output destinations must be new; commands do not overwrite evidence or repair inputs.

Protected authority inspection uses `authority capture`, `authority preview --from snapshot --to snapshot --base-selection file`, and `authority inspect --decision file`. Preview has no external authorization mechanism or write mediation. Explicit selection is required; owner-approved public defaults are not inferred.

`explain <decision-digest> --decision <receipt>` and `serve --stdio --decision <receipt>`
preload up to sixteen immutable decision receipts into the existing paged explanation
service. The existing v1/v2 protocol, request IDs, cancellation and bounded cursors
are unchanged. Reading a receipt performs no grant verification or semantic analysis;
recorded approval and host-coverage claims remain unverified provenance.

A successful preview exit means the report was rendered. It does not authorize
application, publication or installation; those require the independently trusted
host context and all reported decision premises.

Finding lifecycle operations produce read-only proposals and reviews:

```text
fortress baseline capture .
fortress baseline create . --format json
fortress baseline review . --from original-state.json --to current --format json
fortress baseline prune . --from original-state.json --to current --finding sha256:EXACT_FINDING --format json
fortress exceptions create EX-APP-0001 sha256:EXACT_FINDING --authority owner-reference --rationale "Scoped reason" --review-at 100 --expires-at 200 . --format json
fortress exceptions review . --to current --assessment-time 100 --format json
fortress exceptions retire EX-APP-0001 --rationale "Explicit retirement reason" . --format json
```

Retain the captured original comparison input and proposal outside the governed source tree so saving a report does not change the compared subject. New baseline proposals bind original eligible findings and refuse replacement. Prune proposals select only supported comparable retirements and retain every unresolved entry. Review distinguishes PRESENT, RESOLVED, SUBJECT_REMOVED, NOT_OBSERVED, POLICY_RETIRED, SCOPE_EXCLUDED, AUTHORITY_INCOMPARABLE and IDENTITY_AMBIGUOUS. Explicit review time is a nonnegative exact integer; missing time never implies an unexpired exception.

These commands do not write active governance. The installed CLI cannot synthesize a grant; `--apply` reports AUTHORIZATION_REQUIRED. A trusted host must consume the protected exact-postimage interface. Legacy entries without original anchors require explicit reviewed migration rather than manufactured proof. An exception proposal, local file or approval URL remains an unverified reference and does not suppress a current violation.

Retained retirement records can be inspected without comparison or analysis using `fortress explain sha256:EXACT_RETIREMENT_RECORD --retirement retirement-records.json` or `fortress serve --stdio --retirement retirement-records.json`. Existing protocol versions 1 and 2 and bounded evidence paging are unchanged. Recorded outcome and authorization provenance remain visibly unverified at this inspection boundary.

For newly governing policy, supply an existing migration-operation array containing exact preimages and proposed authority bytes. Keep the operation, review, and report files outside the governed source tree.

```text
fortress baseline admission . --operations policy-operations.json --format json
fortress baseline admission . --operations policy-operations.json --projection target-state --format json
fortress baseline admission . --operations policy-operations.json --history original-states.json --review review.json --base-selection base-policy.json --format json
fortress explain sha256:ASSESSMENT_REF . --proposal admission-assessment.json --format json
```

Each review uses the assessment's `assessment_ref`, the exact finding identity,
one of `ACCEPT_EXISTING`, `REMEDIATE`, `REJECT`, `DEFER`, or
`UNRESOLVED`, and a rationale. Acceptance also needs an external grant
citation. Missing and expired time-bound reviews cannot authorize changes.
The installed CLI returns a proposal. The migration interface requires
independent original-history selection and authenticated grants for the exact
reviewed operations. Ordinary inspection, audit, and certification preserve
raw violations and cannot infer authorization from a retained review.

Retain the exact `target-state` projection separately for later comparable
retirement. `baseline prune --from <target-state-file> --to current --finding <id>`
uses the same retirement proof rules for an admitted identity. Retirement
preserves the original record and prevents a later occurrence from receiving
that historical treatment. Mixed implementation and governing changes are
ineligible for automatic admission. Changes in Standard meaning, evaluator,
visibility, or incomplete scope remain unresolved when the existing comparison
cannot isolate the new requirement.

Readable checkpoint proposals use the explicitly prepared immutable authoring context:

```text
fortress behavior-author --schema
fortress behavior-author ./workflow --feature AF-WORKFLOW-0001 --checkpoint CHK-START=sample::entry --checkpoint CHK-AUTH=sample::authorize --checkpoint CHK-MUTATE=sample::mutate --checkpoint CHK-END=sample::entry --return CHK-END --format json
fortress serve --stdio ./workflow --behavior-authoring
```

Protocol v4 adds typed behavior_author parameters (feature, checkpoints, optional returns). Versions 1–3 reject that newer method and retain existing meanings. Preparation is explicit; requests over the loaded context do not start analysis. Schema guidance does not prepare source. The preview is PROPOSED and does not accept, write or authorize a declaration. Entry/return selectors are unique qualified names or canonical symbol IDs; ambiguity is an error. Canonical v3 contracts bind the exact context and require normal Module-owned intent and coverage validation. Requirement-to-test bindings and execution evidence remain separate.


Migration preview and inspection are read-only by default:

```text
fortress migrate preview --root ./project --operations /outside/project/operations.json --format json
fortress migrate preview --root ./project --operations /outside/project/operations.json --export
fortress migrate inspect --plan /outside/project/plan.json --format human
fortress migrate apply --root ./project --plan /outside/project/plan.json --storage-root /same-volume/external/ops --format json
fortress migrate recover --root ./project --plan /outside/project/plan.json --transaction EXACT_TRANSACTION --direction rollback --storage-root /same-volume/external/ops --format json
fortress migrate inspect --receipt ./project/__fortress/records/migrations/EXACT_DIGEST.json --format json
```

Operations are a bounded array of `CREATE_FILE`, `REPLACE_FILE`, `MOVE_PATH`, or `DELETE_OWNED_FILE` records. Exact byte arrays and readable repository-relative paths require no manually extracted hashes. See the [Migration Governance guidance](../engine/migration_governance/README.md) and its operations example. Preview produces MigrationPlan v1 with canonical operation ordering, exact source/state references, validation facts, transition and authorization requirements. Human output renders the same retained plan. `--export` is an explicit write of the reviewed proposal to the registered proposals family; it does not apply source operations.

Application is explicit, rechecks the complete reviewed target and current preimages, and reports an owned transaction reference after allocation. Recovery requires that exact plan, external storage and transaction. `resume` rechecks authorization; `rollback` verifies original bytes and preserves independent edits as conflicts. Neither mode runs project build scripts. A completed receipt is historical application evidence, not certification or present freshness; undoing a completed migration requires another reviewed plan.

The installed CLI supports unprotected initially ungoverned edits, exact no-ops and the separately reviewed initial-bootstrap boundary. It has no production external grant validator. For governed application, an embedding must supply `CanonicalMigrationAuthority` with the trusted original policy and the existing independently authenticated validator. `--base-selection` is allowed only for preview, and repository-authored JSON can never configure an application grant. Finding-governance maintenance additionally requires the existing RATCHET owner's process-local `GovernanceProposal`; retirement proofs remain bound to their original pre-maintenance state. Existing `migrate-identities` previews now use identity-migration v2 with a physical source reference; its trusted-host application routes through the same writer. CONTROL layouts 1–5 and historical generation manifests remain readable; current publication uses layout/generation v6.

External storage must be on the repository's native volume and outside the repository. The existing `FORTRESS_EXECUTION_STORAGE_DIR` default is reused; a cross-volume default is rejected before source mutation. Journals, locks, staging, original bytes and recovery material stay under OPS and are retained after interruption. Incomplete migration state blocks fresh native and Python current-source certification; historical/offline inspection remains available. Version 1 qualifies cooperative process-crash recovery over regular files and safe hard-link support. It does not promise filesystem-wide atomicity, arbitrary power-loss ordering, hostile-writer exclusion, ACL preservation or recursive directory transactions.

For finding-governance identity normalization, a trusted embedding supplies the existing identity owner's process-local plan as `identity_plan`; lifecycle admission checks exact source and edits, preserves baseline/history structure, and forbids rewritten current anchors. It remains separate from authorization. The generic CLI accepts neither serialized identity plans as grants nor arbitrary governance replacement as normalization. Retired identity-preview v1 output must be regenerated from the exact repository before use.

Explicit static projection construction uses a new external output directory:

```text
fortress projections ./project --output-dir /outside/project/new-projections --format json
```

The parent must exist and the destination must be new, ordinary and outside the repository. Completion publishes a versioned manifest after all canonical static members and source reobservation. Human output renders the same result. This command performs source analysis without Cargo tests, project build scripts or providers. It issues no certificate and authenticates no producer. Phase measurements are diagnostics on stderr during certification; canonical certificate bytes retain their existing meaning. Restoration checks the selected certificate and independent cold projection sets before accepting local materialization.

Maintainers can review exact upgrade compatibility, migration plans and recovery through the existing command and host interfaces. Upgrade workflow

Pinned native compiler observations use the existing read-only CLI.
