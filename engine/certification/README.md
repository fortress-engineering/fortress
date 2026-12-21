# Certification

## Purpose

Certification establishes whether sufficient current evidence supports every obligation in an exact certification profile for an exact repository source snapshot.

## Responsibility

Certification constructs immutable content-addressed evidence nodes including derived defeaters, validates their dependency DAG, binds current rule proofs and executed verification to obligations, evaluates deterministic certification status, projects Intended and Realized behavior into the Verified BFG, and validates immutable assessment manifests and exact selection indexes.

## Scope

### Includes

This Module owns current Evidence Graph v2 while retaining v1 schema compatibility, Certification Profile and result v1, distributed Verification Binding v1, assessment generation manifest v6 with retained v1-v5 readers, selection index v1, source-snapshot exclusion identity, test execution and defeater evidence semantics, affected-evidence closure, and Verified BFG v1.

### Excludes

This Module excludes semantic re-analysis, signatures, trusted issuer identity, timestamps, Git attestations, remote evidence, grades, hosted orchestration, badges, and claims that trusted assertions are mechanical proofs.

## Rationale

Certification separates immutable evidence/certification production from its parent-local conformance evidence.

Testing consumes synthetic and live evidence inputs without becoming Certification authority or authoring aggregate status.

## Semantics

Certification Code defines content-addressed evidence nodes and DAG validation, certification aggregation, source identity, executed-suite evidence, distributed binding validation, affected closure, and Verified BFG projection.

The implementation consumes one stabilized source identity, one already-compiled semantic artifact stack including current CCG-bound Reference Resolution and Module semantic-conformance projections, canonical semantic defeaters, the resolved assurance requirement manifest, applicable rule results, one canonical local Rust suite result, and distributed Testing bindings before building evidence nodes in dependency order. Semantic rule evidence depends on its scoped defeater nodes, freshness failures produce defeating evidence without changing obligation status algebra, non-applicable rules are not mislabeled as conformance proof, and unsupported applicable claims remain missing evidence. Missing assurance evidence is reported as `REQUIRED_EVIDENCE_MISSING` without rewriting an upstream semantic `UNKNOWN`.

**Application**

The application composer can receive existing Information Flow per-sink rule projections with exact selected project/Module scope. It preserves raw truth, original findings, canonical defeaters and transformation assumptions in declarations and assessments, and retains the same inputs for portable replay. It does not rerun flow semantics or admit editable authorization claims.

Composes existing typed semantic and rule results using Standard-owned application-assessment-policy v1. Scope references bind premises separately when call edges are shared across claims. Required claim identities come from effective authored authority, independently of result enumeration. Native profile defaults and existing full implementation qualification are unchanged. Supported static leaves are reconstructible from exact binding, raw claim and original premise; they remain UNVERIFIED local provenance. Unknown/failed applications are valid reporting results and require no fabricated RustSuiteExecution.

Manifest v3 pairs with layout v3 and adds APPLICATION generations with recomputed exact profile/scope/context selection keys. Editions v1/v1 and v2/v2 retain their original bytes and digest meaning; unrelated index selections are preserved.

Static premise payload identity is SHA-256 of JCS `["static-claim-premise-v1", binding, SHA256(JCS(raw_claim)), upstream_premise_ref]`. Metadata identity separately binds every evidence field. The trusted expected artifact manifest prevents omission of required immutable projections. Reporting dimension rule membership is explicit immutable Standard policy; PROGRAM_SEMANTICS remains Module policy truth, with registered semantic rule checks reported separately.

Unknown, nonapplicable and authorization records emit observation-only metadata, never synthetic absence proof. Known unavailable premises have an explicit UNAVAILABLE proposition. Native semantic evidence is scoped to the complete upstream claim instance, including selector, policy, ProgramContext and governed-universe binding.

**Provider inputs**

Declaration scope observations consume generic Standard-owned exact metadata and independently supplied current inputs. They preserve canonical declaration-v1 truth and cannot be parsed as application AssessmentEvidence. GenerationManifest5 uses ControlLayout5; retained v1-v4 readers keep their original digest meanings.

**Bundle**

An in-toto Statement v1 uses `_type=https://in-toto.io/Statement/v1`, a SHA-256 source subject and an explicit caller-selected HTTPS predicate URI ending in `/v1`. No default publication namespace, license, signature, issuer, approval or registry is selected. The consumer must independently supply the expected predicate URI. Namespace selection does not authenticate ownership.

The predicate binds the complete manifest digest, source/context/authority and selected profile composition. Unsigned authenticity and assurance remain UNVERIFIED. Independent integrity means that public bytes, required references and the **declared** proof/assessment algebra agree. It does not establish producer identity, actual execution, semantic correctness, authoring completeness, external authorization or current-source freshness. A producer can rewrite an entirely unsigned record; hashes are not a trust root.

Native certification checks also bind the source observation, Standard authority, original profile definition, obligation support edges, trusted-assertion closure, aggregate verdict and summary counts. Application-only graph profiles bind the exact application assessment composition. A consistent digest inventory cannot excuse disagreement among these public records.

StateView3 retains an application replay observation using existing EvidenceGraph2 semantics. StateView1/2 and earlier CONTROL generations retain their original identities and readers. An application-only record does not acquire implementation certification. A historical declaration/assessment pair without original replay inputs remains incomplete; the exporter never reconstructs it under current authority.

Offline consumers read only listed members. Admission limits are 32 MiB per artifact, 128 MiB aggregate, 128 artifacts, 64 JSON nesting levels and bounded proof/provider inventories. Optional ZIP input is read without extraction and rejects unsafe names, links, duplicate identities, encryption, excess depth/size or expansion. These are resource-safety limits, not performance certification thresholds.

Future distribution, extension, pilot and Standard release consumers must qualify their readers against these schemas, independent replay vectors, exact subject/profile/context binding and projection losses. Migration must preserve historical digest algorithms. Future identity/signature consumers may authenticate these bytes but cannot infer execution or semantic correctness from a signature. State comparison uses explicit original bindings and supported evidence; a new envelope or historical verdict is not implementation improvement or permission.

Original identity recipes remain separate from public JCS. Native source identity hashes repository-relative UTF-8 paths in stable order, framing each path and original content with its unsigned 64-bit big-endian byte length. The source-observation contract selects the inventory; machine paths and timestamps are excluded. Local quality source fingerprints use their own domain and must not be substituted. Original ProgramContext identity hashes its exact pretty JSON plus LF, retained as `program_context_utf8`. Original Standard identity hashes length-framed `standard_manifest`, raw manifest bytes and sorted rule path/raw-byte pairs. EvidenceGraph2 node identity hashes compact original JSON with ordered fields `kind`, `subject`, `result`, `inputs`, `producer`, `producer_semantic_version`, `evidence_class`, `payload`, excluding the node ID; original payload maps use UTF-8 lexical ordering. The public consumer verifies these retained recipes independently while artifact `jcs_digest` values always use RFC 8785. A public digest does not upgrade historical authority or authenticate original inputs.

The qualified Microsoft SARIF Viewer 3.4.5 experiment accepted nine producer vectors and retained identities and properties. Its display converts non-failure `none` levels to note/warning and shows the first observed code flow in the details pane. Exported SARIF retains every supported flow and reports these presentation losses. Empty or hidden UI rows cannot establish conformance. Research timings and machine conditions are separate diagnostics, with no latency certification threshold.

Bounded behavior owner projections enter compose_application_with_semantic_rules independently of FLOW. Exact context and selected project/Module scope are validated before ordinary RuleCheck proof leaves and obligations are composed. Raw static verdicts, progressive disposition and assurance remain distinct. Conditional FLOW annotations cannot prove checkpoint execution, while separate provider execution evidence cannot replace static path completeness. Public offline verification checks the recorded source/context/identity and reporting closure without asserting semantic correctness, producer authentication or runtime execution.

The shared Certification obligation evaluator accepts a typed controlled Go suite record through a separate Go entry point. It validates the complete sorted package/Test inventory and individual outcomes, emits distinct Go suite and Test evidence nodes with the exact native report and source-binding digests, and preserves the existing Rust record and provider path. A separate controlled Go provider normalizer preserves each native Pass/Fail/Skip result, exact execution inputs, and the complete governed inventory in the shared Evidence DAG. The repository Certification preparer and ordinary CLI still require Go evidence admission before they can issue an ordinary Go conclusion.

Maintainers author schemas; the Standard owns profiles; Testing Modules author bindings; Fortress derives evidence and certification artifacts.

Schemas preserve evidence authority class, content identity, dependency provenance, exact status algebra, and separate intended, realized, and verification dimensions.

## Constraints

All state is process-local and deterministic. Node IDs are SHA-256 over canonical node bodies excluding their IDs, while historical validity and current-subject freshness remain distinct conclusions.

Missing references, digest corruption, cycles, invalid bindings, unsupported authority, or noncanonical ordering return typed errors; valid negative evidence becomes FAIL, prior-subject evidence becomes STALE, insufficient evidence becomes MISSING, and status precedence is `INVALID > FAIL > STALE > MISSING > PASS`.

All schemas are canonical JSON Schema 2020-12 documents with unique registered identities.

Incompatible semantic changes advance schema versions rather than silently changing persisted evidence meaning.

Certification never changes upstream semantic conclusions, never treats a defeater as authored policy or as a replacement for raw failure, never treats CI configuration as execution, never allows ignored or filtered tests to satisfy full evidence, and never hides stale, missing, invalid, unsupported, or trusted inputs behind a top-level PASS.

**Provider evidence**

Provider evidence reports tool facts separately from source declarations, evidence sufficiency and certification conclusions. Normalization and a valid schema do not authenticate a producer. A successful invocation can contain failed tests or analysis findings; a failed invocation does not say that every individual test failed. Accepted verification failure produces `NOT_SATISFIED` with `EXECUTION_FAILED`, without inventing a Module `SUPPORTED_VIOLATION`.

Module Contract4 adds `external_verification: "SUCCESSFUL_EXECUTION"` to an existing Feature Requirement. Its `tests` list may be empty only with that explicit intent. Contract2 and Contract3 retain their nonempty governed Test ID requirements. CCG2 projects native verification intent separately from source-observed test support and never invents stable Test IDs for native test names. A local Testing Module still explicitly verifies its real parent Feature.

Authored `__fortress/governance/verification_bindings.json` maps those real Requirement identities to a provider, invocation scope and uniquely resolved native selectors. The compiler derives every external obligation from the CCG before reading bindings or imports. Missing bindings, missing reports, ambiguous selectors and two selected matching runs cannot erase obligations or select a newest green result. Existing governed Test IDs and original native package/target/qualified names use separate explicit namespaces.

The initial adapters are the existing controlled Cargo record, bounded JUnit XML and single-run/single-invocation SARIF2.1.0. Cargo retains the original unfiltered execution and inventory guarantees. An unsuccessful aggregate leaves individual outcomes unknown rather than falsely marking every test failed. Its older missing binary, argv and environment details remain unknown. The common Cargo record is additionally retained as an Observation in the Evidence DAG; it grants no new authentication or replacement qualification authority.

JUnit uses an explicit companion manifest for independently enumerated inventory, filters, attempts and actual process status. A missing companion yields observations only. The implemented XML1.0 subset rejects DTDs, namespace declarations, duplicate native identities, duplicate or mixed terminal elements, invalid declarations and malformed entities. Unknown extensions, retry metadata, disabled members and inconsistent aggregate counts withhold complete-run support. Lack of retry metadata does not invent an attempt count.

SARIF imports retain tool/rule/invocation scope, invocation status and positive findings separately. Empty results are not an independent rule inventory; missing results are unavailable. Unresolved external properties, extensions, overrides and suppressed or noncurrent results retain limitations. No external properties are fetched. These analysis observations cannot replace ExecutedTest evidence or Fortress StaticProof and cannot prove a Module semantic absence proposition.

The normalized envelope binds original payload bytes, exact metadata, native inventory, complete execution descriptors and explicit limitations. A complete retained test run requires nonempty independently enumerated inventory, known unfiltered selection, all members enabled and present, exact single attempts, no retry metadata and known terminal outcomes. Inventory accounting and invocation success are separate propositions. Shared ternary ALL/ANY preserves accepted failure versus missing support; an unknown premise cannot manufacture a successful proof.

The host injects acceptance separately. Retained execution reuse requires the exact independently supplied current binary, tool, ordered argv, directory, input and environment dependency descriptors, with no unknown dependency. Otherwise a genuinely fresh run is required. A producer name, local configuration file, timestamp, cached green status or serialized freshness marker is insufficient. Local unsigned reporting remains `UNVERIFIED`. The explicit CLI host-admission format cannot assert authentication or construct fresh execution receipts; policy files physically within the candidate repository are refused.

Registered native execution requires an explicit physical-project trust grant for the exact registered command before invoking its trusted executor. The executor owns bounded capture and process-tree supervision through OPS. Source, ProgramContext, inventory, physical project identity and executable bytes are checked before and after the run. Unresolved child records, drift, malformed output and incomplete storage cleanup cannot mint the opaque single-use fresh receipt. Operational and resource failures remain errors rather than software-policy findings.

ControlLayout4 registers required authored bindings and the closed nonrecursive import pair `__fortress/evidence/imports/<envelope-sha256>/{envelope.json,payload.bin}`. Loading selected imports verifies exact content identities and reconstructs normalized metadata from original bytes. It does not execute project code or grant trust. The selected EvidenceInputSet binds all selected envelope/payload/inventory identities to source, context and authority, including unavailable members. Availability does not change its identity or the declaration. Deleting cached bytes withholds support while retaining known requirements and selections.

Assessment2 binds that evidence-input digest. StateView2 carries the complete input set and native selection provenance. GenerationManifest5 binds ControlLayout5 and the exact application evidence-input context. Historical assessment, StateView, layout and generation schemas remain retained with explicit readers and unchanged historical digest contracts; StateView1 cannot reinterpret Assessment2 or new execution-failure metadata.

`fortress evidence junit|sarif payload [--manifest path] [--output path]` emits canonical observations without executing project code. Keep the exact original payload alongside the canonical envelope when retaining the closed import pair. `fortress assess [path] --evidence-inputs selection.json [--provider-policy host-policy.json]` assesses the explicit selection; no supplied host admission means no implicit trust. Declare, State View and `fortress certify` accept the same explicit selection options. Host policy must reside outside the physical candidate project. Unknown execution dependencies require a fresh receipt from the registered execution API. Retained JSON cannot supply one.

For a Requirement with external verification, certification needs both the declared native Test coverage and the independent external decision. A passing suite cannot cover missing external evidence. A supported external execution failure defeats the Requirement even when every local Test passes. The Evidence Graph links the external decision to the exact profile assessment. Bundle replay checks the selected members and supporting reports without authenticating the producer or renewing execution freshness. Evidence from Python tests does not add Python program-semantics support or establish absence of arbitrary effects.

Input and canonical provider documents are bounded at 32 MiB, with 100,000 records, 10,000 authored selectors, 1,024 selected imports and a 64 MiB conservative normalized metadata charge. XML depth is bounded at 64, events at one million, attributes at 256 and attribute/native-name bytes at 64 KiB. JSON depth and token limits apply before typed traversal. Aggregate selected inputs and generated proof metadata also have bounded admission. Allocation charges are resource controls, not measured RSS or performance claims.

The independent standard-library replay consumer imports no Rust normalizer or evaluator. Twelve manual protocol controls and 32 frozen XML/SARIF vectors exercise positive, negative and uncertainty cases through the real native CLI. Expected outcomes precede native CLI comparison and distinguish synthetic host premises from actual execution. The separate native demonstration executes a real Python unittest assertion at its original source paths without fake native Test IDs. The mandatory `PROVIDER_EVIDENCE` gate certifies protocol correctness, not speed, population precision, false-positive rates or independent human adjudication. Full real-world external assurance remains a separate research question.

Primary format references are the [OASIS SARIF2.1.0 specification](https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/sarif-v2.1.0-os.html), [JUnit reporting documentation](https://docs.junit.org/5.12.0/user-guide/) and the [pinned quick-xml0.42 Reader API](https://docs.rs/quick-xml/0.42.0/quick_xml/reader/struct.Reader.html). JUnit report dialects vary; the bounded subset above is explicit rather than a universal interchange claim.

Automated qualification scope is a separate typed observation attached through `ConformanceDeclaration::qualification_scope`. The caller supplies independently admitted tool metadata and every current input identity; copying the report inputs is not independent validation. This observation preserves declaration-v1 bytes, application truth, profile satisfaction and proof leaves. It explicitly reports TOOL_CAPABILITY_METADATA, application_evidence=false and UNVERIFIED authenticity. A tool benchmark cannot prove application execution or promote Standard defaults.

Portable exports retain original source/context/authority/profile meaning and public proof dependencies. An independent offline Python consumer verifies integrity and conditional public assessment algebra; unsigned producer authentication, actual execution, semantic correctness and external authorization remain unproven. StateView3 adds original replay observations while v1/v2 readers and historical certification remain supported. Caller-selected predicate URIs reserve namespace ownership to the caller. See Code and Data for the versioned public reader contract and downstream integration obligations.
