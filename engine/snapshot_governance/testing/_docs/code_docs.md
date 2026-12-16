# Code

## Role

Exercise the Module responsibility through directly owned verification logic without becoming normative authority.

## Execution

Cargo invokes each explicit test target; the code loads direct fixtures or the governed repository, performs deterministic assertions, and terminates with process success or failure.

## State

Verification is stateless apart from process-local values and isolated disposable runtime repositories where a scenario requires filesystem behavior.

## Failure Semantics

A violated assertion or fixture-loading failure fails the test target and surfaces its exact subject; verification never suppresses production errors.

## Files

### [`candidate.rs`](../_code/candidate.rs)

Qualifies exact immutable candidate operations, canonical materialization equivalence, client isolation, cancellation, stale inputs, original authority, finding lifecycle, bounded read-only RPC and post-write reconciliation. Retains 1,000 paired prepared/cold differentials and requires both selective rebuilding and full fallback without numerical performance gates.

### [`arch_ownership_001.rs`](../_code/arch_ownership_001.rs)

Exercises complete, orphaned, overlapping, required, and minimum ownership cases.

### [`audit.rs`](../_code/audit.rs)

Runs the complete self-audit and asserts every implemented applicable rule passes. All registered rules remain represented; unselected bounded FLOW without applicable declarations is explicitly nonapplicable rather than counted as PASS. Raw finding, uncertainty and failure checks remain independent.

### [`derived_artifact_storage.py`](../_code/derived_artifact_storage.py)

Verifies the complete projection-storage registry, subject-addressed external cache boundary, prior-certificate and Cargo-lock preservation through injected gate failures, leased materialization, scoped cleanup, and distinct missing, current, stale, and invalid materialization states without executing semantic generators. Both selection readers and publishers reject competing context keys, reverse ordering, invalid unrelated digests, extra fields, and malformed entries; valid unrelated contexts, shared generations, and empty bootstrap indexes retain their defined meaning.

Issuer executable controls bind the successful CLI compiler artifact to its owned target and source owner, verify exact staged bytes and executable permissions, refuse incomplete or ambiguous reports, growth and out-of-target paths, and preserve existing staging bytes on collision. Compile and analysis failure controls preserve the prior certificate and user lock through the staged-launch boundary.

### [`execution_storage.py`](../_code/execution_storage.py)

Exercises storage preflight and budgets, exclusive heavy-job leases, preservation of user bytes on failure, crash recovery before and after publication, external-mutation conflicts, active-child uncertainty, and cleanup accounting without invoking Cargo.

Fault-injected owner records use fixture-owned fixed admission anchors so deleted disposable repositories cannot contaminate later fixtures through native identifier reuse. The environment-independence control retains the installed fixed anchor. Missing owner journals must still refuse reuse and preserve unresolved bytes.

Budget-scan regressions exercise disappearing compiler objects and directories, fresh growth and deletion accounting, conservative charging of hardlink paths, and non-following refusal of symbolic links and Windows reparse points at the root and inside the tree.

### [`finding_governance.rs`](../_code/finding_governance.rs)

Verifies stable finding identity, baseline creation and monotonic pruning, reintroduction, explicit exception retirement, orthogonal conformance/enforcement, and deterministic authority serialization.

### [`repo_docs_001.rs`](../_code/repo_docs_001.rs)

Executes the specification-authored canonical documentation and contract synchronization cases.

### [`repo_module_001.rs`](../_code/repo_module_001.rs)

Executes valid, invalid, and boundary recursive Module grammar fixtures.

### [`repository_snapshot.rs`](../_code/repository_snapshot.rs)

Verifies self-snapshot repeatability and binding to every declared draft rule.

### [`runtime_storage.rs`](../_code/runtime_storage.rs)

Verifies the installed Rust adapter's exclusive heavy-job lease, disk preflight, active-child retention, selected marked-target cleanup, and explicit exact-journal retirement that preserves markerless empty residue. Recovery controls cover original-byte preservation, idempotence, unexpected payloads, phase and binding conflicts, existing leases, receipt collisions and registration boundaries.

Independent migration fixtures initialize one previously absent external storage root concurrently. A non-directory ancestor blocks admission and preserves its original bytes.

### [`repository_bootstrap.rs`](../_code/repository_bootstrap.rs)

Verifies read-only deterministic discovery, explicit owner-choice separation, proposal digest and staleness enforcement, transactional minimal authority application, source/Cargo preservation, and truthful zero-new-red baseline behavior.

### [`repository_grammar.rs`](../_code/repository_grammar.rs)

Checks Fortress's physical repository and canonical documentation at the Snapshot Governance boundary that implements those rules.

### [`snapshot_evaluation.rs`](../_code/snapshot_evaluation.rs)

Verifies truthful rule dispatch, unsupported reporting, and complete self traceability inputs. A separate explicitly governed fixture without semantic policy proves nonapplicability and its canonical reason without assuming Fortress itself has no policy.

### [`snapshot_primitives.rs`](../_code/snapshot_primitives.rs)

Verifies snapshot stabilization, finding normalization, lexical placement, Rust analysis, and exact draft bundle loading as parent-owned behavior.

### [`test_boundary_001.rs`](../_code/test_boundary_001.rs)

Exercises simple, complex, invalid, cross-level, infrastructure, and recursive parent-local TEST-BOUNDARY-001 scenarios.

### [`test_traceability_001.rs`](../_code/test_traceability_001.rs)

Exercises complete, invalid, and infrastructure-boundary requirement and Rust-test traceability.

### [`heavy_admission.rs`](../_code/heavy_admission.rs)

Verifies R18-001 through R18-009: native physical-directory exclusion and identity, Windows aliases, cross-adapter locking, preservation of unfinished foreign owners, aggregate compiler budgets, immunity to temporary-environment drift, retained-target retargeting restrictions, and fixed external registry placement.

### [`resident_session.rs`](../_code/resident_session.rs)

R24-014 verifies that early source byte, nesting and operator admission failures retain the `ResourceLimit` session error, preserve the published generation and recover through a joined fresh parser epoch. Ordinary invalid syntax retains its distinct evaluation error. The original R19-024 oversized-request control remains unchanged.

R19-025 also proves that known cold requests rotate before insufficient admission, execute fresh producer work with zero owner reuse and preserve complete canonical bytes. A changed exact source identity still exercises actual exhaustion and retry before it can train its own hint. The original prepared-program exhaustion control remains in place. R19-003 also establishes a previously unseen candidate demand through a successful complete program rebuild with actual domain/effect reuse, then proves that its independent cold comparison rotates before admission with zero discarded work and complete canonical equality; candidate execution preserves actual source.

Verifies R19-001 through R19-006 and R19-020 through R19-029: immutable concurrent readers, complete currentness despite missed watcher hints, cancellation/eviction, isolated candidates, pinned-generation accounting across close/reopen, admission limits, publication-time mutation and cancellation, retained availability, incomplete candidate exclusion changes, parser request limits and epoch rotation, parser charges until join, cancelled candidate cache discard, journal-failure head preservation, and total-entry directory inventory admission. R19-005 also proves that an independent candidate reader still blocks a third generation after buffer release, then compares both cold ports to complete retained bytes after the final reader drops. Its comparison quota and overflow controls reject before copying bytes without changing the current head. R19-029 also verifies typed availability path-quota overflow and rejection of unregistered empty history subtrees.

### [`resident_differential.rs`](../_code/resident_differential.rs)

Verifies R19-007 through R19-010 with the actual public resident and cold-view APIs: one thousand successful whole-bundle comparisons over the registered mutation taxonomy, unresolved-to-resolved actual refresh, delete/readd/SCC reconstruction, and eviction changing work only. R19-010 checks atomic fresh fixture claims against existing directories and files, bounded collision exhaustion, other creation errors, and exclusive raw-report creation without overwriting prior bytes. It also checks that the owner loader and complete resident API reject a canonical function contract declared under an unrelated root Module, admit it under its explicitly authored logical source owner, and preserve whole-bundle cold equality. Its fifteen separate smoke cases execute every remaining policy/profile, ownership, finding-governance, unsupported-syntax and retained-history payload variant through actual resident and cold APIs; these controls do not add to the registered thousand-case population. Fixture Module Contracts, function contracts, information-flow policy and finding governance use their owning canonical serializers, while project configuration and local assumed catalogs are validated by their owning typed models; source ownership is declared in project configuration. Each successful comparison checks all fourteen canonical members using the same exact source view and unchanged real suite record; stale certification is an expected semantic output rather than manufactured PASS. Malformed syntax, cancellation, stale-base and resource failures do not count toward the successful population.

### [`resident_benchmark.rs`](../_code/resident_benchmark.rs)

`--accounted-bytes N` selects the bounded allocation account recorded in the run's limits. Omitting it preserves the installed session default. Both independent cold ports, full byte and context comparisons, and the registered population apply under either account. Resource refusals leave an incomplete result. Results identify the allocation account used. The account measures resident accounting and is distinct from OS RSS.

The default invocation, also available as `--core`, requires all 30 selected comparisons and matching restorations. Each case compares all eleven canonical artifacts byte for byte. The immutable view goes through independent full construction, then Session evaluates the same request following preparation eviction. Both cold ports reject any owner-preparation reuse. A separate restoration checks exact baseline source, context, authority and all eleven member digests before the next candidate. `--endurance` runs the 100 lifecycle operations independently. `--historical-300` is available for historical research with a distinct report result. `--development-probe` and `--fixture-development-probe` run smaller troubleshooting populations with observed body, domain and direct-effect reuse. Only the registered populations can supply these qualification reports.

### [`resident_scenarios.rs`](../_code/resident_scenarios.rs)

Defines exact operations and checks the resulting semantic mechanism before comparison. The actual repository covers stable refresh, two independent body anchors, a resolved edge replacement and full authority invalidation. The three independent-function strata require body reuse, changed signature identity, changed dependency context and eviction fallback. The three connected strata require a callee body change under a retained edge, a directly observed effect, a transitive effect reaching an unchanged caller and a removed edge with an explicit unresolved reason. Reports record which condition the comparison established.

`--registered-fixture-probe` exercises all 24 fixture scenarios before a full run. Its report records a development result and excludes the six actual-repository scenarios.

### [`resident_endurance.rs`](../_code/resident_endurance.rs)

Checks the registered lifecycle operations on isolated repositories. Repeated refresh and candidate accounting, immutable history, eviction and preparation restoration, cancellation, parser rotation, budget refusal, exclusive ownership and verified orphan recovery each have separate evidence. This workload reuses small fixtures where its invariant permits it.

The reference machine is Executioner: Intel Core i9-14900HX, 24 cores / 32 logical processors, approximately 64 GiB RAM, Windows 11 build 26200. Freeze evaluated source and bind the prebuilt executable, compiler, dependency resolution and configuration before measurement. Coordinate an uncontended window on the shared machine; do not stop another project's jobs without authorization. Use the same frozen evaluated inputs and workload for before/after runs, record the changed executable identities explicitly, and compare every canonical artifact as well as elapsed time and CPU. Build costs, fixture setup, diagnostics, byte comparisons, restoration, evidence writes and cleanup belong in the total. Phase wall/CPU records and owner preparation charges explain producer work; restoration and post-warm harness records disclose previously untimed costs. Sampled RSS and cumulative process peaks remain separate from allocation estimates and Windows job commit counters.

To cancel cooperatively, exclusively create `cancel.request` in the announced external run directory with the exact bytes `fortress-resident-benchmark-cancel-v1\n` (LF). Requests are checked at phase and existing Session publication boundaries. An in-flight owner computation returns before cancellation; normal close joins the worker and cleans its owned staging. Inspect the cleanup record, journal, owned-process closure and lease release rather than inferring cleanup from a stopped console. Completed records are retained; failure records mark the campaign incomplete and explicitly reject prefix-resume qualification. Incompatible or interrupted prefixes never count as a full pass. If forced owned-job cancellation is necessary, retain its failure and journal and use the guarded production recovery API; never delete an uncertain journal or residue merely to obtain a clean run.

Provides the standalone `resident_benchmark` Cargo example empirical companion, with no Test ID or ignored test. Its three hundred samples comprise one hundred alternating actual-root requests (fifty unchanged and fifty isolated single-body candidates), one hundred size-stratified independent-body fixture samples, and one hundred graph fixture samples. Each sample separately times the warm public API, the identical capture-through-return API after preparation eviction, and the supplied-view cold oracle. Eviction occurs outside the timed API baseline; operating-system caches are not purged. All three results must have identical eleven canonical semantic projections and exact source/context bindings. After recording warm process memory and Session usage, the client admits a complete comparison snapshot and neutral warm metrics under a separate one GiB total scratch limit, then releases the warm candidate generation before either cold port. Exact bytes and context are compared directly. The supplied-view generation is released before the same-API baseline; its reference candidate and all comparison bytes/source backing are released before the untimed actual refresh restores preparation with its work recorded.

The companion records fixed-hardware/source/report provenance, actual owner work and fallback distributions, sampled process memory and separately labeled conservative allocation charges. Diagnostic collectors have a combined 1 MiB output limit and 30-second deadline; bounded child reaping and unresolved descendant diagnostics remain separate from Session storage cleanup. Absent suite execution is disclosed, so it does not manufacture the three certification products. Reports label p50/p95/p99 with exact population counts; for fifty samples coarse p99 is the observed maximum. External execution and measurement remain separate from conformance Test evidence and the one thousand fourteen-member differential population. Registration does not claim that the companion executed or passed.

### [`resident_comparison.rs`](../_code/resident_comparison.rs)

Shares the benchmark's bounded consumer snapshot with the registered reader-pin control. Checked pre-admission counts eleven boxed canonical byte/path slices, the complete retained SourceView backing and map metadata, full context allocations and temporary comparison/record copies. Context size is counted through borrowed serialization before constructing its owned JSON value; source-manifest and availability digests retain the existing exact serialization through streaming hash writers. Scalar work, reasons and proposal allocations are separately admitted by the benchmark and reported with reconstructable capacity fields. Consumer scratch remains separate from Session model accounting; both conservative estimates are distinguished from measured process RSS. No semantic model, evaluator, production limit or artifact binding changes.

The declaration consumer now compares the two application products in addition to the original fourteen execution-bound members, for sixteen current canonical products in every registered differential case. The frozen SESSION population and its historical fourteen-member record remain unchanged; the current consumer reports both counts and preserves all original one thousand mutations, source/context checks and restoration controls. Sessions without supplied suite evidence retain their eleven semantic projections. This is declaration integration coverage, not reopening SESSION or certifying performance.

### [`provider_ingest.rs`](../_code/provider_ingest.rs)

R20 raw XML and SARIF controls preserve native identities, unknown execution, exact payloads and bounded parsing while refusing ambiguous or malformed reports.

### [`provider_fixture.rs`](../_code/provider_fixture.rs)

Shares an atomically claimed owned native Python repository and trusted bounded fixture runner. Original src/math_ops.py and tests/test_math.py stay in place under logical ownership; an actual unittest assertion supplies the independent mathematical expected result.

R20-009 through R20-011 additionally verify exact retained replay with a project-import sentinel, actual native unittest execution only after matching trust, fresh-only assessment with incomplete environment closure, missing-cache obligations, and refusal of completion while an actual reaped child remains recorded, followed by explicit owner-confirmed closure and complete owned cleanup.

R20-012 keeps an authored external obligation mandatory in the Rust-only qualification port even when a genuine observed legacy Rust Test ID is mapped and synthetic input alleges a successful suite. The synthetic record is an adversarial unit input, never actual execution evidence. Native requirement assessment through the separately trusted actual runner remains independently tested by R20-010.

Execution-storage lifecycle controls additionally retain failed/incomplete observations outside disposable roots, refuse invalid categories and exhausted budgets, and preserve retained evidence through compiler cleanup and orphan recovery. Their assertions concern ownership and correctness, not numerical performance.

### [`query.rs`](../_code/query.rs)

Verifies independent raw/progressive/assurance results, freshness honesty, evidence-backed explanations, minimal-support limits, ambiguous names, route direction, permission classification, complete evidence pagination, schema and human equivalence, cancellation, malformed inputs, resource limits and doctor read-only behavior.

### [`onboarding.rs`](../_code/onboarding.rs)

Qualifies deterministic read-only discovery, native byte preservation, recursive canonical filing, exact reviewed residue, stale/tampered plans, unambiguous Module identities, unsupported profiles, forged assertions and shared cancellation/rollback. Human inspection uses already-loaded immutable evidence.

Nested inline Rust modules retain their physical lookup directories through both existing observers. Authored capabilities and relationship direction remain distinct from canonical observed call identities; recognized but unevaluated declarations remain unverified and cannot be overwritten by initialization.

Implicit Cargo integration targets and their cross-Module dependencies are checked against the existing PSM coherence guard, including disabled discovery and explicit targets under `autotests=false`.

### [`documentation_controls.rs`](../_code/documentation_controls.rs)

Executes owning-Module adversarial controls against the existing implementation through explicit Cargo integration targets and the existing public evaluator or directly compiled adapter. Source lives directly in the Testing Element; these controls supply no production authority or alternate evaluator.

### [`security_boundaries.rs`](../_code/security_boundaries.rs)

Exercises global input budgets, retained physical file identity, recursion and manifest admission, read-only discovery and query loading, symlink/reparse and case barriers, mutation safety, display controls and preservation of the complete current Rust source corpus. Every resource rejection is explicit and supplies no favorable semantic evidence.

### [`performance.rs`](../_code/performance.rs)

Transient, prepared, independent cold and evicted evaluations compare complete canonical projection maps, raw audits and negative execution-dependent products. Changed source and opaque operations retain uncertainty and historical bytes. The native test also runs the isolated Python streaming and materialization controls; it supplies no benchmark or numerical performance PASS condition.

Campaign argument controls preserve the full population and production defaults, reject missing, conflicting, malformed and unbounded requests, and distinguish development probes. Build-profile controls retain debug assertions and overflow checks for both canonical development and test producers.

### [`resident_campaign.rs`](../_code/resident_campaign.rs)

Parses bounded comparison-campaign options without executing work. Its explicit allocation limit is operational configuration, independent of semantic truth, benchmark population and the production session defaults. The registered equivalence test and the separately invoked benchmark share this one configuration decoder.

### [`admission_cases.rs`](../_code/admission_cases.rs)

Runs canonical read-only and shared migration fixtures with independent expected results. Cases distinguish old violations, newly introduced effect requirements, mixed edits and unavailable history. Review and application controls preserve byte-exact input binding and exercise missing grants, expiry, semantic persistence and stale scope.

### [`go_list_reference.py`](../_code/go_list_reference.py)

Independently reconstructs the retained Go test package and compares pinned native `go list -json` selected-file metadata with the frozen internal/external test-file projection.

### [`go_observation.rs`](../_code/go_observation.rs)

Exercises exact physical capture, native output verification, original authority bindings, schema shape, stale source, unsupported unselected context, false-PASS attempts and malformed declaration/coordinate references against a frozen independent native collector response.

### [`python_observation.rs`](../_code/python_observation.rs)

Checks exact retained Python source and the current canonical manifest, scoped context, and original absent or selected authority. Independently specified syntax-only replies are admitted without executing source. Controls reject ancillary or authority drift, same-byte directory replacement, unavailable original authority or authored exclusions, and candidate-bound replies. Source and unrelated files remain unchanged by the observation entry point.

The v4 Go workspace regression in [go_observation.rs](../_code/go_observation.rs) uses a retained native Go 1.22.12 response for a two-module cross-import fixture. It checks the exact request digest, package and call association, forged declaration package rejection, and stale response rejection after source mutation, original-source region projection, cross-module import facts in the shared Source Artifact Model, and authored Module edges in shared Implementation Observation. The selected ordinary audit regression compares its result with the baseline audit: the verified beta-to-alpha Go dependency produces an accurate direct-dependency architecture finding, while the Go semantic source-profile rule remains unsupported. A separate v2 finding-lifecycle fixture checks that the selected Go finding reaches the shared lifecycle audit stack as `NEW`. The live pinned-host positive and invalid-source cases were separately compared with native `go test`; the frozen regression remains independent of an installed Go toolchain.

The v3 Go module controls in [go_observation.rs](../_code/go_observation.rs) use retained exact replies from the independent native package reference. They assert the same input digest, verify supported import and unavailable dependency outcomes against the registered schema, and reject source drift, incomplete ordinary module context, unknown status, inconsistent spans and incomplete package evidence.

The scalar boundary controls independently check the expected Boolean output
bound for an exact-bool subject, failure before dispatch for a mismatched
subject digest, and refusal after unrelated captured physical source changes.

The static import controls check exact source, authority and root-order
bindings, typed import origin coordinates, refusal of stale or incomplete
inputs, retention of lexical facts when a root is unsupported, and rejection
after physical source changes during inspection.

Additional Python controls join independently established source origins to
original declared Module owners, preserve byte offsets across UTF-8 and
CRLF, and distinguish target precedence, unresolved members, missing files,
namespaces and unowned files. They reject target drift and retain unsupported
root scope explicitly.

The linked callable tests replay pinned Go module and body receipts and
CPython scalar facts. They check stable slot versus exact occurrence after
relocation, unresolved alternate origins, original ownership availability,
stale exchanges and post-capture source drift.
