# Agent Integration

## Purpose

Give local tool clients access to existing Fortress results and let a separately trusted embedding mediate exact reviewed changes.

## Responsibility

Own local MCP framing, capability declarations, and the translation from an independently reviewed local invocation to the existing migration writer. Snapshot Governance and Development Governance retain ownership of evaluation, evidence and permissions.

## Scope

### Includes

Version negotiation, bounded request and response framing, cancellation, immutable inspection, explicit hypothetical evaluation, and trusted application and recovery of exact reviewed migration plans.

### Excludes

Remote listeners, shell interception, editor and operating-system write confinement, external approval issuance, changes to provider rules, and release operations.

## Rationale

The adapter owns integration logic. Its Testing Module owns qualification fixtures.

The Testing Module supplies independently controlled fixture authority through the same public interfaces an embedding uses.

## Semantics

**Local agent transport**

Launch an installed, independently selected Fortress binary with arguments `serve --mcp /absolute/repository`. The host should configure the binary and repository path outside candidate-controlled settings. The server reads one UTF-8 JSON-RPC message per line and emits only protocol messages on stdout. It offers MCP editions `2025-11-25` and `2025-06-18`. For a different requested edition it proposes its latest supported version. A client that cannot use the proposed edition should disconnect.

An example session sends each line after receiving the preceding reply where applicable.

~~~json
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"local-client","version":"1"}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"tools/list"}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"fortress_inspect","arguments":{"request":{"protocol_version":1,"request_id":"capabilities","method":"capabilities","parameters":{}}}}}
{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"fortress_inspect","arguments":{"request":{"protocol_version":5,"request_id":"status","method":"status","parameters":{}}}}}
~~~

`fortress_inspect` returns the unmodified native result as `structuredContent`, with the same JSON in a text item for consumers that render content blocks. The loaded snapshot and its selected evidence keep separate identities. Use native capabilities before requesting optional methods. Pass native state and context references and exact continuation cursors when paging. Supply original-state and proposal inputs through explicit host startup options where needed. These remain immutable observations. Ordinary inspection has no analysis or project execution side effect.

For a local Codex workflow, register the installed executable and its argument array as an MCP stdio server using trusted client configuration. Run `tools/list` first, then call the native `capabilities` method through `fortress_inspect`. Native `cancel` and `progress` require the native transport's request registry. On MCP, send `notifications/cancelled` with the outer request ID. Check the outer JSON-RPC error and `isError`; a native finding or state mismatch can arrive inside a successful JSON-RPC response. Follow native page cursors within the same loaded state. Reopen the connection after changing the selected source or evidence, then read status again before following old references.

~~~toml
[mcp_servers.fortress]
command = "/absolute/trusted/bin/fortress"
args = ["serve", "--mcp", "/absolute/repository"]
startup_timeout_sec = 120
~~~

Use the native executable and absolute paths for the host platform. The startup setting is an example client deadline.

To list Modules or findings, send `method: "query"` with `parameters: {"kind":"modules","page":{"limit":10}}` or use `kind: "findings"` with protocol version 5. `kind` selects the query operation. For `kind: "routes"`, `selector` selects the consumer and `target` can narrow the result to a capability or provider. For `kind: "dependents"`, `selector` selects the provider and the results identify its consumers. To inspect evidence, send `method: "explain"` with `parameters: {"selector":"<stable finding, claim, obligation or defeater ID>"}`. A native response error identifies unsupported, unavailable, invalid, or mismatched inputs. An empty finding page only describes the selected inventory.

The server opens the exact repository view before replying to `initialize`. On a large checkout or a mounted filesystem, startup can take longer than a warm query. The client should allow a bounded startup window suited to the local checkout and reuse one connection for inspection. Startup delay alone provides no evidence that the repository or the selected profile passed.

The evaluation tool accepts the same [source edit request](../../engine/snapshot_governance/_data/source_edit_request_schema_v1.json) as the CLI inside its `request` argument. Discover both forms in the tool schema. Pin the file digest and all original byte positions before submitting edits. A compact input can still produce a large full-file proposal. Use local overlay evaluation if it exceeds the response limit.

To enable explicit candidate analysis, also supply `--candidate-storage /absolute/external-directory`. This enables `fortress_candidate_base` to return the exact physical base and context and `fortress_evaluate_candidate` to consume a native CandidateRequest. Use the base tool first, then send exact migration operations with preimages and proposed postimages in `request`. A stale base requires a new session and re-evaluation. Supported evaluation uses existing SESSION/OVERLAY admission and fallback. It returns an inline `PROPOSED` record or an explicit resource error. Use the native overlay command and preloaded candidate paging when a full record exceeds the inline limit. The service retains at most one prepared candidate workspace and releases each candidate buffer after evaluation. It writes no proposal or source through MCP.

A practical development cycle is to inspect status, query the affected Module or finding, explain its evidence, and submit an isolated candidate using the exact observed base. Review `PROPOSED` results and unsupported scope before making an independently permitted edit. Once an edit is saved, reopen the connection to observe actual source, and independently test the result. The client may use ordinary development tools when a query cannot establish the needed fact. Its shell and editor remain outside the trusted mediator.

An explicit candidate call can return `RESOURCE_LIMIT` when preparation or evaluation cannot fit the resident budget. Treat that preview as unavailable and preserve the actual repository state. In a returned proposal, finding-governance `PASS` covers the disposition of the supported findings. The progressive validation also requires declared authority and zero unsupported items, and profile assurance has separate evidence requirements. An empty raw finding set or a finding-governance `PASS` does not establish those other results.

**Trusted local invocation**

An independent embedding can call `fortress_cli::mediator::TrustedMediator`. It constructs the mediator with the host's absolute physical repository root, pinned trust epoch, independently selected `TrustedBasePolicy`, external `GrantValidator`, invocation authority and external OPS storage. The application and recovery entry points are available only through this in-process port. The public MCP entry point has no connection to any of these trusted inputs.

Use `preview` to obtain the exact MigrationPlan. A trusted operator or approval mechanism reviews that precise plan and binds a one-use invocation to the native repository identity, host trust epoch, digest and action. The `InvocationAuthority` must authenticate that independent approval, claim it atomically and recheck it at use time within a bounded deadline. Its durable replay control lives outside user repositories and persists across restart. Configuration and grants are selected independently of the candidate. The mediator revalidates each admitted scoped grant and checks expiration before source-changing boundaries. A serialized plan, approval-shaped record or completed receipt provides no invocation or grant.

The embedding calls `apply` with the reviewed plan and cancellation flag. The canonical authority receives the existing protected-grant decisions and checks original evaluator, scope, source, policy and required assurance. The migration engine reobserves the physical repository, verifies exact preimages and evaluated target, acquires its own writer lease, and publishes a receipt only after actual-state verification. First-intent, finding-maintenance and ungoverned workflows keep their existing dedicated routes. Supported local write operations cover regular file create, replace, relocation and owned deletion through the existing operation graph.

If interruption allocates a transaction, preserve its journal and report the transaction reference. An authenticated recovery review identifies the original plan and exact transaction and chooses resume or rollback. Resume uses the existing authority revalidation. The writer restores only known preimages or removes exclusively owned postimages. Independent changes remain conflicts. Concurrent Fortress writers rely on the same machine-local OPS lease. Other local writers and processes remain outside this integration's control.

The reproducible controlled example is the `exact_review_and_protected_grants_are_required_before_real_writes` test. It attempts a protected contract replacement without a reviewed invocation and without a scoped grant, verifies byte preservation twice, then provides an independent test-only review and bound grant. The real writer applies and reobserves the target. Run `cargo +1.97.1 --config _data/cargo_config.toml test --manifest-path _data/Cargo.toml -p fortress-cli --test agent_integration` from the source root. The fixture validator is linked only into the test; an application must supply its own independently authenticated port.

**External providers**

The GitHub rules observer consumes selected GitHub REST branch identity and active-rule pages through a read-only authenticated embedding. It requires stable repository identity, exact branch and exact head around two matching bounded rule observations. It returns rule digests and types without payload strings or credentials. The optional `GitHubCliRead` implementation uses an independently installed absolute GitHub CLI with a pinned binary digest, a host-owned configuration directory, and a host-supplied read credential. It issues only fixed GitHub.com GET operations. Its credential stays out of process arguments and reports.

**Verifier process**

GitHub CLI requests use the same supervisor with a pinned executable digest and a scoped, shorter deadline. The selected native Go suite runner uses an explicit bounded-output mode that permits empty compiler stdout, while preserving tool identity checks, deadlines, and child cleanup.

The adapter derives the record from the installed build and its configured route.

The record identifies supported requests, mediated operations, other routes and provider coverage. It carries no authorization.

## Constraints

The adapter retains immutable results and one optional candidate workspace per connection. Trusted write state stays in the migration writer.

Documented requirements, observed configuration, actual per-actor enforcement, independent proposal authorization and local writer coverage are reported separately. Production branch enforcement remains `UNVERIFIED`. GitHub pull-request review metadata alone does not bind an exact Fortress proposal, protected scope, issuer policy, validity period or separately qualified assessor. No provider settings are changed.

The host-capability manifest describes only the named routes available in the exact build. Direct Codex app-server filesystem commands, shell operations, editor writes and other OS access are outside the mediator. Codex clients can consume read-only MCP. An external enforceable sandbox or trusted native route would require separate exact-host coverage evidence.

The connection permits up to 65,536 bytes per input frame, 2 MiB per output frame, eight active work requests, 4,096 unique request IDs, and 8,192 total frames. An oversized unterminated input closes the connection at the discard bound. Output oversize is an error. One worker executes accepted work in order. MCP `notifications/cancelled` target the outer JSON-RPC request ID. Cancellation is cooperative, including before and after explicit initial analysis work, and disconnect retires the connection's request state. Bounded backpressure applies when the client stops reading. Start one server process per connection. The adapter exposes no network listener, project commands, issuer credentials, or source-changing methods. Child agents can use the same read-only contract if granted a connection by their own host.

Validate the edition and exact declared scope before using the observation.

The record applies to the named host build and configuration.

Agent requests cannot cross into the trusted writer. Retained evidence maintains its original source, assurance, and authority state. Trusted write coverage is limited to operations routed through the explicit embedding and only while the exact reviewed inputs and authorizations remain valid.

Local client qualification covers the actual stdio protocol, immutable response parity, exact hypothetical changes, and independently asserted refusal and lifecycle cases. Development observations about these tools describe their use within the tested workflow. Comparative agent productivity remains unmeasured.

See [usage and trust boundaries](#semantics).
